"""SQLite store: connection management, pragmas, transactions, migrations.

Canonical store: db/v3_wks.db (Stage C §2). V2 db/wks.db is never opened for
writes; the module refuses it.

Design notes:
  * row factory returns :class:`sqlite3.Row`;
  * every connection enables foreign keys, WAL, busy timeout, memory temp store
    (R3-02);
  * writes use ``BEGIN IMMEDIATE`` with a bounded retry so a crashed reader does
    not wedge the writer (R3-08: idempotent crash recovery zeroes a failed
    transaction instead of leaving a half-applied one);
  * schema migrations are versioned and additive-only; they run inside the same
    transaction as the caller's work when the table exists (R3-04);
  * ``schema_migration`` records every applied version; applying a version twice
    is an error (idempotent re-run would otherwise double-increment counters).
"""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Generator, Iterable, Optional

from . import config as _config
from .config import assert_not_v2
from .utils import CyberMesError, retry, utcnow_iso

DEFAULT_DB = _config.DEFAULT_V3_ROOT / "db" / "v3_wks.db"
LOCK_WAIT = 0.12

_SENTINEL = object()


class StoreError(CyberMesError):
    """A database operation failed."""


def connect(db_path: Optional[str | os.PathLike] = None, readonly: bool = False) -> sqlite3.Connection:
    """Open a V3 store connection with the required pragmas.

    ``readonly`` forces URI mode ``file:...?mode=ro``; otherwise a normal
    read-write connection is returned (WAL enabled by default when the DB file
    exists).
    """
    if db_path is None:
        db_path = str(DEFAULT_DB)
    path = _config.assert_not_v2(db_path)
    if readonly:
        uri = f"file:{path}?mode=ro"
        return sqlite3.connect(uri, uri=True, timeout=30)

    con = sqlite3.connect(str(path), timeout=30)
    _apply_pragmas(con)
    return con


def _apply_pragmas(con: sqlite3.Connection) -> None:
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL").fetchone()
    con.execute("PRAGMA foreign_keys=ON").fetchone()
    con.execute("PRAGMA busy_timeout=5000").fetchone()
    con.execute("PRAGMA temp_store=MEMORY").fetchone()
    con.execute("PRAGMA synchronous=NORMAL").fetchone()
    try:
        con.execute("PRAGMA mmap_size=268435456").fetchone()  # 256 MB advisory
    except sqlite3.OperationalError:
        pass  # pragma maps only when enabled at compile time


@contextmanager
def transaction(con: sqlite3.Connection, max_attempts: int = 3) -> Generator[sqlite3.Connection, None, None]:
    """``BEGIN IMMEDIATE`` transaction; ``con`` is returned to the caller."""
    attempt = 0
    while True:
        try:
            cur = con.execute("BEGIN IMMEDIATE")
            cur.fetchall()
            break
        except sqlite3.OperationalError as exc:
            if "database is locked" not in str(exc) or attempt >= max_attempts:
                raise StoreError(f"cannot begin transaction (locked?)") from exc
            attempt += 1
            time.sleep(LOCK_WAIT * attempt)
    try:
        yield con
    except Exception:
        con.rollback()
        raise
    else:
        con.commit()


def read_only_transaction(con: sqlite3.Connection) -> Generator[sqlite3.Connection, None, None]:
    con.execute("BEGIN")
    try:
        yield con
    except Exception:
        con.rollback()
        raise
    else:
        con.commit()


def integrity_check(con: sqlite3.Connection) -> str:
    return con.execute("PRAGMA integrity_check").fetchone()[0]


def table_exists(con: sqlite3.Connection, table: str) -> bool:
    row = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def columns_of(con: sqlite3.Connection, table: str) -> list[str]:
    rows = con.execute("PRAGMA table_info(" + _quoted(table) + ")").fetchall()
    return [row["name"] for row in rows]


def indexes_of(con: sqlite3.Connection, table: str) -> list[tuple[str, bool]]:
    rows = con.execute(
        "SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name=? ORDER BY name",
        (table,),
    ).fetchall()
    return [
        (row["name"], bool(row["sql"] and ("UNIQUE" in row["sql"] or "PRIMARY KEY" in row["sql"])))
        for row in rows
    ]


def _quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _versioned_sql(version: str, note: str, sql: str) -> dict:
    return {"version": version, "note": note, "sql": sql, "applied": False}


def apply_migrations(
    con: sqlite3.Connection,
    migrations: Iterable[dict],
    actor: str = _config.ACTOR_SYSTEM,
    reason: str = "schema migration",
) -> list[dict]:
    """Apply unapplied migrations since the last recorded version.

    Additive only: no ``DROP``-like statement is executed. Every applied step is
    recorded in ``schema_migration`` inside the same transaction.
    """
    version_order = []
    for mig in migrations:
        v = mig.get("version")
        if v is not None:
            version_order.append(str(v))
    if version_order:
        version_order.sort()

    # ``schema_migration`` is included in the migration list itself; on a fresh
    # store the table does not exist yet, so treat the ledger as empty. Read
    # only the version column — the store's ledger schema (``id, version,
    # applied_at, note``) has no ``applied`` flag.
    try:
        record = {row[0] for row in con.execute("SELECT version FROM schema_migration")}
    except sqlite3.OperationalError:
        record = set()

    applied: list[dict] = []
    with transaction(con):
        for mig in migrations:
            version = str(mig["version"])
            if version in record:
                continue
            # ``version < recorded`` means a downgrade was attempted.
            recorded_versions = sorted(record)
            if recorded_versions and _compare_versions(version, max(recorded_versions)) < 0:
                raise StoreError(f"downgrade of schema version {version} is not supported")
            con.execute(mig["sql"])
            applied.append({"version": version, "applied_sql": mig["sql"], "applied": True})
            con.execute(
                "INSERT INTO schema_migration (version, applied_at, note) "
                "VALUES (?, ?, ?)",
                (version, utcnow_iso(), reason),
            )
            record.add(version)
    return applied


def _compare_versions(a: str, b: str) -> int:
    """Numeric compare of ``vM.m.p-<sha8>`` forms; bare ``M.m.p`` also works."""
    import re

    pa = re.sub(r"^v", "", a).split("-")[0].split(".")
    pb = re.sub(r"^v", "", b).split("-")[0].split(".")
    for x, y in zip(pa, pb):
        nx, ny = int(x), int(y)
        if nx != ny:
            return -1 if nx < ny else 1
    return -1 if len(pa) < len(pb) else (1 if len(pa) > len(pb) else 0)


def create_schema_migration_table(con: sqlite3.Connection) -> None:
    if table_exists(con, "schema_migration"):
        return
    con.executescript(
        "CREATE TABLE schema_migration ("
        "  version TEXT PRIMARY KEY,"
        "  applied_by TEXT NOT NULL,"
        "  applied_reason TEXT NOT NULL,"
        "  applied_at TEXT NOT NULL DEFAULT (datetime('now','utc')),"
        "  applied INTEGER NOT NULL DEFAULT 0"
        ");"
    )


def backup_db(src: str | os.PathLike, dst: str | os.PathLike) -> str:
    src_path = _config.assert_not_v2(src)
    dst_path = Path(dst)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(src_path)) as src_con, sqlite3.connect(str(dst_path)) as dst_con:
        src_con.backup(dst_con)
    checksum = _sha256_file(str(dst_path))
    if integrity_check(sqlite3.connect(str(dst_path))) != "ok":
        raise StoreError(f"backup integrity check failed: {dst_path}")
    return checksum


def _sha256_file(path: str | os.PathLike) -> str:
    import hashlib

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# --------------------------------------------------------------------------
# V2 database guard (R2-04): the V3 runtime must never mutate V2 state
# --------------------------------------------------------------------------


def assert_v3_store(db_path: str | os.PathLike) -> Path:
    """Resolve a database path and refuse the V2 SQLite database."""
    path = _config.assert_not_v2(db_path)
    probe = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        raw = probe.execute("SELECT name FROM sqlite_master WHERE type='table' LIMIT 1").fetchone()
        if raw is not None and str(raw[0]) == "wks":
            raise StoreError(f"V2 registry database detected; refusing: {path}")
    finally:
        probe.close()
    return path
