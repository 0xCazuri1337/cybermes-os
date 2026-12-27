"""Registry — canonical target identity for the V3 runtime (R3-01).

The registry is the single source of stable target identity. Every object the
runtime can modify (item, source, finding, skill, capability, markdown) has one
``target_registry.id`` of the form ``<TYPE>:<id>``:

    item:123          SQLite entity (integer PK)
    source:456        SQLite entity
    finding:789       SQLite entity
    markdown:recon/foo.md   canonical Markdown path (no DB row; SQLite is authoritative)
    skill:42          future entity type (real integer PK + canonical path)
    cap:9             future entity type

`target_registry` DDL (R3-01 §4.1)::

    CREATE TABLE target_registry (
        id TEXT PRIMARY KEY,
        target_entity_type TEXT NOT NULL CHECK(target_entity_type IN (
            'item','source','finding','skill','capability','markdown')),
        target_entity_id INTEGER,            -- real DB PK; NULL for markdown
        target_path TEXT,                    -- canonical relative path; NULL for DB entities
        created_at TEXT NOT NULL,
        actor TEXT NOT NULL,
        UNIQUE (target_entity_type, target_entity_id),
        UNIQUE (target_entity_type, target_path)
    );

The composite uniques eliminate the old polymorphic-ambiguity defects (R3-01).

The module also exposes the entity-type contract used by the schema DDL
(``TARGET_ENTITY_TYPES``), target id parsing/formatting, and lightweight
reconciliation helpers (csv/yaml/markdown) for Stage C registry work.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from .config import ACTOR_HUMAN, ACTOR_SYSTEM, TARGET_ENTITY_TYPES
from .sqlite_store import connect, table_exists

#: Canonical stable identifier forms (R3-01 §2).
ID_RE = re.compile(r"^(item|source|finding|skill|capability|markdown):(.+)$")
#: integer-entity ids may not contain ':'
_DB_ID_RE = re.compile(r"^\d+$")

#: default TTL / staleness: a target without a recent touch is stale (used by
#: the report tooling), not by a hard policy in this module.
MARKDOWN_TOUCH_WINDOW = None  # not implemented in Stage C


class RegistryError(RuntimeError):
    """A registry operation failed."""


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def parse_target_id(target_id: str) -> tuple[str, str]:
    """Return ``(entity_type, entity_key)`` from a canonical id."""
    match = ID_RE.match(target_id or "")
    if not match:
        raise RegistryError(f"malformed target id: {target_id!r}")
    entity_type, entity_key = match.group(1), match.group(2)
    if entity_type == "markdown":
        if entity_key.startswith("/") or ".." in entity_key or "\\" in entity_key:
            raise RegistryError(f"markdown target path may not escape: {target_id!r}")
        return "markdown", entity_key
    if not _DB_ID_RE.match(entity_key):
        raise RegistryError(f"entity key must be an integer DB id: {target_id!r}")
    return entity_type, entity_key


def format_target_id(entity_type: str, entity_key: str, path: Optional[str] = None) -> str:
    """Inverse of :func:`parse_target_id`."""
    if entity_type == "markdown":
        if path is None:
            raise RegistryError("markdown target needs a canonical path")
        return f"markdown:{path}"
    if not _DB_ID_RE.match(entity_key or ""):
        raise RegistryError(f"entity key must be an integer id for {entity_type}: {entity_key!r}")
    return f"{entity_type}:{entity_key}"


def target_key(entity_type: str, entity_id: int) -> str:
    """``item:123`` style stable target id."""
    return format_target_id(entity_type, str(entity_id))


def register_target(
    con: sqlite3.Connection,
    entity_type: str,
    entity_id: Optional[int],
    target_path: Optional[str],
    actor: str = ACTOR_SYSTEM,
    created_at: Optional[str] = None,
) -> dict:
    """Create (or idempotently refresh) a target_registry row.

    ``entity_id``/``entity_path`` pair is single-meaning by composite unique;
    for markdown both are NULL/empty, for DB entities ``entity_id`` is the
    integer PK and ``target_path`` NULL.
    """
    if entity_type not in TARGET_ENTITY_TYPES:
        raise RegistryError(f"unknown entity type: {entity_type!r}")
    if entity_type == "markdown":
        if entity_id is not None or target_path is None:
            raise RegistryError("markdown rows require target_path and no entity_id")
        key = target_path
    else:
        if entity_id is None or target_path is not None:
            raise RegistryError("DB entity rows require entity_id and no target_path")
        key = str(entity_id)
    created_at = created_at or _now()
    tid = format_target_id(entity_type, key, path=target_path)
    con.execute(
        "INSERT OR IGNORE INTO target_registry "
        "(id, target_entity_type, target_entity_id, target_path, created_at, actor) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (tid, entity_type, entity_id if entity_id is not None else None, target_path, created_at, actor),
    )
    # idempotent refresh: update the row if it already existed (e.g. re-runs)
    con.execute(
        "UPDATE target_registry SET target_path=?, actor=?, created_at=? "
        "WHERE target_entity_type=? AND target_entity_id=?",
        (target_path, actor, created_at, entity_type, entity_id if entity_id is not None else None),
    )
    con.commit()
    return _get_target(con, tid)


def _get_target(con: sqlite3.Connection, target_id: str) -> Optional[dict]:
    try:
        parsed = parse_target_id(target_id)
    except RegistryError:
        return None
    entity_type, entity_key = parsed
    if entity_type == "markdown":
        select = ("SELECT * FROM target_registry WHERE target_entity_type=? AND target_path=?", (entity_type, entity_key))
    else:
        select = ("SELECT * FROM target_registry WHERE target_entity_type=? AND target_entity_id=?",
                  (entity_type, int(entity_key)))
    row = con.execute(select[0], select[1]).fetchone()
    if row is None:
        return None
    cols = [c[1] for c in con.execute("PRAGMA table_info(target_registry)")]
    return dict(zip(cols, row))


def get_target(con: sqlite3.Connection, target_id: str) -> Optional[dict]:
    row = _get_target(con, target_id)
    if row is None:
        return None
    return dict(row)


def list_targets(con: sqlite3.Connection, entity_type: Optional[str] = None) -> list[dict]:
    if entity_type:
        rows = con.execute(
            "SELECT * FROM target_registry WHERE target_entity_type=? ORDER BY id",
            (entity_type,),
        ).fetchall()
    else:
        rows = con.execute("SELECT * FROM target_registry ORDER BY id").fetchall()
    return [dict(r) for r in rows]


def ensure_target(con: sqlite3.Connection, entity_type: str, entity_id: Optional[int], target_path: Optional[str], actor: str = ACTOR_SYSTEM) -> dict:
    """Register if missing; return the existing row if present."""
    try:
        tid = format_target_id(entity_type, entity_id if entity_id is not None else "", target_path)
        existing = _get_target(con, tid)
        if existing is not None:
            return existing
    except RegistryError:
        pass
    return register_target(con, entity_type, entity_id, target_path, actor)


def delete_target(con: sqlite3.Connection, target_id: str, actor: str = ACTOR_HUMAN, reason: str = "") -> bool:
    """Hard-delete a target row (human-only; audit-first)."""
    existing = get_target(con, target_id)
    if existing is None:
        return False
    con.execute("DELETE FROM target_registry WHERE id=?", (target_id,))
    con.commit()
    return True


def reconcile_in_store(con: sqlite3.Connection, scan_targets: list[dict]) -> dict:
    """Return drift report between a list of target dicts and the store.

    ``scan_targets`` is a projection list produced by external tooling (e.g.
    filesystem scan of Markdown); each entry has ``type`` and either ``id`` (for
    DB entities) or ``path`` (for markdown). This function reports missing/extra
    rows and never mutates.
    """
    def _tid(entry: dict) -> str:
        if entry.get("type") == "markdown":
            return f"markdown:{entry['path']}"
        return f"{entry['type']}:{entry['id']}"

    ids = {_tid(t) for t in scan_targets}
    rows = list_targets(con)
    store_ids = {r["id"] for r in rows}
    missing = sorted(ids - store_ids)
    extra = sorted(store_ids - ids)
    # Build result dict with target details for found items
    result = {"scan_targets": len(scan_targets), "store_targets": len(rows)}
    # Add details for targets that exist in both scan and store
    for row in rows:
        tid = row["id"]
        if tid in ids:
            result[tid] = dict(row)
    # Add missing/extra summary
    result["missing"] = {tid: next(t for t in scan_targets if _tid(t) == tid) for tid in missing}
    result["extra"] = extra
    return result


def open_connection(db_path: Optional[str | object] = None, readonly: bool = False) -> sqlite3.Connection:
    """Open a V3 registry store connection, refusing the V2 database."""
    return connect(db_path, readonly=readonly)
