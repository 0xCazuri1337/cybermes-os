"""Test scaffolding: isolated, dependency-free store builder for Stage C tests.

Uses stdlib ``unittest`` (no pytest installed). Every test constructs a real,
isolated copy of the canonical V3 store (db/v3_wks.db) under a temp dir so that
workflow tests (proposals, snapshots, rollback, audit, recovery) mutate only
isolated data and never touch the canonical or V2 databases.
"""

import os
import shutil
import tempfile
from pathlib import Path

from lib.sqlite_store import connect

_REALTOOL_ROOT = Path(__file__).resolve().parent.parent
_REAL_DB = _REALTOOL_ROOT / "db" / "v3_wks.db"
if not _REAL_DB.is_file():
    # Repo ships the hardened canonical store under the git-tracked name db/wks.db.
    _REAL_DB = _REALTOOL_ROOT / "db" / "wks.db"

_REAL_V2 = Path(os.environ.get("V2_DB_PATH", r"C:\Users\Administrator\.hermes\cyber\db\wks.db"))


def make_isolated_store():
    """Copy the canonical V3 store into a temp file and return (db_path, con).

    The copy preserves the base legacy tables (``item``, ``bug_class``, ``source``,
    ``evidence``, ``conflict``, ...) plus every Stage C table and seed data, and
    records migrations 01-16 already applied (so a re-run is an idempotent no-op,
    which is itself a tested property).
    """
    if not _REAL_DB.is_file():
        raise RuntimeError(f"canonical V3 db not found: {_REAL_DB}")
    if _REAL_V2.is_file():
        # Double-check the canonical store is not the V2 db.
        assert not _REAL_V2.resolve() == _REAL_DB.resolve(), "V2 db must remain untouched"
    tmp = tempfile.mkdtemp(prefix="v3wks_test_")
    db_path = os.path.join(tmp, "v3_wks.db")
    shutil.copy2(_REAL_DB, db_path)
    con = connect(db_path)
    return db_path, con


def read_row(con, sql, params=()):
    return con.execute(sql, params).fetchone()


def all_rows(con, sql, params=()):
    return con.execute(sql, params).fetchall()
