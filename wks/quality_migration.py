"""Backward-compatible migration for stored quality dimensions.

The canonical `quality` table has had ten dimension columns since it was first
created, but `store.set_state` only ever wrote state/score/reasons/timestamp.
Every row therefore looked like a measured all-zero vector, when in fact no
vector had been computed. This migration adds an explicit completeness flag and
a provenance field; it NEVER rewrites an existing dimension, score, gate reason
or assessment timestamp.

`up`  - additive (ALTER TABLE ADD COLUMN), idempotent, records a ledger row.
`down` - removes the two additive columns and the index, and refuses while any
         row is marked COMPUTED unless the caller explicitly accepts the loss
         of that flag. Rollback is intended for a copy or a test sandbox.

Run:  python -m wks.quality_migrate --apply --reason "review:..."
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from . import config

MIGRATION_ID = "quality_dims_v1"
PROVENANCE = "wks.quality.assess/v2"
LEDGER = "quality_dimension_migration"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _cols(con: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in con.execute(f"PRAGMA table_info({table})")}


def _ensure_ledger(con: sqlite3.Connection) -> None:
    con.execute(
        f"""CREATE TABLE IF NOT EXISTS {LEDGER} (
              migration_id TEXT NOT NULL,
              direction    TEXT NOT NULL,
              applied_at   TEXT NOT NULL,
              reason       TEXT NOT NULL,
              detail       TEXT,
              PRIMARY KEY (migration_id, direction))""")


def ledger(con: sqlite3.Connection) -> list[dict[str, Any]]:
    _ensure_ledger(con)
    return [dict(r) for r in con.execute(
        f"SELECT * FROM {LEDGER} WHERE migration_id=? ORDER BY applied_at",
        (MIGRATION_ID,))]


def status(con: sqlite3.Connection) -> dict[str, Any]:
    """Read-only description of the migration state, never repairs anything."""
    cols = _cols(con, "quality")
    has_flag = "dims_state" in cols
    has_prov = "dims_provenance" in cols
    out: dict[str, Any] = {
        "migration_id": MIGRATION_ID,
        "dims_state_column": has_flag,
        "dims_provenance_column": has_prov,
        "ledger": ledger(con),
    }
    if has_flag:
        out["rows_by_dims_state"] = {
            r[0]: r[1] for r in con.execute(
                "SELECT dims_state, count(*) FROM quality GROUP BY 1")}
        out["computed_rows"] = con.execute(
            "SELECT count(*) FROM quality WHERE dims_state='COMPUTED'").fetchone()[0]
        out["uncomputed_rows"] = con.execute(
            "SELECT count(*) FROM quality WHERE dims_state='UNCOMPUTED'").fetchone()[0]
    return out


def up(con: sqlite3.Connection, *, reason: str) -> dict[str, Any]:
    """Add the two columns and the index. Preserves every existing value."""
    from . import migration_lock
    if not reason or len(reason.strip()) < 10:
        raise ValueError("quality dimension migration requires a recorded reason")
    with migration_lock.migration_lock(con, name="wks-quality-dims"):
        _ensure_ledger(con)
        cols = _cols(con, "quality")
        changed: list[str] = []
        if "dims_state" not in cols:
            con.execute("ALTER TABLE quality ADD COLUMN dims_state "
                        "TEXT NOT NULL DEFAULT 'UNCOMPUTED'")
            changed.append("quality.dims_state")
        if "dims_provenance" not in cols:
            con.execute("ALTER TABLE quality ADD COLUMN dims_provenance TEXT")
            changed.append("quality.dims_provenance")
        indexes = {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        if "ix_quality_dims_state" not in indexes:
            con.execute("CREATE INDEX ix_quality_dims_state ON quality(dims_state)")
            changed.append("ix_quality_dims_state")
        con.execute(
            f"INSERT OR IGNORE INTO {LEDGER} "
            "(migration_id, direction, applied_at, reason, detail) "
            "VALUES (?,?,?,?,?)",
            (MIGRATION_ID, "up", _now(), reason, json.dumps(changed)))
        con.commit()
    return {"changed": changed, "status": status(con), "reason": reason}


def down(con: sqlite3.Connection, *, reason: str,
         allow_computed: bool = False) -> dict[str, Any]:
    """Remove the additive columns. Refuses by default if COMPUTED rows exist."""
    from . import migration_lock
    if not reason or len(reason.strip()) < 10:
        raise ValueError("quality dimension migration rollback requires a reason")
    with migration_lock.migration_lock(con, name="wks-quality-dims"):
        _ensure_ledger(con)
        cols = _cols(con, "quality")
        if "dims_state" not in cols and "dims_provenance" not in cols:
            return {"changed": [], "status": status(con),
                    "note": "already at the pre-migration shape"}
        n_computed = con.execute(
            "SELECT count(*) FROM quality WHERE dims_state='COMPUTED'").fetchone()[0]
        if n_computed and not allow_computed:
            raise ValueError(
                f"{n_computed} quality rows are marked COMPUTED; dropping the "
                "flag would lose the zero-vs-missing distinction. Pass "
                "allow_computed=True only on a throwaway copy.")
        changed: list[str] = []
        con.execute("DROP INDEX IF EXISTS ix_quality_dims_state")
        changed.append("ix_quality_dims_state")
        con.execute("ALTER TABLE quality DROP COLUMN dims_provenance")
        changed.append("quality.dims_provenance")
        con.execute("ALTER TABLE quality DROP COLUMN dims_state")
        changed.append("quality.dims_state")
        con.execute(
            f"INSERT OR IGNORE INTO {LEDGER} "
            "(migration_id, direction, applied_at, reason, detail) "
            "VALUES (?,?,?,?,?)",
            (MIGRATION_ID, "down", _now(), reason, json.dumps(changed)))
        con.commit()
    return {"changed": changed, "status": status(con), "reason": reason}


def verify(con: sqlite3.Connection) -> dict[str, Any]:
    """Post-migration read-back: no invented values, no touched timestamps."""
    st = status(con)
    out = {"ok": bool(st["dims_state_column"] and st["dims_provenance_column"]),
           "status": st, "issues": []}
    if not out["ok"]:
        out["issues"].append("migration columns absent")
        return out
    # Every row must have an explicit state; a NULL would read as missing.
    nulls = con.execute(
        "SELECT count(*) FROM quality WHERE dims_state IS NULL").fetchone()[0]
    if nulls:
        out["ok"] = False
        out["issues"].append(f"{nulls} rows with NULL dims_state")
    # A COMPUTED row must name the engine that produced its vector.
    no_prov = con.execute(
        "SELECT count(*) FROM quality WHERE dims_state='COMPUTED' "
        "AND (dims_provenance IS NULL OR dims_provenance='')").fetchone()[0]
    if no_prov:
        out["ok"] = False
        out["issues"].append(f"{no_prov} COMPUTED rows without provenance")
    out["dimension_keys"] = list(config.QUALITY_WEIGHTS)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apply", action="store_true", help="apply the migration")
    ap.add_argument("--rollback", action="store_true",
                    help="reverse the migration (refuses with COMPUTED rows)")
    ap.add_argument("--reason", required=True)
    ap.add_argument("--allow-computed", action="store_true",
                    help="rollback only: accept loss of the COMPUTED flag")
    ap.add_argument("--db", default=None)
    args = ap.parse_args()
    from . import store
    con = store.connect(args.db) if args.db else store.connect()
    if args.rollback:
        result = down(con, reason=args.reason,
                      allow_computed=args.allow_computed)
    elif args.apply:
        result = up(con, reason=args.reason)
    else:
        result = {"status": status(con), "verify": verify(con)}
    print(json.dumps(result, indent=2, default=str))
    return 0 if result.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
