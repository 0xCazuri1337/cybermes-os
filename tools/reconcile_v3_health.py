"""Reconcile the CyberMes V3 canonical store against the 2026-12-04 health audit.

Usage (from the repo root):

    python tools/reconcile_v3_health.py            # dry run (no writes)
    python tools/reconcile_v3_health.py --apply    # backup + apply

The tool always takes a timestamped backup of the target database before a
write. Every step is idempotent, so a second ``--apply`` reports zero changes.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib import audit, maintenance  # noqa: E402
from lib import v3_schema  # noqa: E402
from lib.sqlite_store import apply_migrations  # noqa: E402
from lib.utils import sha256_text  # noqa: E402


DEFAULT_DB = ROOT / "db" / "v3_wks.db"
RECONCILE_MIGRATIONS = [m for m in v3_schema.MIGRATIONS if m["version"] in ("17", "18")]


def _backup(db_path: Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dst = db_path.with_name(db_path.name + f".backup_reconcile_{stamp}")
    shutil.copy2(db_path, dst)
    return dst


def _open(db_path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=10000")
    return con


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(DEFAULT_DB), help="canonical V3 database")
    parser.add_argument("--apply", action="store_true", help="write changes (default: dry run)")
    parser.add_argument("--stale-hours", type=int, default=6, help="age after which a running run is stale")
    parser.add_argument("--no-backup", action="store_true", help="skip the pre-apply backup (not recommended)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON only")
    args = parser.parse_args(argv)

    db_path = Path(args.db).resolve()
    if not db_path.is_file():
        print(f"database not found: {db_path}", file=sys.stderr)
        return 2

    backup_path = None
    if args.apply and not args.no_backup:
        backup_path = _backup(db_path)

    con = _open(db_path)
    try:
        migration_report = []
        if args.apply:
            migration_report = apply_migrations(
                con, RECONCILE_MIGRATIONS, reason="health reconciliation 2026-12-04"
            )

        if not con.in_transaction:
            con.execute("BEGIN")
        report = maintenance.reconcile_all(
            con, apply=True, stale_hours=args.stale_hours
        )
        report["invariants"] = maintenance.invariants(con)
        report["dry_run"] = not args.apply
        report["backup"] = str(backup_path) if backup_path else None
        report["migrations_applied"] = [m["version"] for m in migration_report]

        if args.apply:
            con.commit()
            try:
                audit.create_entry(
                    con,
                    actor="system",
                    action="migrate",
                    entity_type="database",
                    entity_id="v3_wks.db",
                    after_hash=sha256_text(json.dumps(report, sort_keys=True)),
                    evidence_ref="reports/health/CYBERMES_V3_HEALTH_2026-12-04.md",
                )
                report["audit_entry"] = "written"
            except Exception as exc:  # audit must never undo the reconciled data
                report["audit_entry"] = f"skipped: {type(exc).__name__}: {exc}"
            con.commit()
        else:
            con.rollback()
    finally:
        con.close()

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        _print_human(report)
    return 0


def _print_human(report: dict) -> None:
    mode = "DRY RUN (no writes)" if report["dry_run"] else "APPLIED"
    print(f"=== reconcile_v3_health: {mode} ===")
    if report.get("backup"):
        print(f"backup: {report['backup']}")
    if report.get("migrations_applied"):
        print(f"migrations applied: {report['migrations_applied']}")

    t = report["tasks"]
    print("\n[tasks]")
    print(f"  completed runs on open tasks : {t['completed_runs']}")
    print(f"  with output.ok == true       : {t['completed_runs_with_ok']}")
    print(f"  tasks to mark done           : {t['tasks_marked_done_count']}")
    print(f"  completed runs without ok    : {t['completed_runs_without_ok']}")
    print(f"  stale running runs           : {len(t['stale_running_runs'])}")
    print(f"  tasks reopened from failures : {len(t['tasks_reopened_from_failed_runs'])}")

    q = report["quality"]
    print("\n[quality]")
    print(f"  rows                         : {q['rows']}")
    print(f"  zero-vector rows             : {q['zero_vector_rows']}")
    print(f"  zero-vector scores reset     : {q['zero_vector_scores_reset']}")
    print(f"  computed scores recomputed   : {q['computed_scores_recomputed']}")
    print(f"  formula                      : {q['formula']}")

    f = report["findings"]
    print("\n[findings]")
    print(f"  VALIDATED rows               : {f['validated_rows']}")
    print(f"  validation_json written      : {f['validation_json_written']}")
    print(f"  already auditable            : {f['already_auditable']}")
    print(f"  demoted (no validator_run)   : {len(f['demoted_no_validator_run'])}")

    a = report["authorizations"]
    print("\n[authorizations]")
    print(f"  hunts without receipt        : {a['hunts_without_receipt']}")
    print(f"  receipts to add              : {a['receipts_added']} (synthetic={a['synthetic_receipts']}, lab={a['lab_receipts']})")
    print(f"  left unclassified            : {len(a['left_unclassified'])}")

    au = report["audit"]
    print("\n[audit]")
    print(f"  rows                         : {au['rows']}")
    print(f"  fixture rows removed         : {au['fixture_rows_removed']}")
    print(f"  entry hashes relinked        : {au['rehashed']}")
    print(f"  chain ok                     : {au['chain_ok']}")

    print("\n[invariants]")
    for key, value in report["invariants"].items():
        if key == "all_ok":
            continue
        print(f"  {key:42s}: {value}")
    print(f"  {'all_ok':42s}: {report['invariants']['all_ok']}")
    if report.get("audit_entry"):
        print(f"\naudit entry: {report['audit_entry']}")


if __name__ == "__main__":
    raise SystemExit(main())
