"""Hunt CLI - Entry point for all hunting sessions.

MANDATORY: Every session requires a valid allowlist. No exceptions.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from lib.scope import ScopeError, require_allowlist, create_template, Allowlist, AllowlistEntry
from lib.config import load_paths
from orch.recon import run_full_recon
from orch.hunt_loop import run_hunt
from orch.evidence_verifier import verify_hunt
from orch.learning_extraction import extract_learnings, write_learning_report
from datetime import datetime


LEDGER_PATH = Path(__file__).resolve().parents[1] / "loop" / "ledger.tsv"


def cmd_cycle(args: argparse.Namespace) -> int:
    """Record one research/hunt cycle to the overnight loop ledger."""
    LEDGER_PATH.parent.mkdir(parents=True, exist_ok=True)
    line = "\t".join([
        str(args.cycle),
        datetime.now().isoformat() + "Z",
        " | ".join(args.finding) or "-",
        " | ".join(args.source) or "-",
        args.harness_change or "-",
    ]) + "\n"
    with LEDGER_PATH.open("a", encoding="utf-8") as f:
        f.write(line)
    print(f"[OK] Cycle {args.cycle} recorded to {LEDGER_PATH}")
    return 0


def cmd_template(args: argparse.Namespace) -> int:
    """Create a starter allowlist template."""
    path = Path(args.path) if args.path else load_paths().root / "scope" / "allowlist.txt"
    create_template(path, args.program, args.url)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    """Validate an allowlist file."""
    try:
        allowlist = require_allowlist(args.allowlist)
        print(f"[OK] Allowlist valid for '{allowlist.program_name}'")
        print(f"  Entries: {len(allowlist.entries)}")
        for e in allowlist.entries:
            print(f"    {e.pattern} {'(wildcard)' if e.is_wildcard else '(exact)'}")
        if allowlist.exclusions:
            print(f"  Exclusions: {len(allowlist.exclusions)}")
            for e in allowlist.exclusions:
                print(f"    {e.pattern}")
        if args.test_host:
            try:
                allowlist.validate_host(args.test_host)
                print(f"  [OK] '{args.test_host}' is IN SCOPE")
            except ScopeError as e:
                print(f"  [ERR] '{args.test_host}' is OUT OF SCOPE: {e}")
        return 0
    except ScopeError as e:
        print(f"[ERR] Allowlist invalid: {e}")
        return 1


def cmd_recon(args: argparse.Namespace) -> int:
    """Run full reconnaissance workflow."""
    try:
        allowlist_path = args.allowlist

        # Interactive scope prompting if requested or if no allowlist exists
        if args.interactive or allowlist_path is None:
            allowlist_path = interactive_scope_prompt()

        results = run_full_recon(
            allowlist_path=allowlist_path,
            artifacts_dir=args.artifacts,
            phases=args.phases.split(",") if args.phases else None
        )
        print("\n[OK] Reconnaissance complete!")
        for r in results:
            print(f"  {r.phase}: {r.in_scope_count}/{r.total_count} in scope")
        return 0
    except ScopeError as e:
        print(f"[ERR] SCOPE ERROR: {e}")
        return 1
    except Exception as e:
        print(f"[ERR] ERROR: {e}")
        return 1


def interactive_scope_prompt() -> str:
    """Interactively prompt for scope details and create allowlist."""
    print("\n=== SCOPE SETUP ===")
    print("Define your bug bounty program scope.\n")

    # Program name
    program_name = input("Program name (e.g., 'Example Bug Bounty'): ").strip()
    if not program_name:
        raise ScopeError("Program name is required")

    # Program URL
    program_url = input("Program URL (e.g., 'https://bugcrowd.com/example'): ").strip()

    # Domains
    print("\nEnter root domains (one per line, empty line to finish):")
    print("  Use *.example.com for wildcards, example.com for exact")
    domains = []
    while True:
        domain = input("  Domain: ").strip()
        if not domain:
            break
        domains.append(domain)

    if not domains:
        raise ScopeError("At least one domain is required")

    # Exclusions
    print("\nEnter exclusions (one per line, empty line to finish):")
    print("  These will be excluded even if they match domains above")
    exclusions = []
    while True:
        exclusion = input("  Exclusion: ").strip()
        if not exclusion:
            break
        exclusions.append(exclusion)

    # Approved by
    approved_by = input("\nApproved by (your handle): ").strip()

    # Create allowlist
    entries = []
    for d in domains:
        entries.append(AllowlistEntry(
            pattern=d,
            is_wildcard=d.startswith("*."),
            is_exact=not d.startswith("*.") and "*" not in d
        ))

    excl_entries = []
    for e in exclusions:
        excl_entries.append(AllowlistEntry(
            pattern=e,
            is_wildcard=e.startswith("*."),
            is_exact=not e.startswith("*.") and "*" not in e
        ))

    allowlist = Allowlist(
        entries=tuple(entries),
        exclusions=tuple(excl_entries),
        program_name=program_name,
        program_url=program_url,
        approved_by=approved_by,
        approved_at=datetime.now().isoformat() + "Z"
    )

    # Save to default location
    paths = load_paths()
    allowlist_path = paths.root / "scope" / "allowlist.txt"
    allowlist_path.parent.mkdir(parents=True, exist_ok=True)
    allowlist.to_file(allowlist_path)

    print(f"\n[OK] Allowlist created at {allowlist_path}")
    print(f"  Program: {program_name}")
    print(f"  Domains: {len(entries)} entries")
    if exclusions:
        print(f"  Exclusions: {len(exclusions)}")
    print()

    return str(allowlist_path)


def cmd_check(args: argparse.Namespace) -> int:
    """Check if a host is in scope (for use in scripts)."""
    try:
        allowlist = require_allowlist(args.allowlist)
        allowlist.validate_host(args.host)
        print("IN_SCOPE")
        return 0
    except ScopeError:
        print("OUT_OF_SCOPE")
        return 1


def cmd_hunt(args: argparse.Namespace) -> int:
    """Run one exploit-first hunt against a target class."""
    variant_list = args.variants.split(",") if args.variants else None
    try:
        record = run_hunt(
            target=args.target,
            class_id=args.class_id,
            allowlist_path=args.allowlist,
            variants=variant_list,
            fp_db_path=args.fp_db,
            artifacts_dir=args.artifacts,
        )
        return 0 if record.status == "completed" else 1
    except ScopeError as e:
        print(f"[ERR] SCOPE ERROR: {e}")
        return 1
    except Exception as e:
        print(f"[ERR] HUNT ERROR: {e}")
        return 1


def cmd_learn(args: argparse.Namespace) -> int:
    """Verify evidence and extract structured learnings from a past hunt.

    Reads the hunt record from the WKS DB, verifies every evidence row
    (independent verifier), then extracts learning candidates and writes
    them to the learning tables + a markdown report.
    """
    import sqlite3
    from pathlib import Path

    from lib.config import load_paths

    paths = load_paths()
    db_path = paths.db
    if not db_path.exists():
        print(f"[ERR] No WKS database at {db_path}")
        return 1

    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row

    # Find the hunt
    hunt_row = con.execute(
        "SELECT hunt_id, target, class_id, status FROM hunt_record WHERE hunt_id = ? OR target = ? ORDER BY started_at DESC LIMIT 1",
        (args.hunt_id, args.target or ""),
    ).fetchone()
    if not hunt_row:
        print(f"[ERR] No hunt found for id/target: {args.hunt_id or args.target}")
        con.close()
        return 1

    hunt_id = hunt_row["hunt_id"]
    print(f"[LEARN] Verifying evidence for hunt {hunt_id} ({hunt_row['target']} / {hunt_row['class_id']})")

    artifacts_root = Path(args.artifacts) if args.artifacts else None
    verdict = verify_hunt(con, hunt_id, artifacts_root=artifacts_root)
    print(f"[LEARN] verdict={verdict['verdict']} "
          f"passed={verdict['passed']} failed={verdict['failed']} escalated={verdict['escalated']} "
          f"total={verdict['total_evidence']}")
    for r in verdict["reasons"]:
        print(f"  - {r}")

    # Persist verdict to event table for audit
    from orch.evidence_verifier import write_verdict
    write_verdict(con, hunt_id, verdict)

    # Reconstruct a HuntRecord for learning extraction (from DB rows)
    from orch.hunt_loop import HuntRecord, VariantResult
    record = HuntRecord(
        hunt_id=hunt_id,
        target=hunt_row["target"],
        class_id=hunt_row["class_id"],
        allowlist_path=args.allowlist or str(paths.root / "scope" / "allowlist.txt"),
        started_at=hunt_row["status"] or "",
        finished_at="",
        scope_ok=True,
        skill_gate_ok=True,
        confirmed_findings=0,
        status=hunt_row["status"],
    )

    # Load variants from variant_ledger
    vrows = con.execute(
        "SELECT variant, payload, status_code, effect, evidence_path, reproducible, fp_match, notes "
        "FROM variant_ledger WHERE hunt_id = ? ORDER BY id",
        (hunt_id,),
    ).fetchall()
    for vr in vrows:
        record.variants.append(VariantResult(
            surface=record.target,
            variant=vr["variant"],
            payload=vr["payload"] or "",
            request_hash="",
            response_hash="",
            status_code=vr["status_code"] or 0,
            effect=vr["effect"] or "unknown",
            evidence_path=vr["evidence_path"] or "",
            reproducible=bool(vr["reproducible"]),
            fp_match=bool(vr["fp_match"]),
            notes=vr["notes"] or "",
        ))
    record.scope_ok = bool(hunt_row["scope_ok"]) if "scope_ok" in hunt_row.keys() else True
    record.skill_gate_ok = bool(hunt_row["skill_gate_ok"]) if "skill_gate_ok" in hunt_row.keys() else True
    record.fp_downgraded = hunt_row["fp_downgraded"] if "fp_downgraded" in hunt_row.keys() else 0
    record.confirmed_findings = hunt_row["confirmed_findings"] if "confirmed_findings" in hunt_row.keys() else 0

    # Extract learnings
    candidates = extract_learnings(record, con)
    print(f"[LEARN] Extracted {len(candidates)} learning candidate(s)")

    # Write report
    report_path = write_learning_report(record, candidates, out_dir=Path(args.report_dir) if args.report_dir else None)
    print(f"[LEARN] Report written: {report_path}")

    con.close()
    return 0 if verdict["verdict"] != "FAIL" else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="hunt",
        description="CyberMes V3 Hunting CLI — Allowlist-enforced bug bounty operations",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
EXAMPLES:
  # Create a template allowlist
  hunt template --program "Example Bug Bounty" --url "https://bugcrowd.com/example"

  # Validate your allowlist
  hunt validate --allowlist scope/allowlist.txt

  # Test if a host is in scope
  hunt check --allowlist scope/allowlist.txt --host api.example.com

  # Run full recon (REQUIRES valid allowlist)
  hunt recon --allowlist scope/allowlist.txt

  # Run specific phases only
  hunt recon --allowlist scope/allowlist.txt --phases subdomain_enum,http_probe

  # Interactive scope prompting (prompts for program, domains, exclusions)
  hunt recon --interactive

RULES:
  * Every hunting session MUST have an allowlist
  * No tool runs against any target without written scope
  * All targets validated against allowlist before execution
  * Out-of-scope targets are silently dropped (with logging)
        """
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Template command
    tmpl = subparsers.add_parser("template", help="Create allowlist template")
    tmpl.add_argument("--path", help="Output path (default: scope/allowlist.txt)")
    tmpl.add_argument("--program", help="Program name")
    tmpl.add_argument("--url", help="Program URL")
    tmpl.set_defaults(func=cmd_template)

    # Validate command
    val = subparsers.add_parser("validate", help="Validate allowlist file")
    val.add_argument("--allowlist", "-a", default=None, help="Allowlist path (default: scope/allowlist.txt)")
    val.add_argument("--test-host", help="Test if a host is in scope")
    val.set_defaults(func=cmd_validate)

    # Recon command
    rec = subparsers.add_parser("recon", help="Run reconnaissance workflow")
    rec.add_argument("--allowlist", "-a", default=None, help="Allowlist path (default: scope/allowlist.txt)")
    rec.add_argument("--artifacts", help="Artifacts directory")
    rec.add_argument("--phases", help="Comma-separated phases to run")
    rec.add_argument("--interactive", "-i", action="store_true", help="Interactively prompt for scope before running")
    rec.set_defaults(func=cmd_recon)

    # Check command (for scripting)
    chk = subparsers.add_parser("check", help="Check if host is in scope (exit code 0=in, 1=out)")
    chk.add_argument("--allowlist", "-a", default=None, help="Allowlist path (default: scope/allowlist.txt)")
    chk.add_argument("--host", required=True, help="Host to check")
    chk.set_defaults(func=cmd_check)

    # Hunt command (exploit-first hunt loop with write-back + learn-from-hunt)
    hun = subparsers.add_parser("hunt", help="Run one exploit-first hunt with write-back and learn-from-hunt")
    hun.add_argument("--target", required=True, help="Target host")
    hun.add_argument("--class", dest="class_id", required=True, help="Bug class id (e.g. idor.web)")
    hun.add_argument("--allowlist", "-a", default=None, help="Allowlist path (default: scope/allowlist.txt)")
    hun.add_argument("--variants", help="Comma-separated variant names to test")
    hun.add_argument("--fp-db", help="Path to false-positive signatures file")
    hun.add_argument("--artifacts", help="Artifacts directory (default: artifacts/hunt/<program>/<hunt_id>/)")
    hun.set_defaults(func=cmd_hunt)

    # Learn command (independent evidence verification + structured learning extraction)
    lrn = subparsers.add_parser("learn", help="Verify evidence and extract learnings from a past hunt")
    lrn.add_argument("--hunt-id", help="Hunt ID to verify/learn from")
    lrn.add_argument("--target", help="Target host (used if --hunt-id not given)")
    lrn.add_argument("--allowlist", "-a", default=None, help="Allowlist path (default: scope/allowlist.txt)")
    lrn.add_argument("--artifacts", help="Artifacts root directory for evidence verification")
    lrn.add_argument("--report-dir", help="Directory to write the learning report")
    lrn.set_defaults(func=cmd_learn)

    # Cycle command (overnight research loop bookkeeping)
    cyc = subparsers.add_parser("cycle", help="Record a research/hunt cycle to the loop ledger")
    cyc.add_argument("--cycle", type=int, required=True, help="Loop cycle number")
    cyc.add_argument("--finding", action="append", default=[], help="Finding summary (repeatable)")
    cyc.add_argument("--source", action="append", default=[], help="Source URL (repeatable)")
    cyc.add_argument("--harness-change", default="", help="Harness change made this cycle")
    cyc.set_defaults(func=cmd_cycle)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())