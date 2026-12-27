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
from datetime import datetime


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

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())