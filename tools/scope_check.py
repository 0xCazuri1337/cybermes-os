#!/usr/bin/env python3
"""Pre-flight scope/rate checker — additive, read-only, fails closed.

Usage: python -m tools.scope_check --scope scope/in_scope.txt --target https://example.com
       [--rate 1] [--out-of-scope scope/out_of_scope.txt]

Checks the target host against the scope file BEFORE any tool runs.
Exit 0 = in scope, 2 = out of scope / ambiguous (fail closed).
"""
import argparse, sys
from pathlib import Path
from urllib.parse import urlparse


def load_hosts(path: Path) -> set[str]:
    hosts = set()
    if not path.exists():
        return hosts
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        # allow plain hosts, URLs, and *.example.com wildcards
        if line.startswith("*."):
            hosts.add(line[2:])
        elif "://" in line:
            hosts.add(urlparse(line).hostname or line)
        else:
            hosts.add(line.split("/")[0].split(":")[0])
    return hosts


def in_scope(target: str, scope: set[str], oos: set[str]) -> bool:
    host = (urlparse(target).hostname or target).lower().strip(".")
    if host in oos or any(host == h or host.endswith("." + h) for h in oos):
        return False
    if not scope:
        return False  # fail closed: no scope file = no hunting
    return host in scope or any(host == h or host.endswith("." + h) for h in scope)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scope", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--out-of-scope", default="")
    ap.add_argument("--rate", type=float, default=1.0, help="requests/sec ceiling (program cap)")
    args = ap.parse_args()
    scope = load_hosts(Path(args.scope))
    oos = load_hosts(Path(args.out_of_scope)) if args.out_of_scope else set()
    ok = in_scope(args.target, scope, oos)
    host = urlparse(args.target).hostname or args.target
    print(f"target: {host}")
    print(f"scope hosts: {len(scope)}  out-of-scope hosts: {len(oos)}")
    print(f"rate ceiling: {args.rate}/s")
    if ok:
        print("IN SCOPE — proceed under rate ceiling")
        return 0
    print("OUT OF SCOPE OR AMBIGUOUS — do not test (fail closed)")
    return 2


if __name__ == "__main__":
    sys.exit(main())
