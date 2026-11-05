#!/usr/bin/env python3
"""WKS coverage matrix — parse capability test results, map to classes.

Usage: python -m tools.coverage_matrix [--out reports/coverage.md]
Read-only: runs each class test file, records PASS/FAIL per class,
flags classes with no passing tests. Zero runtime impact on hunting.
"""
import argparse, subprocess, sys
from pathlib import Path

BASE = Path("C:/Users/Administrator/.hermes/cyber/skills/capabilities")


def run_tests() -> list[tuple[str, int, int]]:
    rows = []
    for tf in sorted(BASE.glob("*/tests/test_*_capability.py")):
        result = subprocess.run([sys.executable, str(tf)], capture_output=True, text=True, timeout=120)
        passes = result.stdout.count("PASS")
        fails = result.stdout.count("FAIL")
        rows.append((tf.parent.parent.name, passes, fails))
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    rows = run_tests()
    total_p = sum(p for _, p, _ in rows)
    total_f = sum(f for _, _, f in rows)
    lines = ["# Capability coverage matrix", "",
             f"Classes: {len(rows)}  Tests PASS: {total_p}  FAIL: {total_f}", "",
             "| Class | PASS | FAIL | Status |",
             "|---|---|---|---|"]
    for name, p, f in rows:
        status = "OK" if f == 0 and p > 0 else "NEEDS WORK"
        lines.append(f"| {name} | {p} | {f} | {status} |")
    report = "\n".join(lines) + "\n"
    print(report)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report, encoding="utf-8")
    return 0 if total_f == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
