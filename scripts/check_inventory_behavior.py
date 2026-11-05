#!/usr/bin/env python3
"""Ad-hoc verification for the changed inventory_summary.py behavior.

Run: python scripts/check_inventory_behavior.py
Checks the live inventory counts against the latest snapshot.
"""
import os
import re
import subprocess
import sys

REPO = r"C:\Users\Administrator\.hermes\cyber"
SCRIPT = os.path.join(REPO, "scripts", "inventory_summary.py")

# Latest stable snapshot (point-in-time; the repo is a live corpus).
EXPECTED = {
    "TOTAL": "6051",
    ".md": "2888",
    ".json": "1624",
    ".py": "881",
    ".txt": "430",
    ".jsonl": "192",
    ".db": "3",
    ".sh": "3",
}

fails = []


def check(name, cond, detail=""):
    print(("PASS" if cond else "FAIL"), "-", name, detail)
    if not cond:
        fails.append(name)


def grab(key, out):
    m = re.search(rf"^\s*{re.escape(key)}:\s*([0-9,]+)", out, re.M)
    return m.group(1) if m else None


def main():
    p = subprocess.run(
        [sys.executable, SCRIPT], capture_output=True, text=True, cwd=REPO
    )
    out = p.stdout
    if p.returncode != 0:
        check("script exits 0", False, p.stderr[:300])
        print("STDERR:", p.stderr[:300])

    for ext, want in EXPECTED.items():
        got = grab(ext, out)
        check(f"by-ext {ext}", got == want, f"got={got}")

    check("script exits 0", p.returncode == 0)
    check("no db-shm/db-wal counted", ".db-shm" not in out and ".db-wal" not in out)

    for name in [
        "architecture/dependency_graph.md",
        "inventory/inventory_counts.md",
        "inventory/reconciliation.md",
        "duplication/dedup_analysis.md",
    ]:
        check(os.path.basename(name) + " exists",
              os.path.exists(os.path.join(REPO, name)))

    inv = open(os.path.join(REPO, "inventory", "inventory_counts.md")).read()
    check(f"inventory_counts TOTAL {EXPECTED['TOTAL']}", f"{EXPECTED['TOTAL']} files" in inv,
          f"{EXPECTED['TOTAL']} files not found" if f"{EXPECTED['TOTAL']} files" not in inv else "")

    print("\nRESULT:", "FAIL (%d)" % len(fails) if fails else "PASS")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
