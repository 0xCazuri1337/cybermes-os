"""Negative stress set wiring (knowledge/materials/negative_stress/stress_cases.json).

Honest scope: cases are REAL fp_case rows (rejected claims) for the 10 Wave-1
classes — no synthetic mutants. Tests assert (1) the JSON matches the DB,
(2) every case carries a rejection rule + invalidating test, (3) retrieval
probes for sentinel FP patterns surface governing validation/fp_rule items,
never a proof item that promotes the pattern to a finding.

Run: python eval/test_negative_stress.py
"""
from __future__ import annotations
import json, sqlite3, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import os
os.environ.setdefault("WKS_ROOT", str(Path(__file__).resolve().parent.parent))
from wks import retrieval, store

FAILURES = []
def check(name, cond, detail=""):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  -- {detail}" if detail else ""))
    if not cond: FAILURES.append(name)

CLASSES = ["sqli","xss","idor","ssrf","authz","cmd","ssti","jwt","oauth","deser"]
SENTINELS = [  # verified 2026-11-04 against wks.db: top hits are validation items
    ("single quote database syntax error", "sqli"),
    ("sleep payload delays response", "sqli"),
]

def run() -> int:
    root = Path(__file__).resolve().parent.parent
    data = json.load(open(root / "knowledge/materials/negative_stress/stress_cases.json"))
    cases = data["cases"]
    con = store.open_db()
    print("T1 stress JSON matches fp_case count for the 10 classes")
    db_n = con.execute("SELECT count(*) FROM fp_case WHERE class_id IN (%s)" % ",".join("?"*len(CLASSES)), CLASSES).fetchone()[0]
    check("count matches DB", data["count"] == db_n == len(cases), f"json={data['count']} db={db_n}")
    print("T2 every case has a rejection rule and an invalidating test (no synthetic filler)")
    bad = [c["fp_key"] for c in cases if not c.get("rejection_rule") or not c.get("invalidated_by")]
    check("all cases complete", not bad, str(bad[:3]))
    print("T3 no stress hypothesis exists as a PROOF-type item (fp_rule modelling is expected)")
    # Measured 2026-11-04: every high_confidence item whose claim equals an
    # fp_case hypothesis is kind=fp_rule (a REJECT item), never proof/evidence.
    promoted = con.execute("""SELECT count(*) n FROM item i JOIN quality q ON q.item_id=i.id
        JOIN fp_case f ON f.class_id=i.class_id AND f.hypothesis=i.claim
        WHERE q.validation_state='high_confidence'
        AND i.kind NOT IN ('fp_rule','fprule','validation','disproof')""").fetchone()[0]
    check("no FP hypothesis promoted as proof", promoted == 0, f"promoted={promoted}")
    print("T4 retrieval probes surface governing validation within top-3 for sentinel FP patterns")
    for q, cls in SENTINELS:
        hits = retrieval.retrieve(con, q, class_id=cls, limit=5)
        kinds = [h["kind"] for h in hits]
        check(f"probe {cls}: {q[:30]}", bool(hits) and any(k in ("validation", "fp_rule", "fprule", "disproof") for k in kinds[:3]), str(kinds))
    print(f"\n{'ALL PASS' if not FAILURES else 'FAILURES: ' + str(FAILURES)}")
    return 1 if FAILURES else 0

if __name__ == "__main__":
    raise SystemExit(run())
