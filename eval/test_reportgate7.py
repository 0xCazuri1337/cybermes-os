"""Unit tests for the 7-question report gate (orch/reportgate7.py + finalgate wiring).

Run: python eval/test_reportgate7.py
"""
from __future__ import annotations
import sqlite3, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from orch import reportgate7, finalgate

FAILURES = []
def check(name, cond, detail=""):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  -- {detail}" if detail else ""))
    if not cond: FAILURES.append(name)

def run() -> int:
    print("T1 pure evaluate: no answers -> fail, all missing")
    r = reportgate7.evaluate(None)
    check("empty fails", not r["passed"] and len(r["missing"]) == 7, str(r))
    print("T2 all answered -> pass")
    full = {q: {"answered": True, "detail": "x"} for q in reportgate7.QIDS}
    check("full passes", reportgate7.evaluate(full)["passed"])
    print("T3 one unanswered -> fail, named")
    part = dict(full); del part["sibling_checked"]
    r = reportgate7.evaluate(part)
    check("missing sibling blocks", not r["passed"] and "sibling_checked" in r["unanswered"], str(r))
    print("T4 one answered=False -> fail, named")
    part = dict(full); part["impact_quantified"] = {"answered": False}
    r = reportgate7.evaluate(part)
    check("false blocks", not r["passed"] and "impact_quantified" in r["failed"], str(r))
    print("T5 stored check fails closed on empty DB")
    con = sqlite3.connect(":memory:"); con.row_factory = sqlite3.Row
    r = reportgate7.check(con, "F1")
    check("missing table fails closed", not r["passed"], str(r))
    print("T6 record + check roundtrip; partial stored still fails")
    reportgate7.record(con, "F1", {"verified_quote": {"answered": True, "detail": "quote id 3"}})
    check("partial stored fails", not reportgate7.check(con, "F1")["passed"])
    reportgate7.record(con, "F1", full)
    check("full stored passes", reportgate7.check(con, "F1")["passed"])
    print("T7 finalgate wiring: report_gate_7 is a critical stage")
    check("stage registered critical", "report_gate_7" in finalgate.CRITICAL_STAGES, str(finalgate.CRITICAL_STAGES))
    check("return_to defined", finalgate.RETURN_TO.get("report_gate_7") == "TESTING")
    # gate() on a schema-initialized DB with a nonexistent finding must fail
    # closed AND name report_gate_7 (it fails other stages too — assert membership).
    import tempfile
    from pathlib import Path as _P
    _d = _P(tempfile.mkdtemp()); (_d / "db").mkdir()
    import os as _os
    _old = _os.environ.get("WKS_ROOT"); _os.environ["WKS_ROOT"] = str(_d)
    try:
        from orch import store as _store
        con2 = _store.open_db()
        g = finalgate.gate(con2, "NOPE")
        check("gate fails closed", g["report_ready"] is False)
        check("report_gate_7 in failed_critical", "report_gate_7" in g["failed_critical"], str(g["failed_critical"]))
        check("unanswered surfaced", len(g.get("report_gate7_unanswered", [])) == 7, str(g.get("report_gate7_unanswered")))
    except Exception as e:
        check("gate does not crash on missing finding", False, repr(e))
    finally:
        if _old is None: _os.environ.pop("WKS_ROOT", None)
        else: _os.environ["WKS_ROOT"] = _old
    print(f"\n{'ALL PASS' if not FAILURES else 'FAILURES: ' + str(FAILURES)}")
    return 1 if FAILURES else 0

if __name__ == "__main__":
    raise SystemExit(run())
