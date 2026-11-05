"""7-question REPORT GATE (Wave 1).

A finding cannot pass `report_ready` with any question unanswered.

  Q1 verified_quote     — is the claim backed by a verified quote (item_source quote on a supported/high_confidence item, or stored evidence with a quote)?
  Q2 real_target        — is the target a real, in-scope asset (not a fixture / test output / invented host)?
  Q3 reproduced         — was the effect actually reproduced (observed, not asserted)?
  Q4 impact_quantified  — is impact quantified (specific data/access/privilege/state, not "could be serious")?
  Q5 sibling_checked    — were siblings checked (same pattern quote-matched in other real targets, or explicitly "none found / not checked")?
  Q6 limitations_stated — are limitations stated (what is NOT proven, coverage gaps)?
  Q7 independent_validation — was it validated by someone other than the claimant (L4)?

Answers are stored in `report_gate7_answer(finding_key, qid, answered, detail, evidence_ref)`.
`evaluate()` is pure; `check()` re-derives from stored rows and fails closed on missing rows.
This complements orch/fp_checklist.py (14 FP checks) and orch/finalgate.py L1-L6: those ask
"is it real?"; this gate asks "is the REPORT complete and honestly bounded?".
"""
from __future__ import annotations
import sqlite3
from typing import Any

QUESTIONS: tuple[dict[str, str], ...] = (
    {"id": "verified_quote", "question": "Is every material claim backed by a verified quote?"},
    {"id": "real_target", "question": "Is the target a real, in-scope asset?"},
    {"id": "reproduced", "question": "Was the effect reproduced (observed, not asserted)?"},
    {"id": "impact_quantified", "question": "Is impact quantified with specifics?"},
    {"id": "sibling_checked", "question": "Were siblings checked (quote-matched in other real targets, or explicitly none)?"},
    {"id": "limitations_stated", "question": "Are limitations stated (what is NOT proven)?"},
    {"id": "independent_validation", "question": "Was it independently validated (validator != claimant)?"},
)
QIDS = tuple(q["id"] for q in QUESTIONS)

def evaluate(answers: dict[str, Any] | None) -> dict[str, Any]:
    answers = answers or {}
    missing, failed = [], []
    for qid in QIDS:
        a = answers.get(qid)
        if a is None:
            missing.append(qid)
        elif isinstance(a, dict):
            if not a.get("answered"):
                failed.append(qid)
        elif not bool(a):
            failed.append(qid)
    passed = not missing and not failed
    return {"passed": passed, "missing": missing, "failed": failed,
            "unanswered": missing + failed,
            "detail": ("all 7 questions answered" if passed else
                       f"unanswered/failed: {missing + failed}")}

def _ensure(con: sqlite3.Connection) -> None:
    con.execute("""CREATE TABLE IF NOT EXISTS report_gate7_answer(
        finding_key TEXT, qid TEXT, answered INTEGER, detail TEXT, evidence_ref TEXT,
        PRIMARY KEY(finding_key, qid))""")

def record(con: sqlite3.Connection, finding_key: str, answers: dict[str, Any]) -> None:
    _ensure(con)
    for qid, a in answers.items():
        if qid not in QIDS:
            continue
        if isinstance(a, dict):
            ans, detail, ev = bool(a.get("answered")), str(a.get("detail") or ""), a.get("evidence_ref")
        else:
            ans, detail, ev = bool(a), "", None
        con.execute("INSERT OR REPLACE INTO report_gate7_answer VALUES(?,?,?,?,?)",
                    (finding_key, qid, int(ans), detail, ev))
    con.commit()

def check(con: sqlite3.Connection, finding_key: str) -> dict[str, Any]:
    """Re-derive from stored rows. Missing table/rows -> FAIL (fail closed)."""
    try:
        rows = con.execute("SELECT qid, answered, detail FROM report_gate7_answer WHERE finding_key=?",
                           (finding_key,)).fetchall()
    except sqlite3.Error:
        return {**evaluate(None), "stored": {}}
    stored = {r["qid"] if hasattr(r, "keys") else r[0]: bool(r["answered"] if hasattr(r, "keys") else r[1]) for r in rows}
    res = evaluate(stored)
    res["stored"] = stored
    return res
