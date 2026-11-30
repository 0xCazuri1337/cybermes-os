"""7-question REPORT GATE (Wave 1).

A finding cannot pass `report_ready` with any question unanswered.

  Q1 verified_quote     — is the claim backed by a verified quote (item_source quote on a supported/high_confidence item, or stored evidence with a quote)?
  Q2 real_target        — is the target a real, in-scope asset (not a fixture / test output / invented host)?
  Q3 reproduced         — was the effect actually reproduced (observed, not asserted)?
  Q4 impact_quantified  — is impact quantified (specific data/access/privilege/state, not "could be serious")?
  Q5 sibling_checked    — were siblings checked (same pattern quote-matched in other real targets, or explicitly "none found / not checked")?
  Q6 limitations_stated — are limitations stated (what is NOT proven, coverage gaps)?
  Q7 independent_validation — was it validated by someone other than the claimant (L4)?
  Q8 runnable_poc (v2 only) — does the finding carry a reproducible command and an evidence reference?

Answers are stored in `report_gate7_answer(finding_key, qid, answered, detail, evidence_ref)`.
`evaluate()` is pure; `check()` re-derives from stored rows and fails closed on missing rows.

Q8 is SCOPED (`phaseA-v2`) and versioned: `QUESTIONS` gains Q8 but `QIDS` stays the
7 historical question ids, and every API defaults to version 1. The 273 stored
answers (39 findings x 7 qids) remain complete and interpretable under v1;
callers that adopt the runnable-PoC gate pass `version=2` to require Q8 too.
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
    {"id": "runnable_poc", "question": "Does the finding carry a reproducible command and an evidence reference?",
     "scope": "phaseA-v2"},
)
VERSION_V1 = 1
VERSION_V2 = 2
QIDS = tuple(q["id"] for q in QUESTIONS if "scope" not in q)  # historical, v1
QIDS_V2 = tuple(q["id"] for q in QUESTIONS)                   # includes Q8


def _qids(version: int) -> tuple[str, ...]:
    if version == VERSION_V1:
        return QIDS
    if version == VERSION_V2:
        return QIDS_V2
    raise ValueError(f"unknown report-gate version: {version}")


Q8 = "runnable_poc"
# The stored ledger has one free-text column (`detail`) and one `evidence_ref`
# column: a command recorded by an older caller arrives in `detail`. A bare
# answered=True with no command/description and no evidence reference proves
# nothing and is refused under v2.
_Q8_COMMAND_FIELDS = ("reproducible_command", "command", "detail")


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _q8_substantiated(answer: Any) -> bool:
    if not isinstance(answer, dict) or not answer.get("answered"):
        return False
    has_command = any(_text(answer.get(k)) for k in _Q8_COMMAND_FIELDS)
    return has_command and _text(answer.get("evidence_ref"))


def evaluate(answers: dict[str, Any] | None, version: int = VERSION_V1) -> dict[str, Any]:
    answers = answers or {}
    qids = _qids(version)
    missing, failed = [], []
    for qid in qids:
        a = answers.get(qid)
        if a is None:
            missing.append(qid)
        elif version == VERSION_V2 and qid == Q8:
            if not _q8_substantiated(a):
                failed.append(qid)
        elif isinstance(a, dict):
            if not a.get("answered"):
                failed.append(qid)
        elif not bool(a):
            failed.append(qid)
    passed = not missing and not failed
    return {"passed": passed, "missing": missing, "failed": failed,
            "unanswered": missing + failed,
            "detail": (f"all {len(qids)} questions answered" if passed else
                       f"unanswered/failed: {missing + failed}")}

def _ensure(con: sqlite3.Connection) -> None:
    from wks import ownership as _ownership
    # The report-gate ledger is orchestration state. On a connection with
    # the ownership authorizer installed, an unregistered table is writable
    # by nobody; the sanctioned route is the owner_write crossing.
    with _ownership.owner_write(con, _ownership.ORCH):
        con.execute("""CREATE TABLE IF NOT EXISTS report_gate7_answer(
            finding_key TEXT, qid TEXT, answered INTEGER, detail TEXT, evidence_ref TEXT,
            PRIMARY KEY(finding_key, qid))""")

def record(con: sqlite3.Connection, finding_key: str, answers: dict[str, Any],
           version: int = VERSION_V1) -> None:
    _ensure(con)
    from wks import ownership as _ownership
    active = set(_qids(version))
    with _ownership.owner_write(con, _ownership.ORCH):
        for qid, a in answers.items():
            if qid not in active:
                continue
            if isinstance(a, dict):
                ans = bool(a.get("answered"))
                detail = str(a.get("detail") or "")
                ev = a.get("evidence_ref")
                if qid == Q8 and not detail:
                    # The ledger has no command column; keep the command in
                    # `detail` so check() can re-derive the Q8 answer.
                    detail = str(a.get("reproducible_command") or a.get("command") or "")
            else:
                ans, detail, ev = bool(a), "", None
            con.execute("INSERT OR REPLACE INTO report_gate7_answer VALUES(?,?,?,?,?)",
                        (finding_key, qid, int(ans), detail, ev))
        con.commit()

def check(con: sqlite3.Connection, finding_key: str,
          version: int = VERSION_V1) -> dict[str, Any]:
    """Re-derive from stored rows. Missing table/rows -> FAIL (fail closed).

    Version 1 uses the 7 historical questions; version 2 additionally requires
    the scoped `runnable_poc` (Q8) row.
    """
    try:
        rows = con.execute("SELECT qid, answered, detail, evidence_ref FROM "
                           "report_gate7_answer WHERE finding_key=?",
                           (finding_key,)).fetchall()
    except sqlite3.Error:
        try:
            rows = con.execute("SELECT qid, answered, detail FROM "
                               "report_gate7_answer WHERE finding_key=?",
                               (finding_key,)).fetchall()
            rows = [(r[0], r[1], r[2], "") for r in rows]
        except (sqlite3.Error, IndexError, KeyError):
            return {**evaluate(None, version), "stored": {}}
    stored: dict[str, Any] = {}
    for r in rows:
        if isinstance(r, sqlite3.Row):
            qid, ans, detail, ev = r["qid"], r["answered"], r["detail"] or "", r["evidence_ref"] or ""
        else:
            qid, ans, detail, ev = r[0], r[1], r[2] or "", r[3] or ""
        # v2 re-derives Q8 from the stored command/description AND evidence
        # reference; a bare answered=1 row can no longer pass the gate.
        stored[qid] = ({"answered": bool(ans), "detail": detail, "evidence_ref": ev}
                       if qid == Q8 or detail or ev else bool(ans))
    res = evaluate(stored, version)
    res["stored"] = stored
    return res
