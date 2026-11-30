"""Regression tests for the F5/F6/F7 gate bypasses in the independent review.

Read: reports/independent_gate_review_20261127.md (F5, F6, F7).

Every test uses an in-memory or temporary sandbox database. The canonical
``db/wks.db`` is never opened. Run: python3 -m eval.test_report_blocker
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  -- {detail}" if detail else ""))
    if not cond:
        FAILURES.append(name)


class _Sandbox:
    """Temp directory whose cleanup never fights an open Windows SQLite handle."""

    def __init__(self, prefix: str):
        self.path = tempfile.mkdtemp(prefix=prefix)

    def __enter__(self) -> str:
        return self.path

    def __exit__(self, *exc) -> bool:
        return False


def fresh_con(td: Path) -> sqlite3.Connection:
    """A fresh, schema-initialized DB under a temporary WKS_ROOT."""
    (td / "db").mkdir(parents=True, exist_ok=True)
    os.environ["WKS_ROOT"] = str(td)
    for m in [m for m in list(sys.modules) if m.startswith(("wks", "orch"))]:
        del sys.modules[m]
    from orch import store
    return store.open_db()


def main() -> int:
    from orch import campaign, finalgate, reportgate7, reportgen, proof as proof_mod

    # ---------------------------------------------------------------- F5a
    print("F5a needs_follow_up evidence must block the live final gate and the renderer")
    with _Sandbox(prefix="orch-blocker-f5-") as td:
        con = fresh_con(Path(td))
        from orch import store as _store
        fid = _store.add_finding(con, "F5.blocked", "needs follow up",
                                 target="fixture.internal", provenance="MANUAL_ENTRY")
        _store.add_evidence(con, "response", finding_id=fid,
                            response_raw="200 OK", provenance="twin-test")
        eid = con.execute("SELECT id FROM evidence WHERE finding_id=?",
                          (fid,)).fetchone()["id"]
        con.execute("UPDATE evidence SET control_ref=? WHERE id=?", ("gap-1", eid))
        con.commit()
        before = finalgate.gate(con, "F5.blocked")
        finalgate.set_twin_outcome(con, eid, "needs_follow_up")
        g = finalgate.gate(con, "F5.blocked")
        check("live gate fails a needs_follow_up finding",
              g.get("report_ready") is False, str(g.get("verdict")))
        check("twin_control is a critical stage on the live path",
              "twin_control" in g.get("failed_critical", []),
              str(g.get("failed_critical")))
        check("blocker names the unpublished gap",
              any(b.get("control_ref") == "gap-1" for b in
                  g.get("twin_blockers", [])), str(g.get("twin_blockers")))
        check("publishing the gap clears only this blocker",
              finalgate.gate(con, "F5.blocked", published_gaps=["gap-1"]).get(
                  "stages", {}).get("twin_control", {}).get("passed") is True)
        check("a finding clean before the outcome was set stays reportable",
              "twin_control" not in before.get("failed_critical", []),
              str(before.get("failed_critical")))
        check("renderer refuses a finding whose gate has an unresolved gap",
              _refuses(lambda: reportgen.render_json(
                  [{"finding_key": "F5.blocked", "approved": True}],
                  gate_results={"F5.blocked": g})),
              "render_json accepted a needs_follow_up finding")
        con.close()

    # ---------------------------------------------------------------- F5b
    print("\nF5b gap publication is per-surface")
    with _Sandbox(prefix="orch-blocker-f5b-") as td:
        camp = campaign.Campaign(Path(td) / "campaign.db")
        for surface in ("s1", "s2"):
            iid = camp.enqueue({"kind": "hypothesis", "target": "fixture.internal",
                                "surface": surface, "claim": surface})
            wo = camp.claim_lease()
            check(f"{surface} leased", wo is not None and wo["id"] == iid)
            camp.complete(iid, outcome="needs_follow_up", control="twin")
        r1 = camp.report_gate()
        check("both surfaces block before publication",
              r1.get("allowed") is False and r1.get("needs_follow_up") == ["s1", "s2"],
              str(r1))
        camp.publish_gap("s1", "published in report")
        r2 = camp.report_gate()
        check("publishing s1 leaves s2 blocked",
              r2.get("allowed") is False and r2.get("unpublished") == ["s2"]
              and r2.get("needs_follow_up") == ["s1", "s2"],
              str(r2))
        check("s1 is recorded as published",
              "s1" in r2.get("published_surfaces", []), str(r2))
        camp.publish_gap("s2", "published in report")
        check("both published unblocks the report",
              camp.report_gate().get("allowed") is True)
        check("gap publication is still an auditable event",
              len(camp.events("gap_published")) == 2)
        camp.close()

    # ---------------------------------------------------------------- F6
    print("\nF6 a verified label needs a proof record, not two row fields")
    bare = {"finding_key": "F-1", "title": "asserted", "approved": True,
            "verification_tier": "owned_canary", "verdict": "poc_verified"}
    s = reportgen.verification_status(bare)
    check("approved row without proof is asserted", s.get("label") == "asserted", str(s))
    check("literal not-verified label is carried", "NOT independently verified" in s.get("note", ""), str(s))
    md = reportgen.render_markdown([bare])
    check("markdown shows the literal not-verified label",
          "NOT independently verified" in md and "[asserted]" in md, md)
    doc = reportgen.render_json([bare])
    check("json label is asserted",
          doc["findings"][0]["status"]["label"] == "asserted", str(doc))
    bound = proof_mod.bind_proof(
        attempt={"claim_hash": "blocker-claim", "attempt_nonce": "blocker-nonce"},
        tier="owned_canary",
        claimant={"execution_id": "blocker-verifier", "performed_by": "blocker"},
        baselines=[{"signature": "a"}, {"signature": "b"}],
        replay={"signature": "trigger"}, control_query="q=control")
    proof = proof_mod.seal_for_report(
        bound,
        baselines=[{"fenced": True, "signature": "a"},
                   {"fenced": True, "signature": "b"}],
        receipts=[{"seq": 1}, {"seq": 2}])
    proved = dict(bare, proof=proof)
    sp = reportgen.verification_status(proved)
    check("a real proof record still labels a verified PoC",
          sp.get("label") == "verified" and "poc_verified" in sp.get("note", ""), str(sp))
    fabricated = dict(bare, proof={
        "verification_tier": "owned_canary", "verdict": "poc_verified",
        "ok": True, "independent": True,
        "baselines": [{"fenced": True}, {"fenced": True}],
        "receipts": ["r1", "r2"]})
    check("a fabricated unbound proof dict stays asserted",
          reportgen.verification_status(fabricated).get("label") == "asserted")

    # ----------------------------------------------------------- F6 residual
    # reports/independent_gate_rereview_20261127.md row F6: an APPROVED row
    # with tier=owned_canary, verdict=poc_verified, a runnable command AND a
    # well-formed, DB-resolvable evidence ref, but NO proof record, must NOT
    # be labelled verified. The literal NOT_VERIFIED must survive rendering.
    print("\nF6r a valid evidence reference cannot replace a proof record")
    with _Sandbox(prefix="orch-blocker-f6r-") as td:
        con = fresh_con(Path(td))
        from orch import store as _store
        from orch import verify_artifacts as _va
        fid = _store.add_finding(con, "F6.residual", "attested without proof",
                                 target="target.example", provenance="MANUAL_ENTRY")
        eid = _store.add_evidence(con, "response", finding_id=fid,
                                  response_raw="HTTP/1.1 200 OK",
                                  provenance="f6-residual")
        # Make the reference well-formed AND resolvable (exact F6 variant).
        con.execute("UPDATE evidence SET sha256=? WHERE id=?",
                    ("aaaa" + "0" * 60, eid))
        con.commit()
        ref = f"evidence:{eid}@aaaa"
        check("F6r exact evidence ref reproduces (1 -> evidence:1@aaaa)",
              eid == 1 and ref == "evidence:1@aaaa", ref)
        residual = {"finding_key": "F6.residual", "title": "attested",
                    "approved": True, "verification_tier": "owned_canary",
                    "verdict": "poc_verified",
                    "reproducible_command": "curl https://target.example/x",
                    "evidence_ref": ref}
        checked = _va.verify_report({"findings": [residual]}, con=con)
        check("F6r the evidence ref alone is genuinely valid (ok=True)",
              checked.get("ok") is True, str(checked))
        st = reportgen.verification_status(residual)
        check("F6r no proof record -> asserted, never verified",
              st.get("label") == "asserted", str(st))
        check("F6r literal not-verified label is carried",
              "NOT independently verified" in st.get("note", ""), str(st))
        md = reportgen.render_markdown([residual])
        check("F6r rendered markdown carries the literal not-verified label",
              "NOT independently verified" in md and "[verified]" not in md, md)
        doc = reportgen.render_json([residual])
        check("F6r rendered json status is asserted",
              doc["findings"][0]["status"]["label"] == "asserted", str(doc))
        con.close()

    # ---------------------------------------------------------------- F7a
    print("\nF7a Q8 must be present and substantiated on the v2 gate")
    seven = {q: {"answered": True, "detail": "checked"} for q in reportgate7.QIDS}
    r_no8 = reportgate7.evaluate(seven, version=2)
    check("seven answers alone fail v2",
          r_no8.get("passed") is False and "runnable_poc" in r_no8.get("unanswered", []),
          str(r_no8))
    bare8 = dict(seven, runnable_poc={"answered": True})
    r_bare = reportgate7.evaluate(bare8, version=2)
    check("a bare answered=True Q8 is refused",
          r_bare.get("passed") is False and "runnable_poc" in r_bare.get("unanswered", []),
          str(r_bare))
    blank8 = dict(seven, runnable_poc={"answered": True, "command": "  ",
                                       "evidence_ref": "\t"})
    check("blank command and evidence are refused",
          reportgate7.evaluate(blank8, version=2).get("passed") is False)
    good8 = dict(seven, runnable_poc={"answered": True,
                                      "reproducible_command": "curl -sS http://127.0.0.1:8000/x",
                                      "evidence_ref": "evidence:42"})
    check("a substantiated Q8 passes v2",
          reportgate7.evaluate(good8, version=2).get("passed") is True)
    check("v1 is unchanged by Q8", reportgate7.evaluate(seven)["passed"] is True)

    print("\nF7b the live gate uses the v2 question set")
    with _Sandbox(prefix="orch-blocker-f7-") as td:
        con = fresh_con(Path(td))
        from orch import store as _store
        _store.add_finding(con, "F7.gate", "q8", target="fixture.internal",
                           provenance="MANUAL_ENTRY")
        g0 = finalgate.gate(con, "F7.gate", report_gate7=seven)
        check("seven answers alone fail the live report_gate_7 stage",
              g0.get("stages", {}).get("report_gate_7", {}).get("passed") is False)
        g1 = finalgate.gate(con, "F7.gate", report_gate7=bare8)
        check("a bare Q8 fails the live report_gate_7 stage",
              g1.get("stages", {}).get("report_gate_7", {}).get("passed") is False)
        g2 = finalgate.gate(con, "F7.gate", report_gate7=good8)
        check("a substantiated Q8 clears the report_gate_7 stage",
              g2.get("stages", {}).get("report_gate_7", {}).get("passed") is True,
              str(g2.get("stages", {}).get("report_gate_7")))
        check("stored Q8 evidence reference is retained",
              (con.execute("SELECT evidence_ref FROM report_gate7_answer WHERE"
                           " finding_key='F7.gate' AND qid='runnable_poc'").fetchone()
               or [None])[0] == "evidence:42")
        con.close()

    # ---------------------------------------------------------------- F7c
    print("\nF7c emit invokes the artifact verifier and refuses a bad report")
    with _Sandbox(prefix="orch-blocker-f7c-") as td:
        con = fresh_con(Path(td))
        from orch import store as _store
        _fid = _store.add_finding(con, "F7.emit", "emit", target="fixture.internal",
                                  provenance="MANUAL_ENTRY")
        _eid = _store.add_evidence(con, "response", finding_id=_fid,
                                   response_raw="200 OK", provenance="emit-test")
        ref = f"evidence:{_eid}"
        good = [{"finding_key": "F7.ok", "approved": True,
                 "reproducible_command": "curl http://127.0.0.1:8000/x",
                 "evidence_ref": ref}]
        bad = [{"finding_key": "F7.bad", "approved": True,
                "reproducible_command": "", "evidence_ref": ""}]
        out = Path(td) / "good"
        res = reportgen.emit(good, out, verify_con=con)
        check("a complete report still emits", Path(res["json"]).is_file(), str(res))
        try:
            reportgen.emit(bad, Path(td) / "bad", verify_con=con)
            check("emit refuses an unverifiable report", False,
                  "no exception raised")
        except Exception as exc:
            check("emit refuses an unverifiable report",
                  "evidence_ref" in str(exc) or "verify" in type(exc).__name__.lower(),
                  repr(exc))
        check("refusal wrote no portfolio", not (Path(td) / "bad" / "PORTFOLIO.json").exists())

    print(f"\n{'ALL PASS' if not FAILURES else 'FAILURES: ' + str(FAILURES)}")
    return 1 if FAILURES else 0


def _refuses(fn) -> bool:
    try:
        fn()
    except Exception:
        return True
    return False


if __name__ == "__main__":
    raise SystemExit(main())
