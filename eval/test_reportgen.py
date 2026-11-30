"""Deterministic report/submission renderer tests (W6 / R12).

Strict TDD: every "network"/output action is against a TEMPORARY sandbox.
No live targets, no writes to db/wks.db, no model calls.

Run: python3 -m eval.test_reportgen
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FAILURES: list[str] = []
PASSES = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASSES
    if cond:
        PASSES += 1
        print(f"  [PASS] {name}")
    else:
        FAILURES.append(f"{name}: {detail}")
        print(f"  [FAIL] {name}  {detail}")


def main() -> int:
    from orch import proof, reportgen

    # A verified row needs a real bound proof, not a caller-written dict.
    bound = proof.bind_proof(
        attempt={"claim_hash": "fixture-claim", "attempt_nonce": "fixture-nonce"},
        tier="owned_canary",
        claimant={"execution_id": "fixture-verifier", "performed_by": "fixture"},
        baselines=[{"signature": "base-a"}, {"signature": "base-b"}],
        replay={"signature": "trigger"}, control_query="q=control")
    canary_proof = proof.seal_for_report(
        bound, baselines=[{"fenced": True}, {"fenced": True}],
        receipts=["receipt-1", "receipt-2"])

    print("A1 select_approved renders only approved fixture findings")
    rows = [
        {"finding_key": "F1", "approved": True},
        {"finding_key": "F2", "approved": False},
        {"finding_key": "F3", "status": "approved"},
    ]
    sel = reportgen.select_approved(rows)
    check("only approved rows selected",
          [r["finding_key"] for r in sel] == ["F1", "F3"], str(sel))

    print("\nB1 no verification tier -> literal NOT independently verified, asserted")
    s0 = reportgen.verification_status({"finding_key": "F1"})
    check("no tier is asserted", s0["label"] == "asserted", str(s0))
    check("literal not-verified string present",
          "NOT independently verified" in s0["note"] and s0["tier"] is None, str(s0))

    print("\nB2 owned_canary PoC is labelled verified")
    sv = reportgen.verification_status(
        {"finding_key": "F1", "verification_tier": "owned_canary",
         "verdict": "poc_verified"})
    check("owned canary PoC is verified",
          sv["label"] == "verified" and sv["tier"] == "owned_canary"
          and "poc_verified" in sv["note"], str(sv))

    print("\nB3 exact_replay can never be labelled independently verified")
    sr = reportgen.verification_status(
        {"finding_key": "F2", "verification_tier": "exact_replay",
         "verdict": "poc_verified"})
    check("replay is asserted, not verified",
          sr["label"] == "asserted" and sr["tier"] == "exact_replay",
          str(sr))

    print("\nB4 a coverage statement sits beside the findings")
    cov = reportgen.coverage_statement(
        [{"finding_key": "F1", "approved": True},
         {"finding_key": "F2", "approved": False}],
        [{"finding_key": "F1", "approved": True}])
    check("coverage statement carries counts",
          "1" in cov and "2" in cov and "Coverage" in cov, cov)

    fixture = [
        {"finding_key": "F2", "title": "Pending finding", "approved": False},
        {"finding_key": "F1", "title": "Asserted issue", "target": "fixture.internal",
         "approved": True, "reproducible_command": "curl http://127.0.0.1:8000/x",
         "evidence_ref": "evidence:1"},
        {"finding_key": "F3", "title": "Verified canary", "target": "canary.internal",
         "approved": True, "verification_tier": "owned_canary",
         "verdict": "poc_verified",
         "reproducible_command": "curl http://127.0.0.1:8000/c",
         "evidence_ref": "evidence:2",
         # A verified label requires corroboration, not self-declared fields.
         "proof": canary_proof},
    ]
    saved = json.dumps(fixture, sort_keys=True)

    with tempfile.TemporaryDirectory(prefix="orch-reportgen-") as td:
        out = Path(td)
        print("\nC1 emit writes both PORTFOLIO projections from fixture rows")
        res = reportgen.emit(fixture, out)
        md_path, js_path = out / "PORTFOLIO.md", out / "PORTFOLIO.json"
        check("both projections emitted", md_path.exists() and js_path.exists(), str(res))
        md, js = md_path.read_text(encoding="utf-8"), js_path.read_text(encoding="utf-8")
        check("only approved keys rendered in markdown",
              "F1" in md and "F3" in md and "F2" not in md, md)
        data = json.loads(js)
        keys = [f["finding_key"] for f in data["findings"]]
        check("only approved keys rendered in json", keys == ["F1", "F3"], str(keys))
        check("input fixture not mutated", json.dumps(fixture, sort_keys=True) == saved)

        print("\nC2 markdown carries label header, coverage beside findings, "
              "and literal not-verified for the no-tier finding")
        check("label header present", "ASSERTED_VS_VERIFIED" in md)
        check("coverage beside findings", "Coverage: 2 of 3" in md
              and md.index("Coverage:") < md.index("F1"))
        check("asserted finding carries literal not-verified",
              "NOT independently verified" in md)
        check("asserted vs verified labels both appear",
              "[asserted]" in md and "[verified]" in md, md)

        print("\nC3 json is deterministic and derives only from fixture rows")
        check("json labels derived", any(
            f["finding_key"] == "F3" and f["status"]["label"] == "verified"
            for f in data["findings"]), str(data))
        check("json coverage statement present", "Coverage" in data["coverage"]["statement"],
              str(data.get("coverage")))

        print("\nC4 repeated emission is byte-identical (model-free, clock-free)")
        out2 = out / "again"
        reportgen.emit(fixture, out2)
        check("markdown deterministic", (out2 / "PORTFOLIO.md").read_text(encoding="utf-8") == md)
        check("json deterministic", (out2 / "PORTFOLIO.json").read_text(encoding="utf-8") == js)

    print("\nC5 an all-rejected fixture invents no findings")
    with tempfile.TemporaryDirectory(prefix="orch-reportgen-empty-") as td:
        out = Path(td)
        reportgen.emit([{"finding_key": "X1", "approved": False}], out)
        d = json.loads((out / "PORTFOLIO.json").read_text(encoding="utf-8"))
        check("no findings fabricated", d["findings"] == [] and "X1" not in
              (out / "PORTFOLIO.md").read_text(encoding="utf-8"), str(d))

    print()
    if FAILURES:
        print(f"REPORTGEN: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"REPORTGEN: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
