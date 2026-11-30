"""Two-tier proof and attempt-bound receipt tests (W5 / R10, R11).

Exercises the real claim-hash binding, receipt fencing, replay anti-triviality
and provenance correction against TEMPORARY sandboxes. Every "network call"
is a fixture responder callable -- no live sockets, no writes to db/wks.db.

Run with:  python3 -m eval.test_proof_tiers
"""
from __future__ import annotations

import hashlib
import shutil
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
    from orch import proof, receipts

    box = Path(tempfile.mkdtemp(prefix="orch-proof-"))
    try:
        print("E1 a claim hash is sha256(lease_token), bound to one attempt")
        lease_token = "a" * 64
        claim_hash = receipts.claim_hash(lease_token)
        check("claim hash is sha256 of the lease token",
              claim_hash == hashlib.sha256(lease_token.encode("utf-8")).hexdigest(),
              claim_hash)
        check("a different lease token yields a different claim hash",
              receipts.claim_hash("b" * 64) != claim_hash)

        print("\nE2 receipts bind to an attempt, need an independent verifier "
              "and re-check scope; no real network")
        ledger = receipts.ReceiptLedger(box / "db" / "receipts.db")
        att = ledger.bind_attempt(lease_token="c" * 64, execution_id="exec-claim",
                                  performed_by="alice", scope=["fixture.internal"])
        check("attempt key is sha256(lease_token)",
              att["claim_hash"] == hashlib.sha256(b"c" * 64).hexdigest(), str(att))
        req = {"scheme": "https", "host": "fixture.internal", "port": None,
               "path": "/api/item", "query": "id=1", "body": ""}

        def responder(request):
            return {"status": 200, "body": "fixture-body"}

        verifier = {"execution_id": "exec-verify", "performed_by": "bob"}
        import socket
        original_connect = socket.socket.connect

        def no_network(*args, **kwargs):
            raise AssertionError("a real network connection was attempted")

        socket.socket.connect = no_network
        try:
            r1 = ledger.execute(att["claim_hash"], req, responder, verifier=verifier)
        finally:
            socket.socket.connect = original_connect
        check("a fixture call is recorded with scope checked before and after, "
              "no real socket used",
              r1["scope_before_ok"] is True and r1["scope_after_ok"] is True
              and len(r1["signature"]) == 64
              and r1["verifier_performed_by"] == "bob", str(r1))

        for label, bad in (
            ("shared execution_id", {"execution_id": "exec-claim",
                                     "performed_by": "carol"}),
            ("shared performed_by", {"execution_id": "exec-other",
                                     "performed_by": "alice"}),
        ):
            try:
                ledger.execute(att["claim_hash"], req, responder, verifier=bad)
                refused = False
            except receipts.ReceiptError:
                refused = True
            check(f"verifier {label} with the claimant is rejected", refused)

        print("\nE3 scope is re-checked AFTER each call; a mid-call revocation "
              "is refused and not recorded")

        def revoking(request):
            ledger.set_scope(att["claim_hash"], [])
            return {"status": 200, "body": "should-not-be-recorded"}

        before = len(ledger.receipts(att["claim_hash"]))
        try:
            ledger.execute(att["claim_hash"], req, revoking, verifier=verifier)
            refused = False
        except receipts.ReceiptError:
            refused = True
        check("scope revoked between before/after checks refuses the call", refused)
        check("a refused call leaves no receipt behind",
              len(ledger.receipts(att["claim_hash"])) == before)
        ledger.set_scope(att["claim_hash"], ["fixture.internal"])

        print("\nE4 2-10 receipts, all from one attempt, are required")
        att2 = ledger.bind_attempt(lease_token="d" * 64, execution_id="exec-c",
                                   performed_by="dave", scope=["fixture.internal"])
        ch2 = att2["claim_hash"]
        check("one receipt is not a sufficient bundle",
              ledger.validate(ch2)["ok"] is False)
        ledger.execute(ch2, req, responder, verifier=verifier)
        ledger.execute(ch2, req, responder, verifier=verifier)
        check("two receipts form a valid bundle",
              ledger.validate(ch2)["ok"] is True
              and ledger.validate(ch2)["count"] == 2)
        for _ in range(8):
            ledger.execute(ch2, req, responder, verifier=verifier)
        check("ten receipts still form a valid bundle",
              ledger.validate(ch2)["count"] == 10)
        try:
            ledger.execute(ch2, req, responder, verifier=verifier)
            refused = False
        except receipts.ReceiptError:
            refused = True
        check("an eleventh receipt is refused (cap is 10)", refused)
        att3 = ledger.bind_attempt(lease_token="e" * 64, execution_id="exec-e",
                                   performed_by="erin", scope=["fixture.internal"])
        check("receipts of another attempt never satisfy this attempt",
              ledger.validate(att3["claim_hash"])["count"] == 0)
        ledger.fence(ch2)
        try:
            ledger.execute(ch2, req, responder, verifier=verifier)
            after_fence = False
        except receipts.ReceiptError:
            after_fence = True
        check("a fenced attempt cannot accept new receipts", after_fence)
        ledger.close()

        print("\nE5 exact replay is anti-trivial and never reaches poc_verified")
        bledger = receipts.ReceiptLedger(box / "db" / "baseline.db")
        batt = bledger.bind_attempt(lease_token="f" * 64, execution_id="exec-base",
                                    performed_by="frank", scope=["fixture.internal"])
        bch = batt["claim_hash"]
        control = {"scheme": "https", "host": "fixture.internal", "port": None,
                   "path": "/api/item", "query": "id=1", "body": ""}
        trigger = dict(control, query="id=2")

        def diff_responder(request):
            return {"status": 200,
                    "body": "A" if request["query"] == "id=1" else "B"}

        bledger.execute(bch, control, diff_responder, verifier=verifier)
        bledger.execute(bch, trigger, diff_responder, verifier=verifier)
        bledger.fence(bch)
        baselines = [r for r in bledger.receipts(bch) if r["fenced"]]
        check("two fenced baseline receipts exist", len(baselines) == 2, str(baselines))
        check("effective port folds https to 443",
              receipts.effective_port(control) == 443
              and receipts.effective_port(dict(control, port=8443)) == 8443)
        check("differ only in query holds for the canary pair, not for a "
              "different path",
              proof.differs_only_in_query(control, trigger) is True
              and proof.differs_only_in_query(control, dict(trigger, path="/other"))
              is False)

        replay_resp = {"status": 200, "body": "B-replay"}
        replay = {"request": trigger, "response": replay_resp,
                  "signature": receipts.signature(trigger, replay_resp)}
        result = proof.evaluate(tier="exact_replay", baselines=baselines,
                                replay=replay, control_query="id=1")
        check("a valid exact replay is accepted as a differential",
              result["ok"] is True, str(result))
        check("exact replay is capped and NEVER poc_verified",
              result["verdict"] != proof.POC_VERIFIED
              and result["verdict"] == "replay_differential"
              and proof.cap_verdict("exact_replay", "poc_verified")
              == "replay_differential", str(result))
        check("an owned canary may reach poc_verified",
              proof.cap_verdict("owned_canary", "poc_verified") == "poc_verified")

        for label, bad_replay, bad_baselines in (
            ("a different host", dict(replay, request=dict(trigger, host="evil.internal")), baselines),
            ("a different scheme", dict(replay, request=dict(trigger, scheme="http")), baselines),
            ("a different port", dict(replay, request=dict(trigger, port=8443)), baselines),
            ("a different path", dict(replay, request=dict(trigger, path="/other")), baselines),
            ("no query difference", dict(replay, request=control,
                                         signature=receipts.signature(control, replay_resp)), baselines),
            ("only one baseline", replay, baselines[:1]),
            ("no signature difference",
             dict(replay, signature=baselines[0]["signature"]), baselines),
            ("unfenced baselines", replay,
             [dict(b, fenced=False) for b in baselines]),
        ):
            bad = proof.evaluate(tier="exact_replay", baselines=bad_baselines,
                                 replay=bad_replay, control_query="id=1")
            check(f"exact replay rejects {label}", bad["ok"] is False, str(bad))
        bledger.close()

        print("\nE6 provenance_correction is exercised on a real fixture and "
              "the immutability guard holds")
        import sqlite3
        from orch import provenance as prov

        schema = (ROOT / "orch" / "schema.sql").read_text(encoding="utf-8")
        pdb = box / "db" / "prov.db"
        con = sqlite3.connect(str(pdb))
        con.row_factory = sqlite3.Row
        con.executescript(schema)
        con.execute(
            """INSERT INTO finding
               (finding_key, title, target, provenance, created_at, updated_at)
               VALUES (?,?,?,?,?,?)""",
            ("fixture.canary.1", "canary differential", "fixture.internal",
             prov.EVAL_TEST, "2026-11-27T00:00:00+00:00",
             "2026-11-27T00:00:00+00:00"))
        con.commit()
        try:
            con.execute(
                "UPDATE finding SET provenance=? WHERE finding_key=?",
                (prov.EXAM_FIXTURE, "fixture.canary.1"))
            raw_refused = False
        except sqlite3.IntegrityError:
            raw_refused = True
        check("a raw origin UPDATE is refused by the immutability trigger",
              raw_refused)
        changed = prov.set_provenance(
            con, "finding", "fixture.canary.1", prov.EXAM_FIXTURE,
            reason="canary fixture correction: origin established by proof tier",
            corrected_by="eval.test_proof_tiers")
        check("set_provenance performs the guarded correction", changed is True)
        row = con.execute(
            "SELECT provenance FROM finding WHERE finding_key=?",
            ("fixture.canary.1",)).fetchone()
        check("the finding's origin reflects the correction",
              row["provenance"] == prov.EXAM_FIXTURE, str(dict(row)))
        corrections = prov.corrections(con, "finding", "fixture.canary.1")
        check("an auditable provenance_correction row exists with old/new/"
              "reason/corrector",
              len(corrections) == 1
              and corrections[0]["old_provenance"] == prov.EVAL_TEST
              and corrections[0]["new_provenance"] == prov.EXAM_FIXTURE
              and "canary" in corrections[0]["reason"]
              and corrections[0]["corrected_by"] == "eval.test_proof_tiers",
              str([dict(c) for c in corrections]))
        con.close()
    finally:
        shutil.rmtree(box, ignore_errors=True)

    print()
    if FAILURES:
        print(f"PROOF TIERS: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"PROOF TIERS: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
