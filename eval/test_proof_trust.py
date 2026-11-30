"""Trust-boundary tests for the proof tier and receipt ledger gates.

Reproduces the F3 (trusted proof tier / no replay escalation) and F8
(insert-only attempt-bound receipts) bypasses from
``reports/independent_gate_review_20261127.md``.

Every network call is a fixture responder; no socket is opened, no
canonical DB is written. Run with::

    WKS_ROOT=C:/Users/Administrator/.hermes/cyber python3 -m eval.test_proof_trust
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


def _fixture_set() -> tuple[list[dict], dict, dict, dict, str]:
    """A fenced, query-differential baseline set with a real control query."""
    from orch import receipts

    req = {"scheme": "https", "host": "fixture.internal", "port": None,
           "path": "/api/item", "query": "id=1", "body": ""}
    control = dict(req, query="id=1")
    trigger = dict(req, query="id=2")

    def responder(r):
        return {"status": 200, "body": "A" if r["query"] == "id=1" else "B"}

    resp = {"status": 200, "body": "B-replay"}
    replay = {"request": trigger, "response": resp,
              "signature": receipts.signature(trigger, resp)}
    claimant = {"execution_id": "exec-claim", "performed_by": "alice"}
    verifier = {"execution_id": "exec-verify", "performed_by": "bob"}
    return [(control, responder), (trigger, responder)], replay, claimant, verifier, "id=1"


def _fenced_baselines(bledger, ch):
    return [r for r in bledger.receipts(ch) if r["fenced"]]


def main() -> int:
    from orch import proof, receipts

    box = Path(tempfile.mkdtemp(prefix="orch-proof-trust-"))
    try:
        # ------------------------------------------------------------- F3
        print("F3: trusted tier, no replay escalation, claimant required")

        (pairs, replay, claimant, verifier, control_query) = _fixture_set()
        bledger = receipts.ReceiptLedger(box / "db" / "f3.db")
        batt = bledger.bind_attempt(lease_token="f3" * 32,
                                    execution_id="exec-base", performed_by="frank",
                                    scope=["fixture.internal"])
        for req, responder in pairs:
            bledger.execute(batt["claim_hash"], req, responder, verifier=verifier)
        bledger.fence(batt["claim_hash"])
        baselines = _fenced_baselines(bledger, batt["claim_hash"])
        check("F3 fixture: two fenced, signature-differing baselines exist",
              len(baselines) == 2
              and baselines[0]["signature"] != baselines[1]["signature"])

        # claimant=None must never be treated as independent and must never
        # allow elevation to poc_verified, whatever the caller labels the tier.
        try:
            no_claim = proof.evaluate(tier="owned_canary", baselines=baselines,
                                      replay=replay, control_query=control_query,
                                      claimant=None)
            check("F3 claimant=None refuses owned-canary elevation",
                  no_claim["verdict"] != proof.POC_VERIFIED
                  and no_claim.get("independent") is False, str(no_claim))
        except Exception as exc:  # pragma: no cover - reported as a failure
            check("F3 claimant=None refuses owned-canary elevation", False,
                  f"raised {exc!r}")

        # Flipping only the tier on a replay-shaped set must never cross the
        # replay ceiling: both labels collapse to replay_differential.
        try:
            claimed_replay = proof.evaluate(tier="exact_replay", baselines=baselines,
                                            replay=replay,
                                            control_query=control_query,
                                            claimant=None)
            claimed_canary = proof.evaluate(tier="owned_canary", baselines=baselines,
                                            replay=replay,
                                            control_query=control_query,
                                            claimant=None)
            check("F3 flipping only the tier cannot exceed replay_differential",
                  claimed_replay["verdict"] == proof.REPLAY_VERDICT
                  and claimed_canary["verdict"] == proof.REPLAY_VERDICT,
                  f"replay={claimed_replay.get('verdict')} "
                  f"canary={claimed_canary.get('verdict')}")
        except Exception as exc:  # pragma: no cover
            check("F3 flipping only the tier cannot exceed replay_differential",
                  False, f"raised {exc!r}")

        # owned_canary needs fenced baselines + signature difference + control.
        bad_sets = {
            "unfenced baselines": [dict(b, fenced=False) for b in baselines],
            "no signature difference": [
                dict(b, signature=replay["signature"]) for b in baselines],
        }
        for label, bad_baselines in bad_sets.items():
            try:
                bad = proof.evaluate(tier="owned_canary", baselines=bad_baselines,
                                     replay=replay, control_query=control_query,
                                     claimant=claimant)
                check(f"F3 owned_canary refuses {label}",
                      bad["verdict"] != proof.POC_VERIFIED, str(bad))
            except Exception as exc:  # pragma: no cover
                check(f"F3 owned_canary refuses {label}", False, f"raised {exc!r}")
        try:
            no_ctrl = proof.evaluate(tier="owned_canary", baselines=baselines,
                                     replay=replay, control_query=None,
                                     claimant=claimant)
            check("F3 owned_canary refuses a missing control query",
                  no_ctrl["verdict"] != proof.POC_VERIFIED, str(no_ctrl))
        except Exception as exc:  # pragma: no cover
            check("F3 owned_canary refuses a missing control query", False,
                  f"raised {exc!r}")

        # Positive control: a genuinely bound canary with a known, independent
        # claimant still reaches poc_verified. poc_verified now REQUIRES the
        # trusted bound record -- evidence alone is never enough.
        bound_good = proof.bind_proof(
            attempt=batt, tier="owned_canary", claimant=claimant,
            baselines=baselines, replay=replay, control_query=control_query)
        good = proof.evaluate(tier="owned_canary", baselines=baselines,
                              replay=replay, control_query=control_query,
                              claimant=claimant, bound=bound_good)
        check("F3 a bound canary with a known verifier reaches poc_verified",
              good["ok"] is True and good["verdict"] == proof.POC_VERIFIED
              and good["independent"] is True, str(good))

        # F3 residual (independent re-review row F3): the same replay bytes
        # with a caller-fabricated FULL tuple -- fenced baselines, two
        # signatures, a control query and an independent claimant -- reached
        # poc_verified with trusted=True while bound=None. With no trusted
        # bound record an evaluation must cap below poc_verified.
        req = {"scheme": "https", "host": "fabricated.internal", "port": None,
               "path": "/x", "query": "id=1", "body": ""}
        trigger = dict(req, query="id=2")
        fabricated = [
            {"request": req, "fenced": True, "signature": "sig-control",
             "verifier_execution_id": "exec-v",
             "verifier_performed_by": "bob"},
            {"request": trigger, "fenced": True, "signature": "sig-trigger",
             "verifier_execution_id": "exec-v",
             "verifier_performed_by": "bob"},
        ]
        fab_replay = {"request": trigger, "signature": "sig-replay"}
        fab_claimant = {"execution_id": "exec-c", "performed_by": "alice"}
        try:
            fab = proof.evaluate(tier="owned_canary", baselines=fabricated,
                                 replay=fab_replay, control_query="id=1",
                                 claimant=fab_claimant)
            check("F3 residual: a caller-fabricated unbound tuple cannot "
                  "reach poc_verified",
                  fab.get("verdict") != proof.POC_VERIFIED
                  and fab.get("trusted") is not True, str(fab))
            check("F3 residual: unbound canary caps at replay_differential",
                  fab.get("verdict") in (proof.REPLAY_VERDICT,
                                         proof.INSUFFICIENT), str(fab))
        except Exception as exc:  # pragma: no cover
            check("F3 residual: a caller-fabricated unbound tuple cannot "
                  "reach poc_verified", False, f"raised {exc!r}")
            check("F3 residual: unbound canary caps at replay_differential",
                  False, f"raised {exc!r}")

        # Tier must come from a bound proof/receipt record, not a bare string:
        # a bound record drives the verdict even when the caller passes a
        # lower tier as the raw argument, forging its binding must be refused.
        try:
            bound = proof.bind_proof(attempt=batt, tier="owned_canary",
                                     claimant=claimant, baselines=baselines,
                                     replay=replay, control_query=control_query)
            driven = proof.evaluate(tier="exact_replay", baselines=baselines,
                                    replay=replay, control_query=control_query,
                                    claimant=claimant, bound=bound)
            check("F3 a bound record (not the raw tier) drives the verdict",
                  driven.get("verdict") == proof.POC_VERIFIED
                  and driven.get("tier") == "owned_canary", str(driven))
            forged = dict(bound, tier="exact_replay")
            forged_eval = proof.evaluate(tier="owned_canary", baselines=baselines,
                                         replay=replay, control_query=control_query,
                                         claimant=claimant, bound=forged)
            check("F3 a forged bound tier is refused",
                  forged_eval.get("verdict") != proof.POC_VERIFIED,
                  str(forged_eval))
        except (AttributeError, TypeError) as exc:
            check("F3 a bound record (not the raw tier) drives the verdict",
                  False, f"missing trusted binding API: {exc!r}")
            check("F3 a forged bound tier is refused", False,
                  "missing trusted binding API")
        bledger.close()

        # ------------------------------------------------------------- F8
        print("\nF8: insert-only, nonce-bound attempts; no reuse after fence")
        (pairs2, _replay2, _claimant2, verifier2, _ctrl2) = _fixture_set()
        ledger = receipts.ReceiptLedger(box / "db" / "f8.db")
        token = "lease-token-" + "a" * 51
        att = ledger.bind_attempt(lease_token=token, execution_id="exec-claim",
                                  performed_by="alice", scope=["fixture.internal"])
        ch = att["claim_hash"]
        check("F8 claim_hash is still sha256(lease_token)",
              ch == hashlib.sha256(token.encode("utf-8")).hexdigest(), ch)
        check("F8 attempt carries a distinct, non-rebindable nonce",
              bool(att.get("attempt_nonce")) and att["attempt_nonce"] != ch,
              str(att))
        for req, responder in pairs2:
            ledger.execute(ch, req, responder, verifier=verifier2)
        fenced = ledger.fence(ch)
        check("F8 baseline set is fenced", fenced["fenced"] is True
              and fenced["count"] == 2, str(fenced))

        for label, kwargs in (
            ("same lease token", {"lease_token": token}),
            ("same lease token with a fresh nonce",
             {"lease_token": token, "attempt_nonce": "brand-new-nonce"}),
        ):
            try:
                ledger.bind_attempt(execution_id="exec-claim2",
                                    performed_by="alice2",
                                    scope=["fixture.internal"], **kwargs)
                refused = False
            except receipts.ReceiptError:
                refused = True
            check(f"F8 rebinding after fence is refused ({label})", refused)

        try:
            ledger.execute(ch, pairs2[0][0], pairs2[0][1], verifier=verifier2)
            add_refused = False
        except receipts.ReceiptError:
            add_refused = True
        check("F8 no receipt may be added after fence", add_refused)
        check("F8 fenced receipts cannot be silently extended",
              ledger.validate(ch)["count"] == 2
              and all(r["fenced"] for r in ledger.receipts(ch)))
        ledger.close()
    finally:
        shutil.rmtree(box, ignore_errors=True)

    print()
    if FAILURES:
        print(f"PROOF TRUST: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"PROOF TRUST: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
