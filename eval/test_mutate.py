"""Mutation-loop tests (W7, 'Road to 100').

Exercises the recursive loop MODEL -> HYPOTHESIS -> DISPATCH -> PROOF ->
LEDGER -> MUTATE against TEMPORARY sandboxes only: a fixture proof record
enqueues derived follow-ups into a separate campaign.db and a subsequent
campaign tick claims and consumes one. No live targets, no real credentials,
no write to db/wks.db, no network sockets.

Run with:  python3 -m eval.test_mutate
"""
from __future__ import annotations

import json
import shutil
import socket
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


def _fixture_proof_result(proof_mod) -> dict:
    """A real two-tier proof verdict from fixture data, never a live call."""
    request = {"scheme": "https", "host": "fixture.internal", "port": None,
               "path": "/api/login", "query": "", "body": "anon"}
    baseline = {"request": request, "response": {"status": 200},
                "signature": "baseline-a", "fenced": True}
    other = dict(baseline, signature="baseline-b")
    replay = {"request": request, "response": {"status": 200},
              "signature": "baseline-b"}
    return proof_mod.evaluate(tier="owned_canary", baselines=[baseline, other],
                              replay=replay)


def _fixture_proof_record(work_order: dict, result: dict,
                          primitive: str = "unauth") -> dict:
    """The proof's outcome plus the capability it made possible."""
    return {
        "source_item_id": work_order["id"],
        "target": work_order["target"],
        "surface": work_order["surface"],
        "primitive": primitive,
        "ok": result["ok"],
        "verdict": result["verdict"],
        "verification_tier": result["verification_tier"],
        "independent": result["independent"],
    }


def test_full_cycle_reaches_a_second_tick() -> None:
    from orch import campaign, campaign_next, mutate, proof

    print("E1 a fixture proof enqueues follow-ups and a second tick consumes one")
    box = Path(tempfile.mkdtemp(prefix="orch-mutate-"))
    original_connect = socket.socket.connect

    def no_network(*args, **kwargs):
        raise AssertionError("a real network connection was attempted")

    socket.socket.connect = no_network
    try:
        cdb = box / "db" / "campaign.db"
        camp = campaign.Campaign(cdb, owner="hunter-A")
        seed = camp.enqueue({
            "kind": "hypothesis", "class": "authn", "target": "fixture.internal",
            "surface": "POST /api/login", "claim": "anonymous login bypass",
            "differential": "anonymous vs session", "weight": 2.0})

        first = campaign_next.tick(camp, owner="hunter-A")
        assert first is not None and first["id"] == seed, str(first)
        camp.complete(first["id"], result="proved", outcome="proved",
                      control="anonymous vs session", evidence="fixture",
                      verdict="poc_verified", requests=2)

        record = _fixture_proof_record(
            first, _fixture_proof_result(proof), primitive="unauth")
        ids = mutate.mutate(camp, record)
        check("a proof enqueues derived follow-up work orders",
              len(ids) == 3 and all(isinstance(i, int) for i in ids), str(ids))
        classes = sorted(camp.get(i)["class"] for i in ids)
        check("unauth derives graphql/oauth_oidc/api_authz follow-ups",
              classes == ["api_authz", "graphql", "oauth_oidc"], str(classes))
        check("every derived item is a follow_up bound to the proof target",
              all(camp.get(i)["kind"] == "follow_up"
                  and camp.get(i)["target"] == "fixture.internal" for i in ids),
              str([camp.get(i) for i in ids]))
        check("mutation is an auditable ledger event",
              any(e["kind"] == "mutate" for e in camp.events()),
              str(camp.events()))

        second = campaign_next.tick(camp, owner="hunter-B")
        check("the next tick claims one derived follow-up",
              second is not None and second["id"] in ids
              and second["kind"] == "follow_up" and second["owner"] == "hunter-B",
              str(second))
        assert second is not None
        camp.complete(second["id"], result="queued-for-verification",
                      outcome="no_issue_found", control="fixture-control",
                      evidence="fixture", requests=2)
        check("the consumed follow-up is closed as a run in the ledger",
              camp.get(second["id"])["status"] == "done"
              and camp.stats()["runs"] == 2, str(camp.stats()))
        check("campaign.db stays separate from wks.db across the cycle",
              cdb.exists() and not (box / "db" / "wks.db").exists())
        camp.close()
    finally:
        socket.socket.connect = original_connect
        shutil.rmtree(box, ignore_errors=True)


def test_insufficient_proof_enqueues_nothing() -> None:
    from orch import campaign, mutate, proof

    print("\nE2 an insufficient proof does not mutate the queue")
    box = Path(tempfile.mkdtemp(prefix="orch-mutate-no-"))
    try:
        camp = campaign.Campaign(box / "db" / "campaign.db")
        request = {"scheme": "https", "host": "fixture.internal", "port": None,
                   "path": "/api/login", "query": "", "body": "anon"}
        baseline = {"request": request, "response": {"status": 200},
                    "signature": "only-one", "fenced": True}
        replay = {"request": request, "response": {"status": 200},
                  "signature": "only-one"}
        result = proof.evaluate(tier="owned_canary", baselines=[baseline],
                                replay=replay)
        check("fixture proof is genuinely insufficient",
              result["ok"] is False and result["verdict"] == "insufficient",
              str(result))
        record = _fixture_proof_record(
            {"id": 9, "target": "fixture.internal", "surface": "POST /api/login"},
            result, primitive="unauth")
        ids = mutate.mutate(camp, record)
        check("an insufficient proof enqueues no follow-up and leaves the "
              "queue empty",
              ids == [] and camp.stats()["items"] == 0 and camp.pending() == 0,
              str((ids, camp.stats())))
        camp.close()
    finally:
        shutil.rmtree(box, ignore_errors=True)


def test_repeated_proof_mutation_is_idempotent() -> None:
    from orch import campaign, mutate

    print("\nE3 the same proof mutates the queue only once")
    box = Path(tempfile.mkdtemp(prefix="orch-mutate-once-"))
    try:
        camp = campaign.Campaign(box / "db" / "campaign.db")
        record = {"source_item_id": 7, "target": "fixture.internal",
                  "surface": "POST /api/login", "primitive": "unauth",
                  "ok": True, "verdict": "poc_verified",
                  "verification_tier": "owned_canary", "independent": True}
        first = mutate.mutate(camp, record)
        second = mutate.mutate(camp, record)
        check("a second mutation of the same proof enqueues nothing",
              len(first) == 3 and second == []
              and camp.stats()["items"] == 3, str((first, second, camp.stats())))
        provenance = [e for e in camp.events()
                      if e["kind"] == "mutated_from_proof"]
        check("the mutation event links follow-ups back to the proof",
              len(provenance) == 1
              and json.loads(provenance[0]["detail"])["source_item_id"] == 7,
              str(provenance))
        camp.close()
    finally:
        shutil.rmtree(box, ignore_errors=True)


def main() -> int:
    test_full_cycle_reaches_a_second_tick()
    test_insufficient_proof_enqueues_nothing()
    test_repeated_proof_mutation_is_idempotent()
    print()
    if FAILURES:
        print(f"MUTATE: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"MUTATE: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
