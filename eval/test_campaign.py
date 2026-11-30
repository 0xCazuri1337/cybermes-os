"""Campaign controller tests (W4a / R8, 'Road to 100').

Exercises the real claim-lease cycle against a temporary ``campaign.db``:
enqueue -> one work order per tick -> lease -> complete -> coverage/events.
No live targets, no write to the canonical ``db/wks.db``.

Run with:  python3 -m eval.test_campaign
"""
from __future__ import annotations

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
    from orch import campaign, campaign_next

    box = Path(tempfile.mkdtemp(prefix="orch-campaign-"))
    try:
        cdb = box / "db" / "campaign.db"
        wdb = box / "db" / "wks.db"

        print("E1 one full claim-lease cycle populates all five ledger tables")
        check("campaign.db path is separate from wks.db",
              campaign.campaign_db_path(root=box) == cdb
              and campaign.campaign_db_path(root=box) != wdb,
              str(campaign.campaign_db_path(root=box)))
        c = campaign.Campaign(cdb, owner="hunter-A")
        i1 = c.enqueue({"kind": "hypothesis", "class": "idor",
                        "target": "fixture.internal",
                        "surface": "GET /api/users/{id}",
                        "claim": "owner id is not checked",
                        "differential": "owner vs non-owner",
                        "weight": 2.0, "cost": 1.0})
        i2 = c.enqueue({"kind": "hypothesis", "class": "authz",
                        "target": "fixture.internal",
                        "surface": "POST /api/users",
                        "claim": "anonymous write",
                        "differential": "anon vs session",
                        "weight": 1.0, "cost": 1.0})

        wo1 = campaign_next.tick(c, owner="hunter-A")
        wo2 = campaign_next.tick(c, owner="hunter-A")
        check("each tick claims exactly one work order with a lease",
              wo1 is not None and wo2 is not None and wo1["id"] != wo2["id"]
              and wo1["owner"] == "hunter-A" and bool(wo1["lease_until"])
              and len(wo1["lease_token"]) == 64, str(wo1))
        check("a tick with no queued work returns None",
              campaign_next.tick(c, owner="hunter-A") is None)

        c.complete(wo1["id"], result="no_issue_found",
                   outcome="no_issue_found", control="owner vs non-owner",
                   evidence="sha256:fixture", verdict="clean", requests=2)

        st = c.stats()
        check("items/coverage/runs/events/meta all populated",
              all(st[t] > 0 for t in ("items", "coverage", "runs", "events", "meta")),
              str(st))
        check("coverage is keyed by surface with the deciding control",
              c.coverage(wo1["surface"])["control"] == "owner vs non-owner",
              str(c.coverage(wo1["surface"])))
        check("campaign.db exists and no wks.db was created",
              cdb.exists() and not wdb.exists())
        c.close()

        print("\nE2 the P5 report gate blocks an unpublished needs_follow_up gap")
        rdb = box / "db" / "report.db"
        r = campaign.Campaign(rdb, owner="hunter-A")
        for n, surf, outcome in (("a", "GET /one", "needs_follow_up"),
                                 ("b", "GET /two", "no_issue_found")):
            iid = r.enqueue({"kind": "hypothesis", "target": "fixture.internal",
                             "surface": surf, "claim": n})
            wo = r.claim_lease()
            check(f"E2 tick claimed item {n}", wo["id"] == iid, str(wo))
            r.complete(iid, outcome=outcome, control="twin", evidence="fixture")
        gate = r.report_gate()
        check("report gate refuses while a gap is unpublished",
              gate["allowed"] is False and gate["needs_follow_up"] == ["GET /one"],
              str(gate))
        r.publish_gap("GET /one", "published in report")
        gate2 = r.report_gate()
        check("publishing the gap unblocks the report without erasing the fact",
              gate2["allowed"] is True and gate2["gap_published"] is True
              and gate2["needs_follow_up"] == ["GET /one"], str(gate2))
        check("gap publication is an auditable event",
              any(e["kind"] == "gap_published" for e in r.events()),
              str(r.events()))
        r.close()

        print("\nE3 leases are owned, expire and never hand the same item twice")
        clock = {"t": "2026-01-01T00:00:00+00:00"}
        ldb = box / "db" / "lease.db"
        l = campaign.Campaign(ldb, now_fn=lambda: clock["t"], ttl_seconds=10)
        for surf, weight in (("GET /high", 3.0), ("GET /mid", 2.0), ("GET /low", 1.0)):
            l.enqueue({"kind": "hypothesis", "target": "fixture.internal",
                       "surface": surf, "weight": weight})
        a = l.claim_lease(owner="A")
        b = l.claim_lease(owner="B", ttl_seconds=3600)
        assert a is not None and b is not None
        check("priority is weight-desc and a tick claims one work order",
              a["surface"] == "GET /high" and b["surface"] == "GET /mid"
              and a["owner"] == "A" and b["owner"] == "B", str((a, b)))
        check("an unleased item stays in the durable queue",
              l.pending() == 1, str(l.stats()))
        check("lease token is bound to the owning worker",
              l.get(a["id"])["lease_token"] == a["lease_token"]
              and l.get(a["id"])["owner"] == "A", str(l.get(a["id"])))
        clock["t"] = "2026-01-01T00:00:11+00:00"
        again = l.claim_lease(owner="B")
        assert again is not None
        check("an expired lease is re-queued and reclaimed, not lost",
              again["id"] == a["id"] and again["lease_token"] != a["lease_token"],
              str(again))
        check("expiry is auditable and attempts are counted",
              any(e["kind"] == "lease_expired" for e in l.events())
              and l.get(a["id"])["attempts"] == 2, str(l.events()))
        l.release(again["id"])
        check("release returns a leased item to the queue",
              l.pending() == 2 and l.get(again["id"])["status"] == "queued",
              str(l.stats()))
        try:
            l.complete(again["id"], outcome="ruled_out")
            refused = False
        except ValueError:
            refused = True
        check("completion is refused without a live lease", refused)

        print("\nE4 active_hosts scoping and one coverage row per surface")
        mdb = box / "db" / "scope.db"
        m = campaign.Campaign(mdb)
        m.set_meta(active_hosts=["fixture.internal"])
        m.enqueue({"kind": "hypothesis", "target": "out-of-scope.internal",
                   "surface": "SAME", "claim": "out", "weight": 99.0})
        same1 = m.enqueue({"kind": "hypothesis", "target": "fixture.internal",
                           "surface": "SAME", "claim": "in one", "weight": 2.0})
        same2 = m.enqueue({"kind": "hypothesis", "target": "fixture.internal",
                           "surface": "SAME", "claim": "in two", "weight": 1.0})
        m.enqueue({"kind": "hypothesis", "target": "fixture.internal",
                   "surface": "OTHER", "claim": "other", "weight": 0.5})
        w1 = campaign_next.tick(m, owner="scope-worker")
        assert w1 is not None
        check("out-of-scope target is never claimed even at higher weight",
              w1["id"] in (same1, same2), str(w1))
        m.complete(w1["id"], outcome="ruled_out", control="twin-A", evidence="e1")
        w2 = campaign_next.tick(m, owner="scope-worker")
        assert w2 is not None
        m.complete(w2["id"], outcome="no_issue_found", control="twin-B", evidence="e2")
        rows = m.coverage_rows()
        check("coverage stays keyed per surface across multiple items",
              len(rows) == 1 and rows[0]["surface"] == "SAME"
              and rows[0]["control"] == "twin-B", str(rows))
        check("the second outcome overwrites, not duplicates, the row",
              m.coverage("SAME")["item_id"] == w2["id"], str(m.coverage("SAME")))
        m.set_meta(active_hosts=["fixture.internal", "out-of-scope.internal"])
        w3 = campaign_next.tick(m, owner="scope-worker")
        assert w3 is not None
        check("widening active_hosts makes the queued target claimable",
              w3["target"] == "out-of-scope.internal", str(w3))

        print("\nE5 the queue survives reopen and mutate follow-ups are consumed")
        c2 = campaign.Campaign(cdb)
        check("a leased work order survives a fresh connection",
              c2.get(wo2["id"])["status"] == "leased"
              and c2.get(wo2["id"])["lease_token"] == wo2["lease_token"],
              str(c2.get(wo2["id"])))
        fw = c2.enqueue_followup({
            "kind": "follow_up", "class": "graphql", "target": "fixture.internal",
            "surface": "POST /graphql", "claim": "introspection enabled"})
        follow_up = campaign_next.tick(c2, owner="worker-2")
        assert follow_up is not None
        check("the next tick consumes the mutate follow-up",
              follow_up["id"] == fw and follow_up["kind"] == "follow_up",
              str(follow_up))
        check("mutate enqueue is an auditable event",
              any(e["kind"] == "mutate" for e in c2.events()), str(c2.events()))
        check("ledger stays a distinct file from wks.db across connections",
              c2.path == cdb and c2.path != wdb and not wdb.exists(), str(c2.path))
        c2.close()
    finally:
        shutil.rmtree(box, ignore_errors=True)

    print()
    if FAILURES:
        print(f"CAMPAIGN: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"CAMPAIGN: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
