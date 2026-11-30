"""Bounded end-to-end operational proof for the Hermes Cyber campaign loop.

This is a PROOF lane, not a capability lane. It drives one synthetic fixture
finding through every real public API in order:

    engagement consistency (orch/engagement.py)
      -> model: routes.jsonl + js_harvest/js_analyze (orch/surface.py, ...)
      -> hypothesis with a WRITTEN differential (orch/hypothesis.py)
      -> dispatch with a NAMED SKILL + attestation (orch/agents.py, orch/brief.py)
      -> proof: twin control + owned_canary tier (orch/proof.py, orch/receipts.py)
      -> ledger in a sandbox campaign.db (orch/campaign.py)
      -> mutation follow-up consumed by the next tick (orch/mutate.py, ...)
      -> rendered report with asserted/verified labels (orch/reportgen.py)

Every byte written goes to a TEMPORARY sandbox copy of the repository. The
canonical db/wks.db, the dirty working tree, CONTROL/, generated skills and the
gate fingerprint are never opened for writing. No socket is ever connected:
the receipt responder is an in-memory fixture callable and socket.connect is
patched to raise for the whole proof section.

The fixture is labelled SYNTHETIC_TEST_FIXTURE_CANARY. The one APPROVED finding
is a fixture finding -- this test does NOT claim a real vulnerability was found.

Run:  python3 -m eval.test_campaign_e2e
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "campaign_e2e.json"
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


def write_engagement(directory: Path, fixture: dict, *, scope_kind=None,
                     auth_kind=None, hosts=None) -> Path:
    """Write a real three-artifact fixture engagement package."""
    eng = fixture["engagement"]
    hosts = hosts if hosts is not None else eng["allowed_hosts"]
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "engagement.json").write_text(json.dumps({
        "program": eng["program"],
        "target": eng["target"],
        "kind": eng["kind"],
        "allowed_hosts": hosts,
    }), encoding="utf-8")
    (directory / "scope.md").write_text(
        f"# Fixture scope statement\nEngagement kind: "
        f"{scope_kind if scope_kind is not None else eng['kind']}\n"
        f"In scope: {hosts[0]}\n", encoding="utf-8")
    (directory / "authorization.txt").write_text(
        f"kind: {auth_kind if auth_kind is not None else eng['kind']}\n"
        f"authorization_ref: {eng['authorization_ref']}\n", encoding="utf-8")
    return directory


def sandbox_copy() -> tuple[Path, Path]:
    """Copy only code/schema into a temp box; the DB is created fresh there."""
    tmp = Path(tempfile.mkdtemp(prefix="campaign-e2e-"))
    box = tmp / "cyber"
    box.mkdir()
    for name in ("wks", "orch", "db"):
        src = ROOT / name
        if src.is_dir():
            shutil.copytree(src, box / name, ignore=shutil.ignore_patterns(
                "*.db", "*.db-wal", "*.db-shm", "__pycache__"))
    (box / "db").mkdir(exist_ok=True)
    return tmp, box


def main() -> int:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    meta = fixture["fixture"]
    target = fixture["target"]
    hunt = fixture["hunt_id"]
    proof_cfg = fixture["proof"]
    finding_cfg = fixture["finding"]
    report_cfg = fixture["report"]

    print("=" * 72)
    print(f"E2E fixture: {meta['id']} | {meta['classification']}")
    print("SYNTHETIC CANARY — this is NOT a real vulnerability.")
    print("=" * 72)
    check("fixture is unmistakably labelled as a canary fixture",
          meta["classification"] == "SYNTHETIC_TEST_FIXTURE_CANARY"
          and meta["is_real_vulnerability"] is False
          and "NOT a real vulnerability" in meta["warning"]
          and "canary" in target.lower())

    tmp, box = sandbox_copy()
    saved = {k: os.environ.get(k) for k in (
        "WKS_ROOT", "WKS_DB", "WKS_CAMPAIGN_DB", "WKS_ENGAGEMENT_DIR")}
    eng_dir = box / "engagement"
    write_engagement(eng_dir, fixture)
    os.environ["WKS_ROOT"] = str(box)
    os.environ["WKS_DB"] = str(box / "db" / "wks.db")
    os.environ["WKS_CAMPAIGN_DB"] = str(box / "db" / "campaign.db")
    os.environ["WKS_ENGAGEMENT_DIR"] = str(eng_dir)
    sys.path.insert(0, str(box))
    for mod in [m for m in list(sys.modules)
                if m.startswith(("wks", "orch"))]:
        del sys.modules[mod]

    try:
        from orch import (agents, brief, campaign, campaign_next, engagement,
                          hypothesis, js_analyze, js_harvest, lifecycle,
                          mutate, proof, provenance as prov, receipts,
                          reportgen, store, surface)

        # ---------------------------------------------------------- 0. sandbox
        print("\n[0] sandbox integrity")
        con = store.open_db()
        cdb = campaign.campaign_db_path()
        check("sandbox DB and campaign.db are distinct files in the temp box",
              str(cdb) == str(box / "db" / "campaign.db")
              and cdb != Path(os.environ["WKS_DB"])
              and str(box).startswith(str(tmp)))

        # --------------------------------------------------- 1. engagement
        print("\n[1] engagement consistency gate (P0)")
        agents.build_role(
            con, fixture["dispatch"]["role_key"], "system",
            toolsets=["web", "api"],
            capabilities=["READ", "ANALYZE", "WRITE", "EXECUTE", "DESTRUCTIVE"],
            max_depth=1, rationale="fixture canary end-to-end proof")
        store.grant_capability(
            con, fixture["dispatch"]["role_key"], "DESTRUCTIVE",
            granted_by="fixture-operator", rationale="fixture canary e2e")
        store.grant_scope(
            con, "scope-e2e-canary", target, fixture["engagement"]["kind"],
            fixture["engagement"]["authorization_ref"], offensive_allowed=True)
        gate = engagement.check(con, eng_dir, target)
        check("consistent fixture engagement is allowed and consistent",
              gate["allowed"] is True and gate["consistent"] is True
              and gate["kind"] == "lab" and not gate["issues"], str(gate))
        bad_dir = write_engagement(
            box / "mismatch-engagement", fixture, scope_kind="pentest")
        bad_gate = engagement.check(con, bad_dir, target)
        check("a conflicting fixture scope.md is refused (gate has power)",
              bad_gate["allowed"] is False and bad_gate["issues"],
              str(bad_gate))

        # --------------------------------------------------------- 2. model
        print("\n[2] model: routes.jsonl + JS harvest/analyze (P1)")
        mcon = sqlite3_connect()
        ingested = surface.ingest_fixture(
            mcon, hunt,
            {"observations": fixture["surface_observations"], "target": target},
            out_dir=box / "model")
        routes_path = ingested["routes_paths"].get(target)
        check("surface emitted nodes, edges and a per-target routes.jsonl",
              ingested["nodes"] >= 4 and ingested["edges"] > 0
              and routes_path is not None and Path(routes_path).is_file(),
              str(ingested))
        routes = js_analyze.read_routes_jsonl(box / "model", target=target)
        order_route = next((r for r in routes
                            if r.get("path") == "/api/orders/{id}"), None)
        check("route carries the six declared fixture fields, not guesses",
              order_route is not None
              and order_route.get("method") == "GET"
              and order_route.get("object") == "order"
              and order_route.get("owner_field") == "id"
              and order_route.get("declared_auth") == "fixture-session-user"
              and order_route.get("observed_anonymous_status") == 401,
              str(order_route))
        harvest = js_harvest.harvest_bundle(fixture["js_bundle"])
        check("fixture JS yields endpoint literals and source-to-sink flows",
              "/api/orders/${id}" in harvest["endpoint_literals"]
              and "/admin/v1/export" in harvest["endpoint_literals"]
              and harvest["counts"]["source_to_sink"] >= 1
              and harvest["counts"]["sink_hits"] >= 1, str(harvest["counts"]))
        model_path = box / "model" / "model.json"
        m1 = js_analyze.emit_model_json(
            model_path, harvest, routes_path=box / "model", target=target)
        m2 = js_analyze.emit_model_json(
            model_path, harvest, routes_path=box / "model", target=target)
        check("P1 gate closed on pass 1 and open on a stable second pass",
              js_analyze.model_ready(m1) is False
              and js_analyze.model_ready(m2) is True
              and m2["growth"]["stable"] is True
              and m2["growth"]["fingerprint"] == m1["growth"]["fingerprint"])
        js_analyze.refuse_while_growing(model_path, action="hypothesis")

        # ----------------------------------------------------- 3. hypothesis
        print("\n[3] hypothesis with a WRITTEN differential (P2)")
        eng = hypothesis.HypothesisEngine(con, hunt)
        hyp_cfg = fixture["hypothesis"]
        hyp_key = eng.propose(
            hyp_cfg["statement"], class_id=hyp_cfg["class_id"],
            disproof=hyp_cfg["disproof"], origin=hyp_cfg["origin"],
            basis={"route": order_route,
                   "model_fingerprint": m2["growth"]["fingerprint"]},
            confidence=0.6)
        hyp_initial = eng.get(hyp_key)
        assert hyp_initial is not None
        check("proposed hypothesis starts open with no differential",
              hyp_initial["status"] == "open"
              and not (hyp_initial["differential"] or "").strip())
        try:
            eng.set_status(hyp_key, "testing")
            refused = False
        except ValueError:
            refused = True
        check("hypothesis cannot leave open without a differential", refused)
        eng.set_differential(hyp_key, hyp_cfg["differential"])
        eng.set_status(hyp_key, "testing", confidence=0.85)
        hyp_row = eng.get(hyp_key)
        assert hyp_row is not None
        check("hypothesis is testing with the written differential",
              hyp_row["status"] == "testing"
              and hyp_cfg["differential"] == hyp_row["differential"]
              and hyp_cfg["disproof"] == hyp_row["disproof"],
              str(dict(hyp_row))[:200])

        # -------------------------------------------- 4. dispatch + attestation
        print("\n[4] dispatch with a named skill and attestation (P3)")
        disp = fixture["dispatch"]
        workdir = box / "work"
        workdir.mkdir(exist_ok=True)
        skill_path = workdir / f"{disp['skill_name']}.md"
        skill_path.write_text(disp["skill_text"], encoding="utf-8")
        skill_sha = brief.sha256_text(disp["skill_text"])
        bd = brief.build_brief(
            task_key=disp["task_key"], skill_name=disp["skill_name"],
            skill_sha256=skill_sha, coverage_row=disp["coverage_row"],
            checklist_done=1, checklist_total=1, allowed_hosts=[target],
            rate_limit_rps=1, mode="read_only",
            scope_ref=disp["scope_ref"], hypothesis_key=hyp_key)
        dispatched = agents.dispatch(
            con, disp["run_key"], disp["role_key"], disp["objective"],
            input_payload={"hypothesis": hyp_key, "fixture": meta["id"]},
            target=target, engagement_dir=str(eng_dir))
        check("dispatch passed the scope + engagement gate",
              dispatched["dispatched"] is True
              and dispatched["gate"]["engagement_ok"] is True, str(dispatched)[:240])
        no_att = brief.verify_completion(workdir, bd)
        check("completion refused before an attestation exists",
              no_att["accepted"] is False
              and no_att["code"] == "attestation_missing", str(no_att))
        (workdir / "attestation.txt").write_text(
            f"skill_name: {disp['skill_name']}\nskill_sha256: {skill_sha}\n",
            encoding="utf-8")
        att = brief.verify_completion(workdir, bd)
        check("attestation accepts the named skill's matching sha256",
              att["accepted"] is True and att["code"] == "ok"
              and att["attested_sha256"] == skill_sha, str(att))
        run_done = agents.complete_run(
            con, disp["run_key"],
            {"ok": True, "summary": "fixture canary differential reproduced"})
        check("dispatched run completes with a recorded artifact",
              run_done["ok"] is True, str(run_done))

        # ------------------------------------- 5./6. ledger claim + proof
        print("\n[5] proof: twin control + owned_canary tier (P4, no network)")
        camp = campaign.Campaign(Path(os.environ["WKS_CAMPAIGN_DB"]),
                                 owner="e2e-canary-hunter")
        camp.set_meta(active_hosts=[target])
        surface_str = order_route["path"]
        item_id = camp.enqueue({
            "kind": "hypothesis", "class": hyp_cfg["class_id"],
            "target": target, "surface": surface_str,
            "claim": hyp_cfg["statement"],
            "differential": hyp_cfg["differential"],
            "weight": 2.0, "cost": 1.0,
            "evidence_dir": str(box / "evidence")})
        work_order = camp.claim_lease(owner="e2e-canary-hunter")
        check("campaign tick leased the fixture hypothesis with a 64-hex token",
              work_order is not None and work_order["id"] == item_id
              and len(work_order["lease_token"]) == 64, str(work_order))
        assert work_order is not None

        rledger = receipts.ReceiptLedger(box / "db" / "receipts.db")
        att_row = rledger.bind_attempt(
            lease_token=work_order["lease_token"],
            execution_id=proof_cfg["claim_execution_id"],
            performed_by=proof_cfg["claim_performed_by"], scope=[target])
        ch = att_row["claim_hash"]
        check("attempt is bound to sha256(campaign lease token)",
              ch == hashlib.sha256(
                  work_order["lease_token"].encode("utf-8")).hexdigest(),
              ch)

        def fixture_responder(request: dict) -> dict:
            body = (proof_cfg["trigger_body"]
                    if request.get("query") == proof_cfg["trigger_query"]
                    else proof_cfg["control_body"])
            return {"status": 200, "body": body,
                    "note": "SYNTHETIC FIXTURE RESPONSE - NOT A REAL TARGET"}

        verifier = {"execution_id": proof_cfg["verify_execution_id"],
                    "performed_by": proof_cfg["verify_performed_by"]}
        claimant = {"execution_id": proof_cfg["claim_execution_id"],
                    "performed_by": proof_cfg["claim_performed_by"]}
        base_req = {"scheme": proof_cfg["scheme"], "host": proof_cfg["host"],
                    "port": None, "path": proof_cfg["path"], "body": ""}
        control_req = dict(base_req, query=proof_cfg["control_query"])
        trigger_req = dict(base_req, query=proof_cfg["trigger_query"])
        original_connect = socket.socket.connect

        def no_network(*args, **kwargs):
            raise AssertionError("a real network connection was attempted")

        socket.socket.connect = no_network
        try:
            r_control = rledger.execute(ch, control_req, fixture_responder,
                                        verifier=verifier)
            r_trigger = rledger.execute(ch, trigger_req, fixture_responder,
                                        verifier=verifier)
            fenced = rledger.fence(ch)
            baselines = [r for r in rledger.receipts(ch) if r["fenced"]]
            all_receipts = rledger.receipts(ch)
        finally:
            socket.socket.connect = original_connect

        check("two twin-arm baseline receipts were fenced, scope-checked, no socket",
              fenced["count"] == 2 and len(baselines) == 2
              and all(r["scope_before_ok"] and r["scope_after_ok"]
                      for r in baselines)
              and r_control["signature"] != r_trigger["signature"])
        check("twin arms are a real differential on the owned canary",
              r_control["response"]["body"] == proof_cfg["control_body"]
              and r_trigger["response"]["body"] == proof_cfg["trigger_body"]
              and proof.differs_only_in_query(control_req, trigger_req) is True)
        bound = proof.bind_proof(
            attempt=att_row, tier=proof_cfg["tier"], claimant=claimant,
            baselines=baselines, replay=r_trigger,
            control_query=proof_cfg["control_query"])
        result = proof.evaluate(
            tier=proof_cfg["tier"], baselines=baselines, replay=r_trigger,
            control_query=proof_cfg["control_query"], claimant=claimant,
            bound=bound)
        check("owned_canary proof reaches poc_verified with an independent verifier",
              result["ok"] is True
              and result["verification_tier"] == "owned_canary"
              and result["verdict"] == proof.POC_VERIFIED
              and result["independent"] is True, str(result))
        replay_capped = proof.evaluate(
            tier="exact_replay", baselines=baselines, replay=r_trigger,
            control_query=proof_cfg["control_query"], claimant=claimant)
        check("exact_replay cannot forge poc_verified (tier ceiling holds)",
              replay_capped["verdict"] != proof.POC_VERIFIED
              and proof.cap_verdict("exact_replay", "poc_verified")
              == proof.REPLAY_VERDICT)

        # ----------------------------------- finding + evidence + APPROVED
        print("\n[6] ledger: fixture finding approved with evidence + control + PoC")
        fid = store.add_finding(
            con, finding_cfg["finding_key"], finding_cfg["title"],
            target=target, endpoint=surface_str,
            class_id=hyp_cfg["class_id"], hypothesis=hyp_key,
            severity=finding_cfg["severity"],
            confidence=finding_cfg["confidence"],
            provenance=prov.EVAL_TEST,
            validator_run=disp["run_key"])
        eid = store.add_evidence(
            con, "response", finding_id=fid, target=target,
            endpoint=surface_str,
            request_raw=json.dumps(trigger_req, sort_keys=True),
            response_raw=json.dumps(r_trigger["response"], sort_keys=True),
            payload="SYNTHETIC FIXTURE CANARY - NOT A REAL VULNERABILITY",
            provenance=prov.EVAL_TEST)
        evidence_row = con.execute(
            "SELECT sha256 FROM evidence WHERE id=?", (eid,)).fetchone()
        assert evidence_row is not None
        evidence_ref = f"evidence:{eid}@{evidence_row['sha256'][:16]}"

        lc = lifecycle.FindingLifecycle(con, hunt)
        transitions = (
            ("CANDIDATE", "canary fixture triage"),
            ("TESTING", "canary fixture differential tested"),
            ("VALIDATED", "owned canary PoC verified"),
            ("EVIDENCE_COMPLETE", "fixture receipt + canary response attached"),
            ("REPORT_READY", "fixture control and PoC cited for approval"),
        )
        for to_state, reason in transitions:
            lc.transition(finding_cfg["finding_key"], to_state, reason=reason,
                          changed_by="eval.test_campaign_e2e",
                          evidence_ids=[eid])
        history = lc.history(finding_cfg["finding_key"])
        check("finding traversed the evidence-gated lifecycle, no skipped state",
              [h["to_state"] for h in history] == [t for t, _ in transitions]
              and all(h["evidence_refs"] == [eid] for h in history[2:]),
              str([h["to_state"] for h in history]))

        validation = {
            "control": proof_cfg["control_ref"],
            "control_arms": [r_control["signature"], r_trigger["signature"]],
            "verification_tier": result["verification_tier"],
            "verdict": result["verdict"],
            "evidence_ref": evidence_ref,
            "poc": report_cfg["reproducible_command"],
            "fixture": meta["classification"],
        }
        store.set_finding_status(
            con, finding_cfg["finding_key"], finding_cfg["status_target"],
            validation=validation)
        approved_row = con.execute(
            "SELECT status, validation_json FROM finding WHERE finding_key=?",
            (finding_cfg["finding_key"],)).fetchone()
        assert approved_row is not None
        saved_validation = json.loads(approved_row["validation_json"])
        check("finding is APPROVED with evidence, control arm and PoC recorded",
              approved_row["status"] == "approved"
              and saved_validation["evidence_ref"] == evidence_ref
              and saved_validation["control"] == proof_cfg["control_ref"]
              and saved_validation["verdict"] == proof.POC_VERIFIED
              and saved_validation["fixture"] == meta["classification"]
              and saved_validation["poc"] == report_cfg["reproducible_command"],
              str(saved_validation)[:240])

        camp.complete(
            item_id, result="approved-fixture-finding", outcome="proved",
            control=proof_cfg["control_ref"], evidence=evidence_ref,
            verdict=result["verdict"], requests=2)
        coverage = camp.coverage(surface_str)
        check("ledger coverage records outcome, control and evidence",
              coverage is not None and coverage["outcome"] == "proved"
              and coverage["control"] == proof_cfg["control_ref"]
              and coverage["evidence"] == evidence_ref, str(coverage))
        stats = camp.stats()
        check("campaign.db is populated and no wks.db was created beside it",
              all(stats[t] > 0 for t in ("items", "coverage", "runs",
                                         "events", "meta"))
              and Path(os.environ["WKS_CAMPAIGN_DB"]).is_file()
              and cdb != Path(os.environ["WKS_DB"]), str(stats))

        # ------------------------------------------------ 7. mutation loop
        print("\n[7] mutation follow-up consumed by the next campaign tick")
        proof_record = {
            "source_item_id": item_id, "target": target,
            "surface": surface_str, "primitive": proof_cfg["primitive"],
            "ok": result["ok"], "verdict": result["verdict"],
            "verification_tier": result["verification_tier"],
            "independent": result["independent"],
        }
        followup_ids = mutate.mutate(camp, proof_record)
        check("verified proof enqueues derived follow-up work orders",
              len(followup_ids) == 3
              and all(camp.get(i)["kind"] == "follow_up" for i in followup_ids),
              str(followup_ids))
        followup = campaign_next.tick(camp, owner="e2e-canary-follower")
        check("the next tick claims one derived follow-up",
              followup is not None and followup["id"] in followup_ids
              and followup["kind"] == "follow_up", str(followup))
        assert followup is not None
        camp.complete(followup["id"], result="queued-for-verification",
                      outcome="no_issue_found",
                      control="fixture-canary-control",
                      evidence="fixture-canary", requests=2)
        check("follow-up closed as a run; mutation is auditable",
              camp.get(followup["id"])["status"] == "done"
              and camp.stats()["runs"] == 2
              and any(e["kind"] == "mutate" for e in camp.events())
              and any(e["kind"] == mutate.MUTATED_EVENT
                      for e in camp.events()))
        followup_id = followup["id"]
        followup_class = camp.get(followup_id)["class"]
        followup_surface = camp.get(followup_id)["surface"]
        camp.close()
        rledger.close()

        # ------------------------------------------------- 8. rendered report
        print("\n[8] rendered report with correct asserted/verified labels")
        main_row = {
            "finding_key": finding_cfg["finding_key"],
            "title": finding_cfg["title"],
            "target": target,
            "status": approved_row["status"],
            "verification_tier": saved_validation["verification_tier"],
            "verdict": saved_validation["verdict"],
            "evidence_ref": saved_validation["evidence_ref"],
            "reproducible_command": saved_validation["poc"],
            "control_ref": saved_validation["control"],
            # A verified label requires corroboration, not self-declared fields.
            "proof": proof.seal_for_report(
                bound, baselines=baselines, receipts=all_receipts,
                verdict=result["verdict"], ok=result["ok"],
                independent=result["independent"]),
        }
        asserted_cfg = report_cfg["second_finding"]
        asserted_row = {
            "finding_key": asserted_cfg["finding_key"],
            "title": asserted_cfg["title"], "target": target,
            "status": asserted_cfg["status"], "verification_tier": None,
            # An asserted row still needs a runnable PoC and a resolvable
            # evidence reference now that emit() invokes the verifier.
            "evidence_ref": evidence_ref,
            "reproducible_command": report_cfg["reproducible_command"],
        }
        pending_cfg = report_cfg["unapproved_finding"]
        pending_row = {
            "finding_key": pending_cfg["finding_key"],
            "title": pending_cfg["title"], "status": pending_cfg["status"],
        }
        report_rows = [main_row, asserted_row, pending_row]
        before = json.dumps(report_rows, sort_keys=True)
        check("only the approved rows are selected from the ledger-derived rows",
              reportgen.is_approved(main_row) is True
              and [r["finding_key"] for r in
                   reportgen.select_approved(report_rows)]
              == sorted([main_row["finding_key"], asserted_row["finding_key"]]))
        status_main = reportgen.verification_status(main_row)
        status_asserted = reportgen.verification_status(asserted_row)
        check("owned_canary PoC is labelled verified; no tier is asserted",
              status_main["label"] == "verified"
              and status_main["tier"] == "owned_canary"
              and status_main["verdict"] == proof.POC_VERIFIED
              and "poc_verified" in status_main["note"]
              and status_asserted["label"] == "asserted"
              and "NOT independently verified" in status_asserted["note"])

        out = box / "report"
        emitted = reportgen.emit(report_rows, out, verify_con=con)
        md = (out / "PORTFOLIO.md").read_text(encoding="utf-8")
        doc = json.loads((out / "PORTFOLIO.json").read_text(encoding="utf-8"))
        check("renderer wrote both projections from the ledger rows",
              Path(emitted["markdown"]).is_file()
              and Path(emitted["json"]).is_file()
              and emitted["approved"] == 2)
        check("approved finding id, control, evidence and canary PoC are rendered",
              main_row["finding_key"] in md
              and "[verified]" in md
              and saved_validation["evidence_ref"] in md
              and report_cfg["reproducible_command"] in md
              and finding_cfg["title"] in md, md[:300])
        check("asserted label and literal not-verified are correct",
              asserted_row["finding_key"] in md and "[asserted]" in md
              and "NOT independently verified" in md)
        check("the unapproved fixture finding is NOT rendered",
              pending_cfg["finding_key"] not in md
              and pending_cfg["finding_key"]
              not in json.dumps(doc["findings"]))
        check("coverage statement sits beside findings with right counts",
              "Coverage: 2 of 3" in md
              and md.index("Coverage:") < md.index(main_row["finding_key"])
              and doc["coverage"]["verified"] == 1
              and doc["coverage"]["asserted"] == 1)
        jmain = next(f for f in doc["findings"]
                     if f["finding_key"] == main_row["finding_key"])
        check("JSON label derived from the real proof tier and verdict",
              jmain["status"]["label"] == "verified"
              and jmain["status"]["tier"] == "owned_canary"
              and jmain["status"]["verdict"] == proof.POC_VERIFIED
              and jmain["evidence_ref"] == evidence_ref)
        check("renderer did not mutate the input fixture rows",
              json.dumps(report_rows, sort_keys=True) == before)
        out2 = box / "report-again"
        reportgen.emit(report_rows, out2, verify_con=con)
        check("report emission is deterministic",
              (out2 / "PORTFOLIO.md").read_text(encoding="utf-8") == md)

        # -------------------------------------------------------- done check
        print("\n" + "=" * 72)
        print(f"E2E APPROVED_FINDING_ID: {finding_cfg['finding_key']}")
        print(f"E2E PROOF_TIER: {result['verification_tier']} / {result['verdict']}")
        print(f"E2E MUTATION_FOLLOW_UP: {followup_id} "
              f"{followup_class} {followup_surface}")
        print(f"E2E FIXTURE_CLASSIFICATION: {meta['classification']} "
              f"(NOT a real vulnerability)")
        print("=" * 72)
        con.close()
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        if str(box) in sys.path:
            sys.path.remove(str(box))
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    if FAILURES:
        print(f"CAMPAIGN E2E: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"CAMPAIGN E2E: ALL {PASSES} CHECKS PASS")
    return 0


def sqlite3_connect():
    """An in-memory, non-canonical SQLite connection for surface/model work."""
    import sqlite3
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    return con


if __name__ == "__main__":
    raise SystemExit(main())
