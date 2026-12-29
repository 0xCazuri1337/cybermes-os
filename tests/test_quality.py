"""C4 — Quality gates + Autonomy: PASS/FAIL/ESCALATE, 10 gates, Full Autonomy.

Run:  python -m unittest discover -s tests -p "test_quality*" -p "test_autonomy*"
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))

import lib.autonomous as autonomous
import lib.knowledge as knowledge
import lib.quality as quality
import lib.sqlite_store as sqlite_store
from conftest import make_isolated_store

ACTOR_SYSTEM = "system"


class TestTenQualityGates(unittest.TestCase):
    """SG001..SG010 must each be defined, registered, and yield a gate result."""

    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        # Seed gate definitions if not already present.
        try:
            n = self.con.execute("SELECT COUNT(*) FROM quality_gate_definition").fetchone()[0]
        except Exception:
            n = 0
        if n == 0:
            quality.seed_gate_definitions(self.con)

    def tearDown(self):
        self.con.close()

    def test_all_ten_gates_registered(self):
        ids = {r["id"] for r in self.con.execute("SELECT id FROM quality_gate_definition")}
        for gid in [f"SG{i:03d}" for i in range(1, 11)]:
            self.assertIn(gid, ids, f"missing {gid}")

    def test_gate_definition_rows(self):
        rows = list(self.con.execute("SELECT id, name, gate_group, dimension FROM quality_gate_definition"))
        self.assertEqual(len(rows), 10)
        dims = {r["dimension"] for r in rows}
        self.assertIn("source_credibility", dims)
        self.assertIn("evidence_sufficiency", dims)
        self.assertIn("claim_traceability", dims)
        self.assertIn("conflict_free", dims)
        self.assertIn("schema_compliance", dims)
        self.assertIn("quality_regression", dims)
        self.assertIn("version_integrity", dims)
        self.assertIn("audit_completeness", dims)
        self.assertIn("reference_integrity", dims)
        self.assertIn("provenance_validity", dims)

    def test_qualify_dims(self):
        # source_credibility gate reads the item's quality dims
        from lib.knowledge import record_quality
        from lib.quality import GateContext, evaluate_gate

        # seed an isolated item then record dims
        item = knowledge.upsert_item(
            self.con, item_key="markdown:recon/demonstration.md", kind="finding", class_id="ad_enumeration", claim="x", body="x",
            created_at="2026-03-03T00:00:00+00:00", actor=ACTOR_SYSTEM,
        )
        knowledge.record_quality(self.con, item["id"], {
            "source_credibility": 1.0,
            "technical_specificity": 1.0,
            "evidence_strength": 1.0,
            "reproducibility": 1.0,
            "corroboration": 1.0,
            "practical_usefulness": 1.0,
            "recency": 1.0,
            "internal_consistency": 1.0,
            "real_world_demo": 1.0,
            "limitations_documented": 1.0,
        }, "test.productivity/v1", validation_state="discovered")
        ctx = GateContext(item_id=item["id"], evidence_ids="[]", proposed_change="{}")
        res = evaluate_gate(self.con, "SG001", ctx)
        self.assertIn(res[0], ("pass", "fail", "escalated", "error"))


class TestGateDisposition(unittest.TestCase):
    """PASS / FAIL / ESCALATE semantics (R3-05)."""

    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        try:
            n = self.con.execute("SELECT COUNT(*) FROM quality_gate_definition").fetchone()[0]
        except Exception:
            n = 0
        if n == 0:
            quality.seed_gate_definitions(self.con)

    def tearDown(self):
        self.con.close()

    def test_open_conflict_escapes_to_escalate_not_fail(self):
        # A proposal pointing at an item with an open conflict must ESCALATE,
        # and it must NOT also produce a FAIL — exactly one outcome.
        from lib.knowledge import insert_conflict, upsert_item
        from lib.registry import target_key

        item = upsert_item(
            self.con, item_key="markdown:recon/conflict_probe", class_id="ad_enumeration", kind="finding",
            claim="conflict probe", body="probe", created_at="2026-03-03T00:00:00+00:00", actor=ACTOR_SYSTEM,
        )
        iid = item["id"]
        insert_conflict(
            self.con, class_id="ad_enumeration", topic="probe",
            claim_a="a", claim_b="b", item_a=iid, item_b=iid,
            actor=ACTOR_SYSTEM,
        )
        # register the target so a proposal can reference it
        reg = self.con.execute(
            "INSERT INTO target_registry (id, target_entity_type, target_entity_id, target_path, created_at, actor)"
            " VALUES (?, 'item', ?, '', ?, ?)",
            (target_key("item", iid), iid, "2026-03-03T00:00:00+00:00", ACTOR_SYSTEM),
        )
        self.con.commit()
        regid = target_key("item", iid)

        proposal = autonomous.create_proposal(
            self.con, regid, json.dumps({"entity_type": "item", "operation": "update", "fields": {}}), json.dumps([iid]),
            "probe rationale", actor=ACTOR_SYSTEM,
        )
        result = autonomous.evaluate_eligibility(self.con, proposal, iid)
        # single consistent result for an open conflict
        self.assertTrue(result.eligible is False)
        self.assertTrue("no_open_conflict" in result.escalation_reasons)
        n_open = sum(1 for v in result.checks.values() if v == "ESCALATE")
        self.assertEqual(n_open, 1, "open conflict must produce exactly ONE outcome: ESCALATE")
        # open conflict produces ESCALATE (not FAIL) for the no_open_conflict check
        self.assertEqual(result.checks.get("no_open_conflict"), "ESCALATE")

    def test_gate_result_shape(self):
        # run_proposal_gates returns the persisted gate_results JSON envelope.
        from lib.quality import GateContext, evaluate_gate, run_proposal_gates

        ctx = GateContext(item_id=1, evidence_ids="[]", proposed_change="{}")
        result = run_proposal_gates(self.con, ctx)
        decoded = json.loads(result)
        self.assertIsInstance(decoded, list)
        self.assertTrue(len(decoded) == 10, "should run all 10 gates")
        entry = decoded[0]
        self.assertIn("gate_id", entry)
        self.assertIn("result", entry)
        self.assertIn("detail", entry)


class TestQualityMetricAssess(unittest.TestCase):
    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        # Clear any pre-existing quality data for item 1 so assess test starts clean.
        self.con.execute("DELETE FROM quality WHERE item_id = 1")
        self.con.commit()

    def tearDown(self):
        self.con.close()

    def test_assess_zero_quality(self):
        # zero-quality input still returns a structured result (no exception)
        q = quality.assess(1, con=self.con)
        self.assertIn("dims", q)
        self.assertIn("n", q)
        self.assertEqual(q["n"], 0)


class TestQualityStackParity(unittest.TestCase):
    """The score formula is shared, but the dimension list and per-dimension
    weights are DUPLICATED in two places: lib.knowledge (the orchestration
    stack) and wks.config (the canonical gate). A silent edit to one copy makes
    the two stacks disagree on the same item's score. This test pins them to
    each other so any drift fails the suite instead of corrupting the corpus.

    The state THRESHOLDS are deliberately NOT pinned: lib.knowledge._validation_
    state_from runs a separate policy state machine (low_confidence / HOLD) for
    the proposal pipeline, which is a different contract from the gate's
    discovered/under_review/supported/high_confidence ladder. Only the score
    inputs (dimensions + weights) must agree.
    """

    def _wks_config(self):
        # The wks package is not top-level importable from tests; load config.py
        # directly from wks/wks so the test does not depend on PYTHONPATH.
        import importlib.util
        cfg_path = (Path(__file__).resolve().parent.parent
                    / "wks" / "wks" / "config.py")
        spec = importlib.util.spec_from_file_location("_wks_config_parity", cfg_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_quality_dimensions_match_gate_order(self):
        wks = self._wks_config()
        self.assertEqual(
            tuple(knowledge.QUALITY_DIMENSIONS),
            tuple(wks.QUALITY_WEIGHTS.keys()),
            "lib.knowledge.QUALITY_DIMENSIONS must match wks.config.QUALITY_WEIGHTS order",
        )

    def test_quality_weights_match_gate(self):
        wks = self._wks_config()
        self.assertEqual(
            dict(knowledge.QUALITY_WEIGHTS),
            dict(wks.QUALITY_WEIGHTS),
            "lib.knowledge.QUALITY_WEIGHTS must equal wks.config.QUALITY_WEIGHTS "
            "(the two stacks score the same item the same way)",
        )

    def test_weights_sum_to_one(self):
        self.assertAlmostEqual(
            sum(knowledge.QUALITY_WEIGHTS.values()), 1.0, places=9)

    def test_quality_score_is_weighted_mean(self):
        # quality_score must be the weighted sum, not a plain mean — pin the
        # formula so a future "simplification" back to sum*0.1 is caught.
        dims = {d: 1.0 for d in knowledge.QUALITY_DIMENSIONS}
        self.assertEqual(knowledge.quality_score(dims), 1.0)
        dims2 = dict(dims)
        dims2["source_credibility"] = 0.0
        # dropping the 0.10-weighted dim to 0 lowers the score by exactly 0.10
        self.assertAlmostEqual(knowledge.quality_score(dims2), 0.90, places=9)


if __name__ == "__main__":
    unittest.main()
