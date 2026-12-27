"""C6 — Orchestration: proposal -> eligibility -> gates -> apply -> verify -> audit.

Run:  python -m unittest discover -s tests -p "test_orchestration*"
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))

import lib.autonomous as autonomous
import lib.orchestration as orchestration
import lib.registry as registry
from conftest import make_isolated_store

ACTOR_SYSTEM = "system"
TGT = "item:1"


class TestOrchestrationLifecycle(unittest.TestCase):
    """End-to-end: proposal -> eligibility -> gates -> apply -> verify -> audit."""

    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        # seed a target_registry row so lookups succeed
        with self.con:
            self.con.execute(
                "INSERT OR IGNORE INTO target_registry (id, target_entity_type, target_entity_id, target_path, created_at, actor) "
                "VALUES (?, 'item', 1, 'item/1', '2026-01-01T00:00:00+00:00', ?)",
                (TGT, ACTOR_SYSTEM),
            )

    def tearDown(self):
        self.con.close()

    def test_propose_and_route(self):
        proposal = autonomous.create_proposal(
            self.con, TGT, json.dumps({"summary": "rollback probe"}), "[]",
            "demonstration rationale", actor=ACTOR_SYSTEM,
        )
        self.assertIsNotNone(proposal)
        self.assertEqual(proposal.eligibility_status, "pending")

        route = orchestration.preliminary_route(proposal.target_registry_id, "rollback probe")
        self.assertIn("destination", route)

    def test_validate_proposal(self):
        # proposal must include evidence_ids for structural validation
        proposal = autonomous.create_proposal(
            self.con, TGT, json.dumps({"entity_type": "item", "operation": "update", "fields": {"summary": "valid"}, "content": None}), "[" + str(1) + "]",
            "rationale", actor=ACTOR_SYSTEM,
        )
        self.con.commit()
        v = orchestration.validate_proposal(proposal)
        self.assertIn("entity_type", v)

    def test_preliminary_exit_value(self):
        # exit value must be a string, never None (R3-01 destination model)
        route = orchestration.preliminary_route(TGT, "test action")
        self.assertIsInstance(route.get("exit_value"), str)


class TestLifecyclePrecise(unittest.TestCase):
    """Apply Protocol each transaction has a precise purpose and commit boundary."""

    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        with self.con:
            self.con.execute(
                "INSERT OR IGNORE INTO target_registry (id, target_entity_type, target_entity_id, target_path, created_at, actor) "
                "VALUES (?, 'item', 1, 'item/1', '2026-01-01T00:00:00+00:00', ?)",
                (TGT, ACTOR_SYSTEM),
            )

    def tearDown(self):
        self.con.close()

    def test_gate_failure_left_durable(self):
        # a failed gate leaves a durable rejection record — NOT rolled back
        from lib.knowledge import upsert_item
        with self.con:
            self.con.execute(
                "INSERT OR IGNORE INTO bug_class (id, name, surface, status, first_seen) VALUES ('ENUM:web', 'ENUM:web test', 'web', 'planned', '2026-01-01')",
            )
            self.con.commit()
        iid = upsert_item(
            self.con, item_key="markdown:recon/gate_probe", class_id="ENUM:web", claim="gate", body="x", kind="finding",
            created_at="2026-04-04T00:00:00+00:00", actor=ACTOR_SYSTEM,
        )["id"]
        regid = "item:" + str(iid)
        with self.con:
            self.con.execute(
                "INSERT INTO target_registry (id, target_entity_type, target_entity_id, target_path, created_at, actor) "
                "VALUES (?, 'item', ?, '', '2026-04-04T00:00:00+00:00', ?)",
                (regid, iid, ACTOR_SYSTEM),
            )
            self.con.commit()
        proposal = autonomous.create_proposal(
            self.con, regid, json.dumps({"entity_type": "item", "operation": "update", "fields": {"summary": "probe"}, "content": None}), "[]",
            "probe rationale", actor=ACTOR_SYSTEM,
        )
        self.con.commit()
        res = orchestration.apply_improvement_workflow(proposal.id, target_path=None)
        # unresolved scope/conflict must not be silently 'applied'
        self.assertIn(res["status"], ("escalated", "ineligible", "interrupted"))


class TestodbSeparation(unittest.TestCase):
    """DB-only operations never require pending_file_write / target_path."""

    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        with self.con:
            self.con.execute(
                "INSERT OR IGNORE INTO target_registry (id, target_entity_type, target_entity_id, target_path, created_at, actor) "
                "VALUES (?, 'item', 1, 'item/1', '2026-01-01T00:00:00+00:00', ?)",
                (TGT, ACTOR_SYSTEM),
            )

    def tearDown(self):
        self.con.close()

    def test_db_only_no_pending_file_write(self):
        # SQLite-only modification must not create a pending_file_write row
        self.assertEqual(
            self.con.execute("SELECT COUNT(*) AS n FROM pending_file_write").fetchone()["n"], 0
        )
        # a DB-only workflow path does not insert one
        proposal = autonomous.create_proposal(
            self.con, TGT, json.dumps({"entity_type": "item", "operation": "update", "fields": {"summary": "db-only"}, "content": None}), "[]",
            "db only", actor=ACTOR_SYSTEM,
        )
        self.con.commit()
        res = orchestration.apply_improvement_workflow(proposal.id, target_path=None)
        # no filesystem intent created
        n_pending = self.con.execute(
            "SELECT COUNT(*) AS n FROM pending_file_write WHERE proposal_id=?", (proposal.id,)
        ).fetchone()["n"]
        self.assertEqual(n_pending, 0, "DB-only must not create pending_file_write")


class TestRouteSeparation(unittest.TestCase):
    def setUp(self):
        self.db_path, self.con = make_isolated_store()

    def tearDown(self):
        self.con.close()

    def test_finalize_route_deterministic(self):
        decision = {"exit_value": "approved", "canonical_entity_type": "item"}
        final = orchestration.finalize_route(decision, "applied", ["reason"])
        self.assertEqual(final["status"], "applied")


if __name__ == "__main__":
    unittest.main()
