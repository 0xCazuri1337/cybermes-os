"""Regression tests for the 2026-12-04 V3 health remediation."""

from __future__ import annotations

import sqlite3
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from conftest import make_isolated_store
from lib import maintenance
from lib.dag import TaskDAG
from lib.skill_resolver import _skill_path_for_class

REQUIRED_SECTIONS = (
    "Purpose & Scope",
    "Trigger Conditions",
    "Prerequisites & Inputs",
    "Authorization Requirements",
    "Methodology",
    "Tool Requirements",
    "Evidence Collection",
    "Validation & False-Positive Rejection",
    "Output Format",
    "Failure & Stop Conditions",
    "References & Provenance",
    "Version History",
)


class TestTaskDAGProgress(unittest.TestCase):
    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        self.dag = TaskDAG(self.con)

    def tearDown(self):
        self.con.close()

    def test_replan_preserves_completed_task(self):
        self.dag.add_task("recon.probe", "first objective", priority=3, assigned_role="recon")
        self.con.execute(
            "UPDATE task SET status='done', result='found', follow_up='none' WHERE task_key='recon.probe'"
        )
        self.con.commit()
        created = self.con.execute(
            "SELECT created_at FROM task WHERE task_key='recon.probe'"
        ).fetchone()[0]

        self.dag.add_task("recon.probe", "second objective", priority=1, parent_task="parent.task")

        row = self.con.execute(
            "SELECT objective, priority, status, result, follow_up, created_at, assigned_role "
            "FROM task WHERE task_key='recon.probe'"
        ).fetchone()
        self.assertEqual(row["objective"], "second objective")
        self.assertEqual(row["priority"], 1)
        self.assertEqual(row["status"], "done")
        self.assertEqual(row["result"], "found")
        self.assertEqual(row["follow_up"], "none")
        self.assertEqual(row["created_at"], created)
        self.assertEqual(row["assigned_role"], "recon")

    def test_refresh_readiness_never_resets_in_flight_or_terminal(self):
        self.dag.add_task("a", "A")
        self.dag.add_task("b", "B", depends_on=["a"])
        self.dag.add_task("c", "C")
        self.dag.set_status("c", "done")
        self.dag.set_status("a", "doing")

        self.dag.refresh_readiness()
        status = {
            r["task_key"]: r["status"]
            for r in self.con.execute("SELECT task_key, status FROM task")
            if r["task_key"] in {"a", "b", "c"}
        }
        self.assertEqual(status["a"], "doing")
        self.assertEqual(status["c"], "done")
        self.assertEqual(status["b"], "blocked")

        self.dag.set_status("a", "done")
        self.dag.refresh_readiness()
        b = self.con.execute("SELECT status FROM task WHERE task_key='b'").fetchone()[0]
        self.assertEqual(b, "todo")


class TestQualityGuard(unittest.TestCase):
    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        self.con.execute(
            "INSERT INTO item(id, item_key, class_id, claim, kind, created_at, updated_at) "
            "VALUES (999999, 'test.health.item', 'idor', 'claim', 'technique', '2026-12-04', '2026-12-04')"
        )
        self.con.commit()

    def tearDown(self):
        self.con.close()

    def test_nonzero_score_with_zero_dims_is_rejected_on_insert(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.con.execute(
                "INSERT INTO quality(item_id, score, assessed_at) VALUES (999999, 0.5, '2026-12-04')"
            )
        self.con.rollback()

    def test_nonzero_score_with_zero_dims_is_rejected_on_update(self):
        self.con.execute(
            "INSERT INTO quality(item_id, score, assessed_at) VALUES (999999, 0, '2026-12-04')"
        )
        rowid = self.con.execute("SELECT last_insert_rowid()").fetchone()[0]
        with self.assertRaises(sqlite3.IntegrityError):
            self.con.execute("UPDATE quality SET score=0.5 WHERE rowid=?", (rowid,))
        self.con.rollback()


class TestReconciliation(unittest.TestCase):
    def setUp(self):
        self.db_path, self.con = make_isolated_store()

    def tearDown(self):
        self.con.close()

    def test_canonical_store_is_idempotently_healthy(self):
        first = maintenance.reconcile_all(self.con, apply=True)
        self.con.commit()
        self.assertEqual(first["tasks"]["tasks_marked_done_count"], 0)
        self.assertEqual(first["tasks"]["completed_runs_without_ok"], 0)
        self.assertEqual(first["quality"]["zero_vector_scores_reset"], 0)
        self.assertEqual(first["quality"]["computed_scores_recomputed"], 0)
        self.assertEqual(first["findings"]["validation_json_written"], 0)
        self.assertEqual(first["authorizations"]["receipts_added"], 0)

        invariants = maintenance.invariants(self.con)
        self.assertTrue(invariants["all_ok"], invariants)


class TestSkillCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.skills_root = ROOT / "skills"
        # Use resolved paths to deduplicate on case-insensitive filesystems (Windows)
        seen = set()
        cls.active = []
        for p in cls.skills_root.glob("**/SKILL.md"):
            if "superseded" not in p.parts:
                resolved = p.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    cls.active.append(p)

    def test_every_active_skill_has_frontmatter_and_full_contract(self):
        self.assertEqual(len(self.active), 70)
        for path in self.active:
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---"), path)
            frontmatter = text.split("---", 2)[1]
            for key in ("id", "name", "class_id", "category"):
                self.assertIn(f"{key}:", frontmatter, path)
            headings = {
                line[3:].strip().lower()
                for line in text.splitlines()
                if line.startswith("## ")
            }
            for section in REQUIRED_SECTIONS:
                self.assertIn(section.lower(), headings, f"{path} missing {section}")

    def test_no_duplicate_active_names(self):
        names = []
        for path in self.active:
            frontmatter = path.read_text(encoding="utf-8").split("---", 2)[1]
            name = next(
                line.split(":", 1)[1].strip().strip('"')
                for line in frontmatter.splitlines()
                if line.startswith("name:")
            )
            names.append(name.lower())
        self.assertEqual(len(names), len(set(names)))

    def test_every_mature_class_resolves_to_an_existing_file(self):
        db_path, con = make_isolated_store()
        try:
            rows = list(con.execute("SELECT id, skill_path FROM bug_class WHERE status='mature'"))
            self.assertEqual(len(rows), 70)
            for row in rows:
                class_id = row["id"]
                self.assertTrue((ROOT / row["skill_path"]).is_file(), class_id)
                resolved = _skill_path_for_class(class_id)
                self.assertIsNotNone(resolved, class_id)
                self.assertTrue(resolved.is_file(), class_id)
            planned = con.execute(
                "SELECT COUNT(*) FROM bug_class WHERE status='planned' AND skill_path IS NULL"
            ).fetchone()[0]
            self.assertEqual(planned, 0)
        finally:
            con.close()


if __name__ == "__main__":
    unittest.main()
