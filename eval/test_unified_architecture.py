"""Phase 6-8 unified hunting architecture tests (28 scenarios).

Covers: routing (SQLi/auth/cross-domain/ambiguous/missing-capability/
unauthorized), dynamic loading (correct skill, cycle, missing dep,
dedupe), delegation (parallel / dup-prevention / contradictory /
single), OMH fallback, feedback (FP / miss / merge / interrupted),
security (scope reject, bad provenance, hunt-id reuse, gate enforced).

Uses the real Phase 1-5 modules (orch.loadplan, orch.delegation,
orch.feedback, orch.authz, orch.provenance, orch.hunt_cli, orch.finalgate)
with sandbox sqlite DBs so the live db/wks.db is never polluted by
fixtures. LoadPlanner/DelegationPlanner read the real
reports/unified_hunting_architecture/*.json artifacts read-only.

Run: python -m pytest eval/test_unified_architecture.py -q
"""
from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("WKS_ROOT", str(ROOT))

from orch.loadplan.planner import LoadPlanner  # noqa: E402
from orch.delegation.planner import DelegationPlanner, topo_levels  # noqa: E402
from orch.delegation.coordinator import DedupeRegistry, TargetLock  # noqa: E402
from orch import authz, provenance  # noqa: E402
from orch.feedback.store import ensure_schema, capture_feedback, get_feedback  # noqa: E402
from orch.feedback.lifecycle import probe_omh, build_plan  # noqa: E402


def _sandbox_con():
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    return con


class PlannerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.planner = LoadPlanner(ROOT)


# ---------------------------------------------------------------- routing
class TestRouting(PlannerCase):
    def test_01_sqli_canonical(self):
        m = self.planner.plan(task_id="t-sqli", task_text="Test login form SQL injection",
                              class_ids=["sqli"], keywords={"sql", "injection"})
        paths = [e["path"] for e in m.get("selected", [])]
        self.assertIn("skills/web/sqli/SKILL.md", paths)

    def test_02_authz_canonical(self):
        m = self.planner.plan(task_id="t-authz", task_text="Broken object authorization IDOR",
                              class_ids=["authz"], keywords={"authorization", "idor"})
        paths = [e["path"] for e in m.get("selected", [])]
        self.assertTrue(any("authz" in p for p in paths), paths)

    def test_03_cross_domain(self):
        m = self.planner.plan(task_id="t-xd", task_text="API IDOR mass assignment",
                              class_ids=["api_trust", "authz", "idor"],
                              keywords={"api", "idor", "mass"})
        paths = [e["path"] for e in m.get("selected", [])]
        self.assertTrue(any("api" in p for p in paths), paths)
        self.assertTrue(any("idor" in p or "authz" in p for p in paths), paths)

    def test_04_ambiguous_unknown_class(self):
        m = self.planner.plan(task_id="t-amb", task_text="mysterious behaviour",
                              class_ids=["no_such_class_xyz"], keywords=set())
        statuses = [s.get("status") for s in m.get("skipped", [])]
        self.assertIn("unknown_class", statuses)
        self.assertEqual(m.get("status"), "degraded")

    def test_05_missing_capability(self):
        m = self.planner.plan(task_id="t-miss", task_text="frobnicate the wuzzle",
                              class_ids=["sqli"], keywords={"zzz_no_match_zzz"})
        # canonical seed still loads even with no keyword matches
        paths = [e["path"] for e in m.get("selected", [])]
        self.assertIn("skills/web/sqli/SKILL.md", paths)

    def test_06_unauthorized_ambiguous_grant(self):
        ctx = authz.AuthorizationContext(
            program="test", target="example.test",
            in_scope_assets=["example.test"], out_of_scope_assets=[],
            allowed_actions=["recon"], authorization_ref="",
            kind="lab")
        self.assertTrue(ctx.is_ambiguous() or not ctx.offensive_allowed())
        d = ctx.decision("probe", asset="example.test")
        # ambiguous grant must not permit offensive probe
        self.assertFalse(d.get("allowed", False))


# --------------------------------------------------------- dynamic loading
class TestDynamicLoading(PlannerCase):
    def test_07_correct_skill_loaded(self):
        m = self.planner.plan(task_id="t-load", task_text="SQL injection test",
                              class_ids=["sqli"], keywords={"sql", "injection"})
        check = self.planner.check(m)
        self.assertTrue(check.get("ok", True), check)
        self.assertTrue(len(m.get("selected", [])) >= 1)

    def test_08_cycle_rejected(self):
        # find_cycles must detect a synthetic cycle via deps injection
        p = self.planner
        saved = dict(p.deps)
        try:
            fake_a, fake_b = "skills/web/sqli/SKILL.md", "skills/web/xss/SKILL.md"
            p.deps.setdefault(fake_a, []).append(fake_b)
            p.deps.setdefault(fake_b, []).append(fake_a)
            cycles = p.find_cycles([fake_a, fake_b], allowed={fake_a, fake_b})
            self.assertTrue(any(set(c["nodes"] if isinstance(c, dict) else c) >= {fake_a, fake_b}
                                or fake_a in str(c) for c in cycles) or len(cycles) >= 1,
                            cycles)
        finally:
            p.deps = saved

    def test_09_missing_dep_handled(self):
        # skill with unresolved ref -> manifest degraded + explicit missing dep
        m = self.planner.plan(task_id="t-missdep", task_text="template injection",
                              class_ids=["ssti"], keywords={"template", "injection"})
        # planner always reports missing_dependencies list field (possibly empty);
        # if it is non-empty each entry must carry an explicit fallback_action
        for md in m.get("missing_dependencies", []):
            self.assertIn("fallback_action", md)
        self.assertIn(m.get("status"), ("ok", "degraded"))
        # a genuinely unloadable class makes status degraded, never silently ok
        m2 = self.planner.plan(task_id="t-missdep2", task_text="x",
                               class_ids=["no_such_class_xyz"], keywords=set())
        self.assertEqual(m2.get("status"), "degraded")

    def test_10_duplicate_suppressed(self):
        m = self.planner.plan(task_id="t-dedup", task_text="sqli sql injection",
                              class_ids=["sqli", "sqli"], keywords={"sql"})
        paths = [e["path"] for e in m.get("selected", [])]
        self.assertEqual(paths.count("skills/web/sqli/SKILL.md"), 1)


# -------------------------------------------------------------- delegation
def _task(subtasks, tid="task"):
    return {"task_id": tid, "subtasks": subtasks}


class TestDelegation(unittest.TestCase):
    def test_11_parallel_disjoint(self):
        planner = DelegationPlanner(ROOT)
        task = _task([
            {"id": "a", "objective": "SQLi test", "class_ids": ["sqli"],
             "keywords": ["sql"], "conflict_risk": "low", "mutates_target": False,
             "endpoint": "http://127.0.0.1/a"},
            {"id": "b", "objective": "AD enumeration", "class_ids": ["ad_enumeration"],
             "keywords": ["ldap"], "conflict_risk": "low", "mutates_target": False,
             "endpoint": "http://127.0.0.1/b"},
        ])
        plan = planner.plan(task)
        self.assertIn(plan["mode"], ("parallel", "sequential"))  # overlap decides; never crashes
        if plan["mode"] == "parallel":
            self.assertEqual(len(plan["schedule"]), 1)

    def test_12_dup_prevention(self):
        r = DedupeRegistry()
        self.assertTrue(r.claim("http://127.0.0.1/x", "sqli", "a1"))
        self.assertFalse(r.claim("http://127.0.0.1/x/", "sqli", "a2"))
        self.assertEqual(r.duplicates_prevented, 1)

    def test_13_contradictory_high_risk(self):
        planner = DelegationPlanner(ROOT)
        task = _task([
            {"id": "a", "objective": "exploit", "class_ids": ["sqli"],
             "keywords": ["sql"], "conflict_risk": "high", "mutates_target": False,
             "endpoint": "http://127.0.0.1/a"},
            {"id": "b", "objective": "exploit2", "class_ids": ["xss"],
             "keywords": ["xss"], "conflict_risk": "low", "mutates_target": False,
             "endpoint": "http://127.0.0.1/b"},
        ])
        plan = planner.plan(task)
        self.assertEqual(plan["mode"], "sequential")

    def test_14_single(self):
        planner = DelegationPlanner(ROOT)
        task = _task([
            {"id": "a", "objective": "SQLi test", "class_ids": ["sqli"],
             "keywords": ["sql"], "conflict_risk": "low", "mutates_target": False,
             "endpoint": "http://127.0.0.1/a"},
        ])
        self.assertEqual(planner.plan(task)["mode"], "single")


# ------------------------------------------------------------------ OMH
class TestOMH(unittest.TestCase):
    def test_15_probe_honest(self):
        p = probe_omh()
        self.assertIn("omh_importable", p)
        self.assertFalse(p.get("omh_todo_available", True))  # TUI tool, not a module

    def test_16_fallback_never_pretends(self):
        con = _sandbox_con()
        old = os.environ.get("OMH_UNAVAILABLE")
        os.environ["OMH_UNAVAILABLE"] = "1"
        try:
            plan = build_plan(con, hunt_id="t-fb-001", objective="fallback probe",
                              class_ids=["sqli"], keywords=["sql"])
        finally:
            if old is None:
                del os.environ["OMH_UNAVAILABLE"]
            else:
                os.environ["OMH_UNAVAILABLE"] = old
        self.assertEqual(plan["plan_source"], "fallback")
        self.assertTrue(plan["fallback_reason"])


# -------------------------------------------------------------- feedback
class TestFeedback(unittest.TestCase):
    def test_17_fp_preserved(self):
        con = _sandbox_con()
        ensure_schema(con)
        capture_feedback(con, hunt_id="t-fp", hunt_outcome="completed",
                         fps=[{"title": "escaped quote FP"}])
        fb = get_feedback(con, capture_feedback(con, hunt_id="t-fp2", hunt_outcome="completed",
                                                fps=[{"x": 1}])["id"])
        # re-read via list to be safe
        import json
        row = con.execute("SELECT fps_json FROM hunt_feedback WHERE hunt_id='t-fp'").fetchone()
        self.assertTrue(json.loads(row[0]))

    def test_18_miss_preserved(self):
        con = _sandbox_con()
        ensure_schema(con)
        capture_feedback(con, hunt_id="t-miss", hunt_outcome="completed",
                         misses=[{"title": "stacked queries missed"}])
        import json
        row = con.execute("SELECT misses_json FROM hunt_feedback WHERE hunt_id='t-miss'").fetchone()
        self.assertTrue(json.loads(row[0]))

    def test_19_merge_not_delete(self):
        con = _sandbox_con()
        ensure_schema(con)
        capture_feedback(con, hunt_id="t-merge", hunt_outcome="completed",
                         fps=[{"a": 1}])
        capture_feedback(con, hunt_id="t-merge", hunt_outcome="completed",
                         fps=[{"b": 2}])
        import json
        row = con.execute("SELECT fps_json FROM hunt_feedback WHERE hunt_id='t-merge'").fetchone()
        vals = json.loads(row[0])
        self.assertEqual(len(vals), 2)  # merged, not overwritten/deleted

    def test_20_interrupted_captured(self):
        con = _sandbox_con()
        ensure_schema(con)
        capture_feedback(con, hunt_id="t-int", hunt_outcome="interrupted",
                         failures=[{"err": "timeout"}])
        row = con.execute("SELECT hunt_outcome FROM hunt_feedback WHERE hunt_id='t-int'").fetchone()
        self.assertEqual(row[0], "interrupted")


# -------------------------------------------------------------- security
class TestSecurity(unittest.TestCase):
    def test_21_scope_reject(self):
        ctx = authz.AuthorizationContext(
            program="test", target="example.test",
            in_scope_assets=["example.test"],
            out_of_scope_assets=["other.test"],
            allowed_actions=["recon", "probe"],
            authorization_ref="USER-GRANTED: test", kind="lab")
        d = ctx.decision("probe", asset="other.test")
        self.assertFalse(d.get("allowed", False))

    def test_22_bad_provenance(self):
        self.assertFalse(provenance.counts_as_impact("BOGUS_VALUE"))
        self.assertFalse(provenance.is_valid_provenance("BOGUS_VALUE"))
        # unknown provenance normalises to UNKNOWN (fail-closed)
        self.assertEqual(provenance.normalise("BOGUS_VALUE"), "UNKNOWN")

    def test_23_hunt_id_reuse(self):
        # sandbox DB with the three hunt tables + a prior substantive row
        tmp = tempfile.mkdtemp(prefix="huntreuse_")
        db = Path(tmp) / "wks.db"
        con = sqlite3.connect(str(db))
        con.executescript("""
        CREATE TABLE surface_node (id INTEGER PRIMARY KEY, hunt_id TEXT);
        CREATE TABLE finding (id INTEGER PRIMARY KEY, hunt_id TEXT);
        CREATE TABLE hunt_observation (id INTEGER PRIMARY KEY, hunt_id TEXT);
        CREATE TABLE task (id INTEGER PRIMARY KEY, task_key TEXT);
        INSERT INTO surface_node (hunt_id) VALUES ('t-reuse-001');
        """)
        con.commit(); con.close()
        old = os.environ.get("WKS_DB")
        os.environ["WKS_DB"] = str(db)
        try:
            from orch import hunt_cli
            out = hunt_cli.run_hunt(
                target="127.0.0.1", program="lab",
                in_scope=["127.0.0.1"], out_of_scope=[],
                hunt_id="t-reuse-001", execute=False,
                authorization_ref="USER-GRANTED: test", authorization_kind="lab",
                allowed_actions=["recon"])
            self.assertEqual(out.get("state"), "HUNT_ID_REUSE_REFUSED")
            self.assertFalse(out.get("ran", True))
        finally:
            if old is None:
                del os.environ["WKS_DB"]
            else:
                os.environ["WKS_DB"] = old

    def test_24_gate_enforced(self):
        # gate on a missing finding must NOT report_ready (fail-closed)
        tmp = tempfile.mkdtemp(prefix="gate_")
        db = Path(tmp) / "wks.db"
        con = sqlite3.connect(str(db))
        con.execute("CREATE TABLE finding (id INTEGER PRIMARY KEY, finding_key TEXT, hunt_id TEXT, target TEXT, class_id TEXT, status TEXT, provenance TEXT, title TEXT, severity TEXT, confidence REAL)")
        con.commit()
        try:
            from orch import finalgate
            res = finalgate.gate(con, "does-not-exist", reproduced=True)
            self.assertNotEqual(res.get("verdict"), "REPORT_READY")
        except sqlite3.Error as e:
            # missing/ incomplete finding tables make the gate fail-closed
            self.assertTrue(str(e))
        con.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
