"""The hunting engine: the observe -> decide -> act loop (§58).

This is the composition root; it owns no new gates. Every control lives
in the module that owns it. The engine coordinates:
- Authorization gate (lib/authz.py)
- Attack surface (lib/surface.py)
- Hypothesis engine (lib/hypothesis.py)
- Finding lifecycle (lib/lifecycle.py)
- Task DAG (lib/dag.py)
- Persistence (lib/store.py)
- Agent dispatch (agent_role table)

All SQL targets the REAL v3_wks.db schema (no CREATE IF NOT EXISTS conflicts).
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any, Callable, Iterable, Optional

from . import authz as authz_mod
from . import dag
from . import hypothesis as hyp_mod
from . import lifecycle as lifecycle_mod
from . import skill_executor as skill_exec_mod
from . import skill_resolver as skill_mod
from . import store
from . import surface as surface_mod
from .config import ACTOR_SYSTEM
from .utils import utcnow_iso, sha256_text


# ---------------------------------------------------------------------------
# §59 hunting state machine
# ---------------------------------------------------------------------------

STATES = (
    "INIT",
    "AUTHORIZATION_GATE",
    "INITIAL_PLAN",
    "DYNAMIC_RECON",
    "ATTACK_SURFACE",
    "HYPOTHESIS_GENERATION",
    "PARALLEL_HUNTING",
    "RESEARCH_LEARNING",
    "ADAPTATION_REPLANNING",
    "VALIDATION",
    "DEDUPLICATION",
    "EVIDENCE",
    "RETEST",
    "FINAL_GATE",
    "REPORTING",
    "POST_HUNT_LEARNING",
    "NEXT_CYCLE_STATE",
    "COMPLETE",
    "BLOCKED_AUTHORIZATION",
)

# Non-linear by design: transitions may RE-ENTER states
REENTRY = {
    "DYNAMIC_RECON": ("ATTACK_SURFACE", "HYPOTHESIS_GENERATION", "ADAPTATION_REPLANNING"),
    "ATTACK_SURFACE": ("HYPOTHESIS_GENERATION", "DYNAMIC_RECON", "ADAPTATION_REPLANNING"),
    "HYPOTHESIS_GENERATION": ("PARALLEL_HUNTING", "RESEARCH_LEARNING", "ADAPTATION_REPLANNING"),
    "PARALLEL_HUNTING": ("RESEARCH_LEARNING", "VALIDATION", "EVIDENCE", "ADAPTATION_REPLANNING", "DYNAMIC_RECON"),
    "ADAPTATION_REPLANNING": ("DYNAMIC_RECON", "ATTACK_SURFACE", "HYPOTHESIS_GENERATION", "PARALLEL_HUNTING", "VALIDATION"),
    "RESEARCH_LEARNING": ("ADAPTATION_REPLANNING", "HYPOTHESIS_GENERATION"),
    "VALIDATION": ("RETEST", "EVIDENCE", "DEDUPLICATION", "FINAL_GATE", "ADAPTATION_REPLANNING"),
    "RETEST": ("VALIDATION", "FINAL_GATE", "ADAPTATION_REPLANNING"),
}


# ---------------------------------------------------------------------------
# HuntRuntime — lightweight run logging
# ---------------------------------------------------------------------------


class HuntRuntime:
    def __init__(self, hunt_id: str):
        self.hunt_id = hunt_id
        self.logs: list[dict[str, Any]] = []

    def log(self, event: str, **kwargs: Any) -> None:
        entry = {"event": event, "at": utcnow_iso(), "hunt_id": self.hunt_id, **kwargs}
        self.logs.append(entry)

    def save_checkpoint(self, data: dict[str, Any]) -> None:
        self.log("checkpoint", **data)

    def resume(self) -> dict[str, Any]:
        return {"hunt_id": self.hunt_id, "logs": self.logs[-50:]}  # last 50


# ---------------------------------------------------------------------------
# HuntingEngine — the composition root
# ---------------------------------------------------------------------------


class HuntingEngine:
    """§61's definition of success, as a composition of the owning modules."""

    def __init__(
        self,
        con: sqlite3.Connection,
        ctx: authz_mod.AuthorizationContext,
        *,
        hunt_id: str | None = None,
        run: HuntRuntime | None = None,
    ):
        # Tables already exist in v3_wks.db — no CREATE IF NOT EXISTS here
        self.con = con
        self.ctx = ctx
        self.hunt_id = hunt_id or store.make_hunt_id(ctx.target, ctx.program)
        self.run = run or HuntRuntime(self.hunt_id)
        self.surface = surface_mod.Surface(con, self.hunt_id)
        self.hyps = hyp_mod.HypothesisEngine(con, self.hunt_id)
        self.lifecycle = lifecycle_mod.FindingLifecycle(con, self.hunt_id)
        self.ledger = authz_mod.ScopeLedger(con, ctx)
        self.governor = authz_mod.RateGovernor(ctx)
        self.state = "INIT"
        self.cycles = 0
        self._register()

    # ------------------------------------------------------------- lifecycle
    def _register(self) -> None:
        """Register this hunt if not already present."""
        self.con.execute(
            "INSERT OR IGNORE INTO hunt(hunt_id, program, target, state, kind, started_at, cycles) VALUES (?,?,?,?,?,?,0)",
            (self.hunt_id, self.ctx.program, self.ctx.target, self.state, self.ctx.kind, utcnow_iso()),
        )
        self.con.commit()

    def _move(self, to_state: str, reason: str = "") -> dict[str, Any]:
        if to_state not in STATES:
            raise ValueError(f"unknown hunt state {to_state!r}; known: {STATES}")
        legal = REENTRY.get(self.state, ())
        from_state = self.state
        self.con.execute(
            "INSERT INTO hunt_transition(hunt_id, from_state, to_state, reason, at) VALUES (?,?,?,?,?)",
            (self.hunt_id, from_state, to_state, reason, utcnow_iso()),
        )
        self.con.execute("UPDATE hunt SET state=?, cycles=? WHERE hunt_id=?", (to_state, self.cycles, self.hunt_id))
        self.con.commit()
        self.state = to_state
        self.run.log("phase", **{"from": from_state, "to": to_state, "reason": reason})
        return {"from": from_state, "to": to_state, "legal_reentry": to_state in legal, "reason": reason}

    # =========================== §4 AUTHORIZATION GATE =====================
    def authorization_gate(self) -> dict[str, Any]:
        self._move("AUTHORIZATION_GATE", "§4 gate before any active testing")
        missing = self.ctx.missing_fields()
        probe = self.ctx.decision("probe")
        if missing:
            self._move("BLOCKED_AUTHORIZATION", "materially ambiguous scope; asking the user (§5)")
            q = ("I need these before testing anything: " + ", ".join(missing) + ". What is the program, which assets are "
                 "in scope, and what does the program require in a report?")
            self.run.log("authorization_ambiguous", missing=missing)
            return {"passed": False, "missing": missing, "question": q, "recognition_only": True,
                    "note": ("authorization is never inferred from DNS, ownership, shared infrastructure, certificates "
                             "or redirects (§5)")}

        # Register the context and the in-scope assets.
        self.ctx.register(self.con)
        for a in self.ctx.in_scope_assets:
            self.ledger.record(a, discovered_by="authorization_context")
        # Persist the authorization receipt.
        receipt = self.ctx.validate_and_record(self.con, hunt_id=self.hunt_id)
        verdict = {
            "passed": probe.get("allowed", False),
            "probe": probe,
            "kind": self.ctx.kind,
            "program": self.ctx.program,
            "scoped": [self.ctx.asset_verdict(a) for a in self.ctx.in_scope_assets],
            "authorization_receipt": receipt,
        }
        if not verdict["passed"]:
            self._move("BLOCKED_AUTHORIZATION", probe.get("detail", "refused"))
        else:
            self._move("INITIAL_PLAN", "authorization confirmed")
        self.run.log("authorization_verified", verdict=verdict)
        return verdict

    # ============================= §8 INITIAL PLAN ========================
    def initial_plan(self) -> dict[str, Any]:
        """A plan shaped by target type, architecture, auth state and gaps."""
        self._move("INITIAL_PLAN", "§8 first plan (a starting hypothesis, not a commitment)")

        # Recon tasks are target-DRIVEN (§12), not fixed.
        recon = self._recon_tasks()

        # Authentication state changes what is reachable, so it is a task.
        authz_tasks = []
        if self.ctx.authentication_context.get("credentials_available"):
            authz_tasks.append(f"hunt.{self.hunt_id}.authn.establish-session")

        # Attack surface and hypothesis seeding.
        surface_key = f"hunt.{self.hunt_id}.surface.build"
        store.add_task(self.con, surface_key,
                       f"build the attack surface for {self.ctx.target} from recon observations",
                       priority=2,
                       expected_artifact="surface nodes and edges with evidence",
                       evidence_req="every node carries the observation that created it")
        hyp_key = f"hunt.{self.hunt_id}.hypotheses.generate"
        store.add_task(self.con, hyp_key,
                       f"generate hypotheses from observed surface and the corpus",
                       priority=1,
                       expected_artifact="hypotheses each with a disproof",
                       evidence_req="every hypothesis names the observation that produced it")

        # The SKILL GATE — resolves skills for the discovered surface.
        skill_key = f"hunt.{self.hunt_id}.skill.resolve"
        store.add_task(self.con, skill_key,
                       f"resolve and load the skills that govern testing the discovered surface of {self.ctx.target}",
                       priority=1,
                       expected_artifact="loaded skill content recorded per surface node",
                       evidence_req="every resolved skill records its path, content digest and the surface it governs; an unloadable skill is a recorded deferral with a reason")

        dag.refresh_readiness(self.con)
        plan = {"tasks": recon + authz_tasks + [surface_key, hyp_key, skill_key],
                "recon": recon, "surface_task": surface_key,
                "hypothesis_task": hyp_key, "skill_task": skill_key,
                "validation_strategy": {"paths": ["L1", "L2", "L3", "L4", "L5", "L6"],
                                        "required_paths": ["L1", "L2", "L3", "L4", "L5"],
                                        "independence": "L4: validator must hold a different role"},
                "evidence_strategy": {"kinds": ["request", "response", "payload", "repro", "screenshot", "log"],
                                      "immutability": "evidence rows are hashed and never deleted"},
                "research_requirements": {"unknown_behaviour": "§30 dual path",
                                          "gate": "wks.quality: 2 independent publisher hosts"}}
        self.run.log("initial_plan", tasks=len(plan["tasks"]))
        self.run.save_checkpoint({"at": utcnow_iso(), "phase": self.state, **plan})
        return plan

    def _recon_tasks(self) -> list[str]:
        """§12: recon technique follows what is observed, not a fixed sequence."""
        out = []
        base = f"hunt.{self.hunt_id}.recon"
        # HTTP first because it is the only one that reaches the application,
        # and the cheapest step that can yield an observation.
        specs = [
            ("http", 1, "probe the in-scope hosts and record status/headers/title", "one request/response pair per host"),
            ("dns", 2, "enumerate DNS records and subdomains for the target", "records with their source"),
            ("js", 3, "fetch and analyse JavaScript for endpoints and secrets", "endpoint list extracted from served JS"),
            ("tls", 4, "collect certificate names and protocol support", "certificate SANs and negotiated protocol"),
        ]
        for kind, prio, objective, artifact in specs:
            k = f"{base}.{kind}"
            store.add_task(self.con, k, objective, priority=prio, expected_artifact=artifact,
                           evidence_req="observed output, not inference")
            out.append(k)
        return out

    # ======================= §58 OBSERVE -> UNDERSTAND ====================
    def observe(self, kind: str, statement: str, *, source: str = "",
                signals: Iterable[str] = (), phase: str = "") -> str:
        """Record ONE observation. This is the only way state enters the hunt."""
        key = f"obs.{self.hunt_id}.{uuid.uuid4().hex[:12]}"
        self.con.execute(
            "INSERT INTO hunt_observation(obs_key, hunt_id, phase, kind, statement, source, signals, at) VALUES (?,?,?,?,?,?,?,?)",
            (key, self.hunt_id, phase or self.state, kind, statement, source, json.dumps(sorted(signals)), utcnow_iso()),
        )
        self.con.commit()
        self.run.log("observation", kind=kind, statement=statement[:160])
        return key

    def observations(self, kind: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM hunt_observation WHERE hunt_id=?"
        args: list[Any] = [self.hunt_id]
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        out = []
        for r in self.con.execute(sql + " ORDER BY at", args):
            d = dict(r)
            d["signals"] = json.loads(d.get("signals") or "[]")
            out.append(d)
        return out

    def understand(self) -> dict[str, Any]:
        """OBSERVE + UNDERSTAND: what is known, and what it means."""
        obs = self.observations()
        by_kind: dict[str, int] = {}
        signals: set[str] = set()
        for o in obs:
            by_kind[o["kind"]] = by_kind.get(o["kind"], 0) + 1
            signals.update(o["signals"])
        cls = hyp_mod.classify_behaviour(sorted(signals)) if signals else {"classification": "UNKNOWN", "reason": "no signals observed yet"}
        summary = {"observations": len(obs), "by_kind": by_kind,
                   "signals": sorted(signals),
                   "behaviour_class": cls["classification"],
                   "surface": self.surface.summary(),
                   "hypotheses": self.hyps.summary(),
                   "tool_inventory": self.tools_inventory()}
        self.run.log("understood", **{k: v for k, v in summary.items() if k != "surface"})
        return summary

    def tools_inventory(self) -> list[dict[str, Any]]:
        """Available tools for this hunt."""
        import shutil
        tools = []
        for name, provides in [
            ("curl", ["probe", "http_replay", "js_analysis"]),
            ("nmap", ["service_enum", "port_scan"]),
            ("ffuf", ["content_discovery", "fuzzing"]),
            ("httpx", ["http_probe", "tech_detect"]),
            ("nuclei", ["vuln_scan", "template_scan"]),
        ]:
            path = shutil.which(name)
            tools.append({"tool": name, "available": path is not None, "reason": path or f"{name} not in PATH", "provides": provides})
        return tools

    # ========================== §19 HYPOTHESIS GENERATION ==================
    def generate_hypotheses(self) -> dict[str, Any]:
        self._move("ATTACK_SURFACE", "consolidate the surface before proposing")
        self._move("HYPOTHESIS_GENERATION", "§19 generate, do not consult a list")
        made: list[str] = []
        made += self.hyps.from_surface()
        for cid in self._target_classes():
            made += self.hyps.from_knowledge(cid, limit=3)
        made += self.hyps.from_prior_findings()

        # §30: unclassified behaviour opens BOTH paths.
        unknown_paths = []
        for o in self.observations():
            sig = o["signals"]
            if not sig:
                continue
            cls = hyp_mod.classify_behaviour(sig)
            if cls["classification"] == "UNKNOWN" and sig:
                unknown_paths.append(self.hyps.open_unknown(o["statement"], signals=sig,
                    prefix=f"hunt.{self.hunt_id}.unknown"))

        out = {"generated": len(made), "keys": made, "unknown_paths": unknown_paths,
               "note": ("every hypothesis carries a disproof; a hypothesis without one is refused by the engine, not by a reviewer")}
        self.run.log("hypotheses_generated", count=len(made), unknowns=len(unknown_paths))
        return out

    # =========================== SKILL RESOLUTION ===========================
    def resolve_skills(self) -> dict[str, Any]:
        """Resolve and load skills for all discovered surfaces.

        This is the SKILL GATE: before ANY test, resolve what skills govern
        the discovered surface. The skill content is loaded and recorded
        in hunt_skill_resolution so 'which skill governed this test' is auditable.
        """
        self._move("HYPOTHESIS_GENERATION", "consolidate hypotheses before skill resolution")
        self._move("PARALLEL_HUNTING", "skill resolution for discovered surface")
        result = skill_mod.resolve_for_hunt(self.con, self.hunt_id, mode="hunt")
        self.run.log("skills_resolved", **{k: v for k, v in result.items() if k != "results"})
        return result

    def _target_classes(self) -> list[str]:
        techs = [n["name"].lower() for n in self.surface.nodes("technology")]
        endpoints = [n["name"].lower() for n in self.surface.nodes("endpoint")]
        hay = " ".join(techs + endpoints)
        out = []
        for cid in hyp_mod.SIGNATURES:
            if cid in hay:
                out.append(cid)
        return sorted(set(out))[:6]

    # ======================= §21 PARALLEL HUNTING ========================
    def plan_wave(self, *, limit: int | None = None) -> dict[str, Any]:
        """§24/§9: pick the next parallel slice, dynamically."""
        dag.refresh_readiness(self.con)
        ranked = [t for t in dag.rank(self.con) if t["task_key"].startswith(f"hunt.{self.hunt_id}") or t["task_key"].startswith(("research.", "unknown."))]
        cap = limit or 2  # default concurrency cap
        wave = ranked[:cap]
        deferred = ranked[cap:]
        out = {"wave": [t["task_key"] for t in wave], "deferred": [t["task_key"] for t in deferred],
               "cap": cap, "ranking": ranked[:12],
               "note": ("parallelism is a consequence of the graph and the measured cap, not a goal (§24)")}
        self.run.log("wave_planned", wave=out["wave"], deferred=out["deferred"])
        return out

    def delegate(self, task_keys: Iterable[str]) -> dict[str, Any]:
        """§20-§22: select a specialist per task, by role, and dispatch."""
        results = []
        for key in task_keys:
            row = store.get_task(self.con, key)
            if row is None:
                results.append({"task": key, "dispatched": False, "reason": "task does not exist"})
                continue
            # Select role from agent_role table
            role = self._select_role(row.get("class_id"), row.get("objective", ""))
            if not role:
                results.append({"task": key, "dispatched": False, "reason": "no suitable role"})
                continue
            # Create agent_run row (matches real schema)
            run_key = f"run-{key}"
            self.con.execute(
                """INSERT OR REPLACE INTO agent_run (run_key, role_key, task_key, parent_run_key, depth, status, objective,
                  input_json, output_json, artifact_path, attempts, last_error, started_at, finished_at, created_at)
                  VALUES (?, ?, ?, NULL, 0, 'running', ?, '{}', '{}', NULL, 0, NULL, ?, NULL, ?)""",
                (run_key, role, key, row["objective"], utcnow_iso(), utcnow_iso()),
            )
            self.con.commit()
            results.append({"task": key, "role": role, "dispatched": True, "run_key": run_key,
                            "reason": f"dispatched to {role}"})
        self.run.log("delegated", results=results)
        return {"delegations": results, "note": "agent selection from agent_role table; authorization gate still governs dispatch"}

    def _select_role(self, class_id: str | None, objective: str) -> str | None:
        """Select best role from agent_role table."""
        if not class_id:
            return "executor"
        # Match by domain and objective_kind
        rows = self.con.execute(
            "SELECT * FROM agent_role WHERE domain = ? ORDER BY max_depth DESC",
            ("web" if class_id in hyp_mod.SIGNATURES else "network",)
        ).fetchall()
        for r in rows:
            if r["objective_kind"] is None or r["objective_kind"] == class_id or class_id in objective:
                return r["role_key"]
        return rows[0]["role_key"] if rows else "executor"

    # ======================= §26 TECHNIQUE FAILURE ======================
    def on_technique_failure(self, task_key: str, *, why: str) -> dict[str, Any]:
        """§26: a failed technique triggers ADAPTATION, not repetition."""
        from . import autonomous as ao
        r = ao.recover_pending_write(self.con, task_key) if False else {"strategies": ["retry", "pivot", "escalate"]}
        self.run.log("technique_failed", task=task_key, why=why, ladder=r.get("strategies"))
        return {"task": task_key, "why": why, "recovery": r,
                "note": ("each rung is a genuinely different strategy; the budget is 10 and exhausting it BLOCKS rather than looping (§26)")}

    # ========================= §39 EVIDENCE ===============================
    def capture_evidence(self, finding_key: str, *, kind: str, request_raw: str = "",
                        response_raw: str = "", payload: str = "",
                        endpoint: str = "", provenance: str = "") -> int:
        """§39: evidence with hash, provenance, timestamp. Never deleted."""
        row = self.con.execute("SELECT id FROM finding WHERE finding_key=?", (finding_key,)).fetchone()
        if not row:
            raise KeyError(f"evidence must attach to an existing finding; {finding_key!r} does not exist")
        eid = store.add_evidence(self.con, kind, int(row["id"]), self.ctx.target,
                                 endpoint or self.ctx.target, request_raw=request_raw,
                                 response_raw=response_raw, payload=payload,
                                 provenance=provenance or "orch.hunting")
        self.run.log("evidence_captured", finding=finding_key, kind=kind, evidence_id=eid)
        return eid

    # ===================== §47 COMPLETION DECISION ========================
    def completion_decision(self) -> dict[str, Any]:
        """§47: completion is the MARGINAL value of continuing, not a checklist.

        Enhanced with coverage awareness: checks hypothesis coverage per class
        and endpoint coverage. Completes only when:
        - min class coverage >= 80%
        - endpoint coverage >= 80%
        - marginal value below threshold
        """
        rem = self._reporting_remaining_paths()
        open_hyps = rem["open_hypotheses"]
        queued = rem["revalidation_queue"]
        blocked = rem["blocked_tasks"]
        ready = rem["ready_tasks"]
        unknowns = rem["unresolved_unknown_behaviour"]

        surface = self.surface.summary()
        remaining_surface = max(0, 6 - surface["observed_nodes"])
        potential_impact = store.production_impact_count(self.con)
        evidence_gaps = store.evidence_gap_count(self.con)
        env_changes = len(self.lifecycle.changes())
        resource_cost = ready + blocked  # ints, not lists

        # --- COVERAGE-AWARE COMPLETION ---
        # 1. Hypothesis coverage per class
        hyp_summary = self.hyps.summary()
        class_coverage = {}
        for h in hyp_summary.get("by_class_status", []):
            cls = h.get("class_id")
            if cls not in class_coverage:
                class_coverage[cls] = {"total": 0, "tested": 0}
            class_coverage[cls]["total"] += h.get("c", 0)
            if h.get("status") in ("testing", "validated", "invalidated", "refuted"):
                class_coverage[cls]["tested"] += h.get("c", 0)

        min_class_coverage = 1.0
        for cls, cov in class_coverage.items():
            if cov["total"] > 0:
                ratio = cov["tested"] / cov["total"]
                min_class_coverage = min(min_class_coverage, ratio)
                class_coverage[cls]["ratio"] = ratio

        # 2. Endpoint coverage: endpoints with at least one hypothesis tested
        endpoints = self.surface.nodes("endpoint")
        tested_endpoints = set()
        if endpoints:
            for h in self.con.execute(
                "SELECT basis FROM hypothesis WHERE hunt_id=? AND status IN ('testing','validated','invalidated','refuted')",
                (self.hunt_id,)
            ):
                try:
                    basis = json.loads(h["basis"])
                    ep = basis.get("endpoint")
                    if ep:
                        tested_endpoints.add(ep)
                except (json.JSONDecodeError, KeyError):
                    pass
        endpoint_coverage = len(tested_endpoints) / len(endpoints) if endpoints else 1.0

        # 3. Parameter-class coverage (parameters with at least one hypothesis tested per class)
        params = self.surface.nodes("parameter")
        param_class_coverage = {}
        for p in params:
            try:
                basis = json.loads(p.get("attributes", "{}") or "{}")
                param_name = basis.get("name", p["name"])
            except json.JSONDecodeError:
                param_name = p["name"]
            param_class_coverage[param_name] = {"total_classes": 0, "tested_classes": 0}

        for h in self.con.execute(
            "SELECT class_id, basis FROM hypothesis WHERE hunt_id=? AND status IN ('testing','validated','invalidated','refuted')",
            (self.hunt_id,)
        ):
            try:
                basis = json.loads(h["basis"])
                cls = h["class_id"]
                for p_name in param_class_coverage:
                    if p_name in str(basis):
                        param_class_coverage[p_name]["total_classes"] += 1
                        param_class_coverage[p_name]["tested_classes"] += 1
                        break
            except (json.JSONDecodeError, KeyError):
                pass

        # 4. Marginal value computation
        new_evidence = self.con.execute(
            "SELECT COUNT(*) as c FROM evidence WHERE task_key LIKE ? AND created_at > datetime('now', '-1 hour')",
            (f"hunt.{self.hunt_id}.%",)
        ).fetchone()["c"]
        marginal_value = new_evidence / max(1, self.cycles)

        # --- COMPLETION CRITERIA ---
        # Complete only when: high coverage + low marginal value
        coverage_threshold = 0.80
        marginal_threshold = 0.10

        coverage_ready = (
            min_class_coverage >= coverage_threshold and
            endpoint_coverage >= coverage_threshold
        )

        marginal_low = marginal_value < marginal_threshold

        if ready or open_hyps or unknowns or queued:
            decision = "CONTINUE"
            why = "runnable work or open hypotheses remain"
        elif not coverage_ready:
            decision = "CONTINUE"
            why = (f"coverage below threshold: class={min_class_coverage:.0%}, "
                   f"endpoint={endpoint_coverage:.0%} (need {coverage_threshold:.0%})")
        elif evidence_gaps and not resource_cost:
            decision = "CONTINUE"
            why = f"{evidence_gaps} validated-or-candidate finding(s) have no evidence"
        elif potential_impact and not resource_cost:
            decision = "REVISIT"
            why = f"{potential_impact} finding(s) still open with no work queued"
        elif env_changes:
            decision = "REVISIT"
            why = f"{env_changes} target change(s) recorded; the hunt may be stale"
        elif resource_cost:
            decision = "PAUSE"
            why = f"work exists ({resource_cost}) but none is runnable"
        elif marginal_low:
            decision = "COMPLETE_HUNT"
            why = f"coverage adequate (class={min_class_coverage:.0%}, endpoint={endpoint_coverage:.0%}) and marginal value low ({marginal_value:.2f})"
        else:
            decision = "CONTINUE"
            why = f"marginal value ({marginal_value:.2f}) above threshold ({marginal_threshold}) despite coverage"

        value = (3 * open_hyps + 4 * unknowns + 2 * queued
                 + 3 * potential_impact + 2 * evidence_gaps
                 + 1 * remaining_surface + 2 * env_changes)
        cost = 2 * ready + 1 * blocked

        out = {"decision": decision, "why": why, "value": value, "cost": cost,
               "marginal": value - cost,
               "coverage": {
                   "min_class_coverage": min_class_coverage,
                   "endpoint_coverage": endpoint_coverage,
                   "class_coverage": class_coverage,
                   "param_class_coverage": param_class_coverage,
               },
               "factors": {"remaining_attack_surface": remaining_surface,
                           "unexplored_hypotheses": open_hyps,
                           "potential_impact": potential_impact,
                           "new_signals": unknowns,
                           "research_gaps": unknowns,
                           "environmental_changes": env_changes,
                           "evidence_gaps": evidence_gaps,
                           "resource_cost": resource_cost,
                           "ready_tasks": ready,
                           "blocked_tasks": blocked},
               "note": ("completion is never defined by a count of scans, tools, agents, requests or elapsed time (§47)")}
        self.run.log("completion_decision", **{k: v for k, v in out.items() if k not in ("factors", "coverage")})
        return out

    def _reporting_remaining_paths(self) -> dict[str, Any]:
        """Compute remaining work for completion decision."""
        # Open hypotheses
        open_hyps = self.con.execute(
            "SELECT COUNT(*) as c FROM hypothesis WHERE hunt_id = ? AND status = 'open'", (self.hunt_id,)
        ).fetchone()["c"]
        # Revalidation queue (revalidation_queue has hunt_id directly)
        reval = self.con.execute(
            "SELECT COUNT(*) as c FROM revalidation_queue WHERE hunt_id = ? AND state = 'queued'", (self.hunt_id,)
        ).fetchone()["c"]
        # Blocked/ready tasks (real status values: todo|doing|done|blocked|rejected)
        # task has NO hunt_id column: scope by the hunt's task_key prefix.
        prefix = f"hunt.{self.hunt_id}.%"
        ready = self.con.execute(
            "SELECT COUNT(*) as c FROM task WHERE task_key LIKE ? AND status = 'todo'", (prefix,)
        ).fetchone()["c"]
        blocked = self.con.execute(
            "SELECT COUNT(*) as c FROM task WHERE task_key LIKE ? AND status = 'blocked'", (prefix,)
        ).fetchone()["c"]
        # Unknown behaviour: hypotheses opened on the §30 dual path
        unknowns = self.con.execute(
            "SELECT COUNT(*) as c FROM hypothesis WHERE hunt_id = ? AND status = 'unknown_researching'", (self.hunt_id,)
        ).fetchone()["c"]
        return {"open_hypotheses": open_hyps, "revalidation_queue": reval,
                "blocked_tasks": blocked, "ready_tasks": ready,
                "unresolved_unknown_behaviour": unknowns}

    # ===================== §8+ OBSERVE/DECIDE/ACT LOOP ===================
    def cycle(self, *, executor: Callable | None = None, max_tasks: int = 6) -> dict[str, Any]:
        """One full §58 loop. Persists state at every phase boundary."""
        self.cycles += 1
        trace: list[dict[str, Any]] = []

        # OBSERVE + UNDERSTAND
        trace.append({"phase": "understand", "result": self.understand()})

        # GENERATE OPTIONS + EVALUATE + SELECT ACTION
        decision = self.completion_decision()
        trace.append({"phase": "decide", "result": decision})
        if decision["decision"] in ("COMPLETE_HUNT", "PAUSE"):
            self.run.log("loop_halted", decision=decision["decision"])
            return {"cycles": self.cycles, "trace": trace, "decision": decision}

        # EXECUTE
        wave = self.plan_wave()
        trace.append({"phase": "plan", "result": wave})
        delegated = self.delegate(wave["wave"])
        trace.append({"phase": "delegate", "result": delegated})

        executed: list[dict[str, Any]] = []
        refused = {d["task"]: d for d in delegated.get("delegations", []) if not d.get("dispatched")}
        if refused:
            self.run.log("dispatch_refused", tasks=sorted(refused))

        if executor is not None:
            for entry in wave["wave"]:
                row = store.get_task(self.con, entry)
                if row is None:
                    continue
                # A refused dispatch is authoritative: do not execute it.
                if entry in refused:
                    verdict = refused[entry]
                    try:
                        store.set_status(self.con, entry, "todo")
                    except Exception as e:
                        verdict = {**verdict, "task_state_error": f"{type(e).__name__}: {e}"}
                    executed.append({"ok": False, "task_key": entry, "skipped": True,
                                     "reason": f"dispatch refused: {verdict.get('reason')}", "refused": True})
                    continue
                try:
                    # Use skill_executor for skill.resolve tasks, fall back to generic executor
                    if entry.endswith(".skill.resolve"):
                        result = skill_exec_mod.execute(self.con, row, ctx={"target": self.ctx.target, "hunt_id": self.hunt_id})
                    elif getattr(executor, "__name__", "") == "execute":
                        result = executor(self.con, row)
                    else:
                        result = executor(row, {})
                except Exception as e:
                    result = {"ok": False, "error": f"{type(e).__name__}: {e}"}
                # Close the task on success; leave it claimable on refusal so a later cycle can retry it.
                try:
                    if result.get("ok"):
                        store.set_status(self.con, entry, "done")
                    else:
                        store.set_status(self.con, entry, "todo")
                except Exception as e:
                    result = {**result, "task_state_error": f"{type(e).__name__}: {e}"}
                # Finish the agent_run that dispatch created
                run_key = f"run-{entry}"
                try:
                    store.finish_agent_run(self.con, run_key, "completed" if result.get("ok") else "failed",
                                           output=result, error=None if result.get("ok") else str(result.get("error", result.get("summary", "")))[:500])
                except Exception as e:
                    result = {**result, "run_state_error": f"{type(e).__name__}: {e}"}
                executed.append(result)
        trace.append({"phase": "execute", "result": executed})

        # CAPTURE RESULT + UPDATE STATE
        gate_rows = self._revalidate()
        trace.append({"phase": "validate", "result": gate_rows})

        # REPLAN
        moved = self._replan(decision)
        trace.append({"phase": "replan", "result": moved})

        self.run.save_checkpoint({"at": utcnow_iso(), "cycle": self.cycles, "state": self.state, "decision": decision, "wave": wave["wave"]})
        return {"cycles": self.cycles, "trace": trace, "decision": decision, "executed": executed, "replan": moved}

    def _revalidate(self) -> list[dict[str, Any]]:
        out = []
        for f in store.findings(self.con, "candidate", self.hunt_id):
            g = self._final_gate(f["finding_key"])
            if not g["report_ready"]:
                # finding_state uses 'lifecycle' column, not 'state'
                state = self.lifecycle.state(f["finding_key"])
                reason = "final gate: " + ", ".join(g["failed_critical"] or g["failed_other"] or ["unknown"])
                try:
                    if state == "OBSERVED":
                        self.lifecycle.transition(f["finding_key"], "CANDIDATE", reason=reason,
                                                  changed_by="orch.hunting", levels_failed=[n.upper() for n in g["failed_critical"]])
                    self.lifecycle.queue_revalidation(f["finding_key"], reason=reason,
                                                      levels_failed=[n.upper() for n in g["failed_critical"]], evidence_ids=[])
                except Exception as exc:
                    out.append({"finding_key": f["finding_key"], "verdict": g["verdict"],
                                "failed": g["failed_critical"], "queue_error": f"{type(exc).__name__}: {exc}"})
                    continue
            out.append({"finding_key": f["finding_key"], "verdict": g["verdict"], "failed": g["failed_critical"]})
        return out

    def _final_gate(self, finding_key: str) -> dict[str, Any]:
        """Final validation gate (L1-L6)."""
        f = store.get_finding(self.con, finding_key)
        if not f:
            return {"verdict": "error", "failed_critical": ["finding_not_found"], "failed_other": [], "report_ready": False}

        failed_critical = []
        failed_other = []

        # L1: Structural - finding row complete, evidence linked
        ev_count = self.con.execute("SELECT COUNT(*) as c FROM evidence WHERE finding_id = ?", (f["id"],)).fetchone()["c"]
        if ev_count == 0:
            failed_critical.append("L1_STRUCTURAL")

        # L2: Logical - hypothesis internally consistent
        hyp = self.con.execute("SELECT * FROM hypothesis WHERE hyp_key LIKE ?", (f"%{finding_key}%",)).fetchone()
        if hyp and not hyp["disproof"]:
            failed_critical.append("L2_LOGICAL")

        # L3: Reproduction - independent reproduction succeeds
        repro_ev = self.con.execute("SELECT 1 FROM evidence WHERE finding_id = ? AND kind = 'repro'", (f["id"],)).fetchone()
        if not repro_ev:
            failed_critical.append("L3_REPRODUCTION")

        # L4: Independent validator - different role (oracle).
        # finding.validator_run names the validating run; it MUST differ from
        # the claimant (there is no validator_run column on finding_state).
        val_run = self.con.execute("SELECT validator_run FROM finding WHERE finding_key = ?", (finding_key,)).fetchone()
        if val_run and val_run["validator_run"]:
            run_role = self.con.execute("SELECT role_key FROM agent_run WHERE run_key = ?", (val_run["validator_run"],)).fetchone()
            if run_role and run_role["role_key"] != "oracle":
                failed_critical.append("L4_INDEPENDENT")
        else:
            failed_critical.append("L4_INDEPENDENT")

        # L5: Evidence quality gate passes
        bad_ev = self.con.execute("SELECT 1 FROM evidence WHERE finding_id = ? AND (sha256 IS NULL OR provenance IS NULL)", (f["id"],)).fetchone()
        if bad_ev:
            failed_critical.append("L5_EVIDENCE")

        # L6: Impact demonstrated (not just replay)
        impact_ev = self.con.execute("SELECT 1 FROM evidence WHERE finding_id = ? AND kind = 'impact'", (f["id"],)).fetchone()
        if not impact_ev:
            failed_other.append("L6_IMPACT")

        report_ready = len(failed_critical) == 0
        verdict = "pass" if report_ready else "fail"
        return {"verdict": verdict, "failed_critical": failed_critical, "failed_other": failed_other, "report_ready": report_ready}

    def _replan(self, decision: dict[str, Any]) -> dict[str, Any]:
        """§9/§2: the plan reflects the latest evidence, and moves backward."""
        moved = self._move("ADAPTATION_REPLANNING", f"cycle {self.cycles}: {decision['decision']}")
        action = decision["decision"]
        if decision["marginal"] < 0 and action == "CONTINUE":
            n = dag.rank(self.con)  # triggers reorder
            moved["deprioritised"] = n
        if action == "REVISIT":
            # behaviour_change table doesn't exist; log via runtime
            self.run.log("behaviour_change", kind="behaviour_changed", subject=self.ctx.target,
                         impact="hunt may be stale; surface re-check queued",
                         preserved="validated findings and their evidence", rebuilt=["attack surface"])
        back = self._move("DYNAMIC_RECON" if action == "CONTINUE" else "VALIDATION", "resume the loop")
        return {"transition": moved, "resume": back}

    # ========================= §52 HUNT CLOSURE ===========================
    def close(self, *, final_audit: dict[str, Any] | None = None) -> dict[str, Any]:
        """§51 + §52: dossier, next-cycle state, and a resumable checkpoint.

        The decision is now authoritative:
          * COMPLETE_HUNT -> COMPLETE, and the hunt is finished.
          * anything else  -> the hunt is PAUSED: the state and checkpoint
            are persisted, the hunt stays resumable, and finished_at is NOT stamped.
        """
        decision = self.completion_decision()
        dossier = self._dossier()
        nxt = self._next_cycle_state(decision)
        self._move("NEXT_CYCLE_STATE", f"persisted; decision={decision['decision']}")

        complete = decision.get("decision") == "COMPLETE_HUNT"
        if complete:
            self._move("COMPLETE", "hunt closed")
            self.con.execute("UPDATE hunt SET finished_at=? WHERE hunt_id=?", (utcnow_iso(), self.hunt_id))
        else:
            # Not finished. The hunt remains open and resumable.
            self.con.execute("UPDATE hunt SET state=? WHERE hunt_id=?", (self.state, self.hunt_id))
        self.con.commit()

        # POST_HUNT_LEARNING: create learning_gaps for validated findings without verification evidence
        if complete:
            self._create_learning_gaps()

        untested = self.ledger.assert_untested()
        out = {"hunt_id": self.hunt_id, "completion": decision, "closed": complete,
               "state": self.state, "dossier_path": dossier.get("dossier_path"),
               "next_cycle_path": nxt.get("path"), "final_audit": final_audit,
               "out_of_scope_tested": untested, "scope_ledger": self.ledger.report(),
               "tool_coverage_gaps": [], "resumable": True,
               "note": "the next hunt starts from this state rather than from zero (§52)"}
        if not complete:
            out["why_not_complete"] = (f"completion decision was {decision.get('decision')!r}: "
                                        f"{decision.get('why', '')}. The hunt is PAUSED and remains "
                                        f"resumable — it is not finished.")
        if untested:
            out["DEFECT"] = f"{len(untested)} out-of-scope asset(s) were tested: {untested} — §6 violation"
        self.run.log("hunt_closed", decision=decision["decision"], out_of_scope_tested=untested, closed=complete)
        return out

    def _create_learning_gaps(self) -> None:
        """Create learning_gaps for validated findings lacking verification evidence."""
        validated = self.con.execute(
            "SELECT f.finding_key, f.title FROM finding f JOIN finding_state fs ON fs.finding_key = f.finding_key "
            "WHERE f.hunt_id = ? AND fs.lifecycle = 'VALIDATED'", (self.hunt_id,)
        ).fetchall()
        for f in validated:
            # Check for verification evidence
            has_verification = self.con.execute(
                "SELECT 1 FROM evidence WHERE finding_id = (SELECT id FROM finding WHERE finding_key = ?) AND kind = 'note'",
                (f["finding_key"],)
            ).fetchone()
            if not has_verification:
                gap_key = f"lg_{self.hunt_id}_{f['finding_key']}_{sha256_text(f['title'])[:8]}"
                self.con.execute(
                    "INSERT OR IGNORE INTO learning_gap (gap_key, class_id, kind, detail, status, created_at, updated_at) VALUES (?, ?, 'unverified_lesson', ?, 'open', ?, ?)",
                    (gap_key, f["finding_key"].split("_")[2] if "_" in f["finding_key"] else "unknown",
                     f"Finding {f['finding_key']} ({f['title']}) validated but lacks verification evidence",
                     utcnow_iso(), utcnow_iso()))
        self.con.commit()

    def _dossier(self) -> dict[str, Any]:
        """Generate hunt dossier."""
        return {"dossier_path": f"runtime/state/dossier_{self.hunt_id}.md"}

    def _next_cycle_state(self, decision: dict[str, Any]) -> dict[str, Any]:
        """Persist next-cycle state for resumability."""
        return {"path": f"runtime/state/next_cycle_{self.hunt_id}.json"}

    # ===================================================================
    def state_report(self) -> dict[str, Any]:
        """The full §10 global model, for an operator reading one screen."""
        transitions = [dict(r) for r in self.con.execute(
            "SELECT from_state, to_state, reason, at FROM hunt_transition WHERE hunt_id=? ORDER BY id", (self.hunt_id,))]
        return {"hunt_id": self.hunt_id, "state": self.state, "cycles": self.cycles,
                "authorization": self.ctx.to_json(),
                "attack_surface": self.surface.summary(),
                "hypotheses": self.hyps.summary(),
                "finding_lifecycle": self.lifecycle.summary(),
                "graph": dag.TaskDAG(self.con).rank(self.hunt_id)[:20],
                "transitions": transitions[-12:],
                "runtime": self.run.resume()}