"""Delegation planner — Phase 4, external adapter.

Sits OUTSIDE Hermes Core. Given a hunting task + per-subtask loading
manifests (from orch.loadplan), decides sequential vs parallel vs hybrid
delegation and produces per-sub-agent contracts.

Decision inputs (all explicit, none inferred silently):
  * independent subtasks   — dependency graph edges (depends_on)
  * shared target state    — subtask['mutates_target'] (writes to target)
  * conflict risk          — subtask['conflict_risk'] in low|medium|high
  * cost (single-model budget) — skill-overlap + estimated tokens from
    loadplan manifests; parallel duplicates context loads, sequential
    reuses them, so high overlap favours sequential
  * benefit                — critical-path depth vs total work (wall-clock)

Rules (applied in order; first match wins; every exclusion is named):
  1. one subtask                          -> single
  2. any mutating subtask OR any
     conflict_risk == 'high'              -> sequential (+ target lock)
  3. dependency levels > 1 and any width > 1 -> hybrid
  4. all independent + low risk + skill
     overlap < 0.30                       -> parallel
  5. all independent but overlap >= 0.30  -> sequential (dedupe cost
     beats parallelism; the finding is still deduped downstream)
  6. multi-level chain, width == 1        -> sequential
Unsure (unknown risk / unknown mutates) -> sequential (safe fallback).

This module only DECIDES. Execution lives in coordinator.py.
"""
from __future__ import annotations

import time
from pathlib import Path

from orch.loadplan.planner import LoadPlanner
from wks import config as _wks_config


def _root() -> Path:
    return _wks_config.root()

OVERLAP_PARALLEL_MAX = 0.30


def _jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 0.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def topo_levels(subtasks: list[dict]) -> tuple[list[list[str]], list[str]]:
    """Kahn by level. Returns (levels, cycle_nodes)."""
    ids = {s["id"] for s in subtasks}
    deps = {s["id"]: [d for d in s.get("depends_on", []) if d in ids]
            for s in subtasks}
    done: set = set()
    levels: list[list[str]] = []
    remaining = set(ids)
    while remaining:
        ready = sorted(i for i in remaining
                       if all(d in done for d in deps[i]))
        if not ready:
            break  # cycle
        levels.append(ready)
        done |= set(ready)
        remaining -= set(ready)
    return levels, sorted(remaining)


def _manifest_paths(manifest: dict | None) -> set:
    if not manifest:
        return set()
    return {e["path"] for e in manifest.get("selected", [])}


class DelegationPlanner:
    def __init__(self, root: Path | None = None):
        self.root = Path(root or _root())
        self.loads = LoadPlanner(self.root)

    def manifests_for(self, subtasks: list[dict], budget_tokens: int = 80000):
        """One real loadplan manifest per subtask (cached per planner)."""
        out = {}
        for s in subtasks:
            out[s["id"]] = self.loads.plan(
                task_id=f"{s.get('parent_task_id', 'task')}:{s['id']}",
                task_text=s.get("objective", ""),
                class_ids=s.get("class_ids", []),
                keywords=set(s.get("keywords", [])),
                max_skills=s.get("max_skills", 12),
                budget_tokens=budget_tokens)
        return out

    def plan(self, task: dict, manifests: dict | None = None) -> dict:
        t0 = time.time()
        subtasks = list(task.get("subtasks", []))
        if not subtasks:
            raise ValueError("task has no subtasks")
        if manifests is None:
            manifests = self.manifests_for(subtasks)
        levels, cycle_nodes = topo_levels(subtasks)
        by_id = {s["id"]: s for s in subtasks}
        risks = {s["id"]: (s.get("conflict_risk") or "unknown")
                 for s in subtasks}
        mutates = {s["id"]: bool(s.get("mutates_target", False))
                   for s in subtasks}
        unknown = [i for i in by_id if risks[i] not in
                   ("low", "medium", "high") or "mutates_target" not in by_id[i]]

        # pairwise skill overlap (cost signal)
        overlaps = []
        paths = {i: _manifest_paths(manifests.get(i)) for i in by_id}
        ids = sorted(by_id)
        for x in range(len(ids)):
            for y in range(x + 1, len(ids)):
                overlaps.append(_jaccard(paths[ids[x]], paths[ids[y]]))
        max_overlap = max(overlaps) if overlaps else 0.0

        tokens = {i: (manifests.get(i, {}) or {}).get("budget", {})
                  .get("estimated_tokens_total", 0) for i in ids}
        cost_parallel = sum(tokens.values())
        cost_sequential = sum(tokens.values())  # loaders still run once each
        # parallel re-pays shared context per agent at execution time
        dup_context = cost_parallel * max_overlap
        depth = len(levels)
        total_work = len(subtasks)
        benefit_parallel = (total_work - depth) if depth else 0

        rationale: list[str] = []
        mode: str
        if cycle_nodes:
            mode = "sequential"
            rationale.append(f"dependency cycle in {cycle_nodes} -> "
                             "sequential with cycle refusal (no fan-out)")
        elif len(subtasks) == 1:
            mode = "single"
            rationale.append("single subtask -> single agent, no delegation")
        elif any(mutates.values()):
            mode = "sequential"
            rationale.append(
                f"mutating subtasks {[i for i, m in mutates.items() if m]} "
                "share target state -> sequential under target lock")
        elif any(r == "high" for r in risks.values()):
            mode = "sequential"
            rationale.append(
                f"high conflict risk {[i for i, r in risks.items() if r == 'high']} "
                "-> sequential; parallel would race on the same surface")
        elif len(levels) > 1 and any(len(l) > 1 for l in levels):
            mode = "hybrid"
            rationale.append(f"dependency levels {levels} with width > 1 "
                             "-> hybrid: parallel within level, ordered across")
        elif len(levels) == 1 and all(r == "low" for r in risks.values()) \
                and max_overlap < OVERLAP_PARALLEL_MAX:
            mode = "parallel"
            rationale.append(
                f"all {total_work} subtasks independent, low risk, "
                f"max skill overlap {max_overlap:.2f} < "
                f"{OVERLAP_PARALLEL_MAX} -> parallel")
        elif len(levels) == 1:
            mode = "sequential"
            rationale.append(
                f"independent subtasks but max skill overlap "
                f"{max_overlap:.2f} >= {OVERLAP_PARALLEL_MAX} and/or "
                f"non-low risk -> sequential; duplicate context loads "
                f"(~{int(dup_context)} tok) cost more than parallel saves")
        else:
            mode = "sequential"
            rationale.append(f"dependency chain {levels} (width 1) -> sequential")
        if unknown:
            rationale.append(f"unknown risk/mutation for {unknown} -> "
                             "safe fallback applied (see mode)")

        agents = []
        for i in ids:
            s = by_id[i]
            agents.append({
                "agent_id": f"agent:{task.get('task_id', 'task')}:{i}",
                "subtask_id": i,
                "objective": s.get("objective", ""),
                "class_ids": s.get("class_ids", []),
                "endpoint": s.get("endpoint", ""),
                "depends_on": s.get("depends_on", []),
                "level": next((k for k, l in enumerate(levels) if i in l), -1),
                "skills_loaded": sorted(paths[i]),
                "estimated_tokens": tokens[i],
                "manifest_status": (manifests.get(i, {}) or {}).get("status"),
            })

        # scheduling: single/sequential = one agent at a time; parallel =
        # all in one level; hybrid = per level.
        if mode in ("single", "sequential"):
            schedule = [[a["agent_id"]] for a in agents]
        elif mode == "parallel":
            schedule = [[a["agent_id"] for a in agents]]
        else:
            id2agent = {a["agent_id"]: a for a in agents}
            schedule = [[f"agent:{task.get('task_id', 'task')}:{sid}"
                         for sid in lvl] for lvl in levels]
            for lvl in schedule:  # keep ordering deterministic
                lvl.sort()

        return {
            "plan_version": 1,
            "task_id": task.get("task_id", "task"),
            "target": task.get("target", ""),
            "mode": mode,
            "why_delegated": "; ".join(rationale) or mode,
            "rationale": rationale,
            "levels": levels,
            "cycle_nodes": cycle_nodes,
            "agents": agents,
            "schedule": schedule,
            "cost": {
                "estimated_tokens_total": cost_parallel,
                "duplicate_context_tokens_if_parallel": int(dup_context),
                "max_skill_overlap": round(max_overlap, 3),
                "single_model_budget": "one model, no fan-out; context "
                                       "cost counted once per agent load",
            },
            "benefit": {
                "total_subtasks": total_work,
                "critical_path_depth": depth,
                "parallelism_gain": benefit_parallel,
            },
            "duration_ms": round((time.time() - t0) * 1000, 2),
            "manifests": {k: v for k, v in manifests.items()},
        }
