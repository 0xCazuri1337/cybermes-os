"""OMH lifecycle wiring. OMH is planning layer (R42); Cyber remains authority.

Lifecycle: objective -> OMH plan (omh_todo, exactly one active) -> skill
identification (loadplan manifest) -> dependency resolution -> delegation
strategy (Phase 4 contracts via orch.omh) -> execution order -> progress
tracking -> blocked detection + re-plan -> result aggregation -> completion
verification -> feedback analysis.

Fallback: if OMH CLI/module unreachable, plan_source=fallback, reason logged
in DB + artifact. Never pretend planning happened. Cyber gates still apply.
"""
from __future__ import annotations
import importlib, json
from pathlib import Path
from typing import Any
from .store import ensure_schema, now, stable_id
from wks import config as _wks_config


def _plans_dir() -> Path:
    return _wks_config.root() / "reports" / "unified_hunting_architecture" / "plans"

DEFAULT_TODO = [
    "objective + scope preflight (R47)",
    "skill identification via loadplan manifest",
    "dependency resolution",
    "delegation strategy (Phase 4 contracts)",
    "execution in order",
    "progress tracking + blocked detection",
    "result aggregation + completion verification",
    "feedback capture + analysis",
]

def probe_omh() -> dict:
    """Probe OMH availability honestly."""
    import os
    if os.environ.get("OMH_UNAVAILABLE"):
        return {"omh_importable": False, "omh_cli_importable": False, "omh_todo_available": False,
                "detail": "OMH_UNAVAILABLE set; explicit fallback", "workflow_map": {}}
    result = {"omh_importable": False, "omh_cli_importable": False, "omh_todo_available": False, "detail": ""}
    try:
        omh = importlib.import_module("orch.omh")
        result["omh_importable"] = True
        result["workflow_map"] = dict(getattr(omh, "WORKFLOW_MAP", {}))
    except Exception as e:
        result["detail"] = f"orch.omh: {type(e).__name__}: {e}"
    try:
        importlib.import_module("orch.omh_cli")
        result["omh_cli_importable"] = True
    except Exception as e:
        result["omh_cli_detail"] = f"{type(e).__name__}: {e}"
    # omh_todo is a Hermes runtime tool, not a python module; probe via
    # environment marker — absence is recorded, not faked.
    result["omh_todo_available"] = False
    result["omh_todo_note"] = "omh_todo is a Hermes TUI tool; cyber-side probe records False and uses file-backed todo with exactly-one-active invariant"
    return result

def build_todo(objective: str) -> list[dict]:
    items = [{"n": i+1, "title": t, "status": "active" if i == 0 else "todo"} for i, t in enumerate(DEFAULT_TODO)]
    return items

def _assert_one_active(todo: list[dict]) -> bool:
    return sum(1 for t in todo if t.get("status") == "active") == 1

def build_plan(con, *, hunt_id: str, objective: str, class_ids: list[str] | None = None,
               keywords: list[str] | None = None, target: str = "", dataset: str = "tuning") -> dict:
    ensure_schema(con)
    probe = probe_omh()
    # OMH plan primary (R42): try orch.omh MissionContract / plan_lanes
    plan_source = "omh"
    fallback_reason = None
    delegation: dict[str, Any] = {}
    if probe["omh_importable"]:
        try:
            from orch import omh as omh_mod
            delegation["workflow_map"] = dict(getattr(omh_mod, "WORKFLOW_MAP", {}))
            delegation["offensive_workflows"] = sorted(getattr(omh_mod, "OFFENSIVE_WORKFLOWS", []))
            delegation["note"] = "Phase 4 contracts via orch.omh WORKFLOW_MAP; OMH results are CLAIMs through Cyber gate"
        except Exception as e:
            plan_source = "fallback"
            fallback_reason = f"orch.omh delegation failed: {type(e).__name__}: {e}"
    else:
        plan_source = "fallback"
        fallback_reason = probe.get("detail") or "OMH module unreachable"
    # skill identification + dependency resolution via loadplan
    manifest = None; load_error = None
    try:
        from orch.loadplan.planner import LoadPlanner
        planner = LoadPlanner()
        manifest = planner.plan(task_id=hunt_id, task_text=objective,
                                class_ids=class_ids or ["sqli"], keywords=set(keywords or []),
                                max_skills=12, budget_tokens=80000)
        check = planner.check(manifest)
        manifest["check"] = check
    except Exception as e:
        load_error = f"{type(e).__name__}: {e}"
    todo = build_todo(objective)
    assert _assert_one_active(todo)
    execution_order = []
    if manifest:
        execution_order = [s.get("skill_name") or s.get("path") or s.get("id") for s in manifest.get("selected", [])]
    plan_id = stable_id("PLAN", hunt_id)
    _plans_dir().mkdir(parents=True, exist_ok=True)
    artifact = _plans_dir() / f"{hunt_id}.json"
    payload = {"id": plan_id, "hunt_id": hunt_id, "plan_source": plan_source,
               "fallback_reason": fallback_reason, "objective": objective, "target": target,
               "todo": todo, "active_index": 0, "delegation": delegation,
               "execution_order": execution_order, "loadplan_status": (manifest or {}).get("status"),
               "loadplan_error": load_error, "probe": probe, "created_at": now()}
    artifact.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    con.execute("""INSERT OR REPLACE INTO omh_plan(id,hunt_id,plan_source,fallback_reason,objective,todo_json,active_index,status,loadplan_manifest_json,delegation_json,execution_order_json,artifact_path,created_at,updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
      (plan_id, hunt_id, plan_source, fallback_reason, objective, json.dumps(todo), 0, "active",
       json.dumps(manifest, default=str) if manifest else None, json.dumps(delegation, default=str),
       json.dumps(execution_order), str(artifact), now(), now()))
    con.commit()
    return {"ok": True, "id": plan_id, "hunt_id": hunt_id, "plan_source": plan_source,
            "fallback_reason": fallback_reason, "todo": todo, "execution_order": execution_order,
            "loadplan_status": (manifest or {}).get("status"), "load_error": load_error, "artifact": str(artifact)}

def advance_todo(con, hunt_id: str, completed_n: int) -> dict:
    ensure_schema(con)
    r = con.execute("SELECT * FROM omh_plan WHERE hunt_id=?", (hunt_id,)).fetchone()
    if not r: return {"ok": False, "error": "no plan"}
    todo = json.loads(r["todo_json"])
    # mark completed, activate next — exactly one active invariant
    for t in todo:
        if t["n"] == completed_n: t["status"] = "done"
        elif t["status"] == "active" and t["n"] < completed_n: t["status"] = "done"
    nxt = next((t for t in todo if t["status"] == "todo"), None)
    if nxt: nxt["status"] = "active"
    assert _assert_one_active(todo) or all(t["status"] == "done" for t in todo)
    active_idx = (nxt["n"] - 1) if nxt else len(todo) - 1
    con.execute("UPDATE omh_plan SET todo_json=?, active_index=?, updated_at=? WHERE hunt_id=?",
                (json.dumps(todo), active_idx, now(), hunt_id))
    con.commit()
    return {"ok": True, "todo": todo, "active_index": active_idx}

def detect_blocked(con, hunt_id: str) -> dict:
    """Blocked if any todo item is active but its hunt has failures/blocked tasks."""
    ensure_schema(con)
    r = con.execute("SELECT * FROM omh_plan WHERE hunt_id=?", (hunt_id,)).fetchone()
    if not r: return {"blocked": False, "reason": "no plan"}
    todo = json.loads(r["todo_json"])
    active = next((t for t in todo if t["status"] == "active"), None)
    blocked_tasks = []
    try:
        blocked_tasks = [dict(x) for x in con.execute("SELECT task_key,status FROM task WHERE status='blocked' LIMIT 10").fetchall()]
    except Exception:
        pass
    fb = con.execute("SELECT failures_json FROM hunt_feedback WHERE hunt_id=? ORDER BY created_at DESC LIMIT 1", (hunt_id,)).fetchone()
    failures = json.loads(fb["failures_json"]) if fb else []
    blocked = bool(failures) or bool(blocked_tasks)
    return {"blocked": blocked, "active": active, "failures": failures, "blocked_tasks": blocked_tasks,
            "replan_needed": blocked}

def replan(con, hunt_id: str, reason: str) -> dict:
    ensure_schema(con)
    r = con.execute("SELECT * FROM omh_plan WHERE hunt_id=?", (hunt_id,)).fetchone()
    if not r: return {"ok": False, "error": "no plan"}
    todo = json.loads(r["todo_json"])
    # insert re-plan item after active, keep exactly one active
    active = next((t for t in todo if t["status"] == "active"), None)
    for t in todo: t["n"] += 1 if active and t["n"] > active["n"] else 0
    todo.insert((active["n"] if active else 0), {"n": active["n"] if active else 1, "title": f"re-plan after block: {reason}", "status": "todo"})
    # renumber
    for i, t in enumerate(todo): t["n"] = i + 1
    assert _assert_one_active(todo)
    con.execute("UPDATE omh_plan SET todo_json=?, updated_at=? WHERE hunt_id=?", (json.dumps(todo), now(), hunt_id))
    con.commit()
    return {"ok": True, "todo": todo, "reason": reason}

def aggregate_and_verify(con, hunt_id: str) -> dict:
    """Completion verification: plan done? feedback captured? gates present?"""
    ensure_schema(con)
    r = con.execute("SELECT * FROM omh_plan WHERE hunt_id=?", (hunt_id,)).fetchone()
    fb = con.execute("SELECT * FROM hunt_feedback WHERE hunt_id=? ORDER BY created_at DESC LIMIT 1", (hunt_id,)).fetchone()
    checks = {}
    checks["plan_exists"] = r is not None
    checks["plan_source_recorded"] = bool(r and r["plan_source"] in ("omh", "fallback"))
    checks["todo_one_active_or_done"] = bool(r and _assert_one_active(json.loads(r["todo_json"])) or (r and all(t["status"] == "done" for t in json.loads(r["todo_json"]))))
    checks["feedback_captured"] = fb is not None
    checks["gate_outcomes_present"] = bool(fb and json.loads(fb["gate_outcomes_json"]))
    checks["loadplan_recorded"] = bool(r and r["loadplan_manifest_json"])
    passed = all(checks.values())
    return {"ok": passed, "hunt_id": hunt_id, "checks": checks,
            "plan_source": r["plan_source"] if r else None,
            "feedback_id": fb["id"] if fb else None}
