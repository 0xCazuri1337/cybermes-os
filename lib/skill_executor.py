"""Skill Executor for V3 — executes skill resolution tasks for the hunting engine.

This is the handler for `hunt.{hunt_id}.skill.resolve` tasks. It uses the
skill_resolver module to load and record skills for discovered surfaces,
then EXECUTES the resolved skills using the SkillRunner to produce evidence.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from . import skill_resolver as skill_mod
from .utils import utcnow_iso
from .config import load_paths


def execute_skill_resolve(con: sqlite3.Connection, row: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    """Execute a skill.resolve task: resolve skills for all surfaces, then EXECUTE them.

    The hunt_id is derived from the task_key (format: hunt.{hunt_id}.skill.resolve).
    """
    task_key = row.get("task_key", "")
    # Extract hunt_id from task_key: hunt.{hunt_id}.skill.resolve
    parts = task_key.split(".")
    if len(parts) < 3 or parts[0] != "hunt" or parts[-1] != "resolve" or parts[-2] != "skill":
        return {"ok": False, "error": f"invalid skill.resolve task key: {task_key}"}

    hunt_id = ".".join(parts[1:-2])

    # Resolve skills for all surfaces in this hunt
    resolve_result = skill_mod.resolve_for_hunt(con, hunt_id, mode="hunt")

    applied = resolve_result.get("applied") or []
    deferred = resolve_result.get("deferred") or []
    classes = resolve_result.get("classes") or []

    # Record the resolution in the hunt's event log
    try:
        con.execute(
            "INSERT INTO event(event_key, kind, source, detail, created_at)"
            " VALUES (?,?,?,?,?)",
            (f"{hunt_id}.skills.resolved", "skill_resolution",
             ctx.get("target", "unknown") if ctx else "unknown",
             f"{len(applied)} skill(s) applied across "
             f"{resolve_result.get('surfaces', 0)} surface(s); "
             f"{len(deferred)} deferral(s)", utcnow_iso()))
        con.commit()
    except sqlite3.Error:
        pass

    # EXECUTE the resolved skills using SkillRunner (P0 #3 integration)
    # This produces actual evidence from tool runs
    execution_results = skill_mod.execute_resolved_skills(con, hunt_id, applied)

    # Summarize execution results
    executed = len(execution_results)
    findings_count = sum(len(r.findings) for r in execution_results)
    evidence_count = sum(len(r.evidence) for r in execution_results)
    errors = [r.error for r in execution_results if r.error]

    names = ", ".join(sorted({str(a.get("class_id") or a.get("name"))
                              for a in applied})) or "none"

    return {
        "ok": True,
        "handler": "skill_executor",
        "surfaces": resolve_result.get("surfaces", 0),
        "resolved": len(applied),
        "executed": executed,
        "deferred": len(deferred),
        "classes": classes,
        "findings_produced": findings_count,
        "evidence_produced": evidence_count,
        "execution_errors": errors,
        "applied": [{"path": a["path"], "class_id": a.get("class_id"),
                     "matched_by": a.get("matched_by"),
                     "sha256": a.get("sha256"),
                     "bytes": a.get("bytes")} for a in applied],
        "deferrals": deferred,
        "summary": (f"skills resolved for {resolve_result.get('surfaces', 0)} "
                    f"surface(s): {len(applied)} loaded, {executed} executed "
                    f"({findings_count} findings, {evidence_count} evidence); "
                    f"{len(deferred)} deferred"),
    }


def execute(con: sqlite3.Connection, row: dict[str, Any], ctx: dict[str, Any] | None = None) -> dict[str, Any]:
    """Main executor entry point - dispatches based on task key shape."""
    task_key = row.get("task_key", "")

    if task_key.endswith(".skill.resolve"):
        return execute_skill_resolve(con, row, ctx)

    # Unknown task type
    return {"ok": False, "handler": "skill_executor",
            "error": f"no handler for task key: {task_key}",
            "summary": f"refused: no handler for {task_key}"}