"""Delegation telemetry — Phase 4.

Append-only JSONL at
  reports/unified_hunting_architecture/telemetry/delegation_telemetry.jsonl
Schema: telemetry_schema.json (additionalProperties=false). Load-plan
telemetry (load_telemetry.jsonl) is a separate file and is never
rewritten by this module.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

from wks import config as _wks_config


def _telemetry_path() -> Path:
    return (_wks_config.root() / "reports/unified_hunting_architecture/telemetry/"
            "delegation_telemetry.jsonl")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def delegation_record(plan: dict, run: dict, contracts: list[dict]) -> dict:
    results = run["results"]
    completed = [a for a, r in results.items() if r["status"] == "completed"]
    failed = [a for a, r in results.items() if r["status"] != "completed"]
    return {
        "ts": _now(),
        "parent_task_id": plan["task_id"],
        "mode": plan["mode"],
        "why_delegated": plan["why_delegated"],
        "agents_selected": sorted(results),
        "skills_loaded_per_agent": {
            c["agent_id"]: c["required_capabilities"]["skills_loaded"]
            for c in contracts},
        "completed": sorted(completed),
        "failed": sorted(failed),
        "duplicates_prevented": run["duplicates_prevented"],
        "duration_ms": run["duration_ms"],
        "evidence_returned": sum(len(r["evidence_ids"])
                                 for r in results.values()),
        "tool_attempts_total": sum(r["tool_attempt_count"]
                                   for r in results.values()),
        "parent_validation_result": {
            a: {k: v.get("report_ready", v.get("error", "unknown"))
                for k, v in r["parent_validation"].items()}
            for a, r in results.items()},
        "reconciliation": run["reconciliation"]["contradictions"],
        "manifest_cost": plan["cost"],
    }


def append(record: dict, path: Path | None = None) -> None:
    path = path or _telemetry_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")
