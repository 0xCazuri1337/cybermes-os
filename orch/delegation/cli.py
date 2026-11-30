"""CLI for Phase 4 skill-aware delegation.

  python -m orch.delegation.cli plan  --task-file TASK.json
  python -m orch.delegation.cli run   --task-file TASK.json --out RUN.json
  python -m orch.delegation.cli verify   (3 live exercises)

Writes: delegation plans / results / contracts under
reports/unified_hunting_architecture/delegation/ and telemetry under
reports/unified_hunting_architecture/telemetry/delegation_telemetry.jsonl.
Never touches Hermes Core, control law, or load-plan telemetry.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .contracts import build_contracts
from .coordinator import Coordinator
from .planner import DelegationPlanner
from . import telemetry

from wks import config as _wks_config


def _out_dir() -> Path:
    out = _wks_config.root() / "reports/unified_hunting_architecture/delegation"
    out.mkdir(parents=True, exist_ok=True)
    return out


def _strip_manifests(plan):
    plan = dict(plan)
    manifests = plan.pop("manifests", {})
    return plan, manifests


def _do_plan(task) -> dict:
    planner = DelegationPlanner()
    plan, manifests = _strip_manifests(planner.plan(task))
    contracts = build_contracts(plan, task)
    (_out_dir() / f"{task['task_id']}.plan.json").write_text(
        json.dumps(plan, indent=2), "utf-8")
    (_out_dir() / f"{task['task_id']}.contracts.json").write_text(
        json.dumps(contracts, indent=2), "utf-8")
    (_out_dir() / f"{task['task_id']}.manifests.json").write_text(
        json.dumps(manifests, indent=2), "utf-8")
    return plan


def _do_run(task) -> dict:
    planner = DelegationPlanner()
    plan, manifests = _strip_manifests(planner.plan(task))
    contracts = build_contracts(plan, task)
    for name, data in (("plan", plan), ("contracts", contracts),
                       ("manifests", manifests)):
        (_out_dir() / f"{task['task_id']}.{name}.json").write_text(
            json.dumps(data, indent=2), "utf-8")
    run = Coordinator(plan, contracts).run()
    telemetry.append(telemetry.delegation_record(plan, run, contracts))
    rec = {"task_id": task["task_id"], "plan": plan, "run": run}
    (_out_dir() / f"{task['task_id']}.result.json").write_text(
        json.dumps(rec, indent=2, default=str), "utf-8")
    return rec


def _exercise_tasks(base: str, tag: str) -> list[dict]:
    """The three verification exercises against the local lab app.

    base = http://127.0.0.1:PORT (no trailing php). Endpoint payloads
    are part of the authorized lab URL (R49 F1: the payload the URL
    already sent is what the executor may test for reflection).
    """
    xss_ep = base + "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
    sqli_ep = base + "/search?q=%27+OR+1%3D1--"
    auth = f"OPERATOR GRANT Phase 4 exercise {tag}: local lab 127.0.0.1"
    return [
        {  # 1. single-agent baseline
            "task_id": f"ex1-single-{tag}",
            "target": "127.0.0.1",
            "in_scope": ["127.0.0.1", base],
            "out_of_scope": [], "authorization_ref": auth,
            "authorization_kind": "lab",
            "allowed_actions": ["recon", "probe"],
            "timeout_seconds": 90, "max_retries": 1,
            "subtasks": [
                {"id": "xss-scan", "objective":
                 "Test the reflected search parameter for XSS",
                 "class_ids": ["xss"], "endpoint": xss_ep,
                 "depends_on": [], "mutates_target": False,
                 "conflict_risk": "low", "keywords": ["xss", "reflection",
                                                      "script"]},
            ],
        },
        {  # 2. parallel two-agent, same target, different classes
            "task_id": f"ex2-parallel-{tag}",
            "target": "127.0.0.1",
            "in_scope": ["127.0.0.1", base],
            "out_of_scope": [], "authorization_ref": auth,
            "authorization_kind": "lab",
            "allowed_actions": ["recon", "probe"],
            "timeout_seconds": 90, "max_retries": 1,
            "subtasks": [
                {"id": "xss-scan", "objective":
                 "Test the reflected search parameter for XSS",
                 "class_ids": ["xss"], "endpoint": xss_ep,
                 "depends_on": [], "mutates_target": False,
                 "conflict_risk": "low", "keywords": ["xss", "reflection",
                                                      "script"]},
                {"id": "sqli-scan", "objective":
                 "Test the search parameter for SQL injection errors",
                 "class_ids": ["sqli"], "endpoint": sqli_ep,
                 "depends_on": [], "mutates_target": False,
                 "conflict_risk": "low", "keywords": ["sql", "injection",
                                                      "error"]},
            ],
        },
        {  # 3. contradictory-evidence pair: same endpoint, two classes,
            #    one agent wrong-ish on purpose (expects reconciliation to
            #    surface the disjoint-class contradiction, keep both).
            "task_id": f"ex3-contradict-{tag}",
            "target": "127.0.0.1",
            "in_scope": ["127.0.0.1", base],
            "out_of_scope": [], "authorization_ref": auth,
            "authorization_kind": "lab",
            "allowed_actions": ["recon", "probe"],
            "timeout_seconds": 90, "max_retries": 1,
            "subtasks": [
                {"id": "sqli-eye", "objective":
                 "Hunt the search endpoint for SQL injection",
                 "class_ids": ["sqli"], "endpoint": sqli_ep,
                 "depends_on": [], "mutates_target": False,
                 "conflict_risk": "low", "keywords": ["sql", "injection"]},
                {"id": "cors-eye", "objective":
                 "Hunt the same endpoint for CORS misconfiguration",
                 "class_ids": ["cors"], "endpoint": sqli_ep,
                 "depends_on": [], "mutates_target": False,
                 "conflict_risk": "low", "keywords": ["cors", "origin",
                                                      "credentials"]},
            ],
        },
    ]


def _verify(args) -> int:
    base = args.base_url.rstrip("/")
    tag = args.tag
    results = []
    for task in _exercise_tasks(base, tag):
        rec = _do_run(task)
        run = rec["run"]
        results.append({
            "task_id": task["task_id"], "mode": rec["plan"]["mode"],
            "why_delegated": rec["plan"]["why_delegated"],
            "agents": {a: r["status"] for a, r in run["results"].items()},
            "tool_attempts": sum(r["tool_attempt_count"]
                                 for r in run["results"].values()),
            "findings": sum(len(r["findings"])
                            for r in run["results"].values()),
            "evidence": sum(len(r["evidence_ids"])
                            for r in run["results"].values()),
            "duplicates_prevented": run["duplicates_prevented"],
            "contradictions": run["reconciliation"]["contradictions"],
            "merged": run["reconciliation"]["total_findings_merged"],
        })
    (_out_dir() / "verification_summary.json").write_text(
        json.dumps(results, indent=2), "utf-8")
    print(json.dumps(results, indent=2))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="orch.delegation.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan"); p.add_argument("--task-file", required=True)
    p.set_defaults(fn=lambda a: _plan_file(a))
    r = sub.add_parser("run"); r.add_argument("--task-file", required=True)
    r.set_defaults(fn=lambda a: _run_file(a))
    v = sub.add_parser("verify")
    v.add_argument("--base-url", default="http://127.0.0.1:8911")
    v.add_argument("--tag", default="p4v1")
    v.set_defaults(fn=_verify)
    ra = sub.add_parser("run-agent")
    ra.add_argument("--contract", required=True)
    ra.add_argument("--out", required=True)
    ra.set_defaults(fn=_run_agent_file)
    args = ap.parse_args(argv)
    return args.fn(args)


def _run_agent_file(a) -> int:
    """One isolated agent process: own WKS_DB, fresh schema, real hunt."""
    import os
    payload = json.loads(Path(a.contract).read_text("utf-8"))
    # WKS_DB comes from the environment (set by the parent coordinator);
    # initialise the isolated DB schema through the sanctioned store.
    from orch.store import open_db
    con = open_db()
    con.close()
    from .coordinator import execute_contract
    res = execute_contract(payload["contract"], payload["target"])
    res.pop("ran", None)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=2, default=str), "utf-8")
    print(json.dumps({"agent_id": res["agent_id"],
                      "status": res["status"],
                      "tool_attempts": res["tool_attempt_count"],
                      "findings": len(res["findings"])}))
    return 0


def _plan_file(a) -> int:
    task = json.loads(Path(a.task_file).read_text("utf-8"))
    plan = _do_plan(task)
    print(json.dumps({"task_id": plan["task_id"], "mode": plan["mode"],
                      "why_delegated": plan["why_delegated"],
                      "agents": len(plan["agents"])}, indent=2))
    return 0


def _run_file(a) -> int:
    task = json.loads(Path(a.task_file).read_text("utf-8"))
    rec = _do_run(task)
    print(json.dumps({"task_id": task["task_id"],
                      "mode": rec["plan"]["mode"],
                      "agents": {k: v["status"] for k, v in
                                 rec["run"]["results"].items()},
                      "duplicates_prevented":
                          rec["run"]["duplicates_prevented"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
