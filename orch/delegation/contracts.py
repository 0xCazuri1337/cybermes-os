"""Per-sub-agent contracts — Phase 4.

Every contract carries the constraints R45 (evidence validation),
R47 (scope preflight), R48 (reporting gates) and the no-fabrication
rule, verbatim, so a child agent can never drop them. Contracts are
generated data (dicts); a child that cannot meet its contract must
fail loudly, not improvise.
"""
from __future__ import annotations

NON_NEGOTIABLE_CONSTRAINTS = {
    "R47_scope_preflight": (
        "No hunting without a validated AuthorizationContext registered "
        "via ctx.register() with an explicit operator authorization_ref. "
        "No authorization_ref -> hunt is refused, never assumed. Out-of-scope "
        "assets are never probed. --allow vocabulary is validated before "
        "any DB write; the executor requires 'recon' + 'probe'."),
    "R45_evidence_validation": (
        "Every claim must be backed by stored evidence: raw request/response "
        "with sha256 in the evidence table and a hunt_observation row whose "
        "statement cites the observed facts. A signal with no supporting "
        "response is not emitted. Confidence is derived from evidence, "
        "independently of severity."),
    "R48_reporting_gates": (
        "Findings are filed as 'candidate', never 'validated'. Promotion, "
        "dedup, finalgate gating and report gates decide validity, not the "
        "hunter. The parent re-validates via finalgate.gate() before any "
        "result is accepted."),
    "no_fabrication": (
        "Never invent observations, signals, telemetry, or authorization. "
        "No DEFAULT_OBSERVATIONS. If nothing was observed, say so and emit "
        "nothing. Telemetry records are written only for work actually "
        "performed, with real durations and real row counts."),
    "single_model_budget": (
        "One model on the free plan: no model switching, no delegation "
        "model fan-out, no provider switching. Context cost is the loaded "
        "skills in this contract only."),
    "no_core_modification": (
        "Do not modify Hermes Core, control law (R42-R49), or the WKS "
        "quality gate. Work only under WKS_ROOT."),
}

OUTPUT_SCHEMA = {
    "type": "object",
    "required": ["agent_id", "subtask_id", "status", "hunt_id",
                 "tool_attempt_count", "findings", "evidence_ids",
                 "duration_ms", "parent_validation"],
    "properties": {
        "agent_id": {"type": "string"},
        "subtask_id": {"type": "string"},
        "status": {"type": "string",
                   "enum": ["completed", "failed", "blocked",
                            "timeout", "deduped"],
                   "description": "deduped = this agent's endpoint+class "
                                  "was already claimed; its evidence is "
                                  "still returned, never dropped"},
        "hunt_id": {"type": "string"},
        "tool_attempt_count": {"type": "integer"},
        "findings": {"type": "array", "items": {
            "type": "object",
            "required": ["finding_key", "class_id", "endpoint",
                         "severity", "confidence"],
            "properties": {
                "finding_key": {"type": "string"},
                "class_id": {"type": "string"},
                "endpoint": {"type": "string"},
                "severity": {"type": "string"},
                "confidence": {"type": "number"}}}},
        "evidence_ids": {"type": "array", "items": {"type": "integer"}},
        "contradictions": {"type": "array", "items": {"type": "object"},
                           "description": "filled by the parent during "
                                          "reconciliation, not the child"},
        "failure_reason": {"type": ["string", "null"]},
        "duration_ms": {"type": "number"},
        "parent_validation": {"type": "object",
                              "description": "finalgate verdict per finding, "
                              "filled by the parent"},
    },
}
# Concrete parent_validation property (schema placeholder above kept intact).
OUTPUT_SCHEMA["properties"]["parent_validation"] = {
    "type": "object",
    "description": "finalgate verdict per finding, filled by the parent"}


def build_output_schema() -> dict:
    return OUTPUT_SCHEMA


def build_contract(agent: dict, task: dict) -> dict:
    """One contract per agent from the planner's agent entry + task."""
    manifest_status = agent.get("manifest_status")
    return {
        "contract_version": 1,
        "agent_id": agent["agent_id"],
        "subtask_id": agent["subtask_id"],
        "parent_task_id": task.get("task_id", "task"),
        "objective": agent["objective"],
        "target": task.get("target", ""),
        "scope": {
            "in_scope": task.get("in_scope", []),
            "out_of_scope": task.get("out_of_scope", []),
            "endpoint": agent.get("endpoint", ""),
            "authorization_ref": task.get("authorization_ref", ""),
            "authorization_kind": task.get("authorization_kind", "lab"),
            "allowed_actions": task.get("allowed_actions",
                                        ["recon", "probe"]),
        },
        "class_skills": agent["class_ids"],
        "required_capabilities": {
            "skills_loaded": agent["skills_loaded"],
            "manifest_status": manifest_status,
            "manifest_degraded": manifest_status != "ok",
            "note": ("a degraded manifest means a dependency is "
                     "unloadable; that capability is NOT loaded and "
                     "must not be claimed as tested"),
        },
        "allowed_tools": ["orch.hunt_cli.run_hunt (real hunt path)",
                          "ActiveHuntExecutor probe paths",
                          "read-only DB queries for prior work"],
        "forbidden_tools": ["model/provider switching",
                            "direct writes to CLASS.md/DIGEST.md/SKILL.md",
                            "validation_state writes outside WKS gates",
                            "fabricated observations or telemetry"],
        "depends_on": agent.get("depends_on", []),
        "expected_output": build_output_schema(),
        "evidence_requirements": {
            "raw_request_response_stored": True,
            "sha256_per_response": True,
            "hunt_observation_per_signal": True,
            "evidence_table_rows": True,
            "provenance": "from AuthorizationContext receipt; "
                          "UNKNOWN origin contributes zero impact",
        },
        "completion_criteria": [
            "run_hunt reaches a terminal state (ran=True) or fails with "
            "an explicit reason (blocked/timeout are honest outcomes)",
            "every signal observed is filed as a candidate finding with "
            "stored evidence, or explicitly recorded as no-finding",
            "output validates against expected_output schema",
            "all non-negotiable constraints below are honoured",
        ],
        "timeout_seconds": task.get("timeout_seconds", 300),
        "max_retries": task.get("max_retries", 1),
        "retry_policy": ("retry once on transient failure only; never "
                         "retry an authorization refusal, scope denial, "
                         "or hunt_id reuse refusal"),
        "constraints": dict(NON_NEGOTIABLE_CONSTRAINTS),
    }


def build_contracts(plan: dict, task: dict) -> list[dict]:
    return [build_contract(a, task) for a in plan["agents"]]
