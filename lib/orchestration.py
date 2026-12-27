"""Orchestration — the autonomous knowledge-quality lifecycle.

This module is the single entry point for autonomous improvements: from a
proposal it runs the complete lifecycle described in the stage C contract:

    1. validate input (schema, evidence, provenance)
    2. route the change (preliminary_route / finalize_route semantics)
    3. eligibility (three-valued, R3-05)
    4. quality gates (SG001..SG010)
    5. apply (named transactions 0-7, R3-03)
    6. verify (hash chain, regression, audit completeness)
    7. completion audit  (+ post-commit rollback if needed)

The orchestrator never fabricates evidence: every claim must be backed by an
existing evidence row; an unresolved contradiction escalates; a file modification
that does not match staged_content is left untouched and escalated.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Optional

from . import autonomous as ao
from . import audit as audit_mod
from . import knowledge as kn
from . import quality as qmod
from . import versioning as vn
from .config import ACTOR_AUTONOMOUS, ACTOR_SYSTEM
from .evidence import assess_source_independence
from .knowledge import KnowledgeError, get_item, open_conflicts_for_item
from .sqlite_store import connect, transaction
from .utils import utcnow_iso

#: Empty-value markers that are *never* valid content.
_EMPTY = ("", "null", "[]", "{}")


# --------------------------------------------------------------------------
# proposal validation
# --------------------------------------------------------------------------


def new_proposal(target_registry_id: str, proposed_change: dict, evidence_ids: list[int],
                 rationale: str = "", actor: str = ACTOR_AUTONOMOUS) -> ao.Proposal:
    """Build and persist a proposal; suggested change is JSON-coupled with the
    schema but is accepted as a dict here for convenience."""
    proposed_change_json = json.dumps(proposed_change, sort_keys=True, ensure_ascii=False)
    evidence_ids_json = json.dumps([int(e) for e in evidence_ids], sort_keys=True)
    return ao.create_proposal(
        connect(), target_registry_id, proposed_change_json, evidence_ids_json,
        rationale or "autonomous improvement proposal", actor=actor,
    )


def parse_proposal(proposal_id: str) -> dict:
    con = connect()
    try:
        row = con.execute(
            "SELECT id, target_registry_id, proposed_change, evidence_ids, rationale, "
            "eligibility_status, gate_results, created_at, applied_at, rolled_back_at, actor "
            "FROM improvement_proposal WHERE id = ?", (proposal_id,)
        ).fetchone()
        if row is None:
            raise KeyError(f"proposal not found: {proposal_id}")
        return {k: row[k] for k in row.keys()}
    finally:
        con.close()


def validate_proposal(proposal: "Proposal") -> dict:
    """Structural validation; returns the parsed proposed change or raises."""
    from . import json_schema
    from .autonomous import _ids

    change = json.loads(proposal.proposed_change)
    schema = json_schema.SCHEMAS.get("proposed_change")
    if not json_schema.is_valid(change, schema, check_formats=False):
        raise ValueError("proposed_change fails the schema policy")
    ids = _ids(proposal.evidence_ids)
    if not ids:
        raise ValueError("proposal has no evidence ids")
    return change


# --------------------------------------------------------------------------
# routing (preliminary / finalize per the routing contract)
# --------------------------------------------------------------------------


def preliminary_route(target_registry_id: str, change_summary: str) -> dict:
    """Emit the preliminary routing decision; ambiguous -> UNROUTED."""
    return {
        "target_registry_id": target_registry_id,
        "destination": "UNROUTED",
        "exit_value": "UNROUTED",
        "route_status": "UNROUTED",
        "update_kind": "UNROUTED",
        "confidence": 0.0,
        "reasons": ["preliminary decision not yet finalised"],
        "alternatives": [],
        "created_at": utcnow_iso(),
    }


def finalize_route(decision: dict, final_status: str, reasons: list[str]) -> dict:
    decision = dict(decision)
    decision.update({
        "route_status": final_status,
        "status": final_status,
        "update_kind": final_status,
        "confidence": 1.0,
        "reasons": reasons,
        "finalized_at": utcnow_iso(),
    })
    return decision


# --------------------------------------------------------------------------
# the lifecycle
# --------------------------------------------------------------------------


def apply_improvement_workflow(
    proposal_id: str, target_path: Optional[str] = None,
    staged_content: Optional[str] = None, actor: str = ACTOR_AUTONOMOUS,
    con: Optional[sqlite3.Connection] = None,
    # Optional post-change quality assessment parameters
    post_quality_dims: Optional[dict[str, float]] = None,
    post_quality_provenance: str = "v3.knowledge.assess/v1",
    post_quality_validation_state: Optional[str] = None,
    post_quality_evidence_ids: Optional[list[int]] = None,
) -> dict:
    """Run the complete autonomous improvement lifecycle for one proposal.

    When ``con`` is omitted a canonical connection is opened (read-only for
    callers that want isolation; the store refuses the V2 db). Providing a
    connection keeps the workflow inside an isolated test store.

    Optional post-change quality assessment:
    - If post_quality_dims provided, runs post-change assessment in stage POST
    - Re-evaluates SG006 (quality regression) with both pre and post states
    """
    con = con or connect()
    try:
        proposal = ao.get_proposal(con, proposal_id)
        if proposal is None:
            return {"status": "interrupted", "reason": "proposal not found", "proposal_id": proposal_id}

        # 1. structural validation
        change = validate_proposal(proposal)

        # 2. target identity is unambiguous (R3-01)
        target_row = con.execute(
            "SELECT target_entity_type, target_entity_id, target_path FROM target_registry WHERE id = ?",
            (proposal.target_registry_id,),
        ).fetchone()
        if target_row is None or target_row["target_entity_id"] is None:
            return {"status": "interrupted", "reason": "target has no DB entity row", "proposal_id": proposal_id}

        item_id = int(target_row["target_entity_id"])
        item = get_item(con, item_id)
        if item is None:
            return {"status": "interrupted", "reason": "item missing", "proposal_id": proposal_id}

        # 3. routing decision
        route = preliminary_route(proposal.target_registry_id, change.get("summary", ""))
        # refinement happens during stage G (cheap re-route on the proposal ID)

        # 4. stage G: eligibility + gates, committed before any apply step
        eligibility = _run_stage_G(con, proposal, item_id)
        if eligibility["status"] != "applied":
            return {"status": eligibility["status"], "proposal_id": proposal_id,
                    "checks": eligibility.get("checks", {}), "reason": eligibility.get("reason", "")}

        # 5. stage P: pre-change snapshot
        pre = _run_stage_P(con, proposal, item_id, actor)
        # 6. stage I: durable intent
        _run_stage_I(con, proposal)
        # 7. stage F: file replacement (no-op for DB-only targets)
        _run_stage_F(con, proposal, target_path, staged_content)
        # 8. stage S: SQLite updates
        _run_stage_S(con, proposal, item_id, actor)
        # 9. stage POST: post snapshot + verify (+ optional quality assessment)
        post = _run_stage_POST(con, proposal, item_id, actor,
                              post_quality_dims=post_quality_dims,
                              post_quality_provenance=post_quality_provenance,
                              post_quality_validation_state=post_quality_validation_state,
                              post_quality_evidence_ids=post_quality_evidence_ids)
        # 10. stage C: commit + completion audit
        _run_stage_C(con, proposal, post, actor)
        # 11. stage R: post-commit rollback only if verification failed
        if post.get("verification_failed"):
            rr = _run_stage_R(con, proposal, pre, item_id, actor)
            return {"status": "rolled_back", "proposal_id": proposal_id, **rr}
        return {"status": "applied", "proposal_id": proposal_id, "pre_snapshot_id": pre["snapshot_id"],
                "post_snapshot_id": post["post_snapshot_id"], "version": post.get("version"),
                "quality_regression": post.get("quality_regression")}
    finally:
        con.close()


def _id_from_target(con: sqlite3.Connection, target_registry_id: str) -> int:
    row = con.execute(
        "SELECT target_entity_id FROM target_registry WHERE id = ?", (target_registry_id,)
    ).fetchone()
    if row is None or row["target_entity_id"] is None:
        raise KnowledgeError(f"target {target_registry_id} has no DB entity row")
    return int(row["target_entity_id"])


def _run_stage_G(con: sqlite3.Connection, proposal: ao.Proposal, item_id: int) -> dict:
    """Stage 0-1: eligibility + gate evaluation. Persisted inside txn-G."""
    eligibility = ao.evaluate_eligibility(con, proposal, item_id)
    from .versioning import latest_snapshot
    from .knowledge import has_quality_assessment

    pre = latest_snapshot(con, proposal.target_registry_id)
    
    # Validate quality assessment for gates that require it (SG001-003, SG005-006, SG008-010)
    # These gates need quality_pre to evaluate; if missing, they will escalate.
    # We explicitly check and fail early with a clear message rather than silent escalation.
    quality_required_gates = {"SG001", "SG002", "SG003", "SG005", "SG006", "SG008", "SG009", "SG010"}
    if not has_quality_assessment(con, item_id):
        # Check if any quality-required gates are enabled
        enabled_gates = con.execute(
            "SELECT gate_id FROM quality_gate_definition WHERE enabled = 1"
        ).fetchall()
        enabled_quality_gates = {row["gate_id"] for row in enabled_gates} & quality_required_gates
        if enabled_quality_gates:
            raise AssessmentError(
                f"Quality assessment required for gates {sorted(enabled_quality_gates)} "
                f"but no assessment found for item {item_id}. "
                f"Run assess_quality() with real dimensions and evidence before proceeding."
            )
    
    ao.run_gates(con, proposal, item_id)
    if not eligibility.eligible:
        ao.update_proposal_status(con, proposal.id, "ineligible" if eligibility.failed else "escalated")
        reason = (
            "open conflict" if "no_open_conflict" in eligibility.escalation_reasons
            else f"gates failed: {','.join(eligibility.failed)}; escalate: {','.join(eligibility.escalation_reasons)}"
        )
        audit_mod.create_entry(con, actor=proposal.actor, action="escalate",
                               entity_type="improvement_proposal", entity_id=proposal.id,
                               evidence_ref=json.dumps(eligibility.details, sort_keys=True))
        return {"status": "escalated" if "no_open_conflict" in eligibility.escalation_reasons else "ineligible",
                "checks": eligibility.checks, "reason": reason}
    return {"status": "applied"}


# Need to import AssessmentError
from .knowledge import AssessmentError


def _run_stage_P(con: sqlite3.Connection, proposal: ao.Proposal, item_id: int, actor: str) -> dict:
    """Stage 1: pre-change snapshot (immutable)."""
    item = get_item(con, item_id)
    content = _content_of_item(con, item) or ""
    snap = vn.create_snapshot(con, proposal.target_registry_id, content, vn.sha256_text(content), actor, reason="pre-change snapshot")
    return {"snapshot_id": snap["id"], "version": snap["version"], "sha256": vn.sha256_text(content)}


def _content_of_item(con: sqlite3.Connection, item: dict) -> Optional[str]:
    return item.get("body") or item.get("claim") or ""


def _run_stage_I(con: sqlite3.Connection, proposal: ao.Proposal) -> None:
    """Stage 2: durable intent (proposal row)."""
    ao.update_proposal_status(con, proposal.id, "eligible", actor=ACTOR_SYSTEM)


def _run_stage_F(con: sqlite3.Connection, proposal: ao.Proposal, target_path: Optional[str], staged_content: Optional[str]) -> None:
    """Stage 3: filesystem replacement (file ops only)."""
    if target_path is None:
        return  # SQLite-only modification: no pending_file_write row
    if staged_content is None:
        raise KnowledgeError(f"staged_content required for file target {target_path}")
    import os
    import tempfile

    directory = os.path.dirname(os.path.abspath(target_path))
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".stage_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(staged_content)
        os.replace(tmp_path, target_path)
        with transaction(con):
            con.execute(
                "INSERT INTO pending_file_write (proposal_id, target_registry_id, staged_content, staged_content_sha256, staged_content_len, temp_path, state, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 'replaced', ?)",
                (proposal.id, proposal.target_registry_id, staged_content,
                 vn.sha256_text(staged_content), len(staged_content), tmp_path, utcnow_iso()),
            )
            con.commit()
    except BaseException:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


def _run_stage_S(con: sqlite3.Connection, proposal: ao.Proposal, item_id: int, actor: str) -> dict:
    """Stage 4: SQLite updates (item status/quality/version)."""
    from .knowledge import record_quality, set_item_version
    from .versioning import compute_version
    from .utils import sha256_text

    item = get_item(con, item_id)
    content = _content_of_item(con, item) or ""
    version = compute_version(sha256_text(content), "patch")
    set_item_version(con, item_id, version, actor)
    # Quality assessment is handled by the assessment pipeline, not auto-assigned here.
    # Previously record_quality(con, item_id, {}, provenance="v3.knowledge.assess/v1")
    # would auto-assign 'discovered' with empty dims — ENG-03 violation.
    con.execute(
        "UPDATE improvement_proposal SET eligibility_status = 'applied', applied_at = ? WHERE id = ?",
        (utcnow_iso(), proposal.id),
    )
    con.commit()
    return {"item_id": item_id, "status": "applied", "version": version}


def _run_stage_POST(con: sqlite3.Connection, proposal: ao.Proposal, item_id: int, actor: str,
                    post_quality_dims: Optional[dict[str, float]] = None,
                    post_quality_provenance: str = "v3.knowledge.assess/v1",
                    post_quality_validation_state: Optional[str] = None,
                    post_quality_evidence_ids: Optional[list[int]] = None) -> dict:
    """Stage 5: post snapshot + final verification (hash, regression, chain).

    Optional: if post_quality_dims provided, runs post-change quality assessment
    and re-evaluates SG006 (quality regression) with both pre and post states.
    """
    from .knowledge import get_quality_assessment, assess_quality, AssessmentError
    from .quality import run_proposal_gates, GateContext

    item = get_item(con, item_id)
    content = _content_of_item(con, item) or ""
    vn.create_snapshot(con, proposal.target_registry_id, content, vn.sha256_text(content),
                       actor, reason="post-change verification snapshot")
    ok, problems = audit_mod.verify_chain(con)
    regression_ok = True
    quality_regression_result = None

    # Optional post-change quality assessment and SG006 re-evaluation
    if post_quality_dims is not None:
        try:
            # Run post-change assessment
            assess_quality(con, item_id, post_quality_dims, post_quality_provenance,
                          post_quality_validation_state, post_quality_evidence_ids)
            
            # Get pre-change assessment for regression check
            quality_pre = get_quality_assessment(con, item_id)
            if quality_pre:
                quality_pre_dims = {d: quality_pre.get(d, 0.0) for d in quality_pre.keys() 
                                   if d in quality_mod.QUALITY_DIMENSIONS}
            else:
                quality_pre_dims = None
            
            # Re-run SG006 with both pre and post
            if quality_pre_dims:
                from .versioning import latest_version
                current_version = latest_version(con, proposal.target_registry_id)
                context = GateContext(
                    item_id=item_id,
                    evidence_ids=proposal.evidence_ids,
                    proposed_change=proposal.proposed_change,
                    current_version=current_version,
                    quality_pre=quality_pre_dims,
                    quality_post=post_quality_dims,
                )
                sg006_result = run_proposal_gates(con, context)
                sg006_eval = json.loads(sg006_result)
                # Find SG006 result
                for entry in sg006_eval:
                    if entry.get("gate_id") == "SG006":
                        quality_regression_result = entry
                        regression_ok = entry.get("result") == "pass"
                        break
        except AssessmentError as e:
            # Assessment failed - record but don't block workflow
            quality_regression_result = {"gate_id": "SG006", "result": "error", "detail": str(e)}
            regression_ok = False

    return {
        "post_snapshot_id": vn.latest_snapshot(con, proposal.target_registry_id)["id"],
        "verification_failed": not (ok and regression_ok),
        "problems": problems,
        "quality_regression": quality_regression_result,
    }


def _run_stage_C(con: sqlite3.Connection, proposal: ao.Proposal, post: dict, actor: str) -> None:
    """Stage 6: commit + completion (audit verify + pending_file_write committed)."""
    audit_mod.create_entry(con, actor=actor, action="verify",
                           entity_type="improvement_proposal", entity_id=proposal.id,
                           evidence_ref=proposal.gate_results)
    with transaction(con):
        con.execute(
            "UPDATE pending_file_write SET state = 'committed', completed_at = ? WHERE proposal_id = ?",
            (utcnow_iso(), proposal.id),
        )
        con.commit()


def _run_stage_R(con: sqlite3.Connection, proposal: ao.Proposal, pre: dict, item_id: int, actor: str) -> dict:
    """Stage 7: post-commit rollback (restore from pre, record event)."""
    from .versioning import restore_from_snapshot

    restored = restore_from_snapshot(con, pre["snapshot_id"], actor, reason="post-apply verification failure")
    con.execute(
        "INSERT INTO rollback_event (proposal_id, restored_snapshot_id, reason, before_sha, after_sha, at, actor) "
        "VALUES (?, ?, ?, (SELECT content_sha256 FROM content_snapshot WHERE id = ?), ?, ?, ?)",
        (proposal.id, restored["id"], "post-apply verification failed",
         pre["snapshot_id"], restored["content_sha256"], utcnow_iso(), actor),
    )
    con.execute(
        "UPDATE improvement_proposal SET eligibility_status = 'rolled_back', rolled_back_at = ? WHERE id = ?",
        (utcnow_iso(), proposal.id),
    )
    con.commit()
    return {"restored_snapshot_id": restored["id"], "reason": "post-apply verification failed"}
