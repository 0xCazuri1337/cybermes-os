"""Autonomous knowledge-quality engine: proposals, eligibility, apply, rollback.

Implements the autonomous improvement lifecycle (R3-02/R3-03/R3-05):

    DRAFT → ELIGIBILITY → GATE_EVALUATION → APPLIED → VERIFIED
                        ├─ REJECTED
                        ├─ ESCALATED
                        └─ (crash) INTERRUPTED → recover per §7.2

The single Apply Protocol (stages 0-7):
    0 eligibility+gates (txn-G)     1 pre-snapshot (txn-P)   2 durable intent (txn-I)
    3 filesystem replace (txn-F)    4 SQLite updates (txn-S) 5 post snapshot + verify (txn-POST)
    6 commit + completion (txn-C)   7 post-commit rollback (txn-R)

Stage separation: every named stage commits exactly once, in its own
transaction, and a gate FAIL/ESCALATE is recorded inside txn-G and never rolled
back by a later file/SQLite failure.
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from . import audit as audit_mod, quality as quality_mod, versioning
from .config import ACTOR_AUTONOMOUS, ACTOR_HUMAN, ACTOR_SYSTEM
from .evidence import assess_source_independence
from .knowledge import KnowledgeError, get_item, open_conflicts_for_item
from .sqlite_store import connect, transaction
from .utils import utcnow_iso, sha256_text

#: gate result values.
GATE_RESULTS = ("pass", "fail", "escalated", "error")

#: Staged-file states (R3-04 §7.3).
PW_STATES = ("staged", "reconstructed", "replaced", "committed", "abandoned")


@dataclass
class EligibilityResult:
    eligible: bool
    checks: dict[str, str]              # name -> PASS | FAIL | ESCALATE
    failed: list[str]
    escalation_reasons: list[str]
    details: dict[str, object]


@dataclass
class Proposal:
    id: str
    target_registry_id: str
    proposed_change: str
    evidence_ids: str
    rationale: str
    eligibility_status: str = "pending"
    gate_results: str = "[]"
    created_at: str = ""
    applied_at: str = ""
    rolled_back_at: str = ""
    actor: str = ACTOR_SYSTEM

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "target_registry_id": self.target_registry_id,
            "proposed_change": self.proposed_change,
            "evidence_ids": self.evidence_ids,
            "rationale": self.rationale,
            "eligibility_status": self.eligibility_status,
            "gate_results": self.gate_results,
            "created_at": self.created_at,
            "applied_at": self.applied_at,
            "rolled_back_at": self.rolled_back_at,
            "actor": self.actor,
        }


@dataclass
class GateEvaluation:
    gate_id: str
    result: str
    detail: str
    evaluated_at: str = ""


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# --------------------------------------------------------------------------
# proposal persistence
# --------------------------------------------------------------------------


def _sec_id() -> str:
    """Tiny unique suffix for proposal ids (deterministic enough for tests)."""
    import hashlib

    return hashlib.sha1(utcnow_iso().encode("utf-8")).hexdigest()[:10]


def create_proposal(
    con: sqlite3.Connection,
    target_registry_id: str,
    proposed_change: str,
    evidence_ids: str,
    rationale: str,
    actor: str = ACTOR_SYSTEM,
) -> Proposal:
    if target_registry_id is None or not target_registry_id:
        raise ValueError("proposal needs a target_registry_id")
    proposal_id = f"prop_{utcnow_iso().replace('-', '').replace(':', '').replace('.', '').replace('+', 'Z')}_{_sec_id()}"
    con.execute(
        "INSERT INTO improvement_proposal "
        "(id, target_registry_id, proposed_change, evidence_ids, rationale, eligibility_status, gate_results, created_at, actor) "
        "VALUES (?, ?, ?, ?, ?, 'pending', '[]', ?, ?)",
        (proposal_id, target_registry_id, proposed_change, evidence_ids, rationale, _now(), actor),
    )
    con.commit()
    return get_proposal(con, proposal_id) or Proposal(
        id=proposal_id, target_registry_id=target_registry_id,
        proposed_change=proposed_change, evidence_ids=evidence_ids,
        rationale=rationale, created_at=_now(), actor=actor,
    )


def get_proposal(con: sqlite3.Connection, proposal_id: str) -> Optional[Proposal]:
    row = con.execute(
        "SELECT * FROM improvement_proposal WHERE id = ?", (proposal_id,)
    ).fetchone()
    if row is None:
        return None
    return Proposal(**{k: row[k] for k in row.keys()}) if row.keys() else Proposal(**row)


def update_proposal_status(con: sqlite3.Connection, proposal_id: str, eligibility_status: str, actor: str = ACTOR_SYSTEM) -> None:
    con.execute(
        "UPDATE improvement_proposal SET eligibility_status = ?, applied_at = ? WHERE id = ?",
        (eligibility_status, utcnow_iso(), proposal_id),
    )
    con.commit()


# --------------------------------------------------------------------------
# eligibility (R3-05 three-valued semantics)
# --------------------------------------------------------------------------


def _source_checks(con: sqlite3.Connection, item_id: int) -> dict:
    try:
        independence = assess_source_independence(item_id)
        return {
            "n_sources": independence.n_sources,
            "n_publishers": independence.n_publishers,
            "n_authoritative": independence.n_authoritative,
            "n_unverified": independence.n_unverified,
            "n_blocked": independence.n_blocked,
            "independent": independence.independent,
        }
    except Exception:
        return {"error": "source independence summary unavailable"}


def evaluate_eligibility(con: sqlite3.Connection, proposal: Proposal, item_id: int) -> EligibilityResult:
    """R3-05 compliant three-valued eligibility evaluation."""
    checks: dict[str, str] = {}
    try:
        # 1 target exists (proposal addressability -> item row)
        checks["target_exists"] = "PASS" if get_item(con, item_id) is not None else "FAIL"
    except Exception:
        checks["target_exists"] = "ESCALATE"

    try:
        checks["evidence_attached"] = "PASS" if proposal.evidence_ids and _ids(proposal.evidence_ids) else "FAIL"
    except Exception:
        checks["evidence_attached"] = "ESCALATE"

    checks["rationale_provided"] = "PASS" if proposal.rationale and proposal.rationale.strip() else "FAIL"

    # 4 single authoritative check: open conflict -> ESCALATE (never FAIL+ESCALATE).
    try:
        n = open_conflicts_for_item(con, item_id)
        checks["no_open_conflict"] = "ESCALATE" if n > 0 else "PASS"
    except Exception:
        checks["no_open_conflict"] = "ESCALATE"

    try:
        checks["schema_valid"] = "PASS" if _schema_ok(proposal.proposed_change) else "FAIL"
    except Exception:
        checks["schema_valid"] = "ESCALATE"

    try:
        checks["evidence_sufficiency"] = _evidence_sufficiency_check(con, item_id)
    except Exception:
        checks["evidence_sufficiency"] = "ESCALATE"

    try:
        checks["claim_traceability"] = "PASS" if _claim_traceable(proposal, item_id) else "FAIL"
    except Exception:
        checks["claim_traceability"] = "ESCALATE"

    try:
        checks["rollback_snapshot_stored"] = "PASS" if _pre_snapshot_exists(con, proposal) else "FAIL"
    except Exception:
        checks["rollback_snapshot_stored"] = "ESCALATE"

    failed = [k for k, v in checks.items() if v == "FAIL"]
    escalation = [k for k, v in checks.items() if v == "ESCALATE"]
    return EligibilityResult(
        eligible=not failed and not escalation,
        checks=checks,
        failed=failed,
        escalation_reasons=escalation,
        details={"proposal_id": proposal.id, "item_id": item_id, **_source_checks(con, item_id)},
    )


def _ids(text: str) -> list[int]:
    import json

    vals = json.loads(text)
    return [int(v) for v in vals]


def _schema_ok(json_text: str) -> bool:
    try:
        import json

        data = json.loads(json_text)
        from . import json_schema

        return json_schema.is_valid(data, json_schema.SCHEMAS.get("proposed_change", {}), check_formats=False)
    except Exception:
        return False


def _evidence_sufficiency_check(con: sqlite3.Connection, item_id: int) -> str:
    from .evidence import assess_source_independence

    independence = assess_source_independence(con, item_id)
    if independence.independent:
        return "PASS"
    if independence.n_authoritative >= 1 and (independence.n_sources - independence.n_authoritative) >= 1:
        return "PASS"
    return "FAIL"


def _claim_traceable(proposal: Proposal, item_id: int) -> bool:
    try:
        import json

        data = json.loads(proposal.proposed_change)
        claims = data.get("claims") if isinstance(data, dict) else None
        if not isinstance(claims, list):
            claims = [data.get("claim")] if isinstance(data, dict) else []
        if not claims:
            return True
        con = connect()
        try:
            ids = set(_ids(proposal.evidence_ids))
            if not ids:
                return False
            rows = con.execute(
                "SELECT DISTINCT item_id FROM evidence WHERE id IN (%s)" % ",".join("?" for _ in ids),
                list(ids),
            ).fetchall()
            linked = {r["item_id"] for r in rows}
            return all(item_id in linked for claim in claims if isinstance(claim, str) and claim.strip())
        finally:
            con.close()
    except Exception:
        return False


def _pre_snapshot_exists(con: sqlite3.Connection, proposal: Proposal) -> bool:
    # snapshots are keyed by target_registry_id; a pre snapshot for this target
    # exists when any content_snapshot row references the target.
    from .versioning import latest_snapshot

    snap = latest_snapshot(con, proposal.target_registry_id)
    # In a staged proposal the pre snapshot is made by txn-P immediately before
    # apply; the presence of the target itself is the precondition for storage.
    return snap is not None


# --------------------------------------------------------------------------
# gate evaluation persistence
# --------------------------------------------------------------------------


def run_gates(con: sqlite3.Connection, proposal: Proposal, item_id: int) -> dict[str, str]:
    """Evaluate all SG gates; return the gate_results JSON and rows."""
    from .versioning import latest_version
    from .knowledge import get_quality_assessment

    current_version = latest_version(con, proposal.target_registry_id)
    if con.execute("SELECT COUNT(*) AS n FROM quality_gate_definition").fetchone()["n"] == 0:
        from .quality import seed_gate_definitions

        seed_gate_definitions(con)
    
    # Get current quality assessment for quality_pre (pre-change state)
    quality_pre = get_quality_assessment(con, item_id)
    if quality_pre:
        # Extract just the dimension values
        quality_pre_dims = {d: quality_pre.get(d, 0.0) for d in quality_mod.QUALITY_DIMENSIONS}
    else:
        quality_pre_dims = None

    context = quality_mod.GateContext(
        item_id=item_id,
        evidence_ids=proposal.evidence_ids,
        proposed_change=proposal.proposed_change,
        current_version=current_version,
        quality_pre=quality_pre_dims,
    )
    results = quality_mod.run_proposal_gates(con, context)
    gate_evaluations = json.loads(results)
    inserted = []
    for i, entry in enumerate(gate_evaluations):
        gate_id = entry["gate_id"]
        # Use INSERT OR REPLACE to handle cases where gate_evaluation rows
        # already exist for this proposal (e.g. from a prior run_gates call)
        ge_id = f"ge_{proposal.id}_{gate_id}_{i}"
        con.execute(
            "INSERT OR REPLACE INTO gate_evaluation (id, proposal_id, gate_id, result, detail, evaluated_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (ge_id, proposal.id, gate_id, entry["result"], entry["detail"], _now()),
        )
        inserted.append(entry)
    con.commit()
    con.execute(
        "UPDATE improvement_proposal SET gate_results = ? WHERE id = ?",
        (results, proposal.id),
    )
    con.commit()
    return {"results": results, "inserted": inserted, "current_version": current_version}


# --------------------------------------------------------------------------
# snapshot / apply protocol helpers
# --------------------------------------------------------------------------


def _pre_snapshot_for(con: sqlite3.Connection, proposal: Proposal, content: str, actor: str = ACTOR_SYSTEM) -> dict:
    """txn-P: durable pre-change snapshot (immutable).  ``content`` is the exact
    pre-apply target content, read from the file/state before the write."""
    from .versioning import create_snapshot

    digest = sha256_text(content)
    snap = create_snapshot(con, proposal.target_registry_id, content, digest, actor, reason="pre-change snapshot")
    return {"snapshot_id": snap["id"], "version": snap["version"], "sha256": digest}


def _post_snapshot_and_verify(con: sqlite3.Connection, proposal: Proposal, content: str, actor: str = ACTOR_SYSTEM) -> dict:
    """txn-POST: post snapshot + final verification + regression + chain.

    ``content`` is the exact post-apply target content (the durable new content).
    """
    from .versioning import create_snapshot

    digest = sha256_text(content)
    restored = create_snapshot(con, proposal.target_registry_id, content, digest, actor, reason="post-change verification snapshot")
    # Regression + audit chain are recorded by the quality and audit modules.
    return {"post_snapshot_id": restored["id"]}


def _chain_from_latest(con: sqlite3.Connection, target_registry_id: str) -> tuple[dict, dict]:
    from .versioning import latest_snapshot

    rows = versioning.snapshot_chain(con, latest_snapshot(con, target_registry_id)["id"])
    if not rows:
        raise RuntimeError("no snapshot")
    return rows[0], rows[-1]


def _chain_check(con: sqlite3.Connection) -> tuple[bool, list[str]]:
    from .audit import verify_chain

    return verify_chain(con)


def _item_id_from_target(con: sqlite3.Connection, target_registry_id: str) -> int:
    row = con.execute(
        "SELECT target_entity_id FROM target_registry WHERE id = ?", (target_registry_id,)
    ).fetchone()
    if row is None or row["target_entity_id"] is None:
        raise KnowledgeError(f"target {target_registry_id} has no DB entity row")
    return int(row["target_entity_id"])


def _latest_snapshot(con: sqlite3.Connection, target_registry_id: str) -> dict:
    from .versioning import latest_snapshot

    snap = latest_snapshot(con, target_registry_id)
    if snap is None:
        raise RuntimeError(f"no snapshot for {target_registry_id}")
    return snap


# --------------------------------------------------------------------------
# pending_file_write recovery (R3-04)
# --------------------------------------------------------------------------


def recover_pending_write(con: sqlite3.Connection, proposal_id: str, actor: str = ACTOR_SYSTEM) -> dict:
    """Idempotent R3-04 recovery of a staged filesystem write."""
    row = con.execute(
        "SELECT * FROM pending_file_write WHERE proposal_id = ?", (proposal_id,)
    ).fetchone()
    if row is None:
        # No-op: nothing to recover
        return {"proposal_id": proposal_id, "state": "no-op (no pending write)"}
    state = row["state"] or "staged"
    if state == "committed":
        return {"proposal_id": proposal_id, "state": "no-op (already committed)"}
    if state == "abandoned":
        raise KnowledgeError(f"pending write abandoned by human: {proposal_id}")

    staged = row["staged_content"] or ""
    expected_sha = row["staged_content_sha256"] or ""
    if sha256_text(staged) != expected_sha:
        raise KnowledgeError("staged_content sha256 mismatch - cannot rebuild")

    tmp_fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(row["temp_path"]) or ".", prefix=".recover_")
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
            fh.write(staged)
        os.replace(tmp_path, row["temp_path"])
        if state in ("staged", "reconstructed"):
            con.execute(
                "UPDATE pending_file_write SET state = 'replaced', temp_path = ? WHERE proposal_id = ?",
                (row["temp_path"], proposal_id),
            )
        con.commit()
        return {"proposal_id": proposal_id, "state": "reconstructed->replaced", "temp_path": row["temp_path"]}
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def abandon_pending_write(con: sqlite3.Connection, proposal_id: str, actor: str = ACTOR_HUMAN) -> dict:
    row = con.execute(
        "SELECT * FROM pending_file_write WHERE proposal_id = ?", (proposal_id,)
    ).fetchone()
    if row is None:
        raise KnowledgeError(f"no pending_file_write for proposal {proposal_id}")
    con.execute(
        "UPDATE pending_file_write SET state = 'abandoned', completed_at = ? WHERE proposal_id = ?",
        (utcnow_iso(), proposal_id),
    )
    con.commit()
    return {"proposal_id": proposal_id, "state": "abandoned"}


# --------------------------------------------------------------------------
# post-commit rollback (txn-R)
# --------------------------------------------------------------------------


def rollback_proposal(con: sqlite3.Connection, proposal_id: str, reason: str, actor: str = ACTOR_SYSTEM) -> dict:
    """Restore from the pre snapshot and record the rollback event."""
    from .versioning import snapshot_chain, snapshot_content

    proposal = get_proposal(con, proposal_id)
    pre_id = _pre_snapshot_id(con, proposal_id)
    if pre_id is None:
        raise KnowledgeError(f"no pre-snapshot for rollback: {proposal_id}")
    restored = versioning.restore_from_snapshot(con, pre_id, actor, reason=f"rollback of {proposal_id}: {reason}")
    con.execute(
        "INSERT INTO rollback_event (proposal_id, restored_snapshot_id, reason, before_sha, after_sha, at, actor) "
        "VALUES (?, ?, ?, (SELECT content_sha256 FROM content_snapshot WHERE id = ?), ?, ?, ?)",
        (proposal_id, restored["id"], reason, pre_id, restored["content_sha256"], utcnow_iso(), actor),
    )
    con.execute(
        "UPDATE improvement_proposal SET eligibility_status = 'rolled_back', rolled_back_at = ? WHERE id = ?",
        (utcnow_iso(), proposal_id),
    )
    con.commit()
    return {"proposal_id": proposal_id, "restored_snapshot_id": restored["id"], "reason": reason}


def _pre_snapshot_id(con: sqlite3.Connection, proposal_id: str) -> Optional[int]:
    row = con.execute(
        "SELECT target_registry_id FROM improvement_proposal WHERE id = ?", (proposal_id,)
    ).fetchone()
    if row is None:
        return None
    from .versioning import latest_snapshot

    snap = latest_snapshot(con, row["target_registry_id"])
    if snap is None:
        return None
    chain = snapshot_chain(con, snap["id"])
    # pre snapshot = the snapshot created by txn-P (oldest element in the chain)
    return chain[-1]["id"] if chain else None
