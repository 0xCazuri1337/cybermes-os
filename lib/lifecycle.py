"""Finding lifecycle — updated to match REAL v3_wks.db schema.

Real schema:
  finding_state(finding_key PRIMARY KEY, lifecycle TEXT, levels_failed TEXT, evidence_refs TEXT, changed_by TEXT, reason TEXT, at TEXT)
  finding_transition(seq, finding_key, from_state, to_state, levels_failed, evidence_refs, changed_by, reason, at)
  revalidation_queue(rq_key PRIMARY KEY, hunt_id, finding_key, reason, levels_failed, evidence_ids, state, queued_at, resolved_at)
  finding has hunt_id, validator_run, status, validation_json, etc.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Optional

from .utils import utcnow_iso


# ---------------------------------------------------------------------------
# Finding states (linear progression with revalidation branches)
# ---------------------------------------------------------------------------

FINDING_STATES = (
    "OBSERVED",          # initial observation, no disproof yet
    "CANDIDATE",         # has disproof, ready for testing
    "TESTING",           # active validation attempt
    "VALIDATED",         # passed final gate (L1-L6)
    "REJECTED",          # failed validation, disproof confirmed
    "DUPLICATE",         # duplicate of canonical finding
)

# Legal transitions: from -> allowed to states
TRANSITIONS = {
    "OBSERVED": ("CANDIDATE", "REJECTED", "DUPLICATE"),
    "CANDIDATE": ("TESTING", "VALIDATED", "REJECTED", "DUPLICATE", "OBSERVED"),
    "TESTING": ("VALIDATED", "REJECTED", "CANDIDATE", "DUPLICATE"),
    "VALIDATED": ("REJECTED", "DUPLICATE"),  # revalidation can demote
    "REJECTED": ("CANDIDATE", "DUPLICATE"),  # new evidence can revive
    "DUPLICATE": (),  # terminal
}

# Validation levels (L1-L6)
VALIDATION_LEVELS = (
    "L1_STRUCTURAL",      # finding row complete, evidence linked
    "L2_LOGICAL",         # hypothesis internally consistent
    "L3_REPRODUCTION",    # independent reproduction succeeds
    "L4_INDEPENDENT",     # validator holds different role (oracle)
    "L5_EVIDENCE",        # evidence quality gate passes
    "L6_IMPACT",          # impact demonstrated (not just replay)
)

REQUIRED_FOR_VALIDATED = ("L1_STRUCTURAL", "L2_LOGICAL", "L3_REPRODUCTION", "L4_INDEPENDENT", "L5_EVIDENCE")


# ---------------------------------------------------------------------------
# FindingLifecycle — the state machine
# ---------------------------------------------------------------------------


class FindingLifecycle:
    def __init__(self, con: sqlite3.Connection, hunt_id: str):
        self.con = con
        self.hunt_id = hunt_id
        # Tables already exist in v3_wks.db — no CREATE IF NOT EXISTS

    def state(self, finding_key: str) -> str:
        """Current state of a finding (reads finding_state.lifecycle)."""
        row = self.con.execute(
            "SELECT lifecycle FROM finding_state WHERE finding_key = ?", (finding_key,)
        ).fetchone()
        if row is None:
            return "OBSERVED"
        return row["lifecycle"]

    def transition(
        self,
        finding_key: str,
        to_state: str,
        *,
        reason: str = "",
        levels_failed: list[str] | None = None,
        levels_passed: list[str] | None = None,
        changed_by: str = "orch.hunting",
        canonical_id: str | None = None,
        validator_run: str | None = None,
        confidence: float | None = None,
        priority: int | None = None,
    ) -> dict[str, Any]:
        """Transition finding to a new state. Enforces legal transitions."""
        from_state = self.state(finding_key)
        if from_state == to_state:
            return {"finding_key": finding_key, "state": to_state, "changed": False}

        legal = TRANSITIONS.get(from_state, ())
        if to_state not in legal:
            raise ValueError(
                f"illegal transition {from_state} -> {to_state}; legal: {legal}"
            )

        # finding_state only stores: lifecycle, levels_failed, evidence_refs, changed_by, reason, at
        # We'll serialize levels_failed as JSON; levels_passed is not stored in this schema
        failed_json = json.dumps(levels_failed or [])
        evidence_refs_json = json.dumps([])  # Not tracked in this path

        with self.con:
            # Update finding_state
            self.con.execute(
                """
                INSERT OR REPLACE INTO finding_state
                (finding_key, lifecycle, levels_failed, evidence_refs, changed_by, reason, at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (finding_key, to_state, failed_json, evidence_refs_json, changed_by, reason, utcnow_iso()),
            )
            # Record transition in finding_transition
            self.con.execute(
                """
                INSERT INTO finding_transition
                (finding_key, from_state, to_state, levels_failed, evidence_refs, changed_by, reason, at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (finding_key, from_state, to_state, failed_json, evidence_refs_json, changed_by, reason, utcnow_iso()),
            )
            # Also update finding table's status and validator_run
            update_fields = ["status = ?", "updated_at = ?"]
            update_values = [to_state.lower(), utcnow_iso()]
            if validator_run:
                update_fields.append("validator_run = ?")
                update_values.append(validator_run)
            update_values.append(finding_key)
            self.con.execute(
                f"UPDATE finding SET {', '.join(update_fields)} WHERE finding_key = ?",
                update_values,
            )

        return {"finding_key": finding_key, "from": from_state, "to": to_state, "changed": True}

    def queue_revalidation(
        self,
        finding_key: str,
        *,
        reason: str,
        levels_failed: list[str],
        evidence_ids: list[int],
    ) -> dict[str, Any]:
        """Queue a finding for revalidation (weak evidence path §37)."""
        rq_key = f"rq_{finding_key}_{utcnow_iso().replace(':','').replace('-','')[:14]}"
        with self.con:
            self.con.execute(
                """
                INSERT INTO revalidation_queue
                (rq_key, hunt_id, finding_key, reason, levels_failed, evidence_ids, state, queued_at)
                VALUES (?, ?, ?, ?, ?, ?, 'queued', ?)
                """,
                (
                    rq_key,
                    self.hunt_id,
                    finding_key,
                    reason,
                    json.dumps(levels_failed),
                    json.dumps(evidence_ids),
                    utcnow_iso(),
                ),
            )
        return {"queue_id": rq_key, "finding_key": finding_key, "status": "queued"}

    def summary(self) -> dict[str, Any]:
        """Counts by state for this hunt."""
        # finding_state does NOT have hunt_id - join via finding.hunt_id
        rows = self.con.execute(
            "SELECT fs.lifecycle as state, COUNT(*) as c FROM finding_state fs JOIN finding f ON f.finding_key = fs.finding_key WHERE f.hunt_id = ? GROUP BY fs.lifecycle",
            (self.hunt_id,),
        ).fetchall()
        return {r["state"]: r["c"] for r in rows}

    def changes(self) -> list[dict[str, Any]]:
        """Recorded target behaviour changes (for REVISIT decisions)."""
        # behaviour_change table doesn't exist; return empty list
        return []

    def record_change(
        self,
        kind: str,
        subject: str,
        after: dict[str, Any],
        impact: str,
        preserved: str,
        rebuilt: list[str],
    ) -> None:
        # behaviour_change table doesn't exist; log via runtime instead
        pass