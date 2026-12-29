"""Persistent checkpoint and crash recovery for hunt loop.

Every major execution stage persists state to disk before the next stage runs.
On crash, `resume_from_checkpoint(hunt_id)` reloads the last persisted state
and continues from there — never repeating dangerous or unnecessary operations.

Uses the existing v3_wks.db tables (hunt, hunt_transition, task, agent_run,
evidence, hypothesis, finding, finding_state, scope_observation) — no new
schema. Checkpoint rows are stored in the existing `event` table.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from lib.utils import utcnow_iso

CHECKPOINT_KIND = "hunt_checkpoint"
CHECKPOINT_STAGES = (
    "scope_preflight",
    "skill_gate",
    "variant_test",
    "evidence_capture",
    "fp_gate",
    "writeback",
    "learn_from_hunt",
    "hunt_score",
)


def utcnow_iso_z() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds") + "Z"


class CheckpointStore:
    """Persists hunt stage checkpoints to the `event` table in v3_wks.db."""

    def __init__(self, con: sqlite3.Connection, hunt_id: str):
        self.con = con
        self.hunt_id = hunt_id

    def save(self, stage: str, state: dict[str, Any]) -> None:
        """Persist a checkpoint after a stage completes. Idempotent.

        Uses the REAL v3_wks.db `event` schema:
          event_key (PK), kind, source, payload_json, created_at, ...
        The real table has NO hunt_id column, so hunt_id is embedded in the
        payload_json and indexed by source (the hunt_id carries it).
        """
        event_key = f"ckpt.{self.hunt_id}.{stage}"
        payload = {
            "hunt_id": self.hunt_id,
            "stage": stage,
            "state": state,
            "saved_at": utcnow_iso_z(),
        }
        self.con.execute(
            """
            INSERT INTO event (event_key, kind, source, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(event_key) DO UPDATE SET
                kind = excluded.kind,
                source = excluded.source,
                payload_json = excluded.payload_json,
                created_at = excluded.created_at
            """,
            (
                event_key,
                CHECKPOINT_KIND,
                f"orch.hunt_loop.checkpoint.{self.hunt_id}",
                json.dumps(payload, default=str),
                utcnow_iso_z(),
            ),
        )
        self.con.commit()

    def _hunt_events(self) -> list[sqlite3.Row]:
        """All checkpoint events for this hunt (matched by source prefix)."""
        rows = self.con.execute(
            """
            SELECT id, event_key, kind, source, payload_json, created_at
            FROM event
            WHERE source = ? AND kind = ?
            ORDER BY created_at
            """,
            (f"orch.hunt_loop.checkpoint.{self.hunt_id}", CHECKPOINT_KIND),
        ).fetchall()
        return rows

    def load(self, stage: str | None = None) -> dict[str, Any] | None:
        """Load the latest checkpoint for a hunt, or for a specific stage."""
        if stage:
            event_key = f"ckpt.{self.hunt_id}.{stage}"
            row = self.con.execute(
                "SELECT payload_json FROM event WHERE event_key=? AND kind=?",
                (event_key, CHECKPOINT_KIND),
            ).fetchone()
        else:
            rows = self._hunt_events()
            if not rows:
                return None
            row = rows[-1]
        if not row:
            return None
        try:
            return json.loads(row["payload_json"])
        except (json.JSONDecodeError, TypeError):
            return None

    def completed_stages(self) -> list[str]:
        """Return list of stages that have checkpoints."""
        stages: list[str] = []
        for r in self._hunt_events():
            try:
                d = json.loads(r["payload_json"])
                stages.append(d.get("stage", ""))
            except (json.JSONDecodeError, TypeError):
                pass
        return stages

    def clear(self) -> None:
        """Remove all checkpoints for a hunt (called on successful completion)."""
        self.con.execute(
            "DELETE FROM event WHERE source = ? AND kind = ?",
            (f"orch.hunt_loop.checkpoint.{self.hunt_id}", CHECKPOINT_KIND),
        )
        self.con.commit()


class CrashRecovery:
    """Crash recovery: resume a hunt from its last persisted checkpoint.

    Guarantees:
      - Never repeats a stage that already has a checkpoint.
      - Never bypasses scope, skill gate, or FP gate.
      - Never re-executes a writeback that already succeeded.
    """

    def __init__(self, con: sqlite3.Connection, hunt_id: str):
        self.con = con
        self.hunt_id = hunt_id
        self.store = CheckpointStore(con, hunt_id)

    def last_completed_stage(self) -> str | None:
        stages = self.store.completed_stages()
        return stages[-1] if stages else None

    def resume_point(self) -> dict[str, Any]:
        """Determine where to resume. Returns {stage, state, skip_stages}."""
        last = self.last_completed_stage()
        if last is None:
            return {"stage": "scope_preflight", "state": None, "skip_stages": []}

        all_stages = list(CHECKPOINT_STAGES)
        try:
            idx = all_stages.index(last)
        except ValueError:
            return {"stage": "scope_preflight", "state": None, "skip_stages": []}

        skip_stages = all_stages[: idx + 1]
        next_stage = all_stages[idx + 1] if idx + 1 < len(all_stages) else None
        state = self.store.load(last)

        return {
            "stage": next_stage or "complete",
            "state": state,
            "skip_stages": skip_stages,
        }

    def mark_complete(self) -> None:
        """Clear checkpoints after a hunt completes successfully."""
        self.store.clear()


def recover_pending_write(con: sqlite3.Connection, task_key: str) -> dict[str, Any]:
    """§26 recovery: inspect pending agent_run for a task, decide retry/pivot/escalate.

    Returns recovery strategies ordered by safety. Never auto-escalates past
    authorization gates.
    """
    row = con.execute(
        "SELECT status, last_error, attempts, output_json FROM agent_run WHERE run_key=?",
        (f"run-{task_key}",),
    ).fetchone()
    if not row:
        return {"strategies": ["retry"], "reason": "no prior run found"}

    attempts = row["attempts"] or 0
    error = row["last_error"]
    status = row["status"]

    if status == "doing" and attempts < 3:
        return {"strategies": ["retry"], "reason": f"in-flight run, {attempts} attempt(s)"}
    if attempts >= 3:
        return {"strategies": ["pivot", "escalate"], "reason": f"exhausted {attempts} retries"}
    if status == "failed":
        return {"strategies": ["pivot"], "reason": f"previous failure: {error}"}
    return {"strategies": ["retry"], "reason": "unknown state, safe to retry"}