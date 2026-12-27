"""Task DAG and readiness — updated to match REAL v3_wks.db schema.

Real schema uses:
- task: id, task_key (UNIQUE), objective, class_id, priority, status (todo|doing|done|blocked|rejected), assigned_role, depends_on, expected_artifact, evidence_req, result, follow_up, created_at, updated_at
- task_dep: task_key, depends_on, kind (finish|blocks)
- event: event_key, kind, source, detail, created_at (for evidence outcomes)
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from .utils import utcnow_iso


class TaskDAG:
    def __init__(self, con: sqlite3.Connection):
        self.con = con
        # Tables already exist in v3_wks.db — no CREATE IF NOT EXISTS

    def add_task(
        self,
        task_key: str,
        objective: str,
        *,
        class_id: str | None = None,
        priority: int = 5,  # 1 = highest per real schema
        expected_artifact: str = "",
        evidence_req: str = "",
        hunt_id: str | None = None,
        parent_task: str | None = None,
        assigned_role: str | None = None,
        depends_on: list[str] | None = None,
    ) -> str:
        """Add a task to the DAG. Returns task_key.

        Re-planning is idempotent and must never lose progress: an existing
        task keeps its ``status`` (and ``result``/``follow_up``/``created_at``);
        only its descriptive fields are refreshed. ``INSERT OR REPLACE`` was
        destructive here because it reset every re-created task to ``todo``.
        """
        self.con.execute(
            """
            INSERT INTO task
            (task_key, objective, class_id, priority, status, expected_artifact,
             evidence_req, assigned_role, depends_on, result, follow_up, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'todo', ?, ?, ?, ?, NULL, NULL, ?, ?)
            ON CONFLICT(task_key) DO UPDATE SET
                objective         = excluded.objective,
                class_id          = COALESCE(excluded.class_id, task.class_id),
                priority          = excluded.priority,
                expected_artifact = excluded.expected_artifact,
                evidence_req      = excluded.evidence_req,
                assigned_role     = COALESCE(excluded.assigned_role, task.assigned_role),
                depends_on        = excluded.depends_on,
                updated_at        = excluded.updated_at
            """,
            (
                task_key,
                objective,
                class_id,
                priority,
                expected_artifact,
                evidence_req,
                assigned_role,
                json.dumps(depends_on or []),
                utcnow_iso(),
                utcnow_iso(),
            ),
        )
        if depends_on:
            for dep in depends_on:
                self.con.execute(
                    "INSERT OR IGNORE INTO task_dep (task_key, depends_on, kind) VALUES (?, ?, 'finish')",
                    (task_key, dep),
                )
        self.con.commit()
        return task_key

    def get_task(self, task_key: str) -> dict[str, Any] | None:
        row = self.con.execute(
            "SELECT * FROM task WHERE task_key = ?", (task_key,)
        ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["depends_on"] = json.loads(d.get("depends_on") or "[]")
        return d

    def set_status(self, task_key: str, status: str) -> None:
        """Map internal status to real schema values."""
        # Map our internal statuses to real schema
        status_map = {
            "ready": "todo",
            "running": "doing",
            "completed": "done",
            "failed": "rejected",
            "blocked": "blocked",
        }
        real_status = status_map.get(status, status)
        self.con.execute(
            "UPDATE task SET status = ?, updated_at = ? WHERE task_key = ?",
            (real_status, utcnow_iso(), task_key),
        )
        self.con.commit()

    def refresh_readiness(self) -> None:
        """Compute ready/blocked status for all tasks based on dependencies.

        A task is 'todo' if all its dependencies are 'done'.
        A task is 'blocked' if any dependency is 'rejected' or 'doing'.

        Only the *derived* state ``blocked`` is recomputed. ``doing`` and
        terminal states (``done``/``rejected``) are authoritative and are never
        reset; the previous implementation reset every non-terminal task to
        ``todo``, which erased in-flight work and contributed to the stale-run
        backlog.
        """
        # Only a derived block is reset; an in-flight task stays in-flight.
        self.con.execute(
            "UPDATE task SET status = 'todo', updated_at = ? WHERE status = 'blocked'",
            (utcnow_iso(),)
        )

        # Mark blocked tasks: any dependency is 'doing' or 'rejected'
        blocked = self.con.execute("""
            SELECT DISTINCT t.task_key
            FROM task t
            JOIN task_dep d ON d.task_key = t.task_key
            JOIN task dep ON dep.task_key = d.depends_on
            WHERE dep.status IN ('doing', 'rejected')
              AND t.status = 'todo'
        """).fetchall()
        for row in blocked:
            self.con.execute(
                "UPDATE task SET status = 'blocked', updated_at = ? WHERE task_key = ?",
                (utcnow_iso(), row["task_key"]),
            )

        self.con.commit()

    def rank(self, hunt_id: str | None = None) -> list[dict[str, Any]]:
        """Rank tasks by live priority: evidence-based, not declared number.

        Priority factors (lower priority number = higher priority per real schema):
        - Base priority (declared, 1=highest)
        - Is recon.http (reaches application): -3 (bonus)
        - Is validation: -2
        - Is skill.resolve: -1
        - Unblocked: -1
        - Evidence-driven adjustment: failures increase priority (deprioritize), successes decrease
        """
        sql = """
            SELECT t.*,
                   CASE
                     WHEN t.task_key LIKE '%.recon.http' THEN -3
                     WHEN t.task_key LIKE '%.validate%' THEN -2
                     WHEN t.task_key LIKE '%.skill.resolve' THEN -1
                     ELSE 0
                   END as role_bonus,
                   CASE WHEN t.status = 'todo' THEN -1 ELSE 0 END as unblocked,
                   COALESCE(ev.success_count, 0) as success_count,
                   COALESCE(ev.failure_count, 0) as failure_count
            FROM task t
            LEFT JOIN (
                SELECT task_key,
                       SUM(CASE WHEN json_extract(detail, '$.success') = 1 THEN 1 ELSE 0 END) as success_count,
                       SUM(CASE WHEN json_extract(detail, '$.success') = 0 THEN 1 ELSE 0 END) as failure_count
                FROM event WHERE kind = 'task_result' GROUP BY task_key
            ) ev ON ev.task_key = t.task_key
        """
        args = []
        if hunt_id:
            sql += " WHERE t.task_key LIKE ?"
            args.append(f"hunt.{hunt_id}.%")
        sql += " ORDER BY (t.priority + role_bonus + unblocked + (failure_count * 2) - (success_count * 1)) ASC, t.created_at"

        rows = self.con.execute(sql, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["depends_on"] = json.loads(d.get("depends_on") or "[]")
            # Compute live priority (lower = higher priority)
            # Evidence adjustment: each failure adds 2, each success subtracts 1
            evidence_adj = (d.get("failure_count", 0) * 2) - (d.get("success_count", 0) * 1)
            live_prio = d["priority"] + d["role_bonus"] + d["unblocked"] + evidence_adj
            d["live_priority"] = live_prio
            d["evidence_adjustment"] = evidence_adj
            out.append(d)
        return out


def refresh_readiness(con: sqlite3.Connection) -> None:
    """Module-level function for compatibility."""
    TaskDAG(con).refresh_readiness()


def rank(con: sqlite3.Connection, hunt_id: str | None = None) -> list[dict[str, Any]]:
    return TaskDAG(con).rank(hunt_id)