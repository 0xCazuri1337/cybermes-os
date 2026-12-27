"""Persistence layer for hunting operations — updated to match REAL v3_wks.db schema."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Optional

from .utils import utcnow_iso, sha256_text


def add_task(
    con: sqlite3.Connection,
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
    """Add a task to the task DAG."""
    from .dag import TaskDAG
    TaskDAG(con).add_task(
        task_key, objective,
        class_id=class_id, priority=priority,
        expected_artifact=expected_artifact, evidence_req=evidence_req,
        hunt_id=hunt_id, parent_task=parent_task, assigned_role=assigned_role,
        depends_on=depends_on,
    )
    return task_key


def get_task(con: sqlite3.Connection, task_key: str) -> dict[str, Any] | None:
    from .dag import TaskDAG
    return TaskDAG(con).get_task(task_key)


def set_status(con: sqlite3.Connection, task_key: str, status: str) -> None:
    from .dag import TaskDAG
    TaskDAG(con).set_status(task_key, status)


def refresh_readiness(con: sqlite3.Connection) -> None:
    from .dag import refresh_readiness
    refresh_readiness(con)


def rank(con: sqlite3.Connection, hunt_id: str | None = None) -> list[dict[str, Any]]:
    from .dag import rank
    return rank(con, hunt_id)


def findings(con: sqlite3.Connection, status: str | None = None, hunt_id: str | None = None) -> list[dict[str, Any]]:
    """Get findings, optionally filtered by status and hunt_id.

    Note: finding_state.lifecycle is the state column (not 'state'),
    and finding_state does NOT have hunt_id - join via finding.hunt_id.
    """
    sql = "SELECT f.*, fs.lifecycle as lifecycle_state FROM finding f LEFT JOIN finding_state fs ON fs.finding_key = f.finding_key WHERE 1=1"
    args = []
    if status:
        sql += " AND fs.lifecycle = ?"
        args.append(status)
    if hunt_id:
        sql += " AND f.hunt_id = ?"
        args.append(hunt_id)
    sql += " ORDER BY f.created_at DESC"
    rows = con.execute(sql, args).fetchall()
    return [dict(r) for r in rows]


def add_evidence(
    con: sqlite3.Connection,
    kind: str,
    finding_id: int,
    target: str,
    endpoint: str,
    *,
    request_raw: str = "",
    response_raw: str = "",
    payload: str = "",
    provenance: str = "orch.hunting",
    task_key: str | None = None,
    asset: str = "",
    class_id: str | None = None,
    item_id: int | None = None,
    exam_id: str | None = None,
) -> int:
    """Add an evidence row. Returns evidence id."""
    content = json.dumps({
        "kind": kind,
        "request": request_raw,
        "response": response_raw,
        "payload": payload,
    }, sort_keys=True)
    digest = sha256_text(content)

    cur = con.execute(
        """
        INSERT INTO evidence (task_key, finding_id, kind, target, asset, endpoint,
                              request_raw, response_raw, payload, sha256, provenance, captured_at,
                              class_id, item_id, exam_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (task_key, finding_id, kind, target, asset, endpoint,
         request_raw, response_raw, payload, digest, provenance, utcnow_iso(),
         class_id, item_id, exam_id),
    )
    con.commit()
    return cur.lastrowid


def production_impact_count(con: sqlite3.Connection) -> int:
    """Count production-impact findings (provenance != UNKNOWN)."""
    row = con.execute(
        "SELECT COUNT(*) FROM finding WHERE provenance != 'UNKNOWN' AND status IN ('candidate', 'validating', 'validated')"
    ).fetchone()
    return row[0] if row else 0


def evidence_gap_count(con: sqlite3.Connection) -> int:
    """Count validated/candidate findings with no evidence rows."""
    row = con.execute("""
        SELECT COUNT(*) FROM finding f
        LEFT JOIN evidence e ON e.finding_id = f.id
        WHERE f.status IN ('candidate', 'validating', 'validated')
          AND f.provenance != 'UNKNOWN'
          AND e.id IS NULL
    """).fetchone()
    return row[0] if row else 0


def finish_agent_run(
    con: sqlite3.Connection,
    run_key: str,
    status: str,
    *,
    output: dict | None = None,
    error: str | None = None,
) -> None:
    """Finish an agent_run row (marks it completed/failed)."""
    con.execute(
        """
        UPDATE agent_run
        SET status = ?, finished_at = ?, output_json = ?, last_error = ?
        WHERE run_key = ?
        """,
        (status, utcnow_iso(), json.dumps(output or {}), error, run_key),
    )
    con.commit()


def add_finding(
    con: sqlite3.Connection,
    finding_key: str,
    hunt_id: str,
    class_id: str,
    title: str,
    target: str,
    endpoint: str,
    hypothesis: str,
    severity: str = "medium",
    provenance: str = "orch.hunting",
) -> int:
    """Create a finding row. Returns finding id."""
    cur = con.execute(
        """
        INSERT INTO finding (finding_key, hunt_id, class_id, title, target, endpoint,
                             hypothesis, severity, status, provenance, confidence, priority, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'candidate', ?, 0.0, 0, ?, ?)
        """,
        (finding_key, hunt_id, class_id, title, target, endpoint,
         hypothesis, severity, provenance, utcnow_iso(), utcnow_iso()),
    )
    con.commit()
    return cur.lastrowid


def get_finding(con: sqlite3.Connection, finding_key: str) -> dict[str, Any] | None:
    row = con.execute("SELECT * FROM finding WHERE finding_key = ?", (finding_key,)).fetchone()
    return dict(row) if row else None


def make_hunt_id(target: str, program: str) -> str:
    """Generate a deterministic hunt_id."""
    base = f"{program}_{target}"
    digest = sha256_text(base)[:12]
    return f"hunt_{digest}"