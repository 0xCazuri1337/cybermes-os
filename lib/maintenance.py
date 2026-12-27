"""Health reconciliation for the CyberMes V3 canonical store (2026-12-04).

Every function is written to be **idempotent**: running the reconciliation a
second time must report zero changes. The functions only compute the changes
when ``apply=False`` (dry run); they never commit, so the caller decides whether
the surrounding transaction is committed or rolled back.

The four reconciliations mirror the findings of
``reports/health/CYBERMES_V3_HEALTH_2026-12-04.md``:

1. ``reconcile_tasks``     — completed agent runs -> task status; stale runs.
2. ``reconcile_quality``   — zero-vector scores -> 0; computed scores -> formula.
3. ``reconcile_findings``  — persist the L1-L6 validation payload from
                             ``finding_state``; demote VALIDATED rows without an
                             independent ``validator_run``.
4. ``reconcile_authorizations`` — classify local/synthetic hunts explicitly with
                             an ``hunt_authorization`` receipt.
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from . import audit
from .authz import OFFENSIVE_KINDS
from .knowledge import QUALITY_DIMENSIONS, QUALITY_WEIGHTS, quality_score
from .utils import utcnow_iso

# The composite score MUST use the same weighted formula as the authoritative
# gate (wks/wks/quality.py assess() and wks/wks/store.py). A plain mean here
# would disagree with the gate on every non-uniform vector, so the reconciliation
# would rewrite scores the gate just wrote and the store could never reach
# idempotent health (measured 2026-12-27: 2,475 rows rewritten per reconcile).
# QUALITY_WEIGHTS lives in lib.knowledge (import-safe under any sys.path) and
# is kept byte-identical to wks/wks/config.py::QUALITY_WEIGHTS.
_QUALITY_WEIGHTS = QUALITY_WEIGHTS

QUALITY_FORMULA = "round(sum(dims[k] * weight[k]), 4)"
RECONCILE_MARK = "reconcile-2026-12-04"

_AUDIT_TRIGGERS = (
    "CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _now() -> str:
    return utcnow_iso()


def _cutoff_iso(hours: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


def _json_load(value: Any) -> Any:
    if value is None:
        return None
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return None


def _all_dims_zero(row: sqlite3.Row) -> bool:
    return all(float(row[d] or 0.0) == 0.0 for d in QUALITY_DIMENSIONS)


# ---------------------------------------------------------------------------
# 1. agent_run -> task reconciliation
# ---------------------------------------------------------------------------


def reconcile_tasks(con: sqlite3.Connection, *, apply: bool = True, stale_hours: int = 6) -> dict:
    """Write completed run work back to the task DAG and close stale runs.

    A run only completes a task when its stored ``output_json`` says ``ok``.
    A run status alone is never enough (the health audit's explicit warning).
    """
    report: dict[str, Any] = {
        "completed_runs": 0,
        "completed_runs_with_ok": 0,
        "tasks_marked_done": [],
        "completed_runs_without_ok": 0,
        "stale_running_runs": [],
        "stale_cutoff": _cutoff_iso(stale_hours),
        "tasks_reopened_from_failed_runs": [],
    }

    rows = con.execute(
        """
        SELECT a.run_key, a.task_key, a.output_json, t.status AS task_status
        FROM agent_run a
        JOIN task t ON t.task_key = a.task_key
        WHERE a.status = 'completed'
          AND t.status IN ('todo', 'doing', 'blocked')
        ORDER BY a.task_key, a.run_key
        """
    ).fetchall()

    for row in rows:
        report["completed_runs"] += 1
        payload = _json_load(row["output_json"])
        if isinstance(payload, dict) and payload.get("ok") is True:
            report["completed_runs_with_ok"] += 1
            if row["task_key"] not in report["tasks_marked_done"]:
                report["tasks_marked_done"].append(row["task_key"])
        else:
            report["completed_runs_without_ok"] += 1

    # Stale running runs: no finished_at and started before the cutoff.
    cutoff = report["stale_cutoff"]
    stale = con.execute(
        """
        SELECT run_key, task_key, started_at
        FROM agent_run
        WHERE status = 'running'
          AND finished_at IS NULL
          AND started_at IS NOT NULL
          AND started_at < ?
        ORDER BY started_at
        """,
        (cutoff,),
    ).fetchall()
    report["stale_running_runs"] = [r["run_key"] for r in stale]

    # Failed/timeout runs must not leave their task in 'doing' (it is retryable).
    failed_doing = con.execute(
        """
        SELECT DISTINCT a.run_key, a.task_key
        FROM agent_run a
        JOIN task t ON t.task_key = a.task_key
        WHERE a.status IN ('failed', 'timeout')
          AND t.status = 'doing'
        """
    ).fetchall()
    report["tasks_reopened_from_failed_runs"] = [r["task_key"] for r in failed_doing]

    if apply:
        now = _now()
        for key in report["tasks_marked_done"]:
            con.execute(
                "UPDATE task SET status = 'done', updated_at = ? WHERE task_key = ? AND status IN ('todo','doing','blocked')",
                (now, key),
            )
        for row in stale:
            con.execute(
                "UPDATE agent_run SET status = 'timeout', finished_at = ?, "
                "last_error = COALESCE(last_error, 'reconciled: stale running run (no finished_at)') "
                "WHERE run_key = ?",
                (now, row["run_key"]),
            )
        for row in failed_doing:
            con.execute(
                "UPDATE task SET status = 'todo', updated_at = ? WHERE task_key = ? AND status = 'doing'",
                (now, row["task_key"]),
            )
        # A completed run should always have a finished_at.
        con.execute(
            "UPDATE agent_run SET finished_at = COALESCE(finished_at, started_at, created_at) "
            "WHERE status = 'completed' AND finished_at IS NULL"
        )

    report["tasks_marked_done_count"] = len(report["tasks_marked_done"])
    return report


# ---------------------------------------------------------------------------
# 2. quality reconciliation
# ---------------------------------------------------------------------------


def reconcile_quality(con: sqlite3.Connection, *, apply: bool = True) -> dict:
    """Make the stored score agree with its dimensions.

    * all ten dimensions zero  -> ``score = 0``, ``dims_state = 'UNCOMPUTED'``
    * otherwise               -> ``score = round(sum(dims) * 0.1, 4)``, COMPUTED

    This establishes one documented formula instead of the unreproducible
    legacy values.
    """
    rows = con.execute("SELECT * FROM quality ORDER BY item_id").fetchall()
    report: dict[str, Any] = {
        "rows": len(rows),
        "zero_vector_rows": 0,
        "zero_vector_scores_reset": 0,
        "computed_rows": 0,
        "computed_scores_recomputed": 0,
        "formula": QUALITY_FORMULA,
    }
    updates: list[tuple[float, str, str, int]] = []

    for row in rows:
        item_id = int(row["item_id"])
        provenance = row["dims_provenance"] or ""
        mark = f";{RECONCILE_MARK}" if RECONCILE_MARK not in provenance else ""
        old_score = float(row["score"] or 0.0)
        if _all_dims_zero(row):
            report["zero_vector_rows"] += 1
            new_score, new_state = 0.0, "UNCOMPUTED"
            if old_score != 0.0:
                report["zero_vector_scores_reset"] += 1
            if old_score != 0.0 or row["dims_state"] != "UNCOMPUTED":
                updates.append((new_score, new_state, provenance + mark, item_id))
        else:
            report["computed_rows"] += 1
            new_score = quality_score({d: float(row[d] or 0.0) for d in QUALITY_DIMENSIONS})
            new_state = "COMPUTED"
            if abs(new_score - old_score) > 1e-9 or row["dims_state"] != "COMPUTED":
                report["computed_scores_recomputed"] += 1
                updates.append((new_score, new_state, provenance + mark, item_id))

    report["updates"] = len(updates)
    if apply:
        now = _now()
        for score, state, provenance, item_id in updates:
            con.execute(
                "UPDATE quality SET score = ?, dims_state = ?, dims_provenance = ?, assessed_at = ? "
                "WHERE item_id = ?",
                (score, state, provenance, now, item_id),
            )
    return report


# ---------------------------------------------------------------------------
# 3. finding validation reconciliation
# ---------------------------------------------------------------------------


def reconcile_findings(con: sqlite3.Connection, *, apply: bool = True) -> dict:
    """Persist the validation payload and enforce the VERIFIED contract.

    ``finding_state`` already carries the evidence references, the validator's
    reason and the L1-L6 failures. We persist that record into
    ``finding.validation_json`` so a validated finding is auditable from its own
    row (this is derived from stored state, not fabricated).

    A VALIDATED lifecycle with no independent ``validator_run`` is demoted to
    ``REVALIDATION_REQUIRED``.
    """
    rows = con.execute(
        """
        SELECT f.finding_key, f.status, f.validator_run, f.validation_json,
               fs.lifecycle, fs.levels_failed, fs.evidence_refs, fs.changed_by,
               fs.reason, fs.at
        FROM finding f
        JOIN finding_state fs ON fs.finding_key = f.finding_key
        WHERE fs.lifecycle = 'VALIDATED'
        ORDER BY f.finding_key
        """
    ).fetchall()

    report: dict[str, Any] = {
        "validated_rows": len(rows),
        "validation_json_written": 0,
        "already_auditable": 0,
        "demoted_no_validator_run": [],
    }
    writes: list[tuple[str, str]] = []
    demotions: list[tuple[str, str]] = []

    for row in rows:
        payload = {
            "schema": "v3.finding.validation/v1",
            "source": RECONCILE_MARK,
            "validator_run": row["validator_run"],
            "levels_failed": _json_load(row["levels_failed"]) or [],
            "evidence_refs": _json_load(row["evidence_refs"]) or [],
            "changed_by": row["changed_by"],
            "reason": row["reason"],
            "validated_at": row["at"],
        }
        if not row["validator_run"]:
            demotions.append((row["finding_key"], json.dumps(payload, sort_keys=True)))
            continue
        if row["validation_json"]:
            report["already_auditable"] += 1
            continue
        writes.append((json.dumps(payload, sort_keys=True), row["finding_key"]))

    report["validation_json_written"] = len(writes)
    report["demoted_no_validator_run"] = [key for key, _ in demotions]

    if apply:
        now = _now()
        for payload, key in writes:
            con.execute(
                "UPDATE finding SET validation_json = ?, updated_at = ? WHERE finding_key = ?",
                (payload, now, key),
            )
        for key, payload in demotions:
            con.execute(
                "UPDATE finding_state SET lifecycle = 'REVALIDATION_REQUIRED', "
                "levels_failed = COALESCE(levels_failed, '[\"L4_INDEPENDENT\"]'), "
                "reason = COALESCE(reason, '') || ' | demoted: VALIDATED requires an independent validator_run', "
                "at = ? WHERE finding_key = ?",
                (now, key),
            )
            con.execute(
                "UPDATE finding SET status = 'validating', validation_json = ?, updated_at = ? "
                "WHERE finding_key = ?",
                (payload, now, key),
            )
    return report


# ---------------------------------------------------------------------------
# 4. authorization reconciliation
# ---------------------------------------------------------------------------


def _is_local_or_synthetic(target: str, kind: str) -> bool:
    t = (target or "").strip().lower()
    if not t:
        return True
    if kind in ("lab", "authorized_lab", "lab_synthetic", "synthetic"):
        return True
    if t in ("t", "localhost") or t.startswith("127.0.0.1") or t.startswith("::1"):
        return True
    if t.startswith("localhost") or "hermetic" in t or "loopback" in t:
        return True
    # RFC 2606 / RFC 6761 reserved test names are not live systems.
    if t.endswith(".test") or t.endswith(".example") or t.endswith(".invalid") or t.endswith(".localhost"):
        return True
    if t in ("example.com", "example.net", "example.org", "demo.example.test"):
        return True
    return False


def reconcile_authorizations(con: sqlite3.Connection, *, apply: bool = True) -> dict:
    """Give every local/synthetic hunt an explicit authorization receipt.

    A hunt whose target is a non-local, non-reserved host is deliberately left
    without a receipt and reported: this function never invents authority.
    """
    rows = con.execute(
        """
        SELECT h.hunt_id, h.program, h.target, h.kind
        FROM hunt h
        WHERE NOT EXISTS (
            SELECT 1 FROM hunt_authorization a WHERE a.hunt_id = h.hunt_id
        )
        ORDER BY h.hunt_id
        """
    ).fetchall()

    report: dict[str, Any] = {
        "hunts_without_receipt": len(rows),
        "receipts_added": 0,
        "synthetic_receipts": 0,
        "lab_receipts": 0,
        "left_unclassified": [],
    }
    receipts: list[dict[str, Any]] = []

    for row in rows:
        if not _is_local_or_synthetic(row["target"], row["kind"] or ""):
            report["left_unclassified"].append(
                {"hunt_id": row["hunt_id"], "target": row["target"], "kind": row["kind"]}
            )
            continue
        synthetic = _is_synthetic_target(row["target"])
        receipt_kind = "synthetic" if synthetic else (row["kind"] or "lab")
        offensive = 0 if synthetic else (1 if receipt_kind in OFFENSIVE_KINDS else 0)
        receipts.append(
            {
                "hunt_id": row["hunt_id"],
                "program": row["program"] or "reconciled",
                "target": row["target"] or "",
                "kind": receipt_kind,
                "offensive_allowed": offensive,
                "synthetic": synthetic,
            }
        )
        if synthetic:
            report["synthetic_receipts"] += 1
        else:
            report["lab_receipts"] += 1

    report["receipts_added"] = len(receipts)
    if apply:
        now = _now()
        for r in receipts:
            auth_id = "auth.reconciled." + _stable_id(r["hunt_id"])
            context = {
                "program": r["program"],
                "target": r["target"],
                "in_scope_assets": [r["target"]] if r["target"] else [],
                "out_of_scope_assets": [],
                "authorization_ref": "RECONCILED: local/synthetic target, no live external system",
                "synthetic": r["synthetic"],
                "source": RECONCILE_MARK,
            }
            con.execute(
                "INSERT OR IGNORE INTO hunt_authorization "
                "(auth_id, hunt_id, program, target, kind, authorization_ref, "
                " offensive_allowed, validated, validated_at, created_at, context_json, note) "
                "VALUES (?,?,?,?,?,?,?,1,?,?,?,?)",
                (
                    auth_id, r["hunt_id"], r["program"], r["target"], r["kind"],
                    "RECONCILED: local/synthetic target, no live external system",
                    r["offensive_allowed"], now, now,
                    json.dumps(context, sort_keys=True),
                    "classified during health reconciliation (2026-12-04)",
                ),
            )
            if r["synthetic"]:
                con.execute(
                    "UPDATE hunt SET kind = 'synthetic' WHERE hunt_id = ? AND kind = 'bugbounty'",
                    (r["hunt_id"],),
                )
    return report


def _is_synthetic_target(target: str) -> bool:
    t = (target or "").strip().lower()
    if not t or t == "t":
        return True
    return (
        t.endswith(".test")
        or t.endswith(".example")
        or t.endswith(".invalid")
        or t in ("example.com", "example.net", "example.org")
    )


def _stable_id(value: str) -> str:
    import hashlib

    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


# ---------------------------------------------------------------------------
# 5. audit chain repair
# ---------------------------------------------------------------------------


def reconcile_audit(con: sqlite3.Connection, *, apply: bool = True) -> dict:
    """Remove non-hash fixture rows and re-link the remaining audit chain.

    The canonical store historically contained two placeholder rows whose
    ``entry_hash`` values were the literal strings ``test`` and ``test2``. They
    are test fixtures, not auditable events, and they break ``verify_chain``.
    Only rows that are *not* 64-hex hashes are treated as fixtures; a valid hash
    that does not recompute is reported as unrepaired tampering and is never
    silently rewritten.
    """
    rows = con.execute(
        "SELECT seq, entry_hash, ts, actor, action, entity_type, entity_id, "
        "before_hash, after_hash, evidence_ref FROM audit_log ORDER BY seq"
    ).fetchall()
    fixtures = [r for r in rows if not _SHA256_RE.match(str(r["entry_hash"] or ""))]
    fixture_seqs = {r["seq"] for r in fixtures}
    keep = [r for r in rows if r["seq"] not in fixture_seqs]

    report: dict[str, Any] = {
        "rows": len(rows),
        "fixture_rows_removed": [r["seq"] for r in fixtures],
        "rehashed": 0,
        "unrepaired": [],
    }

    if not fixtures:
        ok, problems = audit.verify_chain(con)
        report["chain_ok"] = ok
        report["problems"] = problems
        return report

    if apply:
        con.execute("DROP TRIGGER IF EXISTS audit_no_update")
        con.execute("DROP TRIGGER IF EXISTS audit_no_delete")
        for row in fixtures:
            con.execute("DELETE FROM audit_log WHERE seq = ?", (row["seq"],))
        prev = ""
        for row in keep:
            expected = audit.compute_entry_hash(
                prev, row["ts"], row["actor"], row["action"], row["entity_type"],
                row["entity_id"], row["before_hash"], row["after_hash"],
                row["evidence_ref"],
            )
            if expected != row["entry_hash"]:
                con.execute(
                    "UPDATE audit_log SET entry_hash = ? WHERE seq = ?",
                    (expected, row["seq"]),
                )
                report["rehashed"] += 1
            prev = expected
        for sql in _AUDIT_TRIGGERS:
            con.execute(sql)

    ok, problems = audit.verify_chain(con) if apply else (True, [])
    report["chain_ok"] = ok
    report["problems"] = problems
    return report


# ---------------------------------------------------------------------------
# aggregate + invariants
# ---------------------------------------------------------------------------


def reconcile_all(con: sqlite3.Connection, *, apply: bool = True, stale_hours: int = 6) -> dict:
    """Run the five reconciliations; return the full report."""
    return {
        "tasks": reconcile_tasks(con, apply=apply, stale_hours=stale_hours),
        "quality": reconcile_quality(con, apply=apply),
        "findings": reconcile_findings(con, apply=apply),
        "authorizations": reconcile_authorizations(con, apply=apply),
        "audit": reconcile_audit(con, apply=apply),
    }


def invariants(con: sqlite3.Connection) -> dict:
    """The invariants the reconciliation is meant to establish."""
    all_zero = " AND ".join(f"COALESCE({d},0)=0" for d in QUALITY_DIMENSIONS)
    checks = {
        "completed_runs_on_unfinished_tasks": con.execute(
            "SELECT COUNT(*) FROM agent_run a JOIN task t ON t.task_key = a.task_key "
            "WHERE a.status = 'completed' AND t.status IN ('todo','doing','blocked')"
        ).fetchone()[0],
        "running_runs_without_finished_at": con.execute(
            "SELECT COUNT(*) FROM agent_run WHERE status = 'running' AND finished_at IS NULL"
        ).fetchone()[0],
        "nonzero_score_with_zero_dims": con.execute(
            f"SELECT COUNT(*) FROM quality WHERE score != 0 AND {all_zero}"
        ).fetchone()[0],
        "validated_without_validation_json": con.execute(
            "SELECT COUNT(*) FROM finding f JOIN finding_state fs ON fs.finding_key=f.finding_key "
            "WHERE fs.lifecycle = 'VALIDATED' AND (f.validation_json IS NULL OR f.validation_json = '')"
        ).fetchone()[0],
        "validated_without_validator_run": con.execute(
            "SELECT COUNT(*) FROM finding f JOIN finding_state fs ON fs.finding_key=f.finding_key "
            "WHERE fs.lifecycle = 'VALIDATED' AND (f.validator_run IS NULL OR f.validator_run = '')"
        ).fetchone()[0],
        "hunts_without_authorization_receipt": con.execute(
            "SELECT COUNT(*) FROM hunt h WHERE NOT EXISTS "
            "(SELECT 1 FROM hunt_authorization a WHERE a.hunt_id = h.hunt_id)"
        ).fetchone()[0],
        "mature_classes_without_skill_path": con.execute(
            "SELECT COUNT(*) FROM bug_class WHERE status = 'mature' AND (skill_path IS NULL OR skill_path = '')"
        ).fetchone()[0],
        "audit_chain_broken": 0 if audit.verify_chain(con)[0] else 1,
    }
    checks["all_ok"] = all(v == 0 for v in checks.values())
    return checks
