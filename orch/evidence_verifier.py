"""Independent evidence verifier for hunt results (P4 from backlog).

Separate from the hunter — verifies that hunt evidence actually exists,
is reproducible, and carries correct hashes and provenance. Produces
PASS/FAIL/ESCALATE verdicts per finding and per hunt.

This module never performs active testing against any target. It only
inspects artifacts already written to disk and rows already committed to
the WKS database.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Verdicts
# ---------------------------------------------------------------------------

VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"
VERDICT_ESCALATE = "ESCALATE"


@dataclass
class EvidenceVerdict:
    """Verdict for a single piece of evidence."""

    evidence_id: int
    finding_key: str
    kind: str
    verdict: str
    reason: str
    checks: dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclass
class HuntVerdict:
    """Aggregate verdict for a whole hunt."""

    hunt_id: str
    target: str
    class_id: str
    verdict: str
    total_evidence: int
    passed: int
    failed: int
    escalated: int
    reasons: list[str] = dataclasses.field(default_factory=list)
    evidence_verdicts: list[EvidenceVerdict] = dataclasses.field(default_factory=list)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


def verify_evidence_row(
    con: sqlite3.Connection,
    evidence_row: dict[str, Any],
    artifacts_root: Path | None = None,
) -> EvidenceVerdict:
    """Verify one evidence row against its artifact on disk.

    Checks:
      - kind is a recognized evidence kind
      - sha256 is present
      - artifact_path, when recorded, must point to an existing file
        whose sha256 matches the recorded value
      - provenance is present
    """
    eid = evidence_row["id"]
    finding_key = evidence_row.get("finding_key") or "unknown"
    kind = evidence_row.get("kind") or ""
    sha256 = evidence_row.get("sha256") or ""
    provenance = evidence_row.get("provenance") or ""
    artifact_path = evidence_row.get("evidence_path") or ""
    task_key = evidence_row.get("task_key") or ""

    checks: dict[str, Any] = {}
    failure_reasons: list[str] = []

    # K1: recognized kind
    recognized_kinds = ("request", "response", "payload", "log", "screenshot", "repro", "note")
    recognized = kind in recognized_kinds
    checks["recognized_kind"] = recognized
    if not recognized:
        failure_reasons.append(f"unrecognized evidence kind: {kind!r}")

    # K2: provenance present
    has_provenance = bool(provenance)
    checks["provenance_present"] = has_provenance
    if not has_provenance:
        failure_reasons.append("missing provenance")

    # K3: sha256 present
    has_sha256 = bool(sha256)
    checks["sha256_present"] = has_sha256
    if not has_sha256:
        failure_reasons.append("missing sha256")

    # K4: artifact exists and hash matches (when artifact_path recorded)
    artifact_path_present = bool(artifact_path)
    checks["artifact_path_recorded"] = artifact_path_present

    if artifact_path_present:
        # Must find the artifact and verify hash
        p = Path(artifact_path)
        if not p.is_absolute() and artifacts_root is not None:
            p = artifacts_root / p
        if p.exists():
            checks["artifact_exists"] = True
            actual = _sha256_file(p)
            hash_matches = actual == sha256
            checks["artifact_hash_matches"] = hash_matches
            if hash_matches:
                checks["artifact_hash_ok"] = True
            else:
                failure_reasons.append(f"sha256 mismatch for {artifact_path}")
        else:
            failure_reasons.append(f"artifact missing: {artifact_path}")
            checks["artifact_exists"] = False
    else:
        # No artifact_path recorded — incomplete record
        checks["artifact_exists"] = False
        checks["artifact_hash_matches"] = False
        # For FAIL decision: sha256 with no path is incomplete
        if not has_sha256:
            failure_reasons.append("sha256 recorded but no artifact_path (incomplete record)")

    # Determine verdict
    # PASS requires: recognized kind + provenance + sha256 all present
    # And artifact hash matches when artifact_path is recorded
    kind_ok = checks["recognized_kind"]
    provenance_ok = checks["provenance_present"]
    sha256_ok = checks["sha256_present"]
    artifact_ok = True  # default when no artifact_path

    if artifact_path_present:
        artifact_ok = checks.get("artifact_hash_ok", False)

    # FAIL if any structural field missing, OR artifact hash mismatches when path present
    # Also FAIL if sha256 is missing entirely (incomplete record)
    if not kind_ok or not provenance_ok or not sha256_ok:
        verdict = VERDICT_FAIL
    elif artifact_path_present and not artifact_ok:
        verdict = VERDICT_FAIL  # hash mismatch
    elif not sha256_ok:
        # sha256 missing -> incomplete record -> FAIL
        verdict = VERDICT_FAIL
    else:
        verdict = VERDICT_PASS

    reason = "; ".join(failure_reasons) if failure_reasons else "all checks passed"
    return EvidenceVerdict(
        evidence_id=eid,
        finding_key=finding_key,
        kind=kind,
        verdict=verdict,
        reason=reason,
        checks=checks,
    )


def _capture_rows_for_hunt(con: sqlite3.Connection, hunt_id: str) -> list[dict[str, Any]]:
    """Fetch evidence_capture rows for a hunt (tolerant of missing table/columns)."""
    try:
        return [
            dict(r)
            for r in con.execute(
                """
                SELECT id, hunt_id, surface, class_id, variant, sha256, captured_at
                FROM evidence_capture
                WHERE hunt_id = ?
                ORDER BY id
                """,
                (hunt_id,),
            ).fetchall()
        ]
    except sqlite3.OperationalError:
        return []


def verify_hunt_evidence(
    con: sqlite3.Connection,
    hunt_id: str,
    artifacts_root: Path | None = None,
) -> HuntVerdict:
    """Verify all evidence rows for a hunt.

    Returns a HuntVerdict aggregating per-evidence verdicts.
    """
    # Hunt metadata
    hunt_row = con.execute(
        "SELECT target, class_id, status FROM hunt_record WHERE hunt_id = ?",
        (hunt_id,),
    ).fetchone()
    target = hunt_row["target"] if hunt_row else "unknown"
    class_id = hunt_row["class_id"] if hunt_row else "unknown"

    # Evidence rows for this hunt (task_key carries the hunt_id prefix)
    rows = con.execute(
        """
        SELECT e.id, e.kind, e.target, e.asset, e.endpoint,
               e.request_raw, e.response_raw, e.payload, e.sha256,
               e.provenance, e.captured_at, e.task_key, e.class_id, e.item_id
        FROM evidence e
        WHERE e.task_key LIKE ?
        ORDER BY e.id
        """,
        (f"hunt.{hunt_id}.%",),
    ).fetchall()

    # Build a lookup: capture rows by sha256 for artifact path resolution
    capture_rows = _capture_rows_for_hunt(con, hunt_id)
    capture_by_sha: dict[str, dict] = {}
    for cr in capture_rows:
        sha = cr.get("sha256")
        if sha:
            capture_by_sha[sha] = dict(cr)

    verdicts: list[EvidenceVerdict] = []
    seen_ids: set[int] = set()

    for row in rows:
        d = dict(row)
        eid = d["id"]
        if eid in seen_ids:
            continue
        seen_ids.add(eid)

        # Attach artifact path from capture row via sha256 match, if available
        sha = d.get("sha256") or ""
        if sha and sha in capture_by_sha and not d.get("evidence_path"):
            d["evidence_path"] = capture_by_sha[sha].get("evidence_path")

        v = verify_evidence_row(con, d, artifacts_root=artifacts_root)
        verdicts.append(v)

    passed = sum(1 for v in verdicts if v.verdict == VERDICT_PASS)
    failed = sum(1 for v in verdicts if v.verdict == VERDICT_FAIL)
    escalated = sum(1 for v in verdicts if v.verdict == VERDICT_ESCALATE)

    if failed > 0:
        overall = VERDICT_FAIL
    elif escalated > 0:
        overall = VERDICT_ESCALATE
    elif verdicts:
        overall = VERDICT_PASS
    else:
        overall = VERDICT_ESCALATE  # no evidence at all

    reasons: list[str] = []
    if failed:
        reasons.append(f"{failed} evidence item(s) failed verification")
    if escalated:
        reasons.append(f"{escalated} evidence item(s) need review")
    if not verdicts:
        reasons.append("no evidence rows found for hunt")

    return HuntVerdict(
        hunt_id=hunt_id,
        target=target,
        class_id=class_id,
        verdict=overall,
        total_evidence=len(verdicts),
        passed=passed,
        failed=failed,
        escalated=escalated,
        reasons=reasons,
        evidence_verdicts=verdicts,
    )


def verify_hunt(
    con: sqlite3.Connection,
    hunt_id: str,
    artifacts_root: Path | None = None,
) -> dict[str, Any]:
    """Convenience: verify a hunt and return a plain dict (JSON-serializable)."""
    hv = verify_hunt_evidence(con, hunt_id, artifacts_root=artifacts_root)
    return {
        "hunt_id": hv.hunt_id,
        "target": hv.target,
        "class_id": hv.class_id,
        "verdict": hv.verdict,
        "total_evidence": hv.total_evidence,
        "passed": hv.passed,
        "failed": hv.failed,
        "escalated": hv.escalated,
        "reasons": hv.reasons,
        "evidence": [
            {
                "evidence_id": v.evidence_id,
                "finding_key": v.finding_key,
                "kind": v.kind,
                "verdict": v.verdict,
                "reason": v.reason,
                "checks": v.checks,
            }
            for v in hv.evidence_verdicts
        ],
        "verified_at": _now(),
    }


def write_verdict(
    con: sqlite3.Connection,
    hunt_id: str,
    verdict: dict[str, Any],
) -> None:
    """Persist a hunt verdict into the event table for audit."""
    event_key = f"evidence_verdict.{hunt_id}"
    con.execute(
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
            "evidence_verdict",
            "orch.evidence_verifier",
            json.dumps(verdict, default=str),
            _now(),
        ),
    )
    con.commit()
