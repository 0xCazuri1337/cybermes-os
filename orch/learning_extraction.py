"""Structured learning extraction for completed hunts (P6 from backlog).

Post-hunt extraction of successful/failed techniques, FP patterns, and
environmental constraints from a HuntRecord into WKS learning tables
(learning_gap, learning_research, improvement_proposal).

This is the "learn-from-hunt" half of the loop: what worked, what didn't,
and what to research next. All writes go to the WKS DB through a single
connection; nothing is active-tested against a target here.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from orch.hunt_loop import HuntRecord, VariantResult


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class LearningCandidate:
    """One extracted lesson from a hunt."""

    kind: str  # "technique_success", "technique_failure", "fp_pattern", "env_constraint"
    class_id: str
    title: str
    detail: str
    evidence_refs: list[int] = None  # evidence ids
    confidence: float = 0.0  # 0..1

    def __post_init__(self):
        self.evidence_refs = self.evidence_refs or []


def extract_learnings(
    record: HuntRecord,
    con: sqlite3.Connection,
) -> list[LearningCandidate]:
    """Extract structured learning candidates from a completed hunt.

    Returns the list of candidates (also persisted to learning tables).
    """
    candidates: list[LearningCandidate] = []

    # 1. Successful techniques (server_side + reproducible + not FP)
    for v in record.variants:
        if v.effect == "server_side" and v.reproducible and not v.fp_match:
            candidates.append(LearningCandidate(
                kind="technique_success",
                class_id=record.class_id,
                title=f"Confirmed {v.variant} on {record.target} ({record.class_id})",
                detail=f"Variant '{v.variant}' produced a server-side, reproducible effect "
                       f"(status {v.status_code}) on {record.target} for class {record.class_id}. "
                       f"Payload: {v.payload}. Evidence: {v.evidence_path}",
                confidence=0.9,
            ))

    # 2. Failed techniques (blocked/no_effect, not reproducible, not FP)
    for v in record.variants:
        if v.effect in ("blocked", "no_effect") and not v.reproducible and not v.fp_match:
            candidates.append(LearningCandidate(
                kind="technique_failure",
                class_id=record.class_id,
                title=f"{v.variant} yielded no exploitable effect on {record.target}",
                detail=f"Variant '{v.variant}' on {record.target} ({record.class_id}) "
                       f"had effect={v.effect}, reproducible={v.reproducible}. "
                       f"Treat as sealed negative unless the surface changes.",
                confidence=0.7,
            ))

    # 3. FP patterns
    fps = [v for v in record.variants if v.fp_match]
    if fps:
        candidates.append(LearningCandidate(
            kind="fp_pattern",
            class_id=record.class_id,
            title=f"{len(fps)} FP-matched variant(s) on {record.target} ({record.class_id})",
            detail="False-positive matches: " + ", ".join(v.variant for v in fps) +
                   ". Add these response_hash/request_hash signatures to the FP DB "
                   "so future hunts downgrade them automatically.",
            confidence=0.85,
        ))

    # 4. Skill gate outcome
    if record.skill_gate_ok:
        candidates.append(LearningCandidate(
            kind="technique_success",
            class_id=record.class_id,
            title=f"Skill gate passed for {record.class_id}",
            detail=f"Skills were loaded for class {record.class_id} before testing; "
                   f"the hunt proceeded with registered guidance.",
            confidence=1.0,
        ))
    else:
        candidates.append(LearningCandidate(
            kind="env_constraint",
            class_id=record.class_id,
            title=f"Skill gate NOT passed for {record.class_id}",
            detail=f"No WKS skill registered for class {record.class_id}; register one "
                   f"(wks.cli add-class) before testing this class again.",
            confidence=1.0,
        ))

    # 5. Scope blocks
    if not record.scope_ok:
        candidates.append(LearningCandidate(
            kind="env_constraint",
            class_id=record.class_id,
            title=f"Hunt blocked: {record.target} out of scope",
            detail=f"The target {record.target} was not in scope for the allowlist "
                   f"at {record.allowlist_path}. Update scope before re-hunting.",
            confidence=1.0,
        ))

    # Persist to learning tables
    _persist_candidates(con, record, candidates)
    return candidates


def _persist_candidates(
    con: sqlite3.Connection,
    record: HuntRecord,
    candidates: list[LearningCandidate],
) -> None:
    """Write candidates into learning_gap and learning_research tables."""

    # Ensure tables exist (real schema should have them; create defensively)
    con.execute("""
        CREATE TABLE IF NOT EXISTS learning_gap (
            gap_key           TEXT PRIMARY KEY,
            class_id          TEXT,
            kind              TEXT,
            detail            TEXT,
            status            TEXT DEFAULT 'open',
            created_at        TEXT,
            updated_at        TEXT
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS learning_research (
            research_key      TEXT PRIMARY KEY,
            gap_key           TEXT,
            source_url        TEXT,
            class_id          TEXT,
            technique         TEXT,
            notes             TEXT,
            captured_at       TEXT
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS improvement_proposal (
            id                TEXT PRIMARY KEY,
            target_registry_id TEXT,
            proposed_change   TEXT,
            evidence_ids      TEXT,
            rationale         TEXT,
            eligibility_status TEXT DEFAULT 'pending',
            gate_results      TEXT DEFAULT '[]',
            created_at        TEXT,
            applied_at        TEXT,
            rolled_back_at    TEXT,
            actor             TEXT DEFAULT 'autonomous'
        )
    """)

    import hashlib

    for c in candidates:
        gap_key = f"lg_{record.hunt_id}_{c.kind}_{hashlib.sha1(c.title.encode()).hexdigest()[:8]}"
        con.execute(
            """
            INSERT OR IGNORE INTO learning_gap
            (gap_key, class_id, kind, detail, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'open', ?, ?)
            """,
            (gap_key, c.class_id, c.kind, c.detail, _now(), _now()),
        )

        # Also record as research lead so the overnight loop can pick it up
        research_key = f"lr_{record.hunt_id}_{c.kind}_{hashlib.sha1(c.title.encode()).hexdigest()[:8]}"
        con.execute(
            """
            INSERT OR IGNORE INTO learning_research
            (research_key, gap_key, source_url, class_id, technique, notes, captured_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                research_key,
                gap_key,
                f"hunt:{record.hunt_id}",
                c.class_id,
                c.kind,
                c.title,
                _now(),
            ),
        )

        # Propose an improvement for technique successes (register the variant)
        if c.kind == "technique_success":
            prop_id = f"prop_{record.hunt_id}_{c.kind}_{hashlib.sha1(c.title.encode()).hexdigest()[:8]}"
            change = json.dumps({
                "operation": "register_variant",
                "class_id": c.class_id,
                "variant": c.title,
                "detail": c.detail,
                "source": f"hunt.{record.hunt_id}",
            })
            con.execute(
                """
                INSERT OR IGNORE INTO improvement_proposal
                (id, target_registry_id, proposed_change, evidence_ids, rationale,
                 eligibility_status, created_at, actor)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    prop_id,
                    f"class:{c.class_id}",
                    change,
                    "[]",
                    f"Learned from hunt {record.hunt_id}: {c.title}",
                    "pending",
                    _now(),
                    "autonomous",
                ),
            )

    con.commit()


def write_learning_report(
    record: HuntRecord,
    candidates: list[LearningCandidate],
    out_dir: Path | None = None,
) -> Path:
    """Write a human-readable learning report and return its path."""
    if out_dir is None:
        out_dir = Path(record.allowlist_path).parent / "reports" / "learning"
    out_dir.mkdir(parents=True, exist_ok=True)

    path = out_dir / f"learning_{record.hunt_id}.md"
    lines = [
        f"# Learning Report: Hunt {record.hunt_id}",
        "",
        f"**Target**: {record.target}",
        f"**Class**: {record.class_id}",
        f"**Status**: {record.status}",
        f"**Started**: {record.started_at}",
        f"**Finished**: {record.finished_at}",
        "",
        "## Extracted Learnings",
        "",
    ]
    if not candidates:
        lines.append("- No learnings extracted (hunt produced no classified variants).")
    else:
        for c in candidates:
            lines.append(f"### {c.title}")
            lines.append(f"- **Kind**: {c.kind}")
            lines.append(f"- **Class**: {c.class_id}")
            lines.append(f"- **Confidence**: {c.confidence}")
            lines.append(f"- **Detail**: {c.detail}")
            lines.append("")

    lines.append("## Next Steps")
    lines.append("- Review technique_success entries for variant registration.")
    lines.append("- Review technique_failure entries as sealed negatives.")
    lines.append("- Review fp_pattern entries to update the FP DB.")
    lines.append("- Review env_constraint entries to unblock the next hunt.")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
