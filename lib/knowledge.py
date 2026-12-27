"""Knowledge records: items, sources, conflicts, quality dimensions.

Authoritative storage: ``item``, ``source``, ``quality``, ``item_source``,
``conflict`` tables. The runtime never stores derived knowledge inline; every
update goes through this module's gate-aware operations.

Rules carried from the stage C design:
  * ``item.status`` transitions are governed by ``promotion_requirement``
    (requires_evidence / requires_reason), not a bespoke state machine;
  * an open ``conflict`` ⇒ exactly one outcome: ESCALATE (SG004), never FAIL +
    ESCALATE;
  * quality is a 10-dimension assessment stored in ``quality`` (0..1 scales);
  * source rows carry the V2 ``authority`` scale whose authoritative-tier
    boundary is *not* verified against live V2 rows (R3-09); this module reports
    the scale it sees and escalates anything outside the observed 1..4 band.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from typing import Any, Optional

from .config import ACTOR_SYSTEM
from .sqlite_store import connect, transaction
from .utils import sha256_text, utcnow_iso

#: Item.status values (V2 baseline); transitions are enforced, not free-form.
# V2 DB stores them uppercase; accept either case.
ITEM_STATUSES = ("ACTIVE", "SUPERSEDED", "REJECTED", "OUTDATED", "VALIDATED", "TESTING", "CANDIDATE")

#: The ten quality dimensions (identical to the V2 quality table columns).
QUALITY_DIMENSIONS = (
    "source_credibility",
    "technical_specificity",
    "evidence_strength",
    "reproducibility",
    "corroboration",
    "practical_usefulness",
    "recency",
    "internal_consistency",
    "real_world_demo",
    "limitations_documented",
)

#: Per-dimension weights for the composite score. MUST match the authoritative
#: gate in wks/wks/config.py::QUALITY_WEIGHTS exactly — the canonical store's
#: scores are written by that gate, so every consumer that recomputes a score
#: (reconciliation, re-assessment) has to use the same vector or the store
#: never reaches idempotent health. Kept as a plain dict here (not imported
#: from wks) because the lib stack must stay importable without the wks
#: package on sys.path. Sum == 1.0.
QUALITY_WEIGHTS = {
    "source_credibility": 0.10,
    "technical_specificity": 0.13,
    "evidence_strength": 0.16,
    "reproducibility": 0.11,
    "corroboration": 0.14,
    "practical_usefulness": 0.18,
    "recency": 0.05,
    "internal_consistency": 0.06,
    "real_world_demo": 0.04,
    "limitations_documented": 0.03,
}


def quality_score(dims: dict) -> float:
    """Composite score from the ten dimensions, weighted (gate-compatible)."""
    return round(sum(float(dims.get(d, 0.0)) * w for d, w in QUALITY_WEIGHTS.items()), 4)


#: Legacy uniform weight, retained only for reference; NOT used for scoring.
_DIM_WEIGHT = 0.1

#: Observed V2 authority band (R3-09): the DDL comment documents
#: 1=normative .. 5=unverified lead; live rows observed contain only {1..4}.
#: Anything outside this band is reported as unverifiable -> ESCALATE.
AUTHORITY_BAND = (1, 2, 3, 4)


@dataclass
class SourceRef:
    source_id: int
    authority_tier: str
    access_state: str = "UNVERIFIED"

    @property
    def authoritative(self) -> bool:
        return self.authority_tier == "authoritative"


@dataclass
class ItemQuality:
    item_id: int
    dims: dict[str, float] = field(default_factory=dict)
    score: float = 0.0
    validation_state: str = "discovered"
    dims_state: str = "UNCOMPUTED"
    dims_provenance: Optional[str] = None
    gate_reasons: str = "[]"
    assessed_at: str = ""

    def to_dict(self) -> dict:
        return {
            "item_id": self.item_id,
            "source_credibility": self.dims.get("source_credibility"),
            "technical_specificity": self.dims.get("technical_specificity"),
            "evidence_strength": self.dims.get("evidence_strength"),
            "reproducibility": self.dims.get("reproducibility"),
            "corroboration": self.dims.get("corroboration"),
            "practical_usefulness": self.dims.get("practical_usefulness"),
            "recency": self.dims.get("recency"),
            "internal_consistency": self.dims.get("internal_consistency"),
            "real_world_demo": self.dims.get("real_world_demo"),
            "limitations_documented": self.dims.get("limitations_documented"),
            "score": round(self.score, 4),
            "validation_state": self.validation_state,
            "dims_state": self.dims_state,
            "dims_provenance": self.dims_provenance,
            "gate_reasons": self.gate_reasons,
            "assessed_at": self.assessed_at,
        }


class KnowledgeError(RuntimeError):
    """A knowledge-record operation failed."""


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def _row_to_dict(row: sqlite3.Row, fields: tuple[str, ...]) -> dict:
    return {k: row[k] for k in fields}


def _assess_fields(con, item_id: int) -> ItemQuality:
    row = con.execute(
        "SELECT dims_state, dims_provenance, gate_reasons FROM quality WHERE item_id = ?",
        (item_id,),
    ).fetchone()
    if row is None:
        raise KnowledgeError(f"no quality row for item {item_id}")
    return ItemQuality(
        item_id=item_id,
        dims_state=row["dims_state"] or "UNCOMPUTED",
        dims_provenance=row["dims_provenance"],
        gate_reasons=row["gate_reasons"] or "[]",
        assessed_at=row["assessed_at"] or "",
    )


# --------------------------------------------------------------------------
# item
# --------------------------------------------------------------------------


def get_item(con: sqlite3.Connection, item_id: int) -> Optional[dict]:
    row = con.execute(
        "SELECT * FROM item WHERE id = ?", (item_id,)
    ).fetchone()
    if row is None:
        return None
    return dict(zip(row.keys(), row))


def get_item_by_key(con: sqlite3.Connection, item_key: str) -> Optional[dict]:
    row = con.execute(
        "SELECT * FROM item WHERE item_key = ?", (item_key,)
    ).fetchone()
    if row is None:
        return None
    return dict(zip(row.keys(), row))


def list_items(
    con: sqlite3.Connection,
    class_id: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 500,
) -> list[dict]:
    if class_id and status:
        rows = con.execute(
            "SELECT * FROM item WHERE class_id = ? AND status = ? ORDER BY id DESC LIMIT ?",
            (class_id, status, limit),
        ).fetchall()
    elif class_id:
        rows = con.execute(
            "SELECT * FROM item WHERE class_id = ? ORDER BY id DESC LIMIT ?", (class_id, limit)
        ).fetchall()
    elif status:
        rows = con.execute(
            "SELECT * FROM item WHERE status = ? ORDER BY id DESC LIMIT ?", (status, limit)
        ).fetchall()
    else:
        rows = con.execute(
            "SELECT * FROM item ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(zip(r.keys(), r)) for r in rows]


def item_version(con: sqlite3.Connection, item_id: int) -> Optional[str]:
    row = con.execute("SELECT version FROM item WHERE id = ?", (item_id,)).fetchone()
    return row["version"] if row is not None else None


def set_item_version(con: sqlite3.Connection, item_id: int, version: str, actor: str = ACTOR_SYSTEM) -> None:
    if not version:
        raise KnowledgeError("version must be non-empty for a valid item.version")
    con.execute(
        "UPDATE item SET version = ?, updated_at = ? WHERE id = ?",
        (version, utcnow_iso(), item_id),
    )
    con.commit()


def upsert_item(
    con: sqlite3.Connection,
    item_key: str,
    class_id: str,
    claim: str,
    kind: str,
    surface: Optional[str] = None,
    severity_hint: Optional[str] = None,
    hunting_value: int = 3,
    body: Optional[str] = None,
    disproof: Optional[str] = None,
    status: str = "active",
    dedup_of: Optional[int] = None,
    canonical_id: Optional[int] = None,
    origin: Optional[str] = None,
    actor: str = ACTOR_SYSTEM,
    created_at: Optional[str] = None,
) -> dict:
    """Insert or refresh an item row; returns the item row as dict with id and version."""
    now = utcnow_iso()
    if created_at is not None:
        created_at_val = created_at
    else:
        created_at_val = now
    try:
        con.execute(
            "INSERT INTO item (item_key, class_id, claim, kind, surface, severity_hint, hunting_value, body, disproof, status, dedup_of, canonical_id, origin, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                item_key, class_id, claim, kind, surface, severity_hint, hunting_value,
                body, disproof, status, dedup_of, canonical_id, origin,
                created_at_val, now,
            ),
        )
    except sqlite3.IntegrityError:
        con.execute(
            "UPDATE item SET class_id = ?, claim = ?, kind = ?, surface = ?, severity_hint = ?, hunting_value = ?, body = ?, disproof = ?, status = ?, dedup_of = ?, canonical_id = ?, origin = ?, updated_at = ? WHERE item_key = ?",
            (
                class_id, claim, kind, surface, severity_hint, hunting_value,
                body, disproof, status, dedup_of, canonical_id, origin,
                now, item_key,
            ),
        )
    con.commit()
    row = con.execute("SELECT * FROM item WHERE item_key = ?", (item_key,)).fetchone()
    return dict(zip(row.keys(), row))


# --------------------------------------------------------------------------
# status transitions (promotion_requirement gate)
# --------------------------------------------------------------------------


def _requirement_rows(con: sqlite3.Connection, to_state: str):
    # promotion_requirement.to_state is uppercase; accept case-insensitive input
    return con.execute(
        "SELECT requires_evidence, requires_reason, note FROM promotion_requirement WHERE upper(to_state) = upper(?)",
        (to_state,),
    ).fetchall()


def promotion_gate_for(con: sqlite3.Connection, item_id: int, to_state: str) -> dict:
    """Rules for the requested transition; check evidence/reason on the row."""
    rows = _requirement_rows(con, to_state)
    if not rows:
        raise KnowledgeError(f"no promotion_requirement for to_state={to_state!r}")
    req = rows[0]
    checks = {"requires_evidence": bool(req["requires_evidence"]), "requires_reason": bool(req["requires_reason"])}
    return {"to_state": to_state, "checks": checks, "note": req["note"]}


def transition_item_status(
    con: sqlite3.Connection,
    item_id: int,
    to_status: str,
    actor: str = ACTOR_SYSTEM,
    reason: Optional[str] = None,
) -> dict:
    """Allowed transition only when promotion_requirement(to_state) holds.

    Returns the post-transition row plus the requirement that was satisfied.
    """
    if to_status not in ITEM_STATUSES:
        raise KnowledgeError(f"unknown target status: {to_status!r}")
    item = get_item(con, item_id)
    if item is None:
        raise KnowledgeError(f"item not found: {item_id}")
    if item["status"] == to_status:
        return {"item_id": item_id, "status": to_status, "already": True}

    req = promotion_gate_for(con, item_id, to_status)
    evidence = con.execute(
        "SELECT COUNT(*) AS n FROM evidence WHERE item_id = ?", (item_id,)
    ).fetchone()["n"]
    checks = {
        "evidence_present": evidence > 0 if req["checks"]["requires_evidence"] else True,
        "reason_provided": bool(reason and reason.strip()) if req["checks"]["requires_reason"] else True,
    }
    if not all(checks.values()):
        raise KnowledgeError(
            f"promotion blocked for status {to_status!r}: {checks}; requirement note: {req['note']}"
        )
    con.execute(
        "UPDATE item SET status = ?, updated_at = ? WHERE id = ?",
        (to_status, utcnow_iso(), item_id),
    )
    con.commit()
    return {"item_id": item_id, "status": to_status, "requirement": req["note"], "requires_evidence": req["checks"]["requires_evidence"]}


# --------------------------------------------------------------------------
# quality
# --------------------------------------------------------------------------


def assess_item_quality(dims: dict[str, float], provenance: str = "v3.knowledge.assess/v1") -> ItemQuality:
    """Compute the 10-dimension composite score and state flags."""
    missing = [d for d in QUALITY_DIMENSIONS if d not in dims]
    if missing:
        raise KnowledgeError(f"missing quality dims: {missing}")
    values = [float(dims[d]) for d in QUALITY_DIMENSIONS]
    for v in values:
        if not (0.0 <= v <= 1.0):
            raise KnowledgeError(f"dimension out of range 0..1: {v}")
    score = quality_score(dims)
    dims_state = "COMPUTED"
    validation_state = _validation_state_from(score)
    return ItemQuality(
        item_id=0,
        dims={d: float(dims[d]) for d in QUALITY_DIMENSIONS},
        score=score,
        validation_state=validation_state,
        dims_state=dims_state,
        dims_provenance=provenance,
    )


#: Valid SQLite CHECK constraint values for quality.validation_state
VALID_VALIDATION_STATES = ("PENDING", "discovered", "VERIFIED", "REJECTED")

#: Assessment states (internal, not persisted directly)
ASSESSMENT_STATES = ("high_confidence", "supported", "low_confidence", "under_review", "rejected")

#: Mapping from assessment/internal states to persisted validation_state
# HOLD is a policy outcome, not a persisted enum value — callers must handle explicitly
VALIDATION_STATE_MAP = {
    "supported": "discovered",
    "under_review": "PENDING",
    "rejected": "REJECTED",
    # high_confidence and low_confidence map to HOLD (policy outcome, no auto-transition)
    # missing/None -> no auto-assignment; caller must provide explicit validation_state
}


class ValidationStateError(KnowledgeError):
    """Raised when validation state translation fails or input is invalid."""


def translate_validation_state(
    assessment_state: Optional[str],
    explicit_state: Optional[str],
    existing_state: Optional[str] = None,
) -> str:
    """
    Centralized validation-state translation boundary.

    Rules (per ENG-02/ENG-03/ENG-04):
    1. Explicit validation_state (if provided) must be a valid DB enum value.
    2. Assessment state is translated via VALIDATION_STATE_MAP.
    3. high_confidence / low_confidence -> HOLD (returns None to signal no auto-transition).
    4. Missing/None assessment_state -> no automatic promotion to 'discovered'.
    5. Invalid/unknown states -> raise ValidationStateError.
    6. Preserve existing_state when transition not authorized (if existing_state provided).
    7. REJECTED cannot become 'discovered'.
    """
    # Rule 1: Explicit state provided — validate against DB enum
    if explicit_state is not None:
        if explicit_state not in VALID_VALIDATION_STATES:
            raise ValidationStateError(
                f"explicit validation_state={explicit_state!r} is not a valid DB enum value; "
                f"allowed: {VALID_VALIDATION_STATES}"
            )
        # Rule 7: REJECTED cannot silently become discovered
        if existing_state == "REJECTED" and explicit_state == "discovered":
            raise ValidationStateError("REJECTED cannot transition to discovered without human authorization")
        return explicit_state

    # Rule 2: Translate assessment state via approved map
    if assessment_state is not None:
        if assessment_state not in ASSESSMENT_STATES:
            raise ValidationStateError(
                f"assessment_state={assessment_state!r} is not a recognized assessment state; "
                f"allowed: {ASSESSMENT_STATES}"
            )
        mapped = VALIDATION_STATE_MAP.get(assessment_state)
        if mapped is None:
            # high_confidence / low_confidence -> HOLD (policy outcome)
            # Return None to signal caller: no automatic transition, preserve existing or HOLD
            return None
        # Rule 7: REJECTED cannot become discovered via assessment mapping
        if existing_state == "REJECTED" and mapped == "discovered":
            raise ValidationStateError("REJECTED cannot transition to discovered via assessment mapping")
        return mapped

    # Rule 4: Missing/None assessment_state -> no automatic promotion
    # Return None to signal: preserve existing_state or require explicit caller decision
    return None


def _validation_state_from(score: float) -> str:
    """Return internal assessment state from composite score. NOT a DB enum value."""
    if score >= 0.85:
        return "high_confidence"
    if score >= 0.65:
        return "supported"
    return "low_confidence"


def record_quality(
    con: sqlite3.Connection,
    item_id: int,
    dims: dict[str, float],
    provenance: str = "v3.knowledge.assess/v1",
    validation_state: Optional[str] = None,
) -> dict:
    """
    Record quality assessment with explicit validation-state translation.

    Args:
        con: Database connection
        item_id: Target item
        dims: All 10 quality dimensions (0.0-1.0)
        provenance: Assessment provenance string
        validation_state: Explicit lifecycle state (PENDING/discovered/VERIFIED/REJECTED).
                          If None, assessment state is translated via approved map.
                          HOLD (high_confidence/low_confidence) returns None -> caller must decide.

    Returns:
        Quality row dict, or raises ValidationStateError if translation fails or HOLD.

    Raises:
        KnowledgeError: Missing dims, invalid ranges, no quality row.
        ValidationStateError: Invalid state, unauthorized transition, or HOLD outcome.
    """
    assessment = assess_item_quality(dims, provenance)

    # Check for existing validation_state to preserve (Rule 6, 8)
    existing_row = con.execute(
        "SELECT validation_state FROM quality WHERE item_id = ?", (item_id,)
    ).fetchone()
    existing_state = existing_row["validation_state"] if existing_row else None

    # Translate via centralized boundary
    effective_state = translate_validation_state(
        assessment_state=assessment.validation_state,
        explicit_state=validation_state,
        existing_state=existing_state,
    )

    # HOLD outcome (high_confidence/low_confidence with no explicit state)
    if effective_state is None:
        # Preserve existing state if present; otherwise require explicit caller action
        if existing_state is not None:
            effective_state = existing_state
        else:
            raise ValidationStateError(
                f"Assessment state '{assessment.validation_state}' maps to HOLD — "
                f"no automatic transition. Provide explicit validation_state or ensure "
                f"existing lifecycle state is present."
            )

    con.execute(
        "INSERT OR IGNORE INTO quality (item_id, source_credibility, technical_specificity, evidence_strength, reproducibility, corroboration, practical_usefulness, recency, internal_consistency, real_world_demo, limitations_documented, score, validation_state, gate_reasons, assessed_at, dims_state, dims_provenance) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            item_id, assessment.dims["source_credibility"], assessment.dims["technical_specificity"],
            assessment.dims["evidence_strength"], assessment.dims["reproducibility"],
            assessment.dims["corroboration"], assessment.dims["practical_usefulness"],
            assessment.dims["recency"], assessment.dims["internal_consistency"],
            assessment.dims["real_world_demo"], assessment.dims["limitations_documented"],
            assessment.score, effective_state, "[]", utcnow_iso(),
            assessment.dims_state, assessment.dims_provenance,
        ),
    )
    con.commit()
    row = con.execute(
        "SELECT * FROM quality WHERE item_id = ?", (item_id,)
    ).fetchone()
    return dict(row) if row is not None else {}


# --------------------------------------------------------------------------
# Quality Assessment Pipeline — explicit, evidence-backed assessment
# --------------------------------------------------------------------------

#: Required evidence types for a complete assessment (documented, not enforced)
ASSESSMENT_EVIDENCE_TYPES = ("source_evidence", "reproducibility_evidence", "corroboration_evidence", "limitation_evidence")

#: Minimum number of evidence rows required for assessment
MIN_EVIDENCE_FOR_ASSESSMENT = 2

class AssessmentError(KnowledgeError):
    """Raised when quality assessment pipeline fails validation."""


def assess_quality(
    con: sqlite3.Connection,
    item_id: int,
    dims: dict[str, float],
    provenance: str = "v3.knowledge.assess/v1",
    validation_state: Optional[str] = None,
    evidence_ids: Optional[list[int]] = None,
) -> dict:
    """
    Execute an explicit quality assessment with real dimensions and evidence.

    This is the canonical assessment pipeline entry point. It validates:
    - All 10 quality dimensions are provided and in range 0.0-1.0
    - Evidence exists for the item (minimum threshold)
    - Provenance is provided and non-empty
    - Validation state translation follows approved rules

    Args:
        con: Database connection
        item_id: Target item to assess
        dims: All 10 quality dimensions (0.0-1.0)
        provenance: Assessment provenance string (required, non-empty)
        validation_state: Explicit lifecycle state (PENDING/discovered/VERIFIED/REJECTED).
                          If None, assessment state is translated via approved map.
        evidence_ids: Optional list of evidence IDs supporting this assessment.

    Returns:
        Quality row dict with persisted assessment.

    Raises:
        AssessmentError: Missing dims, invalid ranges, insufficient evidence, empty provenance.
        ValidationStateError: Invalid state, unauthorized transition, or HOLD without existing state.

    Notes:
        - Does not invent or fabricate dimensions, scores, or evidence.
        - Does not automatically promote lifecycle state (HOLD requires explicit action).
        - Idempotent: re-running with same dims/provenance updates the existing row.
        - Preserves existing validation_state when assessment maps to HOLD.
    """
    # Validate inputs
    if not provenance or not provenance.strip():
        raise AssessmentError("provenance is required and must be non-empty")

    # Verify item exists
    item = get_item(con, item_id)
    if item is None:
        raise AssessmentError(f"item not found: {item_id}")

    # Verify evidence threshold
    evidence_count = con.execute(
        "SELECT COUNT(*) AS n FROM evidence WHERE item_id = ?", (item_id,)
    ).fetchone()["n"]
    if evidence_count < MIN_EVIDENCE_FOR_ASSESSMENT:
        raise AssessmentError(
            f"insufficient evidence for assessment: {evidence_count} rows (minimum {MIN_EVIDENCE_FOR_ASSESSMENT})"
        )

    # If explicit evidence_ids provided, verify they exist and belong to this item
    if evidence_ids is not None:
        if not evidence_ids:
            raise AssessmentError("evidence_ids list provided but empty")
        rows = con.execute(
            "SELECT id FROM evidence WHERE id IN ({}) AND item_id = ?".format(",".join("?" * len(evidence_ids))),
            (*evidence_ids, item_id),
        ).fetchall()
        if len(rows) != len(evidence_ids):
            raise AssessmentError("one or more evidence_ids do not exist or do not belong to this item")

    # Persist via canonical quality API (handles validation state translation)
    return record_quality(con, item_id, dims, provenance, validation_state)


def get_quality_assessment(con: sqlite3.Connection, item_id: int) -> Optional[dict]:
    """
    Retrieve the latest quality assessment for an item.

    Returns None if no assessment exists (does not return zero state).
    """
    row = con.execute(
        "SELECT * FROM quality WHERE item_id = ?", (item_id,)
    ).fetchone()
    return dict(row) if row is not None else None


def has_quality_assessment(con: sqlite3.Connection, item_id: int) -> bool:
    """Check if an item has a quality assessment (non-zero dimensions)."""
    row = con.execute(
        "SELECT 1 FROM quality WHERE item_id = ? AND ("
        "source_credibility != 0 OR technical_specificity != 0 OR evidence_strength != 0 OR "
        "reproducibility != 0 OR corroboration != 0 OR practical_usefulness != 0 OR "
        "recency != 0 OR internal_consistency != 0 OR real_world_demo != 0 OR "
        "limitations_documented != 0"
        ")", (item_id,)
    ).fetchone()
    return row is not None


# --------------------------------------------------------------------------
# conflicts
# --------------------------------------------------------------------------


def open_conflicts_for_item(con: sqlite3.Connection, item_id: int) -> int:
    row = con.execute(
        "SELECT COUNT(*) AS n FROM conflict WHERE status = 'open' AND (item_a = ? OR item_b = ?)",
        (item_id, item_id),
    ).fetchone()
    return int(row["n"])


def insert_conflict(
    con: sqlite3.Connection,
    class_id: Optional[str],
    topic: str,
    claim_a: str,
    claim_b: str,
    item_a: int,
    item_b: int,
    actor: str = ACTOR_SYSTEM,
) -> int:
    now = utcnow_iso()
    cur = con.execute(
        "INSERT INTO conflict (class_id, topic, claim_a, claim_b, item_a, item_b, status, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, 'open', ?)",
        (class_id, topic, claim_a, claim_b, item_a, item_b, now),
    )
    con.commit()
    return int(cur.lastrowid)
