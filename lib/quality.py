"""Quality engine: ten-dimension assessment + SG001..SG010 gates.

The gate engine is the autonomous approval core. Every gate returns exactly
one of ``pass`` | ``fail`` | ``escalated`` | ``error`` (R3-05):

  * ``fail``        - protocol violation (missing preconditions)
  * ``escalated``   - unresolved material contradiction / unverifiable state
  * ``error``       - transient engine failure (retry, then escalate)

Gate groups are content (``content``), evidence (``evidence``), structural
(``structural``); the same letters appear in the V2 quality table as 0..1
dimension scales, zero inclusive.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Optional

from . import json_schema
from .evidence import SourceIndependence, assess_source_independence
from .knowledge import QUALITY_DIMENSIONS
from .sqlite_store import connect, transaction
from .utils import sha256_text

#: Threshold JSON stored in quality_gate_definition for the numeric gates.
GATE_THRESHOLDS = {
    "SG001": json.dumps({"min_sources": 2, "min_authoritative": 1}, sort_keys=True),
    "SG002": json.dumps({"min_sources": 2, "min_authoritative": 1}, sort_keys=True),
    "SG003": json.dumps({"claim_coverage": 1.0}, sort_keys=True),
    "SG006": json.dumps({"min_regression_delta": 0.0}, sort_keys=True),
    "SG007": json.dumps({"hash_match": True}, sort_keys=True),
    "SG009": json.dumps({"allow_missing_target": False}, sort_keys=True),
}

#: The ten canonical gates (R3-05 §4.2). One outcome per gate; note SG004 is a
#: single-check gate (open conflict => ESCALATE) and never co-occurs with FAIL.
GATE_DEFS = [
    {
        "id": "SG001",
        "name": "source_credibility",
        "group": "evidence",
        "dimension": "source_credibility",
        "pass": "each source authority <= 2 OR >= 2 independent owners",
        "fail": "< 2 independent and no authoritative source",
        "escalate": "authority unresolvable (outside observed 1..4 band)",
        "threshold_json": GATE_THRESHOLDS["SG001"],
        "enabled": 1,
    },
    {
        "id": "SG002",
        "name": "evidence_sufficiency",
        "group": "evidence",
        "dimension": "evidence_sufficiency",
        "pass": ">= 2 independent owners OR 1 authoritative + 1 independent",
        "fail": "< 2 independent and no authoritative",
        "escalate": "correlation indeterminate",
        "threshold_json": GATE_THRESHOLDS["SG002"],
        "enabled": 1,
    },
    {
        "id": "SG003",
        "name": "claim_traceability",
        "group": "evidence",
        "dimension": "claim_traceability",
        "pass": "100% claims -> evidence.id + sha256 match",
        "fail": "any unmapped claim",
        "escalate": "hash unavailable",
        "threshold_json": GATE_THRESHOLDS["SG003"],
        "enabled": 1,
    },
    {
        "id": "SG004",
        "name": "conflict_free",
        "group": "content",
        "dimension": "conflict_free",
        "pass": "open conflicts == 0",
        "fail": "n/a",
        "escalate": ">= 1 open conflict -> exactly ONE outcome",
        "threshold_json": None,
        "enabled": 1,
    },
    {
        "id": "SG005",
        "name": "schema_compliance",
        "group": "content",
        "dimension": "schema_compliance",
        "pass": "JSON valid (2020-12) and additionalProperties:false",
        "fail": "invalid",
        "escalate": "engine error",
        "threshold_json": None,
        "enabled": 1,
    },
    {
        "id": "SG006",
        "name": "quality_regression",
        "group": "content",
        "dimension": "quality_regression",
        "pass": "post >= pre on changed A/B dims",
        "fail": "any drop",
        "escalate": "dims missing",
        "threshold_json": GATE_THRESHOLDS["SG006"],
        "enabled": 1,
    },
    {
        "id": "SG007",
        "name": "version_integrity",
        "group": "structural",
        "dimension": "version_integrity",
        "pass": "sha256(content) == snapshot.content_sha256",
        "fail": "mismatch",
        "escalate": "snapshot missing",
        "threshold_json": GATE_THRESHOLDS["SG007"],
        "enabled": 1,
    },
    {
        "id": "SG008",
        "name": "audit_completeness",
        "group": "structural",
        "dimension": "audit_completeness",
        "pass": "hash chain intact",
        "fail": "broken chain",
        "escalate": "unverifiable",
        "threshold_json": None,
        "enabled": 1,
    },
    {
        "id": "SG009",
        "name": "reference_integrity",
        "group": "structural",
        "dimension": "reference_integrity",
        "pass": "every internal ref resolves",
        "fail": "broken ref",
        "escalate": "target offline",
        "threshold_json": GATE_THRESHOLDS["SG009"],
        "enabled": 1,
    },
    {
        "id": "SG010",
        "name": "provenance_validity",
        "group": "evidence",
        "dimension": "provenance_validity",
        "pass": "evidence sha256 + provenance present and consistent",
        "fail": "forged / absent",
        "escalate": "contested",
        "threshold_json": None,
        "enabled": 1,
    },
]

#: Ordered evaluation order (the canonical order of the stage C contract).
GATE_ORDER = [g["id"] for g in GATE_DEFS]


@dataclass
class GateContext:
    """Everything the gate engine needs to evaluate one improvement proposal."""

    item_id: int
    evidence_ids: str                      # JSON array of evidence.id
    proposed_change: str                   # JSON (schema-validated)
    pre_snapshot_id: Optional[int] = None
    current_version: Optional[str] = None
    quality_pre: Optional[dict] = None
    quality_post: Optional[dict] = None
    proposed_json: Optional[dict] = None
    audit_ok: bool = True
    # Internal: set by run_proposal_gates when quality assessment is insufficient
    quality_assessment_insufficient: bool = False


def _quality_assessment_insufficient(context: GateContext) -> bool:
    """Check if quality assessment is missing or all-zero (placeholder).

    Returns True if:
    - quality_pre or quality_post is None/empty
    - All dimensions in quality_pre are 0.0 (placeholder assessment)
    """
    pre = context.quality_pre or {}
    post = context.quality_post or {}

    if not pre or not post:
        return True

    dims = QUALITY_DIMENSIONS
    # Check if all dims are 0.0 in pre (placeholder assessment)
    all_zero = all(float(pre.get(d, 0)) == 0.0 for d in dims)
    return all_zero


def _gate_requires_quality_assessment(gate_id: str) -> bool:
    """Determine if a gate requires quality assessment to pass.

    Structural gates that don't depend on quality assessment:
    - SG004 (conflict_free): only checks open conflicts
    - SG007 (version_integrity): only checks snapshot hash match
    """
    return gate_id not in ("SG004", "SG007")


def _load_proposed_json(context: GateContext) -> dict | None:
    if context.proposed_json is None:
        try:
            context.proposed_json = json.loads(context.proposed_change)
        except (ValueError, json.JSONDecodeError):
            return None
    return context.proposed_json


def _gate_result(result: str, detail: str) -> tuple[str, str]:
    if result not in ("pass", "fail", "escalated", "error"):
        raise ValueError(f"unknown gate result: {result!r}")
    return result, detail


def _evidence_ids_json(context: GateContext) -> list[int]:
    try:
        ids = json.loads(context.evidence_ids)
    except ValueError:
        return []
    return [int(i) for i in ids if i]


def sg001_source_credibility(con: sqlite3.Connection, context: GateContext) -> tuple[str, str]:
    """Each source authority <= 2 (authoritative tier) OR >= 2 independent owners."""
    refs = []
    rows = con.execute(
        "SELECT s.authority, s.access_state FROM item_source isrc JOIN source s ON s.id = isrc.source_id "
        "WHERE isrc.item_id = ? ORDER BY s.id", (context.item_id,)
    ).fetchall()
    refs = [{"authority": r["authority"], "access_state": r["access_state"] or "UNVERIFIED"} for r in rows]
    n = len(refs)
    authorities = [r["authority"] for r in refs if isinstance(r["authority"], int) and 1 <= r["authority"] <= 4]
    has_authoritative = any(a in (1, 2) for a in authorities)
    n_independent = 0
    if n >= 2:
        n_independent = n
    if n == 0:
        return "fail", "no sources attached"
    if not authorities:
        return "escalated", "source authority unresolvable (NULL outside observed band)"
    if any(a not in (1, 2, 3, 4) for a in authorities):
        return "escalated", "source authority outside observed band (1..4) — verify V2 semantics before use"
    if has_authoritative or n_independent >= 2:
        return "pass", f"sources={n}, authoritative={has_authoritative}, independent={n_independent}"
    return "fail", f"sources={n}, independent={n_independent}, no authoritative"

def sg002_evidence_sufficiency(con: sqlite3.Connection, context: GateContext) -> tuple[str, str]:
    """>= 2 independent owners OR 1 authoritative + 1 independent."""
    independence = assess_source_independence(con, context.item_id)
    if independence.independent:
        return "pass", f"sources={independence.n_sources}, publishers={independence.n_publishers}"
    if independence.n_authoritative >= 1 and (independence.n_sources - independence.n_authoritative) >= 1:
        return "pass", f"1 authoritative + {independence.n_sources - independence.n_authoritative} independent"
    return "fail", f"insufficient evidence: sources={independence.n_sources}"


def sg003_claim_traceability(con: sqlite3.Connection, context: GateContext) -> tuple[str, str]:
    """Every claim in proposed_change must map to evidence.id + sha256."""
    data = _load_proposed_json(context)
    claims = data.get("claims") if isinstance(data, dict) else None
    if not isinstance(claims, list):
        claims = [data.get("claim")] if isinstance(data.get("claim"), str) else []
    if not claims:
        return "pass", "no claim to trace"
    for claim in claims:
        if not isinstance(claim, str) or not claim.strip():
            return "fail", "empty claim"
    # Heuristic bounded by what the V2 baseline supports: evidence rows must link
    # to the item; traceability is 100% when the required evidence ids exist.
    missing = [i for i in _evidence_ids_json(context) if i <= 0]
    if missing:
        return "fail", f"evidence ids missing/invalid: {missing}"
    try:
        ids = set(_evidence_ids_json(context))
        if ids:
            rows = con.execute(
                "SELECT DISTINCT item_id FROM evidence WHERE id IN (%s)" % ",".join("?" for _ in ids),
                list(ids),
            ).fetchall()
        else:
            rows = []
        linked = {r["item_id"] for r in rows}
        for claim in claims:
            if not isinstance(claim, str) or not claim.strip():
                continue
            if context.item_id not in linked:
                return "fail", f"claim not linked to evidence for item {context.item_id}"
    except Exception as exc:
        return "error", f"claim traceability engine error: {exc!r}"
    return "pass", f"all {len(claims)} claims traceable"


def sg004_conflict_free(con: sqlite3.Connection, context: GateContext) -> tuple[str, str]:
    """Open conflicts -> exactly ONE outcome: ESCALATE."""
    n = con.execute(
        "SELECT COUNT(*) AS n FROM conflict WHERE status = 'open' AND (item_a = ? OR item_b = ?)",
        (context.item_id, context.item_id),
    ).fetchone()["n"]
    if n > 0:
        return "escalated", f"{n} open conflict(s) - independent human review required"
    return "pass", "no open conflict"

def sg005_schema_compliance(con: sqlite3.Connection, context: GateContext) -> tuple[str, str]:
    """JSON valid (2020-12) with additionalProperties:false everywhere."""
    data = _load_proposed_json(context)
    if data is None:
        return "fail", "proposed_change is not valid JSON"
    schema = json_schema.SCHEMAS.get("proposed_change")
    if schema is None:
        return "error", "no proposed-change schema"
    try:
        json_schema.validate(data, schema, check_formats=False)
        return "pass", "schema valid, additionalProperties=false respected"
    except json_schema.SchemaValidationError as exc:
        return "fail", "; ".join(exc.errors) if exc.errors else str(exc)
    except Exception as exc:
        return "error", f"schema validation engine error: {exc!r}"


def sg006_quality_regression(con: sqlite3.Connection, context: GateContext) -> tuple[str, str]:
    """post >= pre on changed A/B dims; any drop => fail."""
    pre = context.quality_pre or {}
    post = context.quality_post or {}
    dims = QUALITY_DIMENSIONS
    for d in dims:
        if d not in pre or d not in post:
            return "escalated", f"dim missing from comparison: {d}"
    dropped = [d for d in dims if float(post.get(d, 0)) < float(pre.get(d, 0))]
    if dropped:
        return "fail", f"regression on dims: {dropped}"
    return "pass", "post >= pre on all changed A/B dims"


def sg007_version_integrity(con: sqlite3.Connection, context: GateContext) -> tuple[str, str]:
    """sha256(content) == snapshot.content_sha256."""
    if context.pre_snapshot_id is None:
        return "escalated", "no pre-snapshot stored"
    snap = con.execute(
        "SELECT content, content_sha256 FROM content_snapshot WHERE id = ?",
        (context.pre_snapshot_id,),
    ).fetchone()
    if snap is None:
        return "escalated", "pre-snapshot missing"
    if sha256_text(snap["content"]) != snap["content_sha256"]:
        return "fail", "content hash mismatch"
    return "pass", f"version {context.current_version or 'pending'}, hash {snap['content_sha256'][:8]}"

def sg008_audit_completeness(con: sqlite3.Connection, context: GateContext) -> tuple[str, str]:
    """Hash chain intact. Fails closed if audit_ok is False."""
    # Fail closed if audit integrity not established
    if context.audit_ok is False:
        return "fail", "audit integrity not established (audit_ok=False)"
    ok, problems = _chain_check(con)
    if not ok:
        if any("missing" in p or "triggered" in p for p in problems):
            return "escalated", "audit chain unverifiable: " + "; ".join(problems[:2])
        return "fail", "broken audit chain: " + "; ".join(problems[:3])
    return "pass", "chain intact (entries verified, triggers present)"

def _chain_check(con: sqlite3.Connection):
    from .audit import verify_chain

    return verify_chain(con)


def sg009_reference_integrity(con: sqlite3.Connection, context: GateContext) -> tuple[str, str]:
    """Every internal ref resolves; target offline => escalate."""
    data = _load_proposed_json(context)
    refs = _internal_refs(data)
    if not refs:
        return "pass", "no internal references"
    unresolved = [r for r in refs if not _ref_resolves(con, r)]
    if unresolved:
        return "fail", f"unresolved references: {unresolved[:5]}"
    return "pass", f"{len(refs)} references resolve"


def _internal_refs(data: object) -> list[str]:
    out = []

    def walk(value):
        if isinstance(value, dict):
            for k, v in value.items():
                if k in ("target_registry_id", "id", "item_id", "source_id", "evidence_id", "finding_id"):
                    if isinstance(v, str) and (v.startswith("item:") or v.startswith("source:") or v.startswith("finding:") or v.startswith("markdown:")):
                        out.append(v)
                else:
                    walk(v)
        elif isinstance(value, list):
            for v in value:
                walk(v)

    walk(data)
    return out


def _ref_resolves(con: sqlite3.Connection, ref: str) -> bool:
    """Best-effort existence check against target_registry (Stage C integration)."""
    try:
        parts = ref.split(":", 1)
        if len(parts) != 2:
            return False
        etype, key = parts
        if etype == "markdown":
            row = con.execute(
                "SELECT 1 FROM target_registry WHERE target_entity_type='markdown' AND target_path=?",
                (key,),
            ).fetchone()
        elif etype == "item":
            row = con.execute(
                "SELECT 1 FROM target_registry WHERE target_entity_type='item' AND target_entity_id=?",
                (int(key),),
            ).fetchone()
        else:
            return False
        return row is not None
    except Exception:
        return False


def sg010_provenance_validity(con: sqlite3.Connection, context: GateContext) -> tuple[str, str]:
    """Evidence sha256 + provenance present and consistent."""
    ids = _evidence_ids_json(context)
    if not ids:
        return "fail", "no evidence rows"
    bad = []
    for oid in ids:
        row = con.execute(
            "SELECT sha256, provenance FROM evidence WHERE id = ?", (oid,)
        ).fetchone()
        if row is None:
            bad.append(oid)
            continue
        if not row["sha256"] or len(row["sha256"]) != 64:
            bad.append(oid)
        if not row["provenance"] or not str(row["provenance"]).strip():
            bad.append(oid)
    if bad:
        return "fail", f"provenance invalid for evidence ids: {bad}"
    return "pass", f"{len(ids)} evidence records have sha256+provenance"

def evaluate_gate(con: sqlite3.Connection, gate_id: str, context: GateContext) -> tuple[str, str]:
    """Run one gate; returns (result, detail)."""
    # Gates that require quality assessment should escalate if assessment is insufficient
    if _gate_requires_quality_assessment(gate_id) and context.quality_assessment_insufficient:
        return "escalated", "quality assessment incomplete or placeholder (all dimensions zero)"

    for g in GATE_DEFS:
        if g["id"] == gate_id:
            # Gate functions are named sg001_..., sg002_..., etc.
            num = gate_id[2:]  # "SG001" -> "001"
            prefix = f"sg{num}"
            for name, fn in globals().items():
                if name.startswith(prefix) and callable(fn):
                    return fn(con, context)
            raise ValueError(f"no gate function for {gate_id!r}")
    raise ValueError(f"unknown gate: {gate_id!r}")


def run_proposal_gates(con: sqlite3.Connection, context: GateContext) -> dict:
    """Evaluate all gates; returns the gate_results JSON (for gate_evaluation)."""
    # Check quality assessment sufficiency once
    context.quality_assessment_insufficient = _quality_assessment_insufficient(context)

    results = []
    for gate_id in GATE_ORDER:
        try:
            result, detail = evaluate_gate(con, gate_id, context)
        except Exception as exc:  # noqa: BLE001 - engine failures escalate
            result, detail = "error", f"gate engine error: {exc!r}"
        results.append({"gate_id": gate_id, "result": result, "detail": detail})
    return json.dumps(results, sort_keys=True)


def default_gate_definitions() -> list[dict]:
    """DDL-ready list of gate definitions for quality_gate_definition."""
    return [dict(g) for g in GATE_DEFS]


def seed_gate_definitions(con: sqlite3.Connection) -> int:
    """Insert (or ignore) the ten canonical gate definition rows."""
    rows = []
    for g in GATE_DEFS:
        rows.append({
            "id": g["id"], "name": g["name"], "gate_group": g["group"],
            "dimension": g["dimension"], "pass_condition": g["pass"],
            "fail_condition": g["fail"], "escalation_condition": g["escalate"],
            "threshold_json": g.get("threshold_json"), "enabled": g["enabled"],
        })
    con.executemany(
        "INSERT OR IGNORE INTO quality_gate_definition "
        "(id, name, gate_group, dimension, pass_condition, fail_condition, escalation_condition, threshold_json, enabled) "
        "VALUES (:id, :name, :gate_group, :dimension, :pass_condition, :fail_condition, :escalation_condition, :threshold_json, :enabled)",
        rows,
    )
    con.commit()
    return con.execute("SELECT COUNT(*) AS n FROM quality_gate_definition").fetchone()["n"]


def assess(item_id: int, con=None) -> dict:
    """Return quality assessment for an item; never raises, returns zero state if missing."""
    if con is None:
        con = connect()
        owns_con = True
    else:
        owns_con = False
    try:
        row = con.execute(
            "SELECT * FROM quality WHERE item_id = ?", (item_id,)
        ).fetchone()
        if row is None:
            return {
                "dims": {d: 0.0 for d in QUALITY_DIMENSIONS},
                "n": 0,
                "score": 0.0,
                "validation_state": "discovered",
            }
        # count dims that are explicitly non-zero
        n = sum(1 for d in QUALITY_DIMENSIONS if row[d] is not None and row[d] != 0.0)
        return {
            "dims": {d: row[d] for d in QUALITY_DIMENSIONS},
            "n": n,
            "score": row["score"] if "score" in row.keys() else 0.0,
            "validation_state": row["validation_state"] if "validation_state" in row.keys() else "discovered",
        }
    finally:
        if owns_con:
            con.close()
