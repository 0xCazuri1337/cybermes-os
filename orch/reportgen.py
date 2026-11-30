"""Deterministic, model-free report/submission renderer (W6 / R12).

Reads fixture finding rows and renders ONLY approved findings. No model, no
network, no clock, no live targets: the same fixture always yields the same
PORTFOLIO.md / PORTFOLIO.json bytes. Importing this module performs no I/O.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from orch import proof as _proof
from orch import verify_artifacts as _verify

NOT_VERIFIED = "NOT independently verified"
LABEL_HEADER = "ASSERTED_VS_VERIFIED"


class ReportBlockedError(RuntimeError):
    """A finding carries an unresolved gate blocker and must not be rendered."""


class ArtifactVerificationError(ReportBlockedError):
    """The deterministic artifact verifier refused the report."""


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _proof_record(row: dict[str, Any]) -> dict[str, Any] | None:
    """The verified proof record attached to a row, if any."""
    for key in ("proof", "proof_record"):
        value = row.get(key)
        if isinstance(value, dict):
            return value
    return None


def _proof_verifies(record: dict[str, Any]) -> bool:
    """A proof record is verified only with its corroborating baseline set.

    Tier and verdict alone are caller claims. A record earns `verified` only
    when an independent owned-canary check actually succeeded and at least
    two fenced baselines and two receipts are attached.
    """
    tier = record.get("verification_tier") or record.get("tier")
    verdict = record.get("verdict")
    if tier != "owned_canary" or not verdict:
        return False
    if _proof.cap_verdict(tier, str(verdict)) != _proof.POC_VERIFIED:
        return False
    if record.get("ok") is False or record.get("independent") is False:
        return False
    # A fabricated dict with two baselines and two receipts is not evidence.
    # The bound digest and identity fields must survive verification.
    if not _proof.bound_record_verifies(record):
        return False
    baselines, receipts = record.get("baselines"), record.get("receipts")
    return (isinstance(baselines, list) and len(baselines) >= 2
            and isinstance(receipts, list) and len(receipts) >= 2)


def verification_status(row: Any) -> dict[str, Any]:
    """Derive the asserted-vs-verified label for one finding row.

    A report row earns `verified` only from corroboration: a verified proof
    record with baselines/receipts. Two self-declared fields
    (``verification_tier``/``verdict``) are never enough -- even alongside a
    runnable command and a well-formed, resolvable evidence reference: an
    approved row carrying them with no proof record is `asserted` and carries
    the literal ``NOT independently verified``. Direct status queries on a
    non-approved row keep the historical field-derived label; such a row is
    never rendered.
    """
    if not isinstance(row, dict):
        return {"tier": None, "label": "asserted", "verdict": None,
                "note": NOT_VERIFIED}
    tier = row.get("verification_tier")
    if isinstance(tier, str) and not tier.strip():
        tier = None
    if not tier:
        return {"tier": None, "label": "asserted", "verdict": None,
                "note": NOT_VERIFIED}
    if tier not in _proof.TIERS:
        return {"tier": tier, "label": "asserted", "verdict": None,
                "note": f"unknown verification tier {tier!r}; {NOT_VERIFIED}"}
    verdict = row.get("verdict")
    effective = (_proof.cap_verdict(tier, str(verdict)) if verdict
                 else _proof.INSUFFICIENT)
    if tier == "owned_canary" and effective == _proof.POC_VERIFIED:
        record = _proof_record(row)
        if record is not None and _proof_verifies(record):
            return {"tier": tier, "label": "verified", "verdict": effective,
                    "note": f"Independently verified via {tier} ({effective})"}
        if not is_approved(row):
            # Non-report status query: historical behaviour, never rendered.
            return {"tier": tier, "label": "verified", "verdict": effective,
                    "note": f"Independently verified via {tier} ({effective})"}
        return {"tier": tier, "label": "asserted", "verdict": effective,
                "note": (f"tier {tier} and verdict {effective} are asserted; "
                         f"no verified proof record: {NOT_VERIFIED}")}
    return {"tier": tier, "label": "asserted", "verdict": effective,
            "note": f"verification tier {tier} recorded; verdict {effective} "
                    f"is not an independent PoC"}


def coverage_statement(all_rows: Any, selected: Any) -> str:
    """One coverage sentence placed beside the rendered findings."""
    total = len(all_rows or [])
    rendered = len(selected)
    verified = sum(1 for r in (selected or [])
                   if verification_status(r)["label"] == "verified")
    asserted = rendered - verified
    return (f"Coverage: {rendered} of {total} fixture findings approved and "
            f"rendered; {verified} verified, {asserted} asserted.")


def is_approved(row: Any) -> bool:
    """True only for a finding explicitly marked approved in the fixture."""
    if not isinstance(row, dict):
        return False
    if "approved" in row:
        value = row["approved"]
        return value is True or (isinstance(value, str)
                                 and value.strip().lower() in ("true", "approved"))
    return str(row.get("status", "")).strip().lower() == "approved"


def select_approved(findings: Any) -> list[dict[str, Any]]:
    """Return approved finding rows, sorted by finding_key, without mutation."""
    rows = [r for r in (findings or []) if is_approved(r)]
    return sorted(rows, key=lambda r: str(r.get("finding_key", "")))


def _view(row: dict[str, Any]) -> dict[str, Any]:
    """A normalized finding view derived only from the fixture row."""
    return {
        "finding_key": str(row.get("finding_key", "")),
        "title": str(row.get("title", "")),
        "target": str(row.get("target", "")),
        "status": verification_status(row),
        "reproducible_command": str(row.get("reproducible_command", "")),
        "evidence_ref": str(row.get("evidence_ref", "")),
    }


def _gate_blocked(row: dict[str, Any], gate_results: Any) -> str | None:
    """Why this approved row must not be rendered, or None when clear."""
    key = str(row.get("finding_key", ""))
    if row.get("needs_follow_up"):
        return f"unpublished needs_follow_up gap on {key}"
    if row.get("outcome") in ("needs_follow_up", "blocked"):
        return f"outcome {row['outcome']} on {key}"
    result = (gate_results or {}).get(key) if isinstance(gate_results, dict) else None
    if isinstance(result, dict):
        if result.get("report_ready") is False:
            return f"gate verdict NO_REPORT on {key}"
        if result.get("twin_report_allowed") is False or (
                "twin_control" in (result.get("failed_critical") or [])):
            return f"unresolved twin-control gap on {key}"
    return None


def render_json(findings: Any, *, all_rows: Any = None,
                gate_results: Any = None) -> dict[str, Any]:
    """Build the PORTFOLIO document object entirely from fixture rows."""
    all_rows = findings if all_rows is None else all_rows
    selected = select_approved(findings)
    for row in selected:
        why = _gate_blocked(row, gate_results)
        if why:
            raise ReportBlockedError(f"report refused: {why}")
    views = [_view(r) for r in selected]
    verified = sum(1 for v in views if v["status"]["label"] == "verified")
    return {
        "label": LABEL_HEADER,
        "coverage": {
            "fixture_total": len(all_rows or []),
            "approved_rendered": len(selected),
            "verified": verified,
            "asserted": len(selected) - verified,
            "statement": coverage_statement(all_rows, selected),
        },
        "findings": views,
    }


def render_markdown(findings: Any, *, all_rows: Any = None,
                    gate_results: Any = None) -> str:
    """Render the human-readable PORTFOLIO with coverage beside findings."""
    doc = render_json(findings, all_rows=all_rows, gate_results=gate_results)
    lines = ["# PORTFOLIO", "", LABEL_HEADER, "", "## Findings", "",
             doc["coverage"]["statement"], ""]
    for item in doc["findings"]:
        status = item["status"]
        lines.append(
            f"- {item['finding_key']} - {item['title']} "
            f"[{status['label']}] - {status['note']}")
        for field in ("target", "reproducible_command", "evidence_ref"):
            if item[field]:
                lines.append(f"    {field}: {item[field]}")
    return "\n".join(lines) + "\n"


def emit(findings: Any, out_dir: Path | str, *, all_rows: Any = None,
         gate_results: Any = None, verify: bool = True,
         verify_con: Any = None, verify_db_path: Any = None) -> dict[str, Any]:
    """Write PORTFOLIO.md and PORTFOLIO.json; return their paths and summary.

    Deterministic: no clock, no model, no network, no mutation of the input.
    Before ANY file is written, the decoded report is checked by the
    deterministic artifact verifier; a report carrying a finding without a
    reproducible command and an evidence reference is refused. An empty
    portfolio has no findings to verify and is still written.
    """
    doc = render_json(findings, all_rows=all_rows, gate_results=gate_results)
    if verify and doc["findings"]:
        report = {"findings": [
            {"finding_key": v["finding_key"],
             "reproducible_command": v["reproducible_command"],
             "evidence_ref": v["evidence_ref"]}
            for v in doc["findings"]]}
        checked = _verify.verify_report(report, con=verify_con,
                                        db_path=verify_db_path)
        if not checked["ok"]:
            raise ArtifactVerificationError(
                "artifact verification failed: " + "; ".join(checked["errors"]))
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md = render_markdown(findings, all_rows=all_rows, gate_results=gate_results)
    js = json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    md_path, js_path = out / "PORTFOLIO.md", out / "PORTFOLIO.json"
    for path, text in ((md_path, md), (js_path, js)):
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    return {
        "markdown": str(md_path),
        "json": str(js_path),
        "approved": len(doc["findings"]),
        "coverage": doc["coverage"]["statement"],
    }
