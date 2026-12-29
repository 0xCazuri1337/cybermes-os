"""Tests for orch.learning_extraction — structured learning from hunts."""

from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

import pytest

from orch.hunt_loop import HuntRecord, VariantResult
from orch.learning_extraction import extract_learnings, write_learning_report


def _make_record(
    variants: list[VariantResult],
    scope_ok: bool = True,
    skill_gate_ok: bool = True,
    class_id: str = "idor.web",
    target: str = "example.com",
    hunt_id: str = "h1",
) -> HuntRecord:
    return HuntRecord(
        hunt_id=hunt_id,
        target=target,
        class_id=class_id,
        allowlist_path="/tmp/allowlist.txt",
        started_at="2026-12-29T00:00:00Z",
        finished_at="2026-12-29T01:00:00Z",
        scope_ok=scope_ok,
        skill_gate_ok=skill_gate_ok,
        variants=variants,
        status="completed",
    )


def _vr(
    variant: str,
    effect: str,
    reproducible: bool,
    fp_match: bool,
    status_code: int = 200,
    payload: str = "x",
) -> VariantResult:
    return VariantResult(
        surface="example.com",
        variant=variant,
        payload=payload,
        request_hash="r" * 64,
        response_hash="s" * 64,
        status_code=status_code,
        effect=effect,
        evidence_path="/tmp/art.txt",
        reproducible=reproducible,
        fp_match=fp_match,
    )


def test_extract_learnings_success(tmp_path: Path):
    con = sqlite3.connect(str(tmp_path / "test.db"))
    record = _make_record([
        _vr("url_encode", "server_side", True, False),
    ])
    candidates = extract_learnings(record, con)

    successes = [c for c in candidates if c.kind == "technique_success" and c.confidence == 0.9]
    assert len(successes) == 1
    assert "url_encode" in successes[0].detail
    con.close()


def test_extract_learnings_failure(tmp_path: Path):
    con = sqlite3.connect(str(tmp_path / "test.db"))
    record = _make_record([
        _vr("method_override", "blocked", False, False),
    ])
    candidates = extract_learnings(record, con)

    failures = [c for c in candidates if c.kind == "technique_failure"]
    assert len(failures) == 1
    assert "method_override" in failures[0].detail
    con.close()


def test_extract_learnings_fp(tmp_path: Path):
    con = sqlite3.connect(str(tmp_path / "test.db"))
    record = _make_record([
        _vr("plain", "server_side", True, True),  # FP matched
        _vr("url_encode", "server_side", True, False),  # real success
    ])
    candidates = extract_learnings(record, con)

    fp = [c for c in candidates if c.kind == "fp_pattern"]
    assert len(fp) == 1
    assert "plain" in fp[0].detail
    con.close()


def test_extract_learnings_skill_gate_failure(tmp_path: Path):
    con = sqlite3.connect(str(tmp_path / "test.db"))
    record = _make_record([], skill_gate_ok=False)
    candidates = extract_learnings(record, con)

    env = [c for c in candidates if c.kind == "env_constraint"]
    assert any("Skill gate NOT passed" in c.title for c in env)
    con.close()


def test_extract_learnings_scope_block(tmp_path: Path):
    con = sqlite3.connect(str(tmp_path / "test.db"))
    record = _make_record([], scope_ok=False)
    candidates = extract_learnings(record, con)

    env = [c for c in candidates if c.kind == "env_constraint"]
    assert any("out of scope" in c.title or "out of scope" in c.detail for c in env)
    con.close()


def test_extract_learnings_empty_hunt(tmp_path: Path):
    con = sqlite3.connect(str(tmp_path / "test.db"))
    record = _make_record([], skill_gate_ok=True)
    candidates = extract_learnings(record, con)

    # Should have skill gate success but no variant-based entries
    assert any(c.kind == "technique_success" and "Skill gate passed" in c.title for c in candidates)
    assert not any(c.kind == "technique_failure" for c in candidates)
    con.close()


def test_write_learning_report(tmp_path: Path):
    con = sqlite3.connect(str(tmp_path / "test.db"))
    record = _make_record([_vr("url_encode", "server_side", True, False)])
    candidates = extract_learnings(record, con)
    report_path = write_learning_report(record, candidates, out_dir=tmp_path / "reports")

    assert report_path.exists()
    content = report_path.read_text(encoding="utf-8")
    assert "# Learning Report" in content
    assert "url_encode" in content
    assert "Extracted Learnings" in content
    con.close()
