"""Tests for orch.hunt_loop — exploit-first hunt with write-back + learn-from-hunt."""

from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path

import orch.hunt_loop as hl


def test_scope_preflight_rejects_out_of_scope(tmp_path: Path):
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("# program: test\n# url: https://example.com\n\nexample.com\n")
    try:
        hl.scope_preflight(str(allowlist), ["evil.com"])
        assert False, "should have raised ScopeError"
    except hl.ScopeError:
        pass


def test_scope_preflight_accepts_in_scope(tmp_path: Path):
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("# program: test\n# url: https://example.com\n\nexample.com\n*.example.com\n")
    al, hosts = hl.scope_preflight(str(allowlist), ["api.example.com"])
    assert hosts == ["api.example.com"]


def test_variant_test_creates_artifact(tmp_path: Path):
    vr = hl.variant_test(
        surface="example.com",
        variant="url_encode",
        payload="<script>",
        request_text="GET /x?q=<script> HTTP/1.1",
        response_text="HTTP/1.1 200 OK",
        status_code=200,
        effect="reflected",
        artifacts_dir=tmp_path,
    )
    assert vr.request_hash == hl._sha256("GET /x?q=<script> HTTP/1.1")
    assert vr.response_hash == hl._sha256("HTTP/1.1 200 OK")
    assert Path(vr.evidence_path).exists()
    assert not vr.reproducible
    assert not vr.fp_match


def test_confirm_variant_marks_reproducible():
    vr = hl.variant_test(
        surface="example.com",
        variant="plain",
        payload="x",
        request_text="req",
        response_text="resp",
        status_code=200,
        effect="server_side",
        artifacts_dir=Path(tempfile.mkdtemp()),
    )
    hl.confirm_variant(vr)
    assert vr.reproducible is True


def test_capture_evidence_writes_index(tmp_path: Path):
    vr = hl.variant_test(
        surface="example.com",
        variant="plain",
        payload="x",
        request_text="req",
        response_text="resp",
        status_code=200,
        effect="server_side",
        artifacts_dir=tmp_path,
    )
    ev = hl.capture_evidence("example.com", "idor.web", vr, tmp_path)
    index = tmp_path / "evidence_index.jsonl"
    assert index.exists()
    line = index.read_text().strip()
    assert json.loads(line)["sha256"] == ev.sha256


def test_fp_gate_downgrades_matching_signature(tmp_path: Path):
    vr = hl.variant_test(
        surface="example.com",
        variant="plain",
        payload="x",
        request_text="req",
        response_text="resp",
        status_code=200,
        effect="server_side",
        artifacts_dir=tmp_path,
    )
    ev = hl.capture_evidence("example.com", "idor.web", vr, tmp_path)
    assert hl.fp_gate(ev, [vr.response_hash]) is True
    assert vr.fp_match is True
    assert hl.fp_gate(ev, ["nonexistent"]) is False


def test_writeback_persists_to_wks_db(tmp_path: Path):
    real_db = Path("db/v3_wks.db")
    if not real_db.exists():
        return

    import uuid

    hunt_id = f"test-{uuid.uuid4().hex[:8]}"
    record = hl.HuntRecord(
        hunt_id=hunt_id,
        target="example.com",
        class_id="idor.web",
        allowlist_path=str(tmp_path / "allowlist.txt"),
        started_at="2026-01-01T00:00:00+00:00",
        finished_at="2026-01-01T00:01:00+00:00",
        scope_ok=True,
        skill_gate_ok=True,
        confirmed_findings=1,
        status="completed",
    )
    vr = hl.variant_test(
        surface="example.com",
        variant="plain",
        payload="x",
        request_text="req",
        response_text="resp",
        status_code=200,
        effect="server_side",
        artifacts_dir=tmp_path,
    )
    hl.confirm_variant(vr)
    record.variants.append(vr)
    ev = hl.capture_evidence("example.com", "idor.web", vr, tmp_path)
    record.evidence.append(ev)

    hl.writeback(record, tmp_path)

    con = sqlite3.connect(str(real_db))
    try:
        n = con.execute("SELECT COUNT(*) FROM hunt_record WHERE hunt_id=?", (hunt_id,)).fetchone()[0]
        assert n == 1
        n = con.execute("SELECT COUNT(*) FROM variant_ledger WHERE hunt_id=?", (hunt_id,)).fetchone()[0]
        assert n == 1
        n = con.execute("SELECT COUNT(*) FROM evidence_capture WHERE hunt_id=?", (hunt_id,)).fetchone()[0]
        assert n == 1
    finally:
        con.close()


def test_learn_from_hunt_derives_learnings():
    record = hl.HuntRecord(
        hunt_id="t",
        target="example.com",
        class_id="idor.web",
        allowlist_path="scope/allowlist.txt",
        started_at="2026-01-01T00:00:00+00:00",
    )
    vr = hl.variant_test(
        surface="example.com",
        variant="plain",
        payload="x",
        request_text="req",
        response_text="resp",
        status_code=200,
        effect="server_side",
        artifacts_dir=Path(tempfile.mkdtemp()),
    )
    hl.confirm_variant(vr)
    record.variants.append(vr)
    record.skill_gate_ok = True
    learnings = hl.learn_from_hunt(record)
    assert any("server-side" in l for l in learnings)
    assert any("Skill gate passed" in l for l in learnings)


def test_capture_research_source_writes_ledger(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(hl, "RESEARCH_LEDGER_PATH", tmp_path / "research_sources.tsv")
    rs = hl.capture_research_source(
        source_url="https://example.com/writeup",
        class_id="idor.web",
        technique="comma-injection cross-tenant IDOR",
        notes="Intigriti Bug Bytes #243",
    )
    assert rs.source_url == "https://example.com/writeup"
    assert rs.class_id == "idor.web"
    assert rs.technique == "comma-injection cross-tenant IDOR"
    content = (tmp_path / "research_sources.tsv").read_text()
    assert "idor.web" in content and "comma-injection" in content
    assert content.count("\t") >= 4


def test_research_techniques_for_class_returns_matches(tmp_path: Path, monkeypatch):
    ledger = tmp_path / "research_sources.tsv"
    ledger.write_text(
        "https://example.com/a\tssrf\ttechnique one\tnotes a\tt1\n"
        "https://example.com/b\tsql\tsql technique\tnotes b\tt2\n"
        "https://example.com/c\tsql\ttechnique two\tnotes c\tt3\n"
    )
    monkeypatch.setattr(hl, "RESEARCH_LEDGER_PATH", ledger)
    got = hl.research_techniques_for_class("sql")
    assert len(got) == 2
    assert got[0]["technique"] == "sql technique"
    assert got[1]["technique"] == "technique two"
    assert got[0]["source_url"] == "https://example.com/b"


def test_research_techniques_for_class_missing_ledger(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(hl, "RESEARCH_LEDGER_PATH", tmp_path / "does_not_exist.tsv")
    assert hl.research_techniques_for_class("sql") == []
