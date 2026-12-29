"""Tests for orch.evidence_verifier — independent evidence verification."""

from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path

import pytest

from orch.evidence_verifier import (
    VERDICT_PASS,
    VERDICT_FAIL,
    VERDICT_ESCALATE,
    verify_evidence_row,
    verify_hunt_evidence,
    write_verdict,
)


def _make_evidence_row(
    evidence_id: int = 1,
    finding_key: str = "h1.example.com",
    kind: str = "request",
    sha256: str = "0" * 64,
    provenance: str = "orch.hunting",
    evidence_path: str | None = None,
    task_key: str = "hunt.h1.plain",
) -> dict:
    return {
        "id": evidence_id,
        "finding_id": 1,
        "kind": kind,
        "finding_key": finding_key,
        "target": "example.com",
        "asset": "example.com",
        "endpoint": "/",
        "request_raw": "GET / HTTP/1.1",
        "response_raw": "HTTP/1.1 200 OK",
        "payload": "",
        "sha256": sha256,
        "provenance": provenance,
        "captured_at": "2026-12-29T00:00:00Z",
        "task_key": task_key,
        "class_id": "idor.web",
        "item_id": None,
        "evidence_path": evidence_path,
    }


def _make_con(tmp_path: Path) -> sqlite3.Connection:
    """Create a minimal con with hunt_record + evidence + evidence_capture tables."""
    con = sqlite3.connect(str(tmp_path / "test.db"))
    con.row_factory = sqlite3.Row
    con.execute("""
        CREATE TABLE hunt_record (
            hunt_id TEXT PRIMARY KEY,
            target TEXT,
            class_id TEXT,
            status TEXT,
            scope_ok INTEGER,
            skill_gate_ok INTEGER,
            fp_downgraded INTEGER,
            confirmed_findings INTEGER
        )
    """)
    con.execute("""
        CREATE TABLE evidence (
            id INTEGER PRIMARY KEY,
            finding_id INTEGER,
            kind TEXT,
            target TEXT,
            asset TEXT,
            endpoint TEXT,
            request_raw TEXT,
            response_raw TEXT,
            payload TEXT,
            sha256 TEXT,
            provenance TEXT,
            captured_at TEXT,
            task_key TEXT,
            class_id TEXT,
            item_id INTEGER
        )
    """)
    con.execute("""
        CREATE TABLE evidence_capture (
            id INTEGER PRIMARY KEY,
            hunt_id TEXT,
            surface TEXT,
            class_id TEXT,
            variant TEXT,
            sha256 TEXT,
            captured_at TEXT
        )
    """)
    con.execute("""
        CREATE TABLE event (
            id INTEGER PRIMARY KEY,
            event_key TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL,
            source TEXT,
            severity TEXT NOT NULL DEFAULT 'info',
            payload_json TEXT,
            relevance REAL NOT NULL DEFAULT 0.0,
            state TEXT NOT NULL DEFAULT 'new',
            created_at TEXT NOT NULL,
            acted_at TEXT
        )
    """)
    con.commit()
    return con


def test_verify_passes_good_evidence(tmp_path: Path):
    con = _make_con(tmp_path)
    # Create a real artifact whose content sha256 we know
    artifact = tmp_path / "art.txt"
    content = "test content"
    artifact.write_text(content, encoding="utf-8")
    import hashlib
    sha = hashlib.sha256(content.encode()).hexdigest()

    row = _make_evidence_row(
        evidence_id=1,
        finding_key="h1.example.com",
        sha256=sha,
        evidence_path=str(artifact),
    )
    v = verify_evidence_row(con, row)
    assert v.verdict == VERDICT_PASS
    assert v.checks["recognized_kind"]
    assert v.checks["provenance_present"]
    assert v.checks["artifact_exists"]
    assert v.checks["artifact_hash_matches"]
    con.close()


def test_verify_fails_on_hash_mismatch(tmp_path: Path):
    con = _make_con(tmp_path)
    artifact = tmp_path / "art.txt"
    artifact.write_text("original", encoding="utf-8")
    row = _make_evidence_row(
        evidence_id=1,
        sha256="0" * 64,  # wrong sha
        evidence_path=str(artifact),
    )
    v = verify_evidence_row(con, row)
    assert v.verdict == VERDICT_FAIL
    assert not v.checks["artifact_hash_matches"]
    con.close()


def test_verify_fails_on_missing_artifact(tmp_path: Path):
    con = _make_con(tmp_path)
    row = _make_evidence_row(
        evidence_id=1,
        sha256="0" * 64,
        evidence_path=str(tmp_path / "does_not_exist.txt"),
    )
    v = verify_evidence_row(con, row)
    assert v.verdict == VERDICT_FAIL
    assert not v.checks["artifact_exists"]
    con.close()


def test_verify_fails_on_missing_provenance(tmp_path: Path):
    con = _make_con(tmp_path)
    row = _make_evidence_row(
        evidence_id=1,
        provenance="",
        sha256="0" * 64,
        evidence_path=None,
    )
    v = verify_evidence_row(con, row)
    assert v.verdict == VERDICT_FAIL
    assert not v.checks["provenance_present"]
    con.close()


def test_verify_fails_on_unrecognized_kind(tmp_path: Path):
    con = _make_con(tmp_path)
    row = _make_evidence_row(
        evidence_id=1,
        kind="bogus",
        sha256="0" * 64,
        evidence_path=None,
    )
    v = verify_evidence_row(con, row)
    assert v.verdict == VERDICT_FAIL
    assert not v.checks["recognized_kind"]
    con.close()


def test_verify_hunt_with_no_evidence_escalates(tmp_path: Path):
    con = _make_con(tmp_path)
    con.execute(
        "INSERT INTO hunt_record (hunt_id, target, class_id, status, scope_ok, skill_gate_ok, fp_downgraded, confirmed_findings) "
        "VALUES ('h1', 'example.com', 'idor.web', 'completed', 1, 1, 0, 0)"
    )
    con.commit()

    hv = verify_hunt_evidence(con, "h1", artifacts_root=tmp_path)
    assert hv.total_evidence == 0
    assert hv.verdict == VERDICT_ESCALATE
    assert any("no evidence" in r for r in hv.reasons)
    con.close()


def test_verify_hunt_with_passing_evidence(tmp_path: Path):
    con = _make_con(tmp_path)
    con.execute(
        "INSERT INTO hunt_record (hunt_id, target, class_id, status, scope_ok, skill_gate_ok, fp_downgraded, confirmed_findings) "
        "VALUES ('h1', 'example.com', 'idor.web', 'completed', 1, 1, 0, 1)"
    )
    con.commit()

    content = "request body"
    artifact = tmp_path / "art.txt"
    artifact.write_text(content, encoding="utf-8")
    sha = __import__("hashlib").sha256(content.encode()).hexdigest()

    con.execute(
        "INSERT INTO evidence (id, finding_id, kind, target, asset, endpoint, request_raw, response_raw, "
        "payload, sha256, provenance, captured_at, task_key, class_id, item_id) "
        "VALUES (1, 1, 'request', 'example.com', 'example.com', '/', 'GET / HTTP/1.1', '200', '', ?, ?, "
        "'orch.hunting', 'hunt.h1.plain', 'idor.web', NULL)",
        (sha, sha),
    )
    con.execute(
        "INSERT INTO evidence_capture (id, hunt_id, surface, class_id, variant, sha256, captured_at) "
        "VALUES (1, 'h1', 'example.com', 'idor.web', 'plain', ?, '2026-12-29T00:00:00Z')",
        (sha,),
    )
    con.commit()

    hv = verify_hunt_evidence(con, "h1", artifacts_root=tmp_path)
    assert hv.total_evidence >= 1
    assert hv.passed >= 1
    assert hv.verdict == VERDICT_PASS
    con.close()


def test_write_verdict_persists_to_event(tmp_path: Path):
    con = _make_con(tmp_path)

    verdict = {
        "hunt_id": "h1",
        "verdict": VERDICT_PASS,
        "total_evidence": 1,
        "passed": 1,
        "failed": 0,
        "escalated": 0,
        "reasons": [],
        "evidence": [],
    }
    write_verdict(con, "h1", verdict)
    con.commit()

    row = con.execute("SELECT payload_json FROM event WHERE event_key = ?", ("evidence_verdict.h1",)).fetchone()
    assert row is not None
    assert json.loads(row["payload_json"])["verdict"] == VERDICT_PASS
    con.close()


def test_verify_hunt_mixed_pass_fail(tmp_path: Path):
    con = _make_con(tmp_path)
    con.execute(
        "INSERT INTO hunt_record (hunt_id, target, class_id, status, scope_ok, skill_gate_ok, fp_downgraded, confirmed_findings) "
        "VALUES ('h1', 'example.com', 'idor.web', 'completed', 1, 1, 0, 1)"
    )
    con.commit()

    good_content = "good"
    good_artifact = tmp_path / "good.txt"
    good_artifact.write_text(good_content, encoding="utf-8")
    good_sha = __import__("hashlib").sha256(good_content.encode()).hexdigest()

    con.execute(
        "INSERT INTO evidence (id, finding_id, kind, target, asset, endpoint, request_raw, response_raw, "
        "payload, sha256, provenance, captured_at, task_key, class_id, item_id) "
        "VALUES (1, 1, 'request', 'example.com', 'example.com', '/', 'req', '200', '', ?, ?, "
        "'orch.hunting', 'hunt.h1.plain', 'idor.web', NULL)",
        (good_sha, good_sha),
    )
    # A bad one: wrong sha
    con.execute(
        "INSERT INTO evidence (id, finding_id, kind, target, asset, endpoint, request_raw, response_raw, "
        "payload, sha256, provenance, captured_at, task_key, class_id, item_id) "
        "VALUES (2, 1, 'request', 'example.com', 'example.com', '/', 'req2', '200', '', "
        "'0'*64, 'orch.hunting', '2026-12-29T00:00:00Z', 'hunt.h1.plain2', 'idor.web', NULL)",
    )
    con.commit()

    hv = verify_hunt_evidence(con, "h1", artifacts_root=tmp_path)
    assert hv.failed >= 1
    assert hv.verdict == VERDICT_FAIL
    con.close()
