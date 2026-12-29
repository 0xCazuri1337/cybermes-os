"""Tests for checkpoint integration in orch.hunt_loop — crash recovery."""

from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path

import pytest

import orch.hunt_loop as hl


def test_checkpoint_store_roundtrip(tmp_path: Path):
    """CheckpointStore saves and loads stage state."""
    from lib.hunt_checkpoint import CheckpointStore

    con = sqlite3.connect(str(tmp_path / "test.db"))
    con.row_factory = sqlite3.Row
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

    store = CheckpointStore(con, "h1")
    store.save("scope_preflight", {"scope_ok": True, "variants_tested": 0})
    store.save("skill_gate", {"skill_gate_ok": True, "variants_tested": 0})

    stages = store.completed_stages()
    assert stages == ["scope_preflight", "skill_gate"]

    loaded = store.load("skill_gate")
    assert loaded["stage"] == "skill_gate"
    assert loaded["state"]["skill_gate_ok"] is True

    con.close()


def test_crash_recovery_resume_point(tmp_path: Path):
    """CrashRecovery returns the right resume point from saved checkpoints."""
    from lib.hunt_checkpoint import CheckpointStore, CrashRecovery

    con = sqlite3.connect(str(tmp_path / "test.db"))
    con.row_factory = sqlite3.Row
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

    store = CheckpointStore(con, "h1")
    store.save("scope_preflight", {"scope_ok": True})

    recovery = CrashRecovery(con, "h1")
    rp = recovery.resume_point()
    assert rp["stage"] == "skill_gate"
    assert "scope_preflight" in rp["skip_stages"]

    # Clear checkpoints and verify resume from start
    con.execute("DELETE FROM event WHERE kind = 'hunt_checkpoint'")
    con.commit()
    rp2 = recovery.resume_point()
    assert rp2["stage"] == "scope_preflight"
    assert rp2["skip_stages"] == []

    con.close()


def test_run_hunt_with_resume_flag_exists():
    """run_hunt has a resume parameter (integration smoke)."""
    import inspect
    sig = inspect.signature(hl.run_hunt)
    assert "resume" in sig.parameters
    assert sig.parameters["resume"].default is True


def test_hunt_score_no_placeholder(tmp_path: Path):
    """hunt_score should not call _run_wks with empty args (placeholder bug fix)."""
    import inspect
    src = inspect.getsource(hl.hunt_score)
    # Should not contain the buggy _run_wks([]) call
    assert "_run_wks([])" not in src
    # Should reference hunt_score.py directly
    assert "hunt_score.py" in src
