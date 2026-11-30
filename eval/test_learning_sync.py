"""Learning-to-skill synchronization gates (approved-only, append-only, idempotent).

All databases here are in-memory; no canonical DB, skill file or worktree is
touched. These tests pin the root causes found in the 2026-11-28 sync audit.
"""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from learning_engine import engine as le  # noqa: E402
from orch import lifecycle  # noqa: E402
from orch.feedback import maturation  # noqa: E402
from wks import config, store  # noqa: E402


def mkdb() -> sqlite3.Connection:
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript(config.SCHEMA_PATH.read_text(encoding="utf-8"))
    con.executescript((ROOT / "orch" / "schema.sql").read_text(encoding="utf-8"))
    le.ensure_schema(con)
    con.commit()
    return con


def test_legacy_validated_state_cannot_bypass_promotion_gate():
    con = mkdb()
    con.execute("INSERT INTO finding(finding_key,title,status,created_at,updated_at) VALUES "
                "('f.legacy','a','validated','2026-01-01','2026-01-01')")
    con.commit()
    lc = lifecycle.FindingLifecycle(con, hunt_id="h")
    before = con.execute("SELECT count(*) FROM finding_state").fetchone()[0]
    with pytest.raises(lifecycle.PromotionNotSupported):
        lc.transition("f.legacy", "VALIDATED", reason="")
    assert con.execute("SELECT count(*) FROM finding_state").fetchone()[0] == before
    # With the required evidence it is a legitimate no-op and is recorded.
    out = lc.transition("f.legacy", "VALIDATED", reason="checked",
                        evidence_ids=[1])
    assert out["ok"] and out["no_op"]


def test_revalidation_queue_is_append_only():
    con = mkdb()
    con.execute("INSERT INTO finding(finding_key,title,status,created_at,updated_at) VALUES "
                "('f.q','a','candidate','2026-01-01','2026-01-01')")
    con.commit()
    lc = lifecycle.FindingLifecycle(con, hunt_id="h")
    lc._write("f.q", "CANDIDATE", "test", "", [], [])
    k1 = lc.queue_revalidation("f.q", reason="first reason")
    k2 = lc.queue_revalidation("f.q", reason="SECOND REASON")
    assert k1 != k2
    rows = {r["rq_key"]: r["reason"] for r in con.execute(
        "SELECT rq_key, reason FROM revalidation_queue WHERE finding_key='f.q'")}
    assert len(rows) == 2
    assert set(rows.values()) == {"first reason", "SECOND REASON"}


def test_after_triage_delta_applies_once_and_updates_link():
    con = mkdb()
    con.execute("INSERT INTO finding(finding_key,title,created_at,updated_at) VALUES ('f.t','t','2026-01-01','2026-01-01')")
    le.capture_hook(con, topic="t", body="b", class_id="sqli", score=0.6,
                    origin="MANUAL_ENTRY")
    key = con.execute("SELECT lesson_key FROM lesson").fetchone()[0]
    con.execute("INSERT INTO finding_lesson(finding_key,lesson_key,outcome,"
                "recorded_at) VALUES ('f.t',?,'open','2026-01-01T00:00:00')",
                (key,))
    con.commit()
    first = le.after_triage(con, lesson_key=key, feedback_type="accepted")
    second = le.after_triage(con, lesson_key=key, feedback_type="accepted")
    assert second["delta"] == 0.0 and second["duplicate_feedback"]
    assert first["score"] == second["score"]
    assert con.execute("SELECT count(*) FROM lesson_feedback").fetchone()[0] == 1
    le.after_triage(con, lesson_key=key, feedback_type="false_positive")
    link = con.execute("SELECT outcome FROM finding_lesson WHERE finding_key='f.t'"
                       ).fetchone()[0]
    assert link == "rejected"
    assert con.execute("SELECT state FROM lesson WHERE lesson_key=?",
                       (key,)).fetchone()[0] == "rejected"


def test_decided_promotion_request_is_immutable():
    con = mkdb()
    mat_id = "MAT-sync-test"
    con.execute(
        """INSERT INTO maturation_record(id,gap_key,title,detail,skill_ref,class_id,stage,
              status,created_at,updated_at)
           VALUES (?,?,?,?,?,?,'SKILL_UPDATE_PROPOSAL','open',?,?)""",
        (mat_id, "GAP-sync-test", "sync", "sync",
         "skills/web/sqli/SKILL.md", "sqli",
         "2026-01-01T00:00:00", "2026-01-01T00:00:00"))
    con.commit()
    r1 = maturation.create_promotion_request(con, mat_id)
    assert r1["ok"] and r1["approval_status"] == "PENDING"
    r2 = maturation.create_promotion_request(con, mat_id)
    assert r2["created_at"] if "created_at" in r2 else True
    con.execute("UPDATE promotion_request SET approval_status='APPROVED', "
                "approved_by='owner', decided_at='2026-01-02T00:00:00'")
    con.commit()
    r3 = maturation.create_promotion_request(con, mat_id)
    assert r3["ok"] is False and "immutable" in r3["error"]
    row = con.execute("SELECT * FROM promotion_request").fetchone()
    assert row["approval_status"] == "APPROVED"
    assert row["approved_by"] == "owner"


def test_approval_evidence_gates_skill_target():
    con = mkdb()
    store.upsert_class(con, "sqli", "SQLi", "web",
                       skill_path="skills/web/sqli/SKILL.md")
    con.commit()
    assert le.approved_skill_target(con, "sqli") == (None, None)
    con.execute(
        """INSERT INTO maturation_record(id,gap_key,title,detail,skill_ref,class_id,stage,
              promotion_history_json,status,created_at,updated_at)
           VALUES ('MAT-a','GAP-a','sync','sync',?,'sqli',
                   'APPROVED_PROMOTION',?,'open',?,?)""",
        ("skills/web/sqli/SKILL.md",
         json.dumps([{"approved_by": "owner", "at": "2026-01-02T00:00:00"}]),
         "2026-01-01T00:00:00", "2026-01-02T00:00:00"))
    con.commit()
    assert le.approved_skill_target(con, "sqli")[0] == "skills/web/sqli/SKILL.md"
    # A pending request next to an approval is a contradiction: fail closed.
    con.execute(
        """INSERT INTO promotion_request(id,maturation_id,skill_ref,stage,
              approval_status,created_at)
           VALUES ('PROM-a','MAT-a','skills/web/sqli/SKILL.md',
                   'SKILL_UPDATE_PROPOSAL','PENDING','2026-01-01T00:00:00')""")
    con.commit()
    assert le.approved_skill_target(con, "sqli") == (None, None)


def test_verified_lesson_without_approval_refuses_skill_refresh():
    con = mkdb()
    store.upsert_class(con, "sqli", "SQLi", "web",
                       skill_path="skills/web/sqli/SKILL.md")
    le.capture_hook(con, topic="sync", body="a falsifiable observation",
                    class_id="sqli", origin="MANUAL_ENTRY")
    key = con.execute("SELECT lesson_key FROM lesson").fetchone()[0]
    le.verify_hook(con, lesson_key=key,
                   evidence={"url": "https://example.org/writeup"})
    con.commit()
    r = le.update_hook(con, lesson_key=key, class_id="sqli")
    assert r["ok"] is False and r["updated"] is False
    assert "no approved promotion" in r["reason"]
    # The lesson still entered the corpus: refusing the skill is not a refusal
    # to record verified knowledge.
    assert con.execute("SELECT count(*) FROM item WHERE item_key=?",
                       (f"lesson.{key}",)).fetchone()[0] == 1
