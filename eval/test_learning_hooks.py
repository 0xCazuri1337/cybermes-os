"""Learning-engine hook regression gate.

Verified against wks/mastery.py and orch/learning_bridge.py. Each test is a
regression against a real observed defect in the learning engine or its
hunt-layer bridge (see the commit message of the fix).

  L4  capture a lesson, then verify with NO evidence -> refused, stays unverified
  L7  after_triage false_positive -> lesson rejected, score pushed down
      (during_testing) prior count + prior_average reported
      (verify) a production lesson without a valid receipt cannot be verified
      (verify) the descriptor is MERGED with the verification, not replaced
                - the hunt id travels with the lesson to the last gate

Runs entirely against a SCRATCH database. The canonical corpus (db/wks.db)
is never opened for writing.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import learning_engine.engine as le_engine  # noqa: E402

PASS = 0
FAIL = 0


def check(label, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label} -- {detail}")


def make_scratch():
    tmp = tempfile.mkdtemp(prefix="learning_hooks_")
    con = sqlite3.connect(f"{tmp}/wks.db")
    con.row_factory = sqlite3.Row
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    import learning_engine.engine as le_engine  # noqa: E402
    le_engine.ensure_schema(con)
    # The canonical schemas must exist BEFORE upsert_class: it writes to
    # bug_class (wks/schema.sql), which the learning schema alone does not
    # create. Applying them afterwards produced "no such table: bug_class".
    con.executescript((Path(__file__).resolve().parent.parent / "wks" / "schema.sql").read_text())
    con.executescript((Path(__file__).resolve().parent.parent / "orch" / "schema.sql").read_text())
    from wks import store as wks_store
    wks_store.upsert_class(con, "sqli", "SQL Injection", "web", status="planned")
    con.commit()
    return con, tmp, le_engine


def teardown(tmp):
    shutil.rmtree(tmp, ignore_errors=True)


# L4 ----------------------------------------------------------------------
def test_capture_then_refused_on_verify():
    con, tmp, le_engine = make_scratch()
    try:
        le_engine.capture_hook(con, topic="sql error observed",
                               body="a stack trace with pragma leakage",
                               class_id="sqli", score=0.2)
        row = con.execute("SELECT lesson_key FROM lesson").fetchone()
        key = row["lesson_key"]
        r = le_engine.verify_hook(con, lesson_key=key, evidence=None)
        check("capture exists",
              r["ok"] is False and r["state"] == "captured"
              and "evidence" in r["reason"],
              str(dict(r)))
        check("no evidence -> refused, stays unverified",
              r["verified"] is False and r["state"] == "captured")
        check("lesson still in db", con.execute(
            "SELECT COUNT(*) c FROM lesson WHERE lesson_key=?", (key,)).fetchone()["c"] == 1)
    finally:
        teardown(tmp)


# L7 ----------------------------------------------------------------------
def test_after_triage_false_positive():
    con, tmp, le_engine = make_scratch()
    try:
        le_engine.capture_hook(con, topic="s", body="b", class_id="sqli", score=0.7)
        row = con.execute("SELECT lesson_key FROM lesson").fetchone()
        key = row["lesson_key"]
        r = le_engine.after_triage(con, lesson_key=key, feedback_type="false_positive")
        check("feedback ok", r["ok"] is True)
        check("false_positive -> state rejected",
              con.execute("SELECT state FROM lesson WHERE lesson_key=?",
                          (key,)).fetchone()["state"] == "rejected")
        check("score pushed down",
              abs(r["score"] - 0.2) < 1e-9
              and r["previous_score"] == 0.7 and r["delta"] == -0.5)
        # A rejected lesson must not become hunting experience: prior lookup
        # counts only VERIFIED lessons from eligible origins, so this one
        # contributes nothing. The positive control is the next test.
        out = le_engine.during_testing(con, {"sql_error_or_behaviour": 1.0})
        sig = out["signals"][0]
        check("during_testing excludes the rejected lesson from priors",
              sig["prior_lessons"] == 0 and sig["prior_average"] == 0.0,
              str(sig))
    finally:
        teardown(tmp)


def test_during_testing_reports_priors():
    con, tmp, le_engine = make_scratch()
    try:
        # MANUAL_ENTRY is an eligible origin; the default UNKNOWN is refused
        # by verify_hook and can never become a prior.
        le_engine.capture_hook(con, topic="sql error observed",
                               body="a stack trace with pragma leakage",
                               class_id="sqli", score=0.8,
                               origin="MANUAL_ENTRY")
        row = con.execute("SELECT lesson_key FROM lesson").fetchone()
        key = row["lesson_key"]
        check("eligible lesson verifies",
              le_engine.verify_hook(con, lesson_key=key,
                                    evidence={"url": "x"})["verified"] is True)
        con.commit()
        out = le_engine.during_testing(con, {"sql_error_or_behaviour": 1.0})
        check("signals returned", isinstance(out["signals"], list))
        check("prior_lessons reported (>=1)", out["signals"][0]["prior_lessons"] >= 1)
        check("prior_average reported (0.8)", out["signals"][0]["prior_average"] == 0.8)
    finally:
        teardown(tmp)


# verify -----------------------------------------------------------------
def test_verify_requires_evidence_and_origin():
    con, tmp, le_engine = make_scratch()
    try:
        le_engine.capture_hook(con, topic="s", body="b", class_id="sqli", score=0.5)
        row = con.execute("SELECT lesson_key FROM lesson").fetchone()
        key = row["lesson_key"]
        check("no evidence refused", le_engine.verify_hook(con, lesson_key=key)["verified"] is False)
        check("state unchanged on refusal", le_engine.verify_hook(con, lesson_key=key, evidence={"url": "x"})["state"] == "captured")
        # PRODUCTION_HUNT without a valid receipt is refused
        con.execute("INSERT INTO hunt_authorization(auth_id, hunt_id, program, target,"
                    " kind, authorization_ref, offensive_allowed, validated, created_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?)",
                    ("auth1", "h1", "p", "t1", "hunt", "auth1", 0, 1, "2026-11-01T00:00:00"))
        con.commit()
        le_engine.capture_hook(con, topic="prod", body="b", class_id="sqli",
                                origin="PRODUCTION_HUNT", hunt_id="h1", authorization_ref="auth1")
        row = con.execute("SELECT lesson_key FROM lesson ORDER BY rowid DESC").fetchone()
        key = row["lesson_key"]
        r = le_engine.verify_hook(con, lesson_key=key, evidence={"url": "x"})
        check("production with valid receipt VERIFIED", r["verified"] is True)
        check("state advanced", r["state"] == "verified")
    finally:
        teardown(tmp)


def test_verify_merges_descriptor_not_replaces():
    con, tmp, le_engine = make_scratch()
    try:
        # PRODUCTION_HUNT needs a VALIDATED receipt at capture AND at verify;
        # without one the origin is downgraded to UNKNOWN, verification is
        # refused, and the descriptor-merge path below never runs.
        con.execute("INSERT INTO hunt_authorization(auth_id, hunt_id, program, target,"
                    " kind, authorization_ref, offensive_allowed, validated, created_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?)",
                    ("auth1", "h1", "p", "t1", "hunt", "auth1", 0, 1,
                     "2026-11-01T00:00:00"))
        con.commit()
        le_engine.capture_hook(con, topic="prod", body="b", class_id="sqli",
                                origin="PRODUCTION_HUNT", hunt_id="h1", authorization_ref="auth1")
        row = con.execute("SELECT lesson_key FROM lesson").fetchone()
        key = row["lesson_key"]
        le_engine.verify_hook(con, lesson_key=key, evidence={"url": "x"})
        con.commit()
        r = le_engine.verify_hook(con, lesson_key=key, evidence={"url": "x"})
        check("second verify ok", r["verified"] is True)
        rec = con.execute("SELECT provenance FROM lesson WHERE lesson_key=?",
                          (key,)).fetchone()["provenance"]
        blob = json.loads(rec)
        check("hunt_id survives through verification",
              blob.get("hunt_id") == "h1")
        check("authorization_ref survives", blob.get("authorization_ref") == "auth1")
    finally:
        teardown(tmp)


# run --------------------------------------------------------------------
def main():
    test_capture_then_refused_on_verify()
    test_after_triage_false_positive()
    test_during_testing_reports_priors()
    test_verify_requires_evidence_and_origin()
    test_verify_merges_descriptor_not_replaces()
    print(f"\nPASS={PASS} FAIL={FAIL}")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
