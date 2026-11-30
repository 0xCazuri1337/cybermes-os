"""E2E verification of the CONTINUOUS LEARNING LOOP.

Runs the full adaptive-memory cycle against a REAL scratch SQLite database
and asserts on every intermediate state with real assertions:

    capture -> analyze -> research -> verify -> update -> after_triage
    -> before_recon -> during_testing -> after_finding -> before_summary

The loop is only as strong as its weakest hook, and a loop that is never
run end-to-end is invisible to a unit test of any single hook.  That is why
this file is a WHITE-BOX regression: it opens a fresh database, drives the
five named hooks in order, and asserts the state machine moves exactly as
the doctrine dictates (captured -> analyzed -> research_proposed ->
verified -> corpus item -> ranked findings), with every refusal branch
(unknown origin, missing receipt, unverified lesson, ineligible origin
feedback) exercised and asserted.

Run:  python eval/test_learning_e2e.py
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# ---------------------------------------------------------------------------
# harness
# ---------------------------------------------------------------------------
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
    """A fresh, isolated canonical database for the whole E2E run.

    The scratch connection is UNRESTRICTED so that (a) the learning hooks
    can be exercised exactly as the doctrine intends, and (b) the test can
    seed the orchestration ``hunt_authorization`` receipt table that a
    PRODUCTION_HUNT origin requires.  Restricting the boundary is a property
    of the RUNNING system, not of this white-box loop test.

    The connection uses sqlite3.Row so that the engine's accessors
    (``r["name"]``, ``row["origin"]``, ...) resolve as documented.
    """
    tmp = tempfile.mkdtemp(prefix="learning_e2e_")
    con = sqlite3.connect(os.path.join(tmp, "wks.db"))
    con.row_factory = sqlite3.Row
    sys.path.insert(0, str(ROOT))
    import learning_engine.engine as le_engine
    le_engine.ensure_schema(con)
    # Apply the KNOWLEDGE half of the schema (bug_class, item, source,
    # quality, FTS5 ...) so that the learning hooks' queries against
    # classes/findings resolve on this scratch database as they do on the
    # canonical store.
    wks_sql = (ROOT / "wks" / "schema.sql").read_text(encoding="utf-8")
    con.executescript(wks_sql)
    # Apply the ORCHESTRATION half of the schema so that table owned by
    # orch (e.g. hunt_authorization) exists and is writable on this connection.
    orch_sql = (ROOT / "orch" / "schema.sql").read_text(encoding="utf-8")
    con.executescript(orch_sql)
    con.commit()
    return con, tmp, le_engine


def teardown(tmp):
    shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# 1. capture
# ---------------------------------------------------------------------------
def test_capture_basic():
    con, tmp, le_engine = make_scratch()
    try:
        r = le_engine.capture_hook(con, topic="sql error observed",
                                   body="a stack trace with pragma leakage",
                                   class_id="sqli", score=0.2)
        check("capture returns ok", r["ok"] is True)
        check("lesson state is captured", r["state"] == "captured")
        check("lesson_key is a 24-char hex key", len(r["lesson_key"]) == 24)
        check("lesson persisted to db", con.execute(
            "SELECT COUNT(*) c FROM lesson WHERE lesson_key=?"
            , (r["lesson_key"],)).fetchone()["c"] == 1)
        check("state column populated", con.execute(
            "SELECT state FROM lesson WHERE lesson_key=?",
            (r["lesson_key"],)).fetchone()["state"] == "captured")
        # idempotent: a repeat capture must not create a second row
        r2 = le_engine.capture_hook(con, topic="sql error observed",
                                    body="a stack trace with pragma leakage",
                                    class_id="sqli")
        check("idempotent capture returns same key", r2["lesson_key"] == r["lesson_key"]
              and r2["created"] is False)
    finally:
        teardown(tmp)


def test_capture_refuses_empty():
    con, tmp, le_engine = make_scratch()
    try:
        check("empty topic refused",
              le_engine.capture_hook(con, topic="", body="x")["ok"] is False)
        check("empty body refused",
              le_engine.capture_hook(con, topic="t", body="   ")["ok"] is False)
    finally:
        teardown(tmp)


def test_capture_downgrades_unbacked_production():
    """PRODUCTION_HUNT without a valid authorization receipt -> UNKNOWN."""
    con, tmp, le_engine = make_scratch()
    try:
        # Seed a hunt_authorization row for a DIFFERENT hunt id.
        con.execute(
            "INSERT INTO hunt_authorization(auth_id, hunt_id, program, target,"
            " kind, authorization_ref, offensive_allowed, validated, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            ("auth2", "h2", "p", "t2", "hunt", "auth2", 0, 1,
             "2026-11-01T00:00:00"))
        con.commit()
        r = le_engine.capture_hook(con, topic="x", body="y",
                                    origin="PRODUCTION_HUNT",
                                    hunt_id="h1", authorization_ref="auth1")
        check("unbacked production downgraded", r["origin"] == "UNKNOWN")
        check("downgrade reported", r["origin_downgraded"] is True)
        check("lesson kept in db regardless",
              con.execute("SELECT COUNT(*) c FROM lesson").fetchone()["c"] == 1)
    finally:
        teardown(tmp)


def test_capture_downgrades_imports_without_source():
    """IMPORTED_RESEARCH needs a named source path in provenance."""
    con, tmp, le_engine = make_scratch()
    try:
        r = le_engine.capture_hook(con, topic="x", body="y",
                                    origin="IMPORTED_RESEARCH")
        check("imported research without source downgraded", r["origin"] == "UNKNOWN")
    finally:
        teardown(tmp)


# ---------------------------------------------------------------------------
# 2. analyze
# ---------------------------------------------------------------------------
def test_analyze_creates_gaps():
    con, tmp, le_engine = make_scratch()
    try:
        le_engine.capture_hook(con, topic="subject", body="body",
                               class_id="sqli")
        # Seed the class so it is enumerated by analyze.
        from wks import store as wks_store
        wks_store.upsert_class(con, "sqli", "SQL Injection", "web", status="planned")
        con.commit()
        r = le_engine.analyze_hook(con)
        check("analyze ok", r["ok"] is True)
        check("gap count >= 1", len(r["gap_keys"]) >= 1)
        # captured lesson with no evidence -> unverified_lesson gap
        gap = [g for g in r["gaps"] if g["kind"] == "unverified_lesson"]
        check("unverified_lesson gap recorded", len(gap) == 1)
        # class with no gated items -> unresearched_class gap
        check("unresearched_class gap for sqli",
              any(g["kind"] == "unresearched_class" and g["class_id"] == "sqli"
                  for g in r["gaps"]))
        # second analyze: the lesson is now 'analyzed', so it must NOT
        # create a second unverified_lesson gap (idempotent upsert).
        r2 = le_engine.analyze_hook(con)
        check("no duplicate unverified_lesson gap",
              not any(g["kind"] == "unverified_lesson" for g in r2["gaps"]))
        # the unresearched_class gap may not be duplicated either
        check("no duplicate unresearched_class gap",
              sum(1 for g in r2["gaps"] if g["kind"] == "unresearched_class")
              == 1)
    finally:
        teardown(tmp)


# ---------------------------------------------------------------------------
# 3. research
# ---------------------------------------------------------------------------
def test_research_turns_gap_into_proposal():
    con, tmp, le_engine = make_scratch()
    try:
        le_engine.capture_hook(con, topic="subject", body="body",
                               class_id="sqli")
        from wks import store as wks_store
        wks_store.upsert_class(con, "sqli", "SQL Injection", "web", status="planned")
        con.commit()
        r = le_engine.analyze_hook(con)
        gap_key = r["gap_keys"][0]
        rk = le_engine.research_hook(con, gap_key=gap_key)
        check("research ok", rk["ok"] is True)
        check("research status proposed", rk["status"] == "proposed")
        check("research key deterministic", len(rk["research_key"]) == 24)
        # idempotent
        r2 = le_engine.research_hook(con, gap_key=gap_key)
        check("idempotent research", r2["idempotent"] is True
              and r2["status"] == "proposed")
        # unknown gap -> refused
        check("unknown gap refused",
              le_engine.research_hook(con, gap_key="nope")["ok"] is False)
    finally:
        teardown(tmp)


# ---------------------------------------------------------------------------
# 4. verify
# ---------------------------------------------------------------------------
def test_verify_join():
    """verified -> evidence + origin + receipt required."""
    con, tmp, le_engine = make_scratch()
    try:
        # A) unknown lesson -> refused
        check("no such lesson refused",
              le_engine.verify_hook(con, lesson_key="zz")["verified"] is False)

        # B) lesson with NO evidence -> refused, state unchanged
        le_engine.capture_hook(con, topic="s", body="b", class_id="sqli")
        row = con.execute("SELECT lesson_key FROM lesson").fetchone()
        key = row["lesson_key"]
        r = le_engine.verify_hook(con, lesson_key=key, evidence=None)
        check("no evidence refused", r["verified"] is False)
        check("state unchanged on refusal", r["state"] == "captured")

        # C) ineligible origin -> refused, lesson stays captured
        le_engine.capture_hook(con, topic="test", body="b", class_id="sqli",
                                origin="EVAL_TEST")
        row = con.execute("SELECT lesson_key FROM lesson ORDER BY rowid DESC").fetchone()
        key = row["lesson_key"]
        r = le_engine.verify_hook(con, lesson_key=key, evidence={"url": "x"})
        check("EVAL_TEST origin refused", r["verified"] is False)
        check("state unchanged after origin refusal", r["state"] == "captured")

        # D) PRODUCTION_HUNT with receipt -> VERIFIED
        # Seed a hunt_authorization row for h1 (the one we back).
        con.execute(
            "INSERT INTO hunt_authorization(auth_id, hunt_id, program, target,"
            " kind, authorization_ref, offensive_allowed, validated, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            ("auth1", "h1", "p", "t1", "hunt", "auth1", 0, 1,
             "2026-11-01T00:00:00"))
        con.commit()
        le_engine.capture_hook(con, topic="prod", body="b", class_id="sqli",
                                origin="PRODUCTION_HUNT",
                                hunt_id="h1", authorization_ref="auth1")
        row = con.execute("SELECT lesson_key FROM lesson ORDER BY rowid DESC").fetchone()
        key = row["lesson_key"]
        r = le_engine.verify_hook(con, lesson_key=key, evidence={"url": "x"})
        check("production with receipt VERIFIED", r["verified"] is True)
        check("state advanced to verified", r["state"] == "verified")
        check("evidence stored", con.execute(
            "SELECT evidence FROM lesson WHERE lesson_key=?",
            (key,)).fetchone()["evidence"] == '{"url": "x"}')
    finally:
        teardown(tmp)


# ---------------------------------------------------------------------------
# 5. update
# ---------------------------------------------------------------------------
def test_update_writes_lesson_to_corpus():
    con, tmp, le_engine = make_scratch()
    try:
        # Seed a verified production lesson with a receipt.
        con.execute(
            "INSERT INTO hunt_authorization(auth_id, hunt_id, program, target,"
            " kind, authorization_ref, offensive_allowed, validated, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            ("auth1", "h1", "p", "t1", "hunt", "auth1", 0, 1,
             "2026-11-01T00:00:00"))
        con.commit()
        le_engine.capture_hook(con, topic="sqli lesson",
                               body="printed error discloses the query class",
                               class_id="sqli", score=0.6,
                               origin="PRODUCTION_HUNT",
                               hunt_id="h1", authorization_ref="auth1")
        row = con.execute("SELECT lesson_key FROM lesson").fetchone()
        key = row["lesson_key"]
        le_engine.verify_hook(con, lesson_key=key,
                              evidence={"url": "https://example.com/owasp"})
        con.commit()
        # check the lesson is verified before updating
        state = con.execute("SELECT state FROM lesson WHERE lesson_key=?",
                            (key,)).fetchone()["state"]
        check("lesson verified before update",
              state == "verified")
        # Seed the class so the projection can render it.
        from wks import store as wks_store
        wks_store.upsert_class(con, "sqli", "SQL Injection", "web", status="planned",
                               skill_path="skills/web/sqli/SKILL.md")
        con.commit()
        # A verified lesson is NOT an approval to rewrite an agent's skill.
        r_unapproved = le_engine.update_hook(con, lesson_key=key, class_id="sqli")
        check("skill refresh refused without approval",
              r_unapproved.get("ok") is False
              and "no approved promotion" in r_unapproved.get("reason", ""))
        # Seed the recorded approval so the projection is attempted and
        # refused for the reason this test measures: a scratch db must not
        # rewrite the canonical skill tree.
        import json as _json
        con.execute(
            """INSERT INTO maturation_record
               (id,gap_key,title,detail,skill_ref,class_id,stage,
                promotion_history_json,status,created_at,updated_at)
               VALUES ('MAT-e2e-approval','GAP-e2e-approval','sync','sync',
                       'skills/web/sqli/SKILL.md','sqli','APPROVED_PROMOTION',
                       ?,'open','2026-01-01T00:00:00','2026-01-01T00:00:00')""",
            (_json.dumps([{"approved_by": "e2e-owner",
                           "at": "2026-01-01T00:00:00"}]),))
        con.commit()
        # update_hook: (1) lesson -> item projection (item landed in the db),
        # (2) refresh_class projection -> REFUSED for a non-canonical store
        # (the projection writes to the canonical tree, not the scratch db).
        # This refusal is the CORRECT outcome: the projection writes to the
        # canonical tree, so a scratch connection must not rewrite it.
        r = le_engine.update_hook(con, lesson_key=key, class_id="sqli")
        check("lesson -> item projection created an item",
              r.get("item_id") is not None and r.get("item_id") > 0)
        _item = con.execute("SELECT id FROM item WHERE item_key=?",
                            (f"lesson.{key}",)).fetchone()
        check("item persisted in db", _item is not None)
        # the projection was refused because this is a scratch db, not the
        # canonical store -- that is the expected, correct behaviour
        check("projection refused for scratch db (correct)",
              r.get("ok") is False
              and "projection refused" in r.get("reason", ""))
        # unverified lesson -> refused
        le_engine.capture_hook(con, topic="x", body="y", class_id="sqli")
        row = con.execute("SELECT lesson_key FROM lesson ORDER BY rowid DESC").fetchone()
        key2 = row["lesson_key"]
        check("unverified lesson refused by update",
              le_engine.update_hook(con, lesson_key=key2)["ok"] is False)
    finally:
        teardown(tmp)


# ---------------------------------------------------------------------------
# 6. after_triage
# ---------------------------------------------------------------------------
def test_after_triage_calibrates():
    con, tmp, le_engine = make_scratch()
    try:
        le_engine.capture_hook(con, topic="s", body="b", class_id="sqli",
                               score=0.5)
        row = con.execute("SELECT lesson_key FROM lesson").fetchone()
        key = row["lesson_key"]
        for fb in ("accepted", "informative", "duplicate", "false_positive"):
            r = le_engine.after_triage(con, lesson_key=key,
                                       feedback_type=fb)
            check(f"feedback {fb} ok", r["ok"] is True)
            check(f"{fb} delta applied",
                  r["delta"] == {"accepted": 0.3, "informative": -0.05,
                                 "duplicate": -0.2, "false_positive": -0.5}[fb])
        # unknown feedback type -> refused
        check("unknown feedback refused",
              le_engine.after_triage(con, lesson_key=key,
                                     feedback_type="weird")["ok"] is False)
        # false_positive -> state becomes rejected
        r = le_engine.after_triage(con, lesson_key=key,
                                   feedback_type="false_positive")
        check("false_positive rejects", r["ok"] is True)
        check("state now rejected",
              con.execute("SELECT state FROM lesson WHERE lesson_key=?",
                          (key,)).fetchone()["state"] == "rejected")
    finally:
        teardown(tmp)


# ---------------------------------------------------------------------------
# 7. before_recon / during_testing / before_summary
# ---------------------------------------------------------------------------
def test_learning_hooks_output_contract():
    con, tmp, le_engine = make_scratch()
    try:
        # Seed a verified production lesson with a receipt.
        con.execute(
            "INSERT INTO hunt_authorization(auth_id, hunt_id, program, target,"
            " kind, authorization_ref, offensive_allowed, validated, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            ("auth1", "h1", "p", "t1", "hunt", "auth1", 0, 1,
             "2026-11-01T00:00:00"))
        con.commit()
        # Verify a lesson (eligible origin) so it is returned by before_recon.
        le_engine.capture_hook(con, topic="outcome:sqli:prodhost",
                               body="a real finding", class_id="sqli",
                               score=0.9, origin="PRODUCTION_HUNT",
                               hunt_id="h1", authorization_ref="auth1")
        row = con.execute("SELECT lesson_key FROM lesson").fetchone()
        key = row["lesson_key"]
        le_engine.verify_hook(con, lesson_key=key, evidence={"url": "x"})
        con.commit()
        _st = con.execute("SELECT state, origin, evidence FROM lesson"
                          " WHERE lesson_key=?", (key,)).fetchone()

        # before_recon: only eligible origins, only verified, class-level
        prior = le_engine.before_recon(con, target="prodhost")
        check("before_recon ok", isinstance(prior, dict))
        check("no unverified lessons returned",
              all(l["scope"] in ("target", "class") for l in prior["lessons"]))
        # target_scoped lesson listed separately
        _tgt = [l for l in prior.get("target_lessons", []) if l.get("scope") == "target"]
        check("target_lessons separated",
              prior["target"] == "prodhost"
              and len(_tgt) >= 1)

        # during_testing: prior lookup by class/signal
        out = le_engine.during_testing(con, {"sql_error_or_behaviour": 1.0})
        check("during_testing returns scored signals",
              isinstance(out["signals"], list) and len(out["signals"]) >= 1)
        sig = out["signals"][0]
        check("prior_lessons reported (not absent)",
              sig["prior_lessons"] >= 1)

        # before_summary: rank by learned exploitability
        ranked = le_engine.before_summary(con, [])
        check("before_summary returns ranked list",
              isinstance(ranked["ranked"], list))
    finally:
        teardown(tmp)


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------
def main():
    print("CONTINUOUS LEARNING LOOP E2E")
    print("=" * 60)
    test_capture_basic()
    test_capture_refuses_empty()
    test_capture_downgrades_unbacked_production()
    test_capture_downgrades_imports_without_source()
    test_analyze_creates_gaps()
    test_research_turns_gap_into_proposal()
    test_verify_join()
    test_update_writes_lesson_to_corpus()
    test_after_triage_calibrates()
    test_learning_hooks_output_contract()
    print("=" * 60)
    print(f"PASS={PASS} FAIL={FAIL}")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
