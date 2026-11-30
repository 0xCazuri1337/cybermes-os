"""Twin-control outcome vocabulary + powerless-test guard (spec P4, R3).

Every test here creates TWO arms -- anonymous vs session, owner vs non-owner,
or read vs write -- under one `control_ref`. Two arms that behave identically
are a test with NO POWER: the outcome is `not_applicable`, never `clean`.

The sandbox pattern is eval/test_authorization.py:41-47: the canonical DB is
never opened or written.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FAILURES: list[str] = []
PASSES = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASSES
    if cond:
        PASSES += 1
        print(f"  [PASS] {name}")
    else:
        FAILURES.append(f"{name}: {detail}")
        print(f"  [FAIL] {name}  {detail}")


def sandbox() -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="orch-twin-"))
    dest = tmp / "cyber"
    # Only code + schema + the live-shaped DB are needed here; copying the
    # whole repo (incl. .git/backups) made this gate exceed its 150s bound.
    for name in ("wks", "orch", "learning_engine", "db"):
        if (ROOT / name).is_dir():
            shutil.copytree(ROOT / name, dest / name, ignore=shutil.ignore_patterns(
                "quarantine", "*.tar.gz", "__pycache__", "state", "nul",
                "runtime", "*.broken", "*.db-wal", "*.db-shm"),
                ignore_dangling_symlinks=True)
    return dest


def load(root: Path, *, fresh: bool = False):
    """Point WKS_ROOT at a sandbox, reload modules, return (store, finalgate, con)."""
    if fresh:
        for suffix in ("", "-wal", "-shm"):
            p = root / "db" / f"wks.db{suffix}"
            if p.exists():
                p.unlink()
    os.environ["WKS_ROOT"] = str(root)
    sys.path.insert(0, str(root))
    for m in [m for m in list(sys.modules) if m.startswith(("wks", "orch"))]:
        del sys.modules[m]
    from orch import store, finalgate
    return store, finalgate, store.open_db()


def cols(con, table: str) -> set[str]:
    return {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}


def arm(con, store, finding_id: int, control_ref: str, label: str,
        response: str) -> int:
    eid = store.add_evidence(
        con, "response", finding_id=finding_id, request_raw=f"GET /x ({label})",
        response_raw=response, provenance="twin-test")
    con.execute("UPDATE evidence SET control_ref=? WHERE id=?", (control_ref, eid))
    con.commit()
    return eid


def main() -> int:
    print("T1 fresh DB: the twin columns and their index exist")
    root_fresh = sandbox()
    store, finalgate, con = load(root_fresh, fresh=True)
    migrate = getattr(finalgate, "migrate_twin_control", None)
    check("migration entry point exists", callable(migrate), repr(migrate))
    if callable(migrate):
        added = migrate(con)
        check("fresh DB needs no column ALTER", added == {}, str(added))
        c = cols(con, "evidence")
        check("control_ref column declared on fresh DB", "control_ref" in c, str(sorted(c)))
        check("outcome column declared on fresh DB", "outcome" in c, str(sorted(c)))
        idx = {r["name"] for r in con.execute("PRAGMA index_list(evidence)")}
        check("control_ref index created by migration",
              "ix_evidence_control_ref" in idx, str(sorted(idx)))
    con.close()

    print("\nT2 existing 79-table DB: migration adds columns, keeps every row")
    root_old = sandbox()
    store, finalgate, con = load(root_old)
    before_tables = {r["name"] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    check("sandbox has the live-shaped DB (>=79 tables)", len(before_tables) >= 79,
          str(len(before_tables)))
    check("old evidence table has no control_ref yet",
          "control_ref" not in cols(con, "evidence"), str(sorted(cols(con, "evidence"))))
    before_rows = con.execute("SELECT count(*) n FROM evidence").fetchone()["n"]
    before_hash = con.execute(
        "SELECT sha256 FROM evidence ORDER BY id LIMIT 1").fetchone()
    added = finalgate.migrate_twin_control(con)
    check("migration reports the two columns it added",
          added == {"evidence.control_ref": 1, "evidence.outcome": 1}, str(added))
    after_tables = {r["name"] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    check("migration adds no tables", after_tables == before_tables,
          f"{len(before_tables)} -> {len(after_tables)}")
    check("control_ref present after migration", "control_ref" in cols(con, "evidence"))
    check("outcome present after migration", "outcome" in cols(con, "evidence"))
    after_rows = con.execute("SELECT count(*) n FROM evidence").fetchone()["n"]
    check("no evidence row was lost", after_rows == before_rows,
          f"{before_rows} -> {after_rows}")
    after_hash = con.execute(
        "SELECT sha256 FROM evidence ORDER BY id LIMIT 1").fetchone()
    check("existing evidence value unchanged",
          (before_hash["sha256"] if before_hash else None)
          == (after_hash["sha256"] if after_hash else None))
    check("migration is idempotent", finalgate.migrate_twin_control(con) == {})

    print("\nT3 anonymous vs session, identical behaviour: not_applicable, not clean")
    fid = store.add_finding(con, "twin-identical", "powerless twin",
                            target="t", endpoint="/x", provenance="MANUAL_ENTRY")
    body = "200 OK\n{\"id\":17}"
    arm(con, store, fid, "anon-vs-session", "anonymous", body)
    arm(con, store, fid, "anon-vs-session", "session", body)
    ev = getattr(finalgate, "evaluate_twin", None)
    check("evaluate_twin entry point exists", callable(ev), repr(ev))
    if callable(ev):
        r = ev(con, "anon-vs-session")
        check("outcome is not_applicable", r.get("outcome") == "not_applicable", str(r))
        check("a powerless test never earns clean", r.get("outcome") != "clean", str(r))
        vals = [x["outcome"] for x in con.execute(
            "SELECT outcome FROM evidence WHERE control_ref='anon-vs-session'")]
        check("outcome persisted on both arms", vals == ["not_applicable"] * 2, str(vals))

    print("\nT4 needs_follow_up refuses the report until the gap is published")
    rg = getattr(finalgate, "twin_report_gate", None)
    check("twin_report_gate entry point exists", callable(rg), repr(rg))
    if callable(rg):
        eid = con.execute(
            "SELECT id FROM evidence WHERE control_ref='anon-vs-session'"
            " ORDER BY id LIMIT 1").fetchone()["id"]
        finalgate.set_twin_outcome(con, eid, "needs_follow_up")
        r = rg(con, "twin-identical")
        check("report refused while a row is needs_follow_up",
              r.get("report_allowed") is False, str(r))
        check("refusal names the unpublished gap",
              "anon-vs-session" in str(r.get("blockers")), str(r))
        r2 = rg(con, "twin-identical", published_gaps=["anon-vs-session"])
        check("a published gap permits the report",
              r2.get("report_allowed") is True, str(r2))

    print("\nT5 differing controls are proved on each twin dimension")
    check("closed vocabulary has exactly the four outcomes",
          tuple(finalgate.TWIN_OUTCOMES)
          == ("proved", "not_applicable", "needs_follow_up", "blocked"),
          str(finalgate.TWIN_OUTCOMES))
    check("clean is not an outcome", "clean" not in finalgate.TWIN_OUTCOMES)
    for ref, left, right, left_body, right_body in (
            ("owner-vs-nonowner", "owner", "non-owner",
             "200 OK\n{\"owner\":true}", "403 Forbidden"),
            ("read-vs-write", "read", "write",
             "GET 200 OK", "POST 201 Created"),
            ("session-vs-anon-proved", "session", "anonymous",
             "200 OK\n{\"session\":true}", "401 Unauthorized")):
        f2 = store.add_finding(con, "twin-" + ref, "differing twin",
                               target="t", endpoint="/x",
                               provenance="MANUAL_ENTRY")
        arm(con, store, f2, ref, left, left_body)
        arm(con, store, f2, ref, right, right_body)
        outcome = finalgate.evaluate_twin(con, ref)
        check(f"{ref}: differing arms proved", outcome.get("outcome") == "proved",
              str(outcome))

    print("\nT6 a missing or silent arm is blocked, never proved")
    f3 = store.add_finding(con, "twin-blocked", "incomplete twin", target="t",
                           provenance="MANUAL_ENTRY")
    arm(con, store, f3, "lonely-arm", "only", "200 OK")
    blocked = finalgate.evaluate_twin(con, "lonely-arm")
    check("one-arm twin is blocked", blocked.get("outcome") == "blocked",
          str(blocked))

    print("\nT7 unrelated verdict logic is untouched")
    check("report_gate_7 is still a critical stage",
          "report_gate_7" in finalgate.CRITICAL_STAGES,
          str(finalgate.CRITICAL_STAGES))
    try:
        g = finalgate.gate(con, "does-not-exist")
        check("gate still fails closed on a missing finding",
              g.get("report_ready") is False, str(g.get("verdict")))
    except Exception as exc:
        check("gate still fails closed on a missing finding", False, repr(exc))

    con.close()

    print(f"\n{'ALL PASS' if not FAILURES else 'FAILURES: ' + str(FAILURES)}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
