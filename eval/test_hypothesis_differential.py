"""Differential-hypothesis tests (Road to 100 / W1).

A hypothesis with a disproof but no DIFFERENTIAL is still a claim: it says what
would refute it, but not what was actually observed to differ. These tests pin
three properties on a sandboxed database:

  1. `hypothesis.differential` migrates onto an EXISTING (old-shape) database
     and is present on a fresh one, including its index — without a
     column/index mismatch aborting schema application.
  2. A row cannot leave `status='open'` until a differential has been written.
     The pre-existing `disproof` requirement stays intact.
  3. Five generators turn fixture observations into hypotheses, each carrying
     both a disproof and a written differential.

No canonical database is opened: WKS_DB points at a copied sandbox.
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
    """Copy only the code/schema needed; the DB is created fresh in the copy."""
    tmp = Path(tempfile.mkdtemp(prefix="orch-diff-"))
    dest = tmp / "cyber"
    dest.mkdir()
    for name in ("wks", "orch", "eval", "db"):
        src = ROOT / name
        if src.is_dir():
            shutil.copytree(src, dest / name, ignore=shutil.ignore_patterns(
                "*.db", "*.db-wal", "*.db-shm", "__pycache__"))
    (dest / "db").mkdir(exist_ok=True)
    return dest


# Fixture observations. Each generator consumes only its own key.
FIXTURES = {
    "from_error_codes": [
        {"endpoint": "/api/orders", "parameter": "id", "input": "41",
         "error_code": "ERR_NOT_FOUND", "status": 404},
        {"endpoint": "/api/orders", "parameter": "id", "input": "42",
         "error_code": "ERR_FORBIDDEN", "status": 403},
    ],
    "from_dual_paths": [
        {"resource": "order:41", "path": "/api/orders/41",
         "auth": "session", "status": 200},
        {"resource": "order:41", "path": "/m/orders/41",
         "auth": "anonymous", "status": 200},
    ],
    "from_out_of_order_transitions": [
        {"workflow": "checkout",
         "declared_order": ["cart", "paid", "shipped"],
         "from": "cart", "to": "paid", "sequence": 1},
        {"workflow": "checkout",
         "declared_order": ["cart", "paid", "shipped"],
         "from": "paid", "to": "cart", "sequence": 2},
    ],
    "from_claim_sources": [
        {"source_kind": "bundle",
         "claim": "the admin bundle references /admin/export",
         "endpoint": "/admin/export", "observed": False},
        {"source_kind": "config",
         "claim": "the shipped config enables /debug/actuator",
         "endpoint": "/debug/actuator", "observed": False},
        {"source_kind": "prior_report",
         "claim": "a prior report describes /legacy/admin",
         "endpoint": "/legacy/admin", "observed": False},
    ],
    "from_anonymous_data_class": [
        {"endpoint": "/api/users/profile", "auth": "anonymous",
         "data_class": "UserProfile", "fields": ["email", "role", "tenant"]},
    ],
}


def columns(con, table: str) -> set[str]:
    return {r[1] for r in con.execute(f"PRAGMA table_info({table})")}


def indexes(con, table: str) -> set[str]:
    return {r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name=?",
        (table,))}


def main() -> int:
    root = sandbox()
    os.environ["WKS_ROOT"] = str(root)
    os.environ["WKS_DB"] = str(root / "db" / "wks.db")
    sys.path.insert(0, str(root))
    for m in [m for m in list(sys.modules)
              if m.startswith(("wks", "orch"))]:
        del sys.modules[m]
    from orch import hypothesis, store

    con = store.open_db()

    print("D1 fresh schema carries the column AND its index")
    check("fresh DB has hypothesis.differential",
          "differential" in columns(con, "hypothesis"),
          str(sorted(columns(con, "hypothesis"))))
    # The index is created by the migration in hypothesis._ensure, not by a
    # bare schema application (an unconditional index would crash the old
    # 79-table DB — see the caveat in orch/schema.sql). Construct an engine.
    hypothesis.HypothesisEngine(con, "fresh-check")
    check("fresh DB has ix_hyp_differential",
          "ix_hyp_differential" in indexes(con, "hypothesis"),
          str(sorted(indexes(con, "hypothesis"))))

    print("\nD2 migration on an existing old-shape 79-table database")
    con.execute("DROP INDEX IF EXISTS ix_hyp_differential")
    con.execute("ALTER TABLE hypothesis DROP COLUMN differential")
    con.commit()
    check("old-shape DB lacks the column before migration",
          "differential" not in columns(con, "hypothesis"),
          str(sorted(columns(con, "hypothesis"))))
    con.execute(
        "INSERT INTO hypothesis(hyp_key, statement, class_id, disproof,"
        " origin, basis, status, confidence, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        ("legacy.row", "an older falsifiable statement kept verbatim",
         "authz", "refuted if the legacy observation does not reproduce",
         "agent", "{}", "open", 0.1, "2026-01-01T00:00:00+00:00",
         "2026-01-01T00:00:00+00:00"))
    con.commit()
    before = con.execute("SELECT count(*) FROM hypothesis").fetchone()[0]
    added = hypothesis.migrate_differential(con)
    check("migration reports the added column",
          added.get("hypothesis.differential") == 1, str(added))
    check("migrated DB has hypothesis.differential",
          "differential" in columns(con, "hypothesis"),
          str(sorted(columns(con, "hypothesis"))))
    check("migrated DB has ix_hyp_differential",
          "ix_hyp_differential" in indexes(con, "hypothesis"),
          str(sorted(indexes(con, "hypothesis"))))
    after = con.execute("SELECT count(*) FROM hypothesis").fetchone()[0]
    check("migration preserves every hypothesis row", after == before,
          f"before={before} after={after}")
    legacy = con.execute(
        "SELECT disproof, differential FROM hypothesis WHERE hyp_key=?",
        ("legacy.row",)).fetchone()
    check("legacy mandatory disproof is intact",
          (legacy["disproof"] or "").startswith("refuted if"),
          str(legacy["disproof"]))
    check("legacy differential starts empty", legacy["differential"] is None,
          str(legacy["differential"]))
    check("migration is idempotent",
          hypothesis.migrate_differential(con) == {}, "second run changed state")

    print("\nD3 a written differential gates leaving status=open")
    eng = hypothesis.HypothesisEngine(con, "w1")
    key = eng.propose(
        "an unauthenticated export route may expose records that the"
        " session-bound route restricts",
        class_id="authz", disproof="refuted if anonymous returns 401/403",
        origin="agent")
    row = eng.get(key)
    check("a row can be created without a differential",
          row is not None and row["status"] == "open", str(dict(row) if row else None))
    try:
        eng.set_status(key, "testing")
        check("status cannot leave open without a differential", False,
              "set_status succeeded")
    except ValueError as exc:
        check("status cannot leave open without a differential",
              "differential" in str(exc).lower(), str(exc))
    eng.set_differential(key, "anonymous /admin/export=200 vs session=200 with"
                              " different body shape")
    eng.set_status(key, "testing")
    check("status leaves open once the differential is written",
          eng.get(key)["status"] == "testing", str(eng.get(key)["status"]))
    try:
        eng.propose("a second falsifiable statement about the export route",
                    class_id="authz", disproof="  ", origin="agent")
        check("disproof remains mandatory", False, "proposal accepted a blank disproof")
    except ValueError:
        check("disproof remains mandatory", True)

    print("\nD4 five generators each produce a differential-bearing row")
    results = eng.generate_differentials(FIXTURES)
    expected = set(hypothesis.DIFFERENTIAL_GENERATORS)
    check("all five generators are registered", len(expected) == 5,
          str(sorted(expected)))
    check("every generator was run", set(results) == expected,
          f"got={sorted(results)}")
    total = 0
    for name in hypothesis.DIFFERENTIAL_GENERATORS:
        keys = results.get(name, [])
        check(f"{name} produced at least one row", len(keys) >= 1,
              f"{len(keys)} rows")
        total += len(keys)
        for k in keys:
            r = eng.get(k)
            check(f"{name}: disproof written",
                  bool((r["disproof"] or "").strip()), k)
            check(f"{name}: differential written",
                  bool((r["differential"] or "").strip()), k)
            check(f"{name}: row starts open", r["status"] == "open",
                  str(r["status"]))
            eng.set_status(k, "testing")
            check(f"{name}: differential satisfies the open gate",
                  eng.get(k)["status"] == "testing", k)
    check("generators produced at least five rows", total >= 5, str(total))

    con.close()
    shutil.rmtree(root.parent, ignore_errors=True)

    print()
    if FAILURES:
        print(f"HYPOTHESIS DIFFERENTIAL: *** {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print("HYPOTHESIS DIFFERENTIAL: ALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
