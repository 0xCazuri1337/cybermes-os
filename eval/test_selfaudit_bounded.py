"""Bounded-self-audit regression test (Road to 100 / F1).

The knowledge-gate liveness check in `orch.selfaudit._f_knowledge_gate_alive`
used to call `quality.assess_all` over the WHOLE corpus on every audit. That is
a liveness probe doing a batch job's work: with the per-quote cross-class scans
unindexed it measured ~147s over 2342 items, blowing the 90s budget in three
eval suites at once.

This test pins the fix from both sides:

  * BOUNDED — the check assesses exactly ONE item and finishes in seconds,
    independent of corpus size.
  * HONEST — a gate that raises, or that returns a structurally broken verdict,
    still makes the audit check FAIL. A green light must not survive a broken
    gate.

It runs against a disposable copy of the database; the canonical DB is only
read (to assert the index migration landed).
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["WKS_ROOT"] = str(ROOT)

FAILURES: list[str] = []
PASSES = 0
# Generous: one indexed item assessment is well under a second; the whole
# point is that this is NOT the ~147s full-corpus re-gating.
TIME_BOUND_S = 30.0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASSES
    if cond:
        PASSES += 1
        print(f"  [PASS] {name}")
    else:
        FAILURES.append(f"{name}: {detail}")
        print(f"  [FAIL] {name}  {detail}")


def _temp_db() -> tuple[Path, sqlite3.Connection]:
    """Consistent copy of the canonical DB, with the schema (re)applied."""
    tmp = Path(tempfile.mkdtemp(prefix="selfaudit-bounded-"))
    dest = tmp / "wks.db"
    src_path = ROOT / "db" / "wks.db"
    src = sqlite3.connect(src_path.resolve().as_uri() + "?mode=ro", uri=True)
    dst = sqlite3.connect(str(dest))
    try:
        src.backup(dst)
    finally:
        src.close()
    schema = (ROOT / "wks" / "schema.sql").read_text(encoding="utf-8")
    dst.executescript(schema)
    dst.commit()
    dst.row_factory = sqlite3.Row
    return tmp, dst


def main() -> int:
    from orch import selfaudit
    from wks import quality

    print("B1 the index is declared in schema.sql and present in the DB")
    schema_text = (ROOT / "wks" / "schema.sql").read_text(encoding="utf-8")
    check("schema.sql declares ix_item_source_quote",
          "CREATE INDEX IF NOT EXISTS ix_item_source_quote ON item_source(quote)"
          in schema_text, "CREATE INDEX statement not found")

    canonical = sqlite3.connect((ROOT / "db" / "wks.db").resolve().as_uri()
                                + "?mode=ro", uri=True)
    names = {r[0] for r in canonical.execute(
        "SELECT name FROM sqlite_master WHERE type='index' "
        "AND tbl_name='item_source'")}
    check("canonical DB has ix_item_source_quote",
          "ix_item_source_quote" in names, str(sorted(names)))
    plan = [r[3] for r in canonical.execute(
        "EXPLAIN QUERY PLAN SELECT DISTINCT s.url FROM item_source q "
        "JOIN source s ON s.id=q.source_id WHERE q.quote=?", ("x",))]
    check("quote lookup uses the index, not a full scan",
          any("ix_item_source_quote" in p for p in plan), str(plan))
    canonical.close()

    tmp, con = _temp_db()
    try:
        print("\nB2 the liveness check is bounded to ONE item")
        orig = quality.assess
        calls: list[int] = []

        def spy(c, item_id, **kw):
            calls.append(item_id)
            return orig(c, item_id, **kw)

        quality.assess = spy
        try:
            t0 = time.perf_counter()
            ok, detail = selfaudit._f_knowledge_gate_alive(con)
            elapsed = time.perf_counter() - t0
        finally:
            quality.assess = orig
        check("gate liveness check passed", ok, detail)
        check("exactly one item was assessed (not the whole corpus)",
              len(calls) == 1, f"assessed {len(calls)} item(s): {calls[:5]}")
        check(f"check completed under {TIME_BOUND_S:.0f}s",
              elapsed < TIME_BOUND_S, f"{elapsed:.2f}s")
        print(f"      elapsed={elapsed:.3f}s detail={detail}")

        print("\nB3 a broken gate still FAILS the audit check")
        quality.assess = lambda c, i, **kw: (_ for _ in ()).throw(
            RuntimeError("simulated broken gate"))
        try:
            raised = selfaudit._check(
                "knowledge gate", "functional",
                lambda: selfaudit._f_knowledge_gate_alive(con))
        finally:
            quality.assess = orig
        check("a raising gate makes the check fail",
              not raised["passed"], str(raised))
        check("the failure names the gate exception",
              "simulated broken gate" in raised["detail"],
              raised["detail"][:200])

        print("\nB4 a malformed verdict still FAILS the audit check")
        quality.assess = lambda c, i, **kw: {"score": 0.5}
        try:
            malformed = selfaudit._check(
                "knowledge gate", "functional",
                lambda: selfaudit._f_knowledge_gate_alive(con))
        finally:
            quality.assess = orig
        check("a structurally broken verdict makes the check fail",
              not malformed["passed"], str(malformed))
        check("the failure says the verdict was malformed",
              "malformed verdict" in malformed["detail"],
              malformed["detail"][:200])

        print("\nB5 an empty corpus is a no-op, not a broken gate")
        with con:
            con.execute("UPDATE item SET status='superseded'")
        ok_empty, detail_empty = selfaudit._f_knowledge_gate_alive(con)
        check("empty active corpus still reports a live gate",
              ok_empty, detail_empty)
    finally:
        con.close()
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    if FAILURES:
        print(f"SELF-AUDIT-BOUNDED: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"SELF-AUDIT-BOUNDED: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
