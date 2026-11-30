"""SQLite bounds gate. Direct-run: python eval/test_sqlite_bounds.py

All databases are temporary; the canonical corpus is never opened.
"""
import os
import sqlite3
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from orch.sqlite_bounds import (  # noqa: E402
    ConnectionPolicy, atomic, busy_timeout_ms, connect, is_locked, retry_count,
    retry_on_locked,
)

CHECK = []


def check(name, cond, detail=""):
    CHECK.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" :: {detail}" if detail and not cond else ""))


def main():
    # Bounds are configurable and clamped.
    b, clamped = busy_timeout_ms(999999)
    check("busy timeout clamped high", b == 120000 and clamped == 999999, f"{b}/{clamped}")
    b, clamped = busy_timeout_ms(1)
    check("busy timeout clamped low", b == 100 and clamped == 1, f"{b}/{clamped}")
    n, _ = retry_count(3)
    check("retry count configurable", n == 3)
    try:
        busy_timeout_ms("bad")
        check("invalid busy value rejected", False)
    except ValueError:
        check("invalid busy value rejected", True)

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "t.db"
        con, pol = connect(p, policy=ConnectionPolicy(busy_ms=1000))
        check("busy_timeout pragma set", con.execute("PRAGMA busy_timeout").fetchone()[0] == 1000)
        check("journal mode observed", bool(pol.applied_journal_mode),
              pol.applied_journal_mode)
        check("explicit transaction control", con.isolation_level is None)
        con.execute("CREATE TABLE rows(k TEXT PRIMARY KEY, v INTEGER)")
        con.close()

        # Commit path.
        con, _ = connect(p)
        with atomic(con):
            con.execute("INSERT INTO rows VALUES('committed', 1)")
        check("atomic commit persists", con.execute(
            "SELECT v FROM rows WHERE k='committed'").fetchone()[0] == 1)

        # Rollback path: the error must PROPAGATE, not be converted to success.
        try:
            with atomic(con):
                con.execute("INSERT INTO rows VALUES('rolled', 2)")
                raise ValueError("deliberate")
            check("atomic re-raises", False)
        except ValueError as e:
            check("atomic re-raises", str(e) == "deliberate")
        check("atomic rollback removed row", con.execute(
            "SELECT COUNT(*) FROM rows WHERE k='rolled'").fetchone()[0] == 0)
        check("connection usable after rollback", con.execute(
            "SELECT COUNT(*) FROM rows").fetchone()[0] == 1)

        # Reader sees a consistent snapshot while a writer holds BEGIN IMMEDIATE.
        con.execute("INSERT INTO rows VALUES('before', 3)")
        with atomic(con):
            con.execute("INSERT INTO rows VALUES('during', 4)")
            reader, _ = connect(p, policy=ConnectionPolicy(busy_ms=1000))
            before = reader.execute("SELECT COUNT(*) FROM rows").fetchone()[0]
            reader.close()
        after = con.execute("SELECT COUNT(*) FROM rows").fetchone()[0]
        check("reader sees committed snapshot", before >= 2 and after == before + 1,
              f"before={before} after={after}")

        # Retry only on lock errors; other errors propagate immediately.
        calls = {"n": 0}

        def flaky():
            calls["n"] += 1
            if calls["n"] < 3:
                raise sqlite3.OperationalError("database is locked")
            return "done"

        val, used = retry_on_locked(flaky, attempts=5, base_delay=0.001)
        check("retry on transient lock", val == "done" and used == 3 and calls["n"] == 3,
              f"{val}/{used}/{calls['n']}")
        calls2 = {"n": 0}

        def broken():
            calls2["n"] += 1
            raise sqlite3.OperationalError("no such table: x")

        try:
            retry_on_locked(broken, attempts=5, base_delay=0.001)
            check("non-lock error propagates", False)
        except sqlite3.OperationalError as e:
            check("non-lock error propagates", "no such table" in str(e) and calls2["n"] == 1,
                  f"{calls2['n']}")

        # Concurrency: two writers, separate connections, bounded retries.
        errors = []

        def writer(tag, count):
            try:
                w, _ = connect(p, policy=ConnectionPolicy(busy_ms=5000))
                for i in range(count):
                    def do(k=f"{tag}-{i}"):
                        with atomic(w):
                            w.execute("INSERT INTO rows VALUES(?,1)", (k,))
                        return k
                    retry_on_locked(do, attempts=10, base_delay=0.01, label="concurrent")
                w.close()
            except BaseException as exc:  # report, never swallow
                errors.append(f"{type(exc).__name__}: {exc}")

        threads = [threading.Thread(target=writer, args=(t, 40)) for t in ("A", "B")]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=90)
        total = con.execute("SELECT COUNT(*) FROM rows").fetchone()[0]
        check("no concurrent-writer errors", not errors, str(errors[:3]))
        check("no writes discarded", total == 83, f"total={total}")
        con.close()

    failed = [n for n, ok, _ in CHECK if not ok]
    print(f"\nSQLITE BOUNDS: {len(CHECK) - len(failed)}/{len(CHECK)} CHECKS PASS")
    if failed:
        print("FAILED:", ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
