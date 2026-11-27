"""Migration lock serialization regression gate.

Verified against wks/migration_lock.py. A migration lock must serialize
writers (one holder at a time) and must NOT outlive its holder (no
stray locks after the holder dies).

Runs entirely against a SCRATCH database; the canonical db/wks.db is
never opened for reading or writing.

Run:  python eval/test_migration_lock.py
"""
from __future__ import annotations

import shutil
import sqlite3
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from wks import migration_lock  # noqa: E402

PASS = 0
FAIL = 0


def check(label, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label} -- {detail}")


def main():
    tmp = tempfile.mkdtemp(prefix="migration_lock_")
    db = str(Path(tmp) / "wks.db")
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    migration_lock.lock_status(con)   # create lock table before contenders arrive
    con.commit()

    lock_name = "gate-regression"
    try:
        with migration_lock.migration_lock(con, name=lock_name, timeout=2):
            check("holder acquires lock",
                  migration_lock.lock_status(con)["held"] is True)
            outcome = {}

            def contender():
                c2 = sqlite3.connect(db)
                c2.row_factory = sqlite3.Row
                c2.execute("PRAGMA busy_timeout=200")
                try:
                    with migration_lock.migration_lock(c2, name=lock_name, timeout=1):
                        outcome["acquired"] = True
                except migration_lock.MigrationLockTimeout:
                    outcome["timeout"] = True
                finally:
                    c2.close()

            t = threading.Thread(target=contender, daemon=True)
            t.start()
            t.join(timeout=30)
            check("arrived while first holds -> blocked (timeout, not steal)",
                  outcome.get("timeout") is True and not outcome.get("acquired"),
                  str(outcome))
            check("first lock still held during wait",
                  migration_lock.lock_status(con)["held"] is True)

        check("no stray live lock",
              migration_lock.lock_status(con)["held"] is False)

        try:
            with migration_lock.migration_lock(con, name=lock_name, timeout=2):
                raise RuntimeError("holder dies mid-migration")
        except RuntimeError:
            pass
        check("exception in holder still releases the lock",
              migration_lock.lock_status(con)["held"] is False)
    finally:
        con.close()
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nPASS={PASS} FAIL={FAIL}")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
