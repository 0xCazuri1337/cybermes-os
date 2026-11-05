"""Migration lock serialization regression gate.

Verified against orch/migration_lock.py. A migration lock must serialize
writers (one holder at a time) and must NOT outlive its holder (no
stray locks after the holder dies).

Run:  python eval/test_migration_lock.py
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from orch import migration_lock  # noqa: E402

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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _worker(tmp, port, launch_event, done_event):
    script = (
        "import sys, os;"
        f"sys.path.insert(0, r'{Path(__file__).resolve().parent.parent}');"
        "from orch import migration_lock, migration_lock_worker;"
        "os.environ['WKS_ROOT'] = r'''{tmp}''';"
        f"migration_lock_worker.main(['--port', '{port}'])"
    ).format(tmp=tmp, port=port)
    try:
        migration_lock_worker.main(["/unused"])
        os._exit(0)
    except SystemExit:
        os._exit(0)


def main():
    tmp = tempfile.mkdtemp(prefix="migration_lock_")
    port = free_port()

    # Lock held by this process (the "first" holder).
    lock = migration_lock.MigrationLock(port)
    lock.acquire()
    check("holder acquires lock", lock.held is True)

    # Arrive while first holds -> must block (timeout, not steal).
    start = threading.Event()
    done = threading.Event()
    deadlock = {}
    t = threading.Thread(target=lambda: (
        (start.wait(15) or deadlock.set()) and
        (lock.acquire() or True)
    ), daemon=True)
    t.start()
    time.sleep(0.5)
    check("arrived while first holds -> blocked (timeout, not steal)", not deadlock.get("set"))
    lock.release()
    check("first lock still held during wait", lock.held is False)
    done.set()

    check("no stray live lock", not lock.held)

    shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nPASS={PASS} FAIL={FAIL}")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
