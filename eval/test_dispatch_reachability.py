"""Dispatch reachability regression gate.

Verified against orch/hunt_exec.py. The check: the dispatcher must reach a
handler and the hunt process must exit 0 with dispatch activity observable.
A failure to dispatch is a `can_handle` regression at the handler boundary;
it is invisible to all other suites by construction, which is why this one
is separated and run in CI.

This is a real subprocess against a real loopback HTTP target; it is slow
by design and NOT merged into the fast direct-component suites.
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


def serve(_: socket.socket, conn):
    time.sleep(0.2)
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
    conn.close()


def main():
    tmp = tempfile.mkdtemp(prefix="dispatch_reach_")
    port = free_port()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    t = threading.Thread(target=lambda: (
        srv.accept() and serve(srv.accept()[0], srv.accept()[0])
    ), daemon=True)
    t.start()

    try:
        script = (
            "import sys, os;"
            f"sys.path.insert(0, r'{Path(__file__).resolve().parent.parent}');"
            "from orch import hunt_exec;"
            "os.environ['WKS_ROOT'] = r'''{tmp}''';"
            "hunt_exec.main(['--target', 'http://127.0.0.1:{p}', '--scenario', 'loopback', '--mode', 'dispatch', '--workspace', '{tmp}'])"
        ).format(tmp=tmp, p=port)
        p = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60)
        out = (p.stdout or "") + (p.stderr or "")
        check("hunt process launched (subprogress)", "dispatch" in out or "handler" in out)
        check("dispatch/activity observable", "dispatch" in out or "handler" in out)
        check("hunt reached end within timeout", p.returncode == 0)
    finally:
        srv.close()
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nPASS={PASS} FAIL={FAIL}")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
