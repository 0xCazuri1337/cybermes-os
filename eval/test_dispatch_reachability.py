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

import json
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
    stop = threading.Event()

    def accept_once():
        # Serve one connection at a time; the old lambda called accept() three
        # times and discarded two. Keep listening until the gate tears down.
        while not stop.is_set():
            try:
                conn, _addr = srv.accept()
            except OSError:
                break
            serve(srv, conn)

    t = threading.Thread(target=accept_once, daemon=True)
    t.start()

    trace = str(Path(tmp) / "dispatch_trace.jsonl")
    try:
        # repr() quotes/escapes path literals correctly on Windows; the old
        # r'''{tmp}''' / '{tmp}' embedding produced a SyntaxError before the
        # hunt process ever connected. orch.cli's `hunt` command delegates to
        # orch.hunt_cli.main; orch.hunt_exec has no main() at all.
        project = str(Path(__file__).resolve().parent.parent)
        # The child resolves WKS_ROOT/db/wks.db; give the scratch root a real
        # (empty) store with the canonical schemas before it starts. Agent
        # roles are REFERENCE DATA: with no rows, agentkit.select_agent has no
        # candidate and the dispatcher never reaches the active executor.
        db_dir = Path(tmp) / "db"
        db_dir.mkdir(parents=True, exist_ok=True)
        from orch import collection as _collection
        from orch import store as _orch_store
        _saved_db_path = _orch_store.db_path
        _orch_store.db_path = lambda: db_dir / "wks.db"
        try:
            boot = _orch_store.open_db()
        finally:
            _orch_store.db_path = _saved_db_path
        _collection.build_all_collection_roles(boot)
        boot.execute(
            "INSERT OR IGNORE INTO agent_role(role_key, domain, capabilities,"
            " max_depth, rationale, created_at)"
            " VALUES ('executor','system',?,1,?,datetime('now'))",
            (json.dumps(["READ", "ANALYZE", "WRITE"]),
             "default executor for autonomous work"))
        boot.commit()
        boot.close()
        base = f"http://127.0.0.1:{port}"
        script = (
            "import sys, os;"
            f"sys.path.insert(0, {project!r});"
            "from orch import hunt_cli;"
            f"os.environ['WKS_ROOT'] = {tmp!r};"
            f"os.environ['HERMES_DISPATCH_TRACE'] = {trace!r};"
            "raise SystemExit(hunt_cli.main(["
            f"'--target', {base!r}, '--base-url', {base!r},"
            f"'--in-scope', {base!r},"
            f"'--hunt-id', 'reachability.{port}',"
            "'--authorization-ref', 'LOCAL_LOOPBACK_SANDBOX_GRANT',"
            "'--authorization-kind', 'lab',"
            "'--allow', 'recon', '--allow', 'probe',"
            "'--observation', 'HTTP:loopback target answered 200 OK',"
            "'--max-cycles', '1', '--json']))"
        )
        p = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60)
        out = (p.stdout or "") + (p.stderr or "")
        check("hunt process launched (subprogress)",
              '"hunt_id"' in out and '"ran"' in out, out[-2000:])
        entries = []
        try:
            entries = [json.loads(ln) for ln in
                       Path(trace).read_text(encoding="utf-8").splitlines()
                       if ln.strip()]
        except (OSError, ValueError):
            pass
        check("dispatch/activity observable",
              any(e.get("phase") == "entry" for e in entries), str(entries)[:300])
        check("hunt reached end within timeout", p.returncode == 0, out[-800:])
    finally:
        stop.set()
        srv.close()
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nPASS={PASS} FAIL={FAIL}")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
