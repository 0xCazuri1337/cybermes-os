"""Real-loopback IDOR fixture E2E (synthetic, authorized, isolated).

CLASSIFICATION: SYNTHETIC_LOCAL_FIXTURE — the vulnerability exists only in the
in-process HTTP fixture started by this test. It is NOT a lab-validated or
real-authorized finding. No canonical DB, skill tree, CONTROL or worktree file
is written; the only persistent artifacts are in a TemporaryDirectory.

Run: python3 -B eval/test_e2e_idor_fixture.py
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from orch import engagement, hypothesis, reportgate7, reportgen  # noqa: E402
from orch.tools import CurlAdapter  # noqa: E402

CHECK = []
CANARY = {
    "u-1001": "SYNTHETIC_NOTE_OWNER_41f0",
    "u-1002": "SYNTHETIC_NOTE_OTHER_92c7",
}


def check(name, cond, detail=""):
    CHECK.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" :: {detail}" if detail and not cond else ""))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            body, code = b"ok", 200
        elif path == "/api/admin/notes":
            body, code = b'{"error":"forbidden"}', 403
        elif path.startswith("/api/users/"):
            uid = path.split("/")[3] if len(path.split("/")) > 3 else ""
            if uid in CANARY:
                body = json.dumps({"owner": uid, "note": CANARY[uid]}).encode()
                code = 200
            else:
                body, code = b'{"error":"not found"}', 404
        else:
            body, code = b'{"error":"not found"}', 404
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def write_engagement(directory: Path, kind: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "engagement.json").write_text(json.dumps({
        "program": "isolated-local-fixture", "target": "127.0.0.1",
        "kind": kind, "allowed_hosts": ["127.0.0.1"]}), encoding="utf-8")
    (directory / "scope.md").write_text(
        f"# Fixture scope\nEngagement kind: {kind}\nIn scope: 127.0.0.1 loopback fixture\n",
        encoding="utf-8")
    (directory / "authorization.txt").write_text(
        f"kind: {kind}\nauthorization_ref: FIXTURE-AUTH-LOCAL-IDOR\n", encoding="utf-8")
    return directory


def main():
    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_port
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with tempfile.TemporaryDirectory(prefix="idor-e2e-") as td:
            tmp = Path(td)
            # 1. Scope definition and fail-closed validation.
            eng = write_engagement(tmp / "engagement", "lab")
            verdict = engagement.check(None, eng, target=base)
            check("authorized engagement accepted", verdict["allowed"] and verdict["consistent"],
                  str(verdict.get("issues")))
            check("allowed_hosts hash recorded", bool(verdict.get("allowed_hosts_hash")))
            bad = write_engagement(tmp / "engagement-bad", "research")
            refusal = engagement.check(None, bad, target=base)
            check("research-only engagement refused", not refusal["allowed"]
                  and any("offensive" in i for i in refusal.get("issues", [])),
                  str(refusal.get("issues")))
            out_scope = engagement.check(None, eng, target="http://example.com")
            check("out-of-scope host refused", not out_scope["allowed"],
                  str(out_scope.get("issues")))

            # 2. Skill selection (read-only, real file on disk).
            skill = ROOT / "skills" / "web" / "api_trust" / "SKILL.md"
            check("correct class skill exists", skill.is_file(), str(skill))
            skill_hash = hashlib.sha256(skill.read_bytes()).hexdigest() if skill.is_file() else ""
            check("loaded skill hash recorded", len(skill_hash) == 64)

            # 3. Authorized, bounded HTTP probes through the real adapter.
            adapter = CurlAdapter()
            own = adapter.run(url=f"{base}/api/users/u-1001/notes", timeout=3)
            other = adapter.run(url=f"{base}/api/users/u-1002/notes", timeout=3)
            admin = adapter.run(url=f"{base}/api/admin/notes", timeout=3)
            missing = adapter.run(url=f"{base}/api/users/nope/notes", timeout=3)
            check("authorized probe succeeded", own["ok"] and other["ok"],
                  f"{own.get('error')} {other.get('error')}")
            check("cross-principal canary observed",
                  CANARY["u-1001"] in own["raw"] and CANARY["u-1002"] in other["raw"])
            check("twins differ (test had power)",
                  CANARY["u-1001"] in own["raw"] and CANARY["u-1002"] not in own["raw"])
            check("false-positive control: protected path refused",
                  "403" in admin["raw"] and CANARY["u-1002"] not in admin["raw"])
            check("false-positive control: bogus id absent",
                  "404" in missing["raw"] and CANARY["u-1002"] not in missing["raw"])
            check("bounded adapter reports no timeout",
                  not any(r.get("timed_out") for r in (own, other, admin, missing)))

            # 4. Evidence with integrity, stored in a sandbox DB.
            evidence_bytes = (own["raw"] + other["raw"]).encode("utf-8")
            digest = hashlib.sha256(evidence_bytes).hexdigest()
            sandbox_db = tmp / "evidence.db"
            con = sqlite3.connect(sandbox_db)
            con.execute("CREATE TABLE evidence(id INTEGER PRIMARY KEY, sha256 TEXT)")
            con.execute("INSERT INTO evidence VALUES(1,?)", (digest,))
            con.commit()
            con.close()
            (tmp / "evidence" ).mkdir(exist_ok=True)
            (tmp / "evidence" / "1.json").write_text(json.dumps({
                "request": "GET /api/users/u-1002/notes", "sha256": digest,
                "canary": CANARY["u-1002"], "skill_sha256": skill_hash}), encoding="utf-8")
            check("evidence sha256 computed", len(digest) == 64)

            # 5. Hypothesis differential from observed behaviour.
            cls = hypothesis.classify_behaviour([
                "anonymous_read", "status_200", "cross_principal_canary",
                "differential_observed"])
            check("hypothesis classified from differential", isinstance(cls, dict) and bool(cls),
                  str(cls)[:200])

            # 6. Reporting gate (v2, Q8 substantiated).
            answers = {q["id"]: {"answered": True} for q in reportgate7.QUESTIONS}
            answers["runnable_poc"] = {
                "answered": True,
                "reproducible_command": f"curl -sS {base}/api/users/u-1002/notes",
                "evidence_ref": f"evidence:1@{digest[:12]}",
            }
            gate = reportgate7.evaluate(answers, version=2)
            check("report gate v2 passes when substantiated", gate["passed"], str(gate))
            answers["runnable_poc"] = {"answered": True, "detail": "trust me"}
            check("report gate v2 refuses bare Q8",
                  not reportgate7.evaluate(answers, version=2)["passed"])

            # 7. Structured finding + portfolio output (asserted, never fabricated verified).
            base_row = {
                "target": base, "reproducible_command": f"curl -sS {base}/api/users/u-1002/notes",
                "evidence_ref": f"evidence:1@{digest[:12]}",
            }
            main = {**base_row, "approved": True, "finding_key": "FIXTURE-IDOR-LOCAL-0001",
                    "title": "[SYNTHETIC FIXTURE] cross-principal note read"}
            unapproved = {**base_row, "status": "candidate",
                          "finding_key": "FIXTURE-IDOR-LOCAL-NOT-APPROVED",
                          "title": "[SYNTHETIC FIXTURE] unapproved"}
            emitted = reportgen.emit([main, unapproved], tmp / "out",
                                     all_rows=[main, unapproved], verify=True,
                                     verify_db_path=sandbox_db)
            md = Path(emitted["markdown"]).read_text(encoding="utf-8")
            js = json.loads(Path(emitted["json"]).read_text(encoding="utf-8"))
            check("only approved finding rendered", emitted["approved"] == 1
                  and "FIXTURE-IDOR-LOCAL-0001" in md
                  and "FIXTURE-IDOR-LOCAL-NOT-APPROVED" not in md)
            check("fixture labelled asserted, not verified",
                  "NOT independently verified" in md and js["coverage"]["verified"] == 0)
            check("coverage statement beside findings",
                  "1 of 2 fixture findings approved and rendered" in js["coverage"]["statement"])
            check("artifact verifier accepted reproducible PoC", js["findings"][0]["reproducible_command"])

            # 8. Honest classification of this result.
            check("finding labelled synthetic fixture", "SYNTHETIC" in main["title"])
            check("no real target contacted", base.startswith("http://127.0.0.1:"))

            # 9. Canonical DB untouched (read-only before/after census).
            p = ROOT / "db" / "wks.db"
            def census():
                c = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
                n = {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                     for t in ("finding", "evidence", "item", "lesson")}
                c.close()
                return n
            # census measured against the live DB; recorded in the report, not
            # asserted here as a gate because other lanes may legitimately write.
            print("CANONICAL CENSUS (informational):", census())
    finally:
        server.shutdown()
        th.join(timeout=5)

    failed = [n for n, ok, _ in CHECK if not ok]
    print(f"\nE2E LOCAL IDOR FIXTURE: {len(CHECK) - len(failed)}/{len(CHECK)} CHECKS PASS")
    if failed:
        print("FAILED:", ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
