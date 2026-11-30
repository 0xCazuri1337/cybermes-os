"""Phase A T4 (R4): runnable-PoC gate Q8 + deterministic artifact verifier.

Run: python3 -m eval.test_verify_artifacts
Tests use a sandbox copy of the repo (pattern: eval/test_authorization.py:41-47);
the canonical DB is never opened or written.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  -- {detail}" if detail else ""))
    if not cond:
        FAILURES.append(name)


def sandbox() -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="orch-artifacts-"))
    dest = tmp / "cyber"
    shutil.copytree(ROOT, dest, ignore=shutil.ignore_patterns(
        "quarantine", "*.tar.gz", "__pycache__", "state", "nul",
        "*.db-wal", "*.db-shm"))
    return dest


def write_report(root: Path, name: str, obj: object) -> Path:
    path = root / name
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


def main() -> int:
    root = sandbox()
    os.environ["WKS_ROOT"] = str(root)
    sys.path.insert(0, str(root))
    for m in [m for m in list(sys.modules) if m.startswith(("wks", "orch"))]:
        del sys.modules[m]
    from orch import verify_artifacts, reportgate7

    print("G1 a finding with no reproducible command is rejected")
    p1 = write_report(root, "_poc_g1.json",
                      {"findings": [{"finding_key": "F1", "evidence_ref": "evidence:1"}]})
    rc = verify_artifacts.main([str(p1)])
    check("missing command is non-zero", rc != 0, str(rc))

    print("\nG2 a finding with no evidence reference is rejected")
    p2 = write_report(root, "_poc_g2.json",
                      {"findings": [{"finding_key": "F2",
                                     "reproducible_command": "curl -sS http://127.0.0.1:8000/poc"}]})
    r2 = verify_artifacts.verify_report(json.loads(p2.read_text(encoding="utf-8")))
    check("missing evidence_ref is detected", not r2["ok"]
          and any("evidence_ref" in e for e in r2["errors"]), str(r2))

    print("\nG3 whitespace-only placeholders are rejected")
    p3 = write_report(root, "_poc_g3.json",
                      {"findings": [{"finding_key": "F3", "reproducible_command": "  ",
                                     "evidence_ref": "\t"}]})
    check("blank fields are non-zero", verify_artifacts.main([str(p3)]) != 0)

    print("\nG3b F11: stub evidence refs and non-commands are refused")
    # A real evidence row in the SANDBOX db is the only acceptable anchor.
    con_ev = sqlite3.connect(root / "db" / "wks.db")
    digest = "a" * 64
    cur = con_ev.execute(
        "INSERT INTO evidence(kind, sha256, captured_at) VALUES(?,?,?)",
        ("repro", digest, "2026-11-27T00:00:00+00:00"))
    eid = int(cur.lastrowid or 0)
    con_ev.commit()
    con_ev.close()
    real_ref = f"evidence:{eid}@{digest[:16]}"
    stub_ref_report = {"findings": [{"finding_key": "F11a",
                                     "reproducible_command": "curl -sS http://127.0.0.1:8000/poc?id=1",
                                     "evidence_ref": "evidence:99999999"}]}
    r_stub = verify_artifacts.verify_report(stub_ref_report)
    check("nonexistent evidence ref is rejected", not r_stub["ok"]
          and any("evidence_ref" in e for e in r_stub["errors"]), str(r_stub))
    p_stub = write_report(root, "_poc_g3b_a.json", stub_ref_report)
    check("nonexistent ref exits non-zero", verify_artifacts.main([str(p_stub)]) != 0)
    bad_cmd = {"findings": [{"finding_key": "F11b",
                             "reproducible_command": "x",
                             "evidence_ref": real_ref}]}
    r_cmd = verify_artifacts.verify_report(bad_cmd)
    check("non-command reproducible_command is rejected", not r_cmd["ok"]
          and any("reproducible_command" in e for e in r_cmd["errors"]), str(r_cmd))

    good = {"findings": [{"finding_key": "F4",
                          "reproducible_command": "curl -sS http://127.0.0.1:8000/poc?id=1",
                          "evidence_ref": real_ref}]}
    print("\nG4 a fully attested report exits 0 (library and real CLI)")
    p4 = write_report(root, "_poc_g4.json", good)
    check("good report is zero", verify_artifacts.main([str(p4)]) == 0)
    check("verification is deterministic",
          verify_artifacts.verify_report(good) == verify_artifacts.verify_report(good))
    env = dict(os.environ, WKS_ROOT=str(root), PYTHONPATH=str(root))
    cli = subprocess.run([sys.executable, "-m", "orch.verify_artifacts", str(p4)],
                         cwd=str(root), env=env, capture_output=True, text=True)
    check("CLI exits 0", cli.returncode == 0, f"rc={cli.returncode} {cli.stderr[:160]}")
    bad_cli = subprocess.run([sys.executable, "-m", "orch.verify_artifacts", str(p2)],
                             cwd=str(root), env=env, capture_output=True, text=True)
    check("CLI exits non-zero on bad artifact", bad_cli.returncode != 0,
          f"rc={bad_cli.returncode}")

    print("\nG5 Q8 is appended but scoped so the 273 v1 answers stay interpretable")
    check("runnable_poc appended last",
          bool(reportgate7.QUESTIONS) and reportgate7.QUESTIONS[-1]["id"] == "runnable_poc",
          str([q["id"] for q in reportgate7.QUESTIONS]))
    check("v1 keeps exactly 7 qids", len(reportgate7.QIDS) == 7, str(reportgate7.QIDS))
    check("v2 has 8 qids including Q8",
          len(reportgate7.QIDS_V2) == 8 and "runnable_poc" in reportgate7.QIDS_V2
          and "runnable_poc" not in reportgate7.QIDS, str(reportgate7.QIDS_V2))

    print("\nG6 v2 gate fails closed until Q8 is recorded; v1 is unchanged")
    con = sqlite3.connect(root / "db" / "wks.db")
    con.row_factory = sqlite3.Row
    db_path = con.execute("PRAGMA database_list").fetchone()[2]
    check("test uses sandbox DB only", str(root) in str(db_path), str(db_path))
    hist = con.execute("SELECT count(*) n FROM report_gate7_answer").fetchone()["n"]
    check("sandbox carries the 273 historical answers", hist == 273, str(hist))
    hist_key = con.execute("SELECT finding_key FROM report_gate7_answer LIMIT 1"
                           ).fetchone()["finding_key"]
    hv1 = reportgate7.check(con, hist_key)
    check("historical rows read as 7 v1 answers",
          not hv1["missing"] and len(hv1["stored"]) == 7, str(hv1))
    hv2 = reportgate7.check(con, hist_key, version=2)
    check("v2 asks Q8 of a historical finding", "runnable_poc" in hv2["missing"],
          str(hv2["missing"]))
    v1 = {q: {"answered": True, "detail": "x"} for q in reportgate7.QIDS}
    reportgate7.record(con, "T4.sandbox.F4", v1)
    check("v1 stored answers still pass", reportgate7.check(con, "T4.sandbox.F4")["passed"])
    check("v2 rejects the same finding before Q8",
          not reportgate7.check(con, "T4.sandbox.F4", version=2)["passed"])
    reportgate7.record(con, "T4.sandbox.F4",
                       {"runnable_poc": {"answered": True, "detail": "PoC replayed",
                                         "evidence_ref": "evidence:42"}}, version=2)
    check("v2 passes after Q8 is recorded",
          reportgate7.check(con, "T4.sandbox.F4", version=2)["passed"])
    con.close()

    print("\nG7 malformed or empty reports are rejected")
    p7 = root / "_poc_g7.json"
    p7.write_text("{not json", encoding="utf-8")
    check("bad JSON is non-zero", verify_artifacts.main([str(p7)]) != 0)
    p8 = write_report(root, "_poc_g8.json", {"findings": []})
    check("empty report is non-zero", verify_artifacts.main([str(p8)]) != 0)

    print(f"\n{'ALL PASS' if not FAILURES else 'FAILURES: ' + str(FAILURES)}")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
