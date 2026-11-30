"""Adversarial regression tests for independent review findings F9 + F10.

Run: python3 -m eval.test_trust_fixes

F9 -- the gate fingerprint guard must fail CLOSED. A deleted fingerprint row,
an empty fingerprint table, or a newly added gate file is a broken chain of
trust even when every file that IS recorded still matches. Re-baselining stays
loud (event + archive) but must carry a reviewed/approved reason, not "x".

F10 -- the completion attestation must be bound to a trusted provenance read.
Copying the skill_sha256 printed in the brief into attestation.txt proves
nothing about the skill actually used; the verifier must independently derive
the digest from a skill artifact / registry entry and refuse a bare string.

All I/O is in temp sandboxes or in-memory SQLite. No canonical DB, gate file,
CONTROL file, or generated skill is read for writing or modified here.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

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


def _memcon() -> sqlite3.Connection:
    """In-memory DB with just the two tables the guard touches."""
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.execute("CREATE TABLE gate_fingerprint ("
                "file TEXT PRIMARY KEY, sha256 TEXT NOT NULL, "
                "recorded_at TEXT NOT NULL, reason TEXT)")
    con.execute("CREATE TABLE checkpoint ("
                "scope TEXT, label TEXT, state_json TEXT)")
    con.execute("CREATE TABLE event (event_key TEXT PRIMARY KEY, kind TEXT, "
                "source TEXT, severity TEXT, payload_json TEXT, "
                "relevance REAL, created_at TEXT)")
    con.commit()
    return con


def _gate_root(tmp: Path, files) -> Path:
    """Sandbox tree holding stand-in gate files; no real gate file is touched."""
    r = tmp / "gate_root"
    for f in files:
        p = r / f
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"# stand-in for {f}\n", encoding="utf-8")
    return r


def _row(con: sqlite3.Connection, f: Path, root: Path, reason: str) -> None:
    con.execute("INSERT OR REPLACE INTO gate_fingerprint "
                "(file, sha256, recorded_at, reason) VALUES (?,?,?,?)",
                (f.relative_to(root).as_posix(),
                 hashlib.sha256(f.read_bytes()).hexdigest(), "2026-01-01T00:00:00+00:00",
                 reason))
    con.commit()


def f9_fingerprint_guard() -> None:
    from orch import gate_guard, selfaudit

    tmp = Path(tempfile.mkdtemp(prefix="trust-f9-"))
    orig_root = gate_guard.wks_config.root
    orig_files = gate_guard.GATE_FILES
    try:
        files = list(orig_files)
        gate_guard.GATE_FILES = tuple(files)
        root = _gate_root(tmp, files)
        gate_guard.wks_config.root = lambda: root

        print("F9-1 a deleted fingerprint row fails verification and audit")
        con = _memcon()
        dropped = files[0]
        for f in files[1:]:
            _row(con, root / f, root,
                 "review:GATE-20261127-01 reviewed baseline by gate owner")
        con.commit()
        v = gate_guard.verify(con)
        check("deleted row -> ok is False", v["ok"] is False, str(v))
        check("deleted row named as unrecorded",
              dropped in v["unrecorded_files"], str(v))
        healthy, detail = selfaudit._g_gate_integrity(con)
        check("selfaudit gate integrity fails", healthy is False, detail)
        con.close()

        print("\nF9-2 an empty fingerprint table fails verification")
        con = _memcon()
        v = gate_guard.verify(con)
        check("no fingerprints at all -> ok is False", v["ok"] is False, str(v))
        check("every gate file is unrecorded",
              set(v["unrecorded_files"]) == set(files), str(v))
        healthy, detail = selfaudit._g_gate_integrity(con)
        check("empty table fails selfaudit", healthy is False, detail)
        con.close()

        print("\nF9-3 a newly added gate file (no row) fails verification")
        con = _memcon()
        for f in files:
            _row(con, root / f, root,
                 "review:GATE-20261127-01 reviewed baseline by gate owner")
        added = "wks/newly_added_gate_module.py"
        gate_guard.GATE_FILES = tuple(files + [added])
        (root / added).write_text("# added after baseline\n", encoding="utf-8")
        v = gate_guard.verify(con)
        check("added gate file -> ok is False", v["ok"] is False, str(v))
        check("added gate file named as unrecorded",
              added in v["unrecorded_files"], str(v))
        healthy, detail = selfaudit._g_gate_integrity(con)
        check("added gate file fails selfaudit", healthy is False, detail)
        con.close()
        gate_guard.GATE_FILES = tuple(files)

        print("\nF9-4 re-baselining refuses a trivial reason")
        con = _memcon()
        try:
            gate_guard.baseline(con, reason="x")
            refused = False
        except ValueError:
            refused = True
        check("reason 'x' is refused", refused, "baseline accepted 'x'")
        con.close()

        print("\nF9-5 re-baselining stays loud with a reviewed reason")
        con = _memcon()
        first = files[0]
        # A prior baseline of OLDER bytes: the archive must capture this hash.
        old_hash = "0" * 64
        con.execute("INSERT INTO gate_fingerprint "
                    "(file, sha256, recorded_at, reason) VALUES (?,?,?,?)",
                    (first, old_hash, "2026-01-01T00:00:00+00:00",
                     "review:GATE-20261126-01 prior reviewed baseline"))
        con.commit()
        events = []
        orig_emit = gate_guard.store.emit_event
        gate_guard.store.emit_event = lambda *a, **kw: events.append((a, kw))
        try:
            reason = "review:GATE-20261127-02 schema hardening reviewed by owner"
            r = gate_guard.baseline(con, reason=reason)
        finally:
            gate_guard.store.emit_event = orig_emit
        check("reviewed reason accepted", r["reason"] == reason, str(r)[:200])
        check("previous fingerprint archived",
              any(a["file"] == first and a["previous_sha256"] == old_hash
                  for a in r["archived"]), str(r)[:200])
        check("re-baseline emitted an event", bool(events), str(events)[:200])
        check("event carries the reason",
              bool(events) and events[0][1].get("payload", {}).get("reason") == reason,
              str(events)[:200])
        check("baseline now verifies clean",
              gate_guard.verify(con)["ok"] is True, "verify not ok after baseline")
        con.close()
    finally:
        gate_guard.wks_config.root = orig_root
        gate_guard.GATE_FILES = orig_files
        shutil.rmtree(tmp, ignore_errors=True)


def f10_attestation_provenance() -> None:
    from orch import brief

    tmp = Path(tempfile.mkdtemp(prefix="trust-f10-"))
    reg = tmp / "empty_registry.json"
    reg.write_text(json.dumps({"skills": {}}), encoding="utf-8")
    try:
        print("F10-1 attestation copied from the brief alone is refused")
        # No skill artifact anywhere: the only source of the digest is the
        # brief itself. This is the exact bypass the review demonstrated.
        work = tmp / "forge"
        work.mkdir()
        forged_hash = brief.sha256_text("brief text the hunter can read")
        bd = brief.build_brief(
            task_key="H-forge", skill_name="phantom-skill-no-provenance",
            skill_sha256=forged_hash, coverage_row="WEB/x",
            checklist_done=1, checklist_total=1,
            allowed_hosts=["lab.example.test"], rate_limit_rps=1,
            mode="read_only", scope_ref="s")
        rendered = brief.render_brief(bd)
        printed = [ln.split("skill_sha256:", 1)[1].strip()
                   for ln in rendered.splitlines()
                   if "skill_sha256:" in ln][0]
        check("brief really prints the hash", printed == forged_hash, printed)
        (work / "attestation.txt").write_text(
            f"skill_name: phantom-skill-no-provenance\n"
            f"skill_sha256: {printed}\n", encoding="utf-8")
        v = brief.verify_completion(work, bd, registry_path=str(reg))
        check("brief-only attestation is refused", v["accepted"] is False, str(v))
        check("refusal names an untrusted-provenance code",
              v["code"] in ("skill_provenance_unverified", "provenance_unverified"),
              str(v.get("code")))

        print("\nF10-2 a digest backed by a real skill artifact is accepted")
        real = tmp / "real"
        (real / "skills").mkdir(parents=True)
        skill_text = "# skill\nDo the named skill's steps. Research, not intrusion.\n"
        (real / "skills" / "idor.md").write_text(skill_text, encoding="utf-8")
        digest = hashlib.sha256(skill_text.encode("utf-8")).hexdigest()
        bd2 = brief.build_brief(
            task_key="H-real", skill_name="idor", skill_sha256=digest,
            coverage_row="WEB/idor", checklist_done=1, checklist_total=1,
            allowed_hosts=["lab.example.test"], rate_limit_rps=1,
            mode="read_only", scope_ref="s")
        (real / "attestation.txt").write_text(
            f"skill_name: idor\nskill_sha256: {digest}\n", encoding="utf-8")
        v = brief.verify_completion(real, bd2, registry_path=str(reg))
        check("skill-artifact-backed attestation is accepted",
              v["accepted"] is True and v["code"] == "ok", str(v))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    f9_fingerprint_guard()
    print()
    f10_attestation_provenance()
    print()
    if FAILURES:
        print(f"TRUST FIXES: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"TRUST FIXES: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
