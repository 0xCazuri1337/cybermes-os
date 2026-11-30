"""Hunter brief + skill attestation gate tests (Phase A T2 / R2).

Run: python3 -m eval.test_brief

The brief is the P3 dispatch artifact (named skill + sha256 + coverage row +
CHECKLIST x/y + host/rate limits + read-only-vs-mutating block). The gate is
the real completion verifier: it must refuse a completion when attestation.txt
is absent or its skill sha256 disagrees with the named skill, and accept only
when the attested hash matches. Every check here exercises real file I/O in a
temp sandbox -- no stubs, no canonical DB.
"""
from __future__ import annotations

import hashlib
import shutil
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


SKILL_TEXT = ("# idor\n"
              "Read this skill before probing object identifiers.\n"
              "Stay inside the granted scope. Research, not intrusion.\n")


def sandbox() -> Path:
    """Temp workdir for all file I/O (pattern: eval/test_authorization.py:41-47).

    This lane is pure -- it never opens a database -- so a full repo copy is
    unnecessary; a temp workdir is the sandbox and no canonical path is
    ever written.
    """
    tmp = Path(tempfile.mkdtemp(prefix="orch-brief-"))
    (tmp / "skills").mkdir()
    (tmp / "skills" / "idor.md").write_text(SKILL_TEXT, encoding="utf-8")
    return tmp


def main() -> int:
    # This import is the first failing check until orch/brief.py exists.
    from orch import brief

    root = sandbox()
    try:
        skill_path = root / "skills" / "idor.md"
        digest = hashlib.sha256(skill_path.read_bytes()).hexdigest()

        brief_data = brief.build_brief(
            task_key="H-17.idor.probe",
            skill_name="idor",
            skill_sha256=digest,
            coverage_row="WEB/idor  surface_node=42  hypothesis=H-17  route=api-trust",
            checklist_done=2,
            checklist_total=3,
            allowed_hosts=["hunt.example.test", "api.example.test"],
            rate_limit_rps=1,
            mode="read_only",
            scope_ref="scope-lab-1",
        )

        print("B1 the brief template carries every mandated field")
        rendered = brief.render_brief(brief_data)
        check("skill_name in template", "idor" in rendered, rendered[:200])
        check("skill_sha256 in template", digest in rendered, rendered[:200])
        check("coverage row in template",
              "COVERAGE ROW" in rendered and "hypothesis=H-17" in rendered,
              rendered[:300])
        check("CHECKLIST x/y in template", "CHECKLIST 2/3" in rendered,
              rendered[:300])
        check("allowed hosts in template",
              "hunt.example.test" in rendered and "api.example.test" in rendered,
              rendered[:300])
        check("rate limit in template",
              "rate_limit_rps: 1" in rendered and "1 req/s/host" in rendered,
              rendered[:300])
        check("read-only-vs-mutating block is explicit",
              "READ-ONLY" in rendered and "MUTATING-WITH-SNAPSHOT" in rendered
              and "SELECTED MODE: READ-ONLY" in rendered, rendered[:400])

        print("\nB2 no attestation.txt -> completion refused")
        v = brief.verify_completion(root, brief_data)
        check("absent attestation is refused", v["accepted"] is False, str(v))
        check("absence has a named code", v["code"] == "attestation_missing",
              str(v.get("code")))

        print("\nB3 attestation with a MISMATCHED skill sha256 -> refused")
        attestation = root / "attestation.txt"
        wrong = "0" * 64
        attestation.write_text(
            f"skill_name: idor\nskill_sha256: {wrong}\n", encoding="utf-8")
        v = brief.verify_completion(root, brief_data)
        check("hash mismatch is refused", v["accepted"] is False, str(v))
        check("mismatch has a named code",
              v["code"] == "skill_sha256_mismatch", str(v.get("code")))
        check("mismatch is auditable",
              v.get("attested_sha256") == wrong
              and v.get("expected_sha256") == digest, str(v))

        print("\nB4 attestation with the MATCHING skill sha256 -> accepted")
        attestation.write_text(
            f"skill_name: idor\nskill_sha256: {digest}\n", encoding="utf-8")
        v = brief.verify_completion(root, brief_data)
        check("matching hash is accepted", v["accepted"] is True, str(v))
        check("acceptance has a named code", v["code"] == "ok", str(v))

        print("\nB5 the verifier re-reads the real file on every call")
        attestation.unlink()
        v = brief.verify_completion(root, brief_data)
        check("deleting attestation flips to refused",
              v["accepted"] is False and v["code"] == "attestation_missing",
              str(v))

        print("\nB6 attestation missing the skill sha256 field -> refused")
        attestation.write_text("skill_name: idor\n", encoding="utf-8")
        v = brief.verify_completion(root, brief_data)
        check("malformed attestation is refused", v["accepted"] is False, str(v))
        check("malformed has a named code",
              v["code"] == "attestation_malformed", str(v.get("code")))

        print("\nB7 matching hash but wrong skill NAME -> refused")
        attestation.write_text(
            f"skill_name: sqli\nskill_sha256: {digest}\n", encoding="utf-8")
        v = brief.verify_completion(root, brief_data)
        check("skill name mismatch is refused", v["accepted"] is False, str(v))
        check("name mismatch has a named code",
              v["code"] == "skill_name_mismatch", str(v.get("code")))
    finally:
        shutil.rmtree(root, ignore_errors=True)

    print()
    if FAILURES:
        print(f"BRIEF: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"BRIEF: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
