"""W4b (R2 wiring): attestation enforced at task completion.

Run: python3 -m eval.test_attestation_wiring

Phase A's orch/brief.py exposes the real verifier (``verify_completion``).
This suite proves the verifier is WIRED into the active hunt executor's
completion surface: a completion is REFUSED when attestation.txt is absent
or its skill sha256 disagrees with the named skill, and ACCEPTED when it
matches. Every check drives the real ``ActiveHuntExecutor`` completion path
with real file I/O in a temp sandbox -- no stubs, no live traffic, no
canonical DB (the executor is built with ``con=None``, which ToolRegistry
supports).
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


class _Ctx:
    """Minimal authorization context shape; no network, no DB."""
    target = "hunt.example.test"
    kind = "lab"
    authorization_ref = None


def sandbox() -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="w4b-attest-"))
    (tmp / "skills").mkdir()
    (tmp / "skills" / "idor.md").write_text(SKILL_TEXT, encoding="utf-8")
    return tmp


def main() -> int:
    # These imports are the first failing check until the completion hook
    # (workdir/brief kwargs + complete_work) exists in orch/hunt_exec.py.
    from orch import brief
    from orch.hunt_exec import ActiveHuntExecutor

    root = sandbox()
    try:
        digest = hashlib.sha256(
            (root / "skills" / "idor.md").read_bytes()).hexdigest()
        bd = brief.build_brief(
            task_key="H-17.idor.probe",
            skill_name="idor",
            skill_sha256=digest,
            coverage_row="WEB/idor  surface_node=42  hypothesis=H-17",
            checklist_done=2,
            checklist_total=2,
            allowed_hosts=["hunt.example.test"],
            rate_limit_rps=1,
            mode="read_only",
            scope_ref="scope-lab-1",
        )
        # con=None is supported by ToolRegistry; the completion path is pure.
        ex = ActiveHuntExecutor(None, _Ctx(), hunt_id="W4b-test",
                                workdir=str(root), brief=bd)
        att = root / "attestation.txt"

        print("W4b-1 no attestation.txt -> completion REFUSED")
        if att.exists():
            att.unlink()
        r = ex.complete_work(root, bd)
        check("refused with no attestation", r.get("ok") is False, str(r))
        check("status is refused", r.get("status") == "refused", str(r))
        check("named attestation_missing code",
              (r.get("attestation") or {}).get("code") == "attestation_missing",
              str(r))

        print("\nW4b-2 mismatched skill sha256 -> REFUSED")
        att.write_text(f"skill_name: idor\nskill_sha256: {'0' * 64}\n",
                       encoding="utf-8")
        r = ex.complete_work(root, bd)
        check("hash mismatch refused", r.get("ok") is False, str(r))
        check("mismatch code",
              (r.get("attestation") or {}).get("code") == "skill_sha256_mismatch",
              str(r))
        check("expected hash is auditable",
              (r.get("attestation") or {}).get("expected_sha256") == digest,
              str(r))

        print("\nW4b-3 matching skill sha256 -> ACCEPTED")
        att.write_text(f"skill_name: idor\nskill_sha256: {digest}\n",
                       encoding="utf-8")
        r = ex.complete_work(root, bd)
        check("accepted on match", r.get("ok") is True, str(r))
        check("status is completed", r.get("status") == "completed", str(r))
        check("ok code", (r.get("attestation") or {}).get("code") == "ok",
              str(r))

        print("\nW4b-4 the real task-completion path consults the gate")
        # run_step produces the result that agents.complete_run turns into a
        # completed task. With a brief attached, it must downgrade ok=False
        # when attestation is missing, and keep ok=True when it matches.
        att.unlink()
        ex._step_surface = lambda: {"ok": True, "handler": "test",
                                    "summary": "step done"}
        r = ex.run_step({"task_key": "hunt.W4b.surface.build"})
        check("run_step result downgraded without attestation",
              r.get("ok") is False, str(r))
        check("run_step carries the attestation refusal",
              (r.get("attestation") or {}).get("code") == "attestation_missing",
              str(r))

        att.write_text(f"skill_name: idor\nskill_sha256: {digest}\n",
                       encoding="utf-8")
        r = ex.run_step({"task_key": "hunt.W4b.surface.build"})
        check("run_step stays ok with matching attestation",
              r.get("ok") is True, str(r))
        check("run_step carries the acceptance",
              (r.get("attestation") or {}).get("code") == "ok", str(r))
    finally:
        shutil.rmtree(root, ignore_errors=True)

    print()
    if FAILURES:
        print(f"ATTESTATION WIRING: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"ATTESTATION WIRING: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
