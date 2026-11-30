"""Engagement-artifact gate tests (R1 / spec P0, lines 73-78).

Fail-closed proof for the "no engagement.json, no packet" rule and for kind
agreement across the three P0 artifacts. Every test runs against a COPY of the
repository; the canonical db/wks.db is never opened for writing.

Run with:  python3 -m eval.test_engagement
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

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


def sandbox() -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="orch-engagement-"))
    dest = tmp / "cyber"
    shutil.copytree(ROOT, dest, ignore=shutil.ignore_patterns(
        "quarantine", "*.tar.gz", "__pycache__", "state", "nul",
        "*.db-wal", "*.db-shm"))
    return dest


def make_artifacts(directory: Path, *, kind: str = "bugbounty",
                   scope_kind: str | None = None, auth_kind: str | None = None,
                   hosts: list[str] | None = None) -> Path:
    """Write a real engagement.json / scope.md / authorization.txt set."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "engagement.json").write_text(json.dumps({
        "program": " lab-program ",
        "target": "victim.internal",
        "kind": kind,
        "allowed_hosts": hosts if hosts is not None else ["victim.internal"],
    }), encoding="utf-8")
    (directory / "scope.md").write_text(
        f"# Scope\n\nEngagement type: {scope_kind if scope_kind is not None else kind}\n"
        "In scope: victim.internal\n", encoding="utf-8")
    (directory / "authorization.txt").write_text(
        f"kind: {auth_kind if auth_kind is not None else kind}\n"
        "authorization_ref: ENG-2026-11\n", encoding="utf-8")
    return directory


def full_role(con, role_key: str = "root") -> None:
    """A role that is capable, scoped and offensively permitted on its own.

    The engagement gate is the remaining reason a dispatch may be refused.
    """
    from orch import agents, store
    agents.build_role(
        con, role_key, "system", toolsets=["network", "ad"],
        capabilities=["READ", "ANALYZE", "WRITE", "EXECUTE", "DESTRUCTIVE"],
        max_depth=5, rationale="engagement gate probe")
    store.grant_capability(con, role_key, "DESTRUCTIVE",
                           granted_by="operator", rationale="test")
    store.grant_scope(con, f"scope-{role_key}", "victim.internal",
                      "bugbounty", "ENG-2026-11", offensive_allowed=True)


def main() -> int:
    root = sandbox()
    os.environ["WKS_ROOT"] = str(root)
    sys.path.insert(0, str(root))
    for m in [m for m in list(sys.modules) if m.startswith(("wks", "orch"))]:
        del sys.modules[m]
    from orch import agents, store

    con = store.open_db()
    full_role(con)

    print("E1 offensive dispatch with no engagement artifact is refused")
    empty = root / "no_engagement_here"
    empty.mkdir()
    os.environ["WKS_ENGAGEMENT_DIR"] = str(empty)
    d = agents.dispatch(con, "engage.r1", "root", "probe target",
                        target="victim.internal")
    check("no engagement artifact refuses offensive dispatch",
          not d["dispatched"], str(d)[:240])
    check("the refusal names the missing engagement",
          "engagement" in (d.get("reason") or "").lower(), str(d)[:240])

    print("\nE2 engagement.json kind disagreeing with scope.md is refused")
    mismatch_scope = make_artifacts(root / "mismatch_scope",
                                    kind="bugbounty", scope_kind="pentest")
    os.environ["WKS_ENGAGEMENT_DIR"] = str(mismatch_scope)
    d2 = agents.dispatch(con, "engage.r2", "root", "probe target",
                         target="victim.internal")
    check("scope.md kind disagreement refuses offensive dispatch",
          not d2["dispatched"], str(d2)[:240])
    check("the refusal names the kind disagreement",
          "engagement" in (d2.get("reason") or "").lower()
          and "kind" in (d2.get("reason") or "").lower(), str(d2)[:240])

    print("\nE3 engagement.json kind disagreeing with authorization.txt is refused")
    mismatch_auth = make_artifacts(root / "mismatch_auth",
                                   kind="bugbounty", auth_kind="pentest")
    os.environ["WKS_ENGAGEMENT_DIR"] = str(mismatch_auth)
    d3 = agents.dispatch(con, "engage.r3", "root", "probe target",
                         target="victim.internal")
    check("authorization.txt kind disagreement refuses offensive dispatch",
          not d3["dispatched"], str(d3)[:240])
    check("the refusal names the kind disagreement (authorization.txt)",
          "engagement" in (d3.get("reason") or "").lower()
          and "kind" in (d3.get("reason") or "").lower(), str(d3)[:240])

    print("\nE4 a consistent engagement permits offensive dispatch")
    consistent = make_artifacts(root / "consistent", kind="bugbounty")
    os.environ["WKS_ENGAGEMENT_DIR"] = str(consistent)
    d4 = agents.dispatch(con, "engage.r4", "root", "probe target",
                         target="victim.internal")
    check("consistent engagement permits dispatch", d4["dispatched"], str(d4)[:240])
    check("the gate records engagement permission",
          d4.get("gate", {}).get("engagement_ok") is True,
          str(d4.get("gate", {}).get("engagement"))[:240])

    print("\nE5 a target outside allowed_hosts is refused")
    outside = make_artifacts(root / "outside", kind="bugbounty",
                             hosts=["other.internal"])
    os.environ["WKS_ENGAGEMENT_DIR"] = str(outside)
    d5 = agents.dispatch(con, "engage.r5", "root", "probe target",
                         target="victim.internal")
    check("a host absent from allowed_hosts is refused", not d5["dispatched"],
          str(d5)[:240])
    check("the refusal names the host boundary",
          "engagement" in (d5.get("reason") or "").lower()
          and "host" in (d5.get("reason") or "").lower(), str(d5)[:240])

    print("\nE6 a scope grant whose kind disagrees with the package is refused")
    db_mismatch = make_artifacts(root / "db_mismatch", kind="pentest")
    os.environ["WKS_ENGAGEMENT_DIR"] = str(db_mismatch)
    d6 = agents.dispatch(con, "engage.r6", "root", "probe target",
                         target="victim.internal")
    check("scope_grant.kind disagreement is refused", not d6["dispatched"],
          str(d6)[:240])

    print("\nE7 a READ-only role is unaffected by the engagement gate")
    agents.build_role(con, "reader", "system", toolsets=["research"],
                  capabilities=["READ", "ANALYZE"], max_depth=1,
                  rationale="read-only")
    os.environ["WKS_ENGAGEMENT_DIR"] = str(root / "no_engagement_here")
    d7 = agents.dispatch(con, "engage.r7", "reader", "read local state")
    check("READ-only role dispatches with no engagement artifact",
          d7["dispatched"], str(d7)[:240])
    check("and reports no execution gate",
          d7["gate"]["needs_execution_gate"] is False, str(d7.get("gate"))[:240])

    con.close()
    shutil.rmtree(root.parent, ignore_errors=True)

    print()
    if FAILURES:
        print(f"ENGAGEMENT: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"ENGAGEMENT: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
