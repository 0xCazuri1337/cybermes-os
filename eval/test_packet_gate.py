"""Packet-path gate regression (independent review F1 + F2).

F1: "no engagement.json, no packet" must be enforced at the curl choke point
    in orch/hunt_exec.py, not only in agents.authorize_target. Production
    constructors (install(), hunt_cli) pass no engagement package, so an
    AuthorizationContext with offensive permission could previously reach
    ToolRegistry.run("curl", ...) with no engagement on disk.

F2: task completion must require a matching attestation even when the
    executor was built without a brief. agents.complete_run previously marked
    a task completed on a >=10-character result string with no attestation
    file read anywhere on the path.

Every check uses in-memory state / temp dirs; no canonical DB or target is
touched. Run:  python3 -m eval.test_packet_gate
"""
from __future__ import annotations

import hashlib
import json
import os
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


class _Ctx:
    """An AuthorizationContext shape that ALLOWS recon (no engagement)."""

    target = "hunt.example.test"
    kind = "lab"
    authorization_ref = "ENG-PG-1"

    def decision(self, action, *, asset=None, rate=False):
        return {"allowed": True, "reason": "recon permitted", "asset": asset}


class _CountingRegistry:
    """Stands in for ToolRegistry: records the outbound call, opens no socket."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def run(self, tool, **kw):
        self.calls.append((tool, kw))
        return {"ok": True, "raw": "HTTP/1.1 200 OK\nContent-Length: 2\n\nok"}


def make_engagement(directory: Path, hosts: list[str]) -> Path:
    """A consistent P0 package (kind=lab, matching scope + authorization)."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "engagement.json").write_text(json.dumps({
        "program": "packet-gate", "target": "hunt.example.test",
        "kind": "lab", "allowed_hosts": hosts,
    }), encoding="utf-8")
    (directory / "scope.md").write_text(
        "# Scope\n\nEngagement kind: lab\nIn scope: hunt.example.test\n",
        encoding="utf-8")
    (directory / "authorization.txt").write_text(
        "kind: lab\nauthorization_ref: ENG-PG-1\n", encoding="utf-8")
    return directory


def memory_db() -> sqlite3.Connection:
    """Empty in-memory orchestration DB built from the real schemas."""
    from wks import config as wks_config
    from orch import store
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript(Path(wks_config.SCHEMA_PATH).read_text(encoding="utf-8"))
    con.executescript(Path(store.SCHEMA_PATH).read_text(encoding="utf-8"))
    store.migrate_tasks(con)
    return con


SKILL_TEXT = "# idor\nRead this skill before probing object identifiers.\n"


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="packet-gate-"))
    prev_eng = os.environ.get("WKS_ENGAGEMENT_DIR")
    prev_cwd = os.getcwd()
    try:
        from orch import agents, brief, hunt_exec, orchestrator, store

        # ------------------------------------------------------------ F1
        print("F1 engagement must be checked at the curl choke point")
        empty = tmp / "no_engagement"
        empty.mkdir()
        os.environ["WKS_ENGAGEMENT_DIR"] = str(empty)

        reg = _CountingRegistry()
        original = hunt_exec.ActiveHuntExecutor
        captured: dict[str, object] = {}

        def factory(*args, **kwargs):
            ex = original(*args, **kwargs)
            ex.tools = reg  # the production constructor built this executor
            captured["ex"] = ex
            return ex

        hunt_exec.ActiveHuntExecutor = factory
        try:
            # install() is a production constructor and passes no engagement.
            hunt_exec.install(None, _Ctx(), hunt_id="PG-F1")
        finally:
            hunt_exec.ActiveHuntExecutor = original
        ex = captured["ex"]
        res = ex.probe_url("http://hunt.example.test/", action="recon")
        check("no engagement refuses the packet", res.get("ok") is False,
              str(res)[:300])
        check("refusal names the missing engagement",
              "engagement" in str(res.get("reason") or "").lower(),
              str(res)[:300])
        check("refusal has a named code", res.get("code") == "NO_ENGAGEMENT",
              str(res)[:300])
        check("ToolRegistry.run is never reached", reg.calls == [],
              str(reg.calls)[:300])

        # F1 residual (independent re-review row F1): _recon_dns contacted a
        # target behind only _permit_for. With no engagement package it still
        # resolved the host. Any path that touches a target -- HTTP, DNS, any
        # tool call -- must pass the engagement choke point before contact.
        import socket as _socket
        con_dns = memory_db()
        reg_dns = _CountingRegistry()
        ex_dns = hunt_exec.ActiveHuntExecutor(
            con_dns, _Ctx(), hunt_id="PG-F1-dns", registry=reg_dns)
        real_getaddrinfo = _socket.getaddrinfo
        dns_calls: list[str] = []

        def fake_getaddrinfo(host, port):
            dns_calls.append(host)
            return [(2, 1, 6, "", ("93.184.216.34", 0))]

        _socket.getaddrinfo = fake_getaddrinfo
        try:
            dns_res = ex_dns._recon_dns(["https://target.example"])
        finally:
            _socket.getaddrinfo = real_getaddrinfo
        dns_rows = dns_res.get("results", [])
        check("F1 residual: no engagement refuses DNS target contact",
              dns_res.get("ok") is False
              and any(r.get("resolved") is False for r in dns_rows),
              str(dns_res)[:300])
        check("F1 residual: DNS refusal is named NO_ENGAGEMENT",
              any(r.get("code") == "NO_ENGAGEMENT" for r in dns_rows),
              str(dns_res)[:300])
        check("F1 residual: no socket.getaddrinfo call without engagement",
              dns_calls == [], str(dns_calls)[:300])
        check("F1 residual: no outbound tool call without engagement",
              reg_dns.calls == [], str(reg_dns.calls)[:300])
        con_dns.close()

        print("\nF1 positive control: a consistent engagement permits one packet")
        good = make_engagement(tmp / "engagement", ["hunt.example.test"])
        os.environ["WKS_ENGAGEMENT_DIR"] = str(good)
        reg2 = _CountingRegistry()
        ex2 = hunt_exec.ActiveHuntExecutor(
            None, _Ctx(), hunt_id="PG-F1-ok", registry=reg2)
        res2 = ex2.probe_url("http://hunt.example.test/", action="recon")
        check("consistent engagement permits the probe", res2.get("ok") is True,
              str(res2)[:300])
        check("exactly one outbound tool call", len(reg2.calls) == 1,
              str(reg2.calls)[:300])

        # ------------------------------------------------------------ F2
        print("\nF2 completion without a brief still needs a matching attestation")
        con = memory_db()
        agents.build_role(con, "executor", "system", toolsets=["validation"],
                          capabilities=["READ", "ANALYZE", "WRITE"],
                          max_depth=1, rationale="packet gate probe")

        nowork = tmp / "no_workdir"
        nowork.mkdir()
        os.chdir(nowork)  # no attestation.txt anywhere on the completion path
        store.add_task(con, "hunt.pg.attest", "probe without a brief",
                       expected_artifact="attested result", priority=1)
        con.commit()
        only = lambda row: bool(row) and row["task_key"] == "hunt.pg.attest"
        report = orchestrator.run(
            con,
            executor=lambda row, ctx: {
                "ok": True,
                "summary": "a long enough result string to pass the artifact gate",
            },
            max_tasks=1, max_waves=1, checkpoint_label="pg",
            task_filter=only)
        status = store.get_task(con, "hunt.pg.attest")["status"]
        check("orchestrator task is NOT completed without attestation",
              status != "completed", f"status={status} report={str(report)[:300]}")
        check("the orchestrator reports a failed execution",
              bool(report.get("executed")) and
              report["executed"][0]["status"] == "failed",
              str(report.get("executed"))[:300])

        store.add_task(con, "hunt.pg.attest.direct", "direct completion probe",
                       expected_artifact="attested result")
        store.start_agent_run(con, "run-pg-direct", "executor", "probe")
        out = agents.complete_run(
            con, "run-pg-direct",
            {"ok": True, "summary": "x" * 40},
            task_key="hunt.pg.attest.direct")
        check("direct completion refuses", out.get("ok") is False, str(out)[:400])
        code = (out.get("attestation") or {}).get("code")
        check("refusal cites an unverifiable attestation",
              code in ("attestation_missing", "attestation_unverifiable"),
              str(out)[:400])
        status2 = store.get_task(con, "hunt.pg.attest.direct")["status"]
        check("direct task is NOT completed", status2 != "completed",
              f"status={status2}")

        # F2 residual (independent re-review row F2): with no brief, a
        # self-written but well-formed attestation was accepted as "no brief
        # supplied to hash-match" -- a hunt task completed on a hash nobody
        # verified. No brief means no hash-match is possible, so completion is
        # unverifiable and must be refused.
        selfdir = tmp / "self_written_attestation"
        selfdir.mkdir()
        (selfdir / "attestation.txt").write_text(
            "skill_name: idor\nskill_sha256: " + "d" * 64 + "\n",
            encoding="utf-8")
        verdict = agents._completion_attestation(
            {"ok": True}, task_key="hunt.pg.self",
            workdir=str(selfdir), brief=None,
            attestation_name=None, require_attestation=True)
        check("F2 residual: no-brief self-written attestation is refused",
              verdict is not None and verdict.get("ok") is False, str(verdict))
        check("F2 residual: refusal names an unverifiable code",
              verdict is not None
              and "verif" in str(verdict.get("code", "")).lower(),
              str(verdict))
        embedded = agents._completion_attestation(
            {"ok": True, "attestation": {"accepted": True, "code": "ok"}},
            task_key="hunt.pg.self.embedded", workdir=str(selfdir),
            brief=None, attestation_name=None, require_attestation=True)
        check("F2 residual: no-brief embedded accepted attestation is refused",
              embedded is not None and embedded.get("ok") is False,
              str(embedded))
        con.close()

        print("\nF2 positive control: a matching attestation completes the task")
        con = memory_db()
        agents.build_role(con, "executor", "system", toolsets=["validation"],
                          capabilities=["READ", "ANALYZE", "WRITE"],
                          max_depth=1, rationale="packet gate probe")
        work = tmp / "work"
        work.mkdir()
        skill = work / "idor.md"
        skill.write_text(SKILL_TEXT, encoding="utf-8")
        digest = hashlib.sha256(skill.read_bytes()).hexdigest()
        bd = brief.build_brief(
            task_key="hunt.pg.attest.ok", skill_name="idor",
            skill_sha256=digest, coverage_row="WEB/idor surface_node=1",
            checklist_done=1, checklist_total=1,
            allowed_hosts=["hunt.example.test"], mode="read_only")
        (work / "attestation.txt").write_text(
            f"skill_name: idor\nskill_sha256: {digest}\n", encoding="utf-8")
        store.add_task(con, "hunt.pg.attest.ok", "probe with a brief",
                       expected_artifact="attested result")
        store.start_agent_run(con, "run-pg-ok", "executor", "probe")
        out2 = agents.complete_run(
            con, "run-pg-ok", {"ok": True, "summary": "y" * 40},
            task_key="hunt.pg.attest.ok", workdir=str(work), brief=bd)
        check("matching attestation completes the task", out2.get("ok") is True,
              str(out2)[:400])
        check("task status is completed",
              store.get_task(con, "hunt.pg.attest.ok")["status"] == "completed",
              str(out2)[:400])
        con.close()
    finally:
        os.chdir(prev_cwd)
        if prev_eng is None:
            os.environ.pop("WKS_ENGAGEMENT_DIR", None)
        else:
            os.environ["WKS_ENGAGEMENT_DIR"] = prev_eng
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    if FAILURES:
        print(f"PACKET GATE: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"PACKET GATE: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
