"""Delegation coordinator — Phase 4, external adapter.

Runtime for delegation plans: target locks, duplicate-work prevention,
dependency-aware scheduling, timeouts/retry, result reconciliation and
parent (R45/R48) validation. Execution goes through the REAL hunt path
(orch.hunt_cli.run_hunt); this module never fabricates hunt results.

Coordination state is file-based under
  reports/unified_hunting_architecture/delegation/
(registry.json) so no Core/control schema is touched.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from pathlib import Path

from wks import config as wks_config
from ..process import call_bounded, run_bounded

# Paths are resolved per call, never frozen at import: a test that relocates
# the tree with WKS_ROOT must not keep writing to the host's real repo just
# because this module happened to be imported first.
def _root() -> Path:
    return wks_config.root()


def _deleg_dir() -> Path:
    return _root() / "reports/unified_hunting_architecture/delegation"

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3,
                 "critical": 4}


def _norm_endpoint(ep: str) -> str:
    return (ep or "").strip().lower().rstrip("/") or "unknown"


class TargetLock:
    """One lease per target. Parallel agents on the same target share
    the lock for *writes*; recon/probe reads are allowed concurrently
    but the lease table records who holds what so a second agent
    claiming the same endpoint+class is deduped, not raced."""

    def __init__(self, registry_path: Path):
        self.path = registry_path
        self._mu = threading.Lock()
        self._leases: dict = {}
        self._load()

    def _load(self):
        if self.path.exists():
            try:
                self._leases = json.loads(self.path.read_text("utf-8"))
            except Exception:
                self._leases = {}

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._leases, indent=2), "utf-8")
        tmp.replace(self.path)

    def acquire(self, target: str, agent_id: str) -> dict:
        with self._mu:
            key = _norm_endpoint(target)
            lease = {"target": key, "agent_id": agent_id,
                     "acquired_at": time.time(), "released_at": None}
            self._leases.setdefault(key, []).append(lease)
            self._save()
            return lease

    def release(self, target: str, agent_id: str):
        with self._mu:
            key = _norm_endpoint(target)
            for lease in reversed(self._leases.get(key, [])):
                if lease["agent_id"] == agent_id and \
                        lease["released_at"] is None:
                    lease["released_at"] = time.time()
                    break
            self._save()


class DedupeRegistry:
    """endpoint + class -> first claimant wins. Later claims of the
    same pair are recorded as duplicates prevented; the duplicate
    agent's evidence is still returned (dedupe != drop)."""

    def __init__(self):
        self._mu = threading.Lock()
        self.claims: dict = {}   # (endpoint, class) -> agent_id
        self.duplicates_prevented = 0

    def claim(self, endpoint: str, class_id: str, agent_id: str) -> bool:
        key = (_norm_endpoint(endpoint), (class_id or "").lower())
        with self._mu:
            if key in self.claims:
                self.duplicates_prevented += 1
                return False
            self.claims[key] = agent_id
            return True


_FIXTURE_SEED_TABLES = ["agent_role", "bug_class", "scope_grant"]

# Serializes fixture creation: create_fixture_db points open_db() at the
# fixture via the process-global WKS_DB env var. Parallel agents run in
# threads of one process, so without this lock two agents cross-wire
# WKS_DB mid-creation (measured: schema lands in the wrong file ->
# "no such table: main.agent_role", or open_db hits the canonical DB).
_FIXTURE_LOCK = threading.Lock()


def create_fixture_db(dst_path):
    """Targeted fixture DB: real schema + minimal seed rows only.

    No 21MB data clone. Schema comes from the sanctioned
    orch.store.open_db() (IF NOT EXISTS, FTS/shadow-safe), pointed at
    the fixture path via WKS_DB. Then exactly the three tables a hunt
    needs to dispatch/generate a wave are seeded by ATTACH-read of the
    canonical DB: agent_role, bug_class, scope_grant (4 / 70 / 253 rows
    total — the 21MB canonical file is dominated by evidence /
    tool_attempt blobs a fresh hunt agent must never see). A bare
    open_db() DB with no seeds dispatches nothing (no agent_role
    rows), so the seeds are load-bearing, not decorative.
    """
    with _FIXTURE_LOCK:
        return _create_fixture_db_locked(dst_path)


def _create_fixture_db_locked(dst_path):
    from pathlib import Path
    import os
    src_path = str(wks_config.db_path())
    dst_path = Path(dst_path)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    if dst_path.exists():
        dst_path.unlink()
    prev = os.environ.get("WKS_DB")
    os.environ["WKS_DB"] = str(dst_path)
    try:
        from orch.store import open_db
        con = open_db()
        con.close()
    finally:
        if prev is None:
            os.environ.pop("WKS_DB", None)
        else:
            os.environ["WKS_DB"] = prev
    dst = sqlite3.connect(str(dst_path))
    try:
        dst.execute(f"ATTACH DATABASE '{src_path}' AS src")
        for tbl in _FIXTURE_SEED_TABLES:
            cols = [r[1] for r in dst.execute(
                f"PRAGMA src.table_info('{tbl}')").fetchall()]
            if not cols:
                continue
            colspec = ", ".join(f'"{c}"' for c in cols)
            dst.execute(f"INSERT OR IGNORE INTO main.\"{tbl}\" "
                        f"({colspec}) SELECT {colspec} FROM src.\"{tbl}\"")
        dst.commit()
        dst.execute("DETACH DATABASE src")
    finally:
        dst.close()
    return str(dst_path)


def _db_counts(hunt_id: str) -> dict:
    con = sqlite3.connect(str(wks_config.db_path()))
    con.row_factory = sqlite3.Row
    try:
        return {
            "tool_attempts": con.execute(
                "SELECT count(*) n FROM tool_attempt WHERE hunt_id=?",
                (hunt_id,)).fetchone()["n"],
            "findings": [dict(r) for r in con.execute(
                "SELECT finding_key, class_id, endpoint, severity, "
                "confidence, status FROM finding WHERE hunt_id=?",
                (hunt_id,)).fetchall()],
            "evidence_ids": [r["id"] for r in con.execute(
                "SELECT e.id FROM evidence e JOIN finding f "
                "ON e.finding_id=f.id WHERE f.hunt_id=?", (hunt_id,))],
            "observations": con.execute(
                "SELECT count(*) n FROM hunt_observation WHERE hunt_id=?",
                (hunt_id,)).fetchone()["n"],
        }
    finally:
        con.close()


def _parent_validate(finding_keys: list[str]) -> dict:
    """R45/R48 parent validation via the real final gate."""
    from orch import finalgate
    con = sqlite3.connect(str(wks_config.db_path()))
    con.row_factory = sqlite3.Row
    out = {}
    try:
        for fk in finding_keys:
            try:
                out[fk] = finalgate.gate(con, fk)
            except Exception as exc:  # noqa: BLE001 - record, don't crash
                out[fk] = {"error": f"{type(exc).__name__}: {exc}"[:200]}
    finally:
        con.close()
    return out


def execute_contract(contract: dict, target: str) -> dict:
    """Run one contract in-process through the real hunt path.

    Used both by :class:`Coordinator` (canonical DB) and by the
    ``run-agent`` CLI in an isolated subprocess with its own WKS_DB
    (parallel agents, so concurrent hunts never contend on one
    sqlite file's write lock — measured: two run_hunt threads on
    db/wks.db both died with 'database is locked').
    """
    from orch import hunt_cli
    c = contract
    agent_id = c["agent_id"]
    t0 = time.time()
    base_hunt_id = f"{agent_id.replace(':', '.')}.hunt"
    hunt_id = base_hunt_id
    attempts = 0
    last_err = None
    out: dict = {}
    while attempts <= c["max_retries"]:
        attempts += 1
        if attempts > 1:
            # a partial first attempt may have written rows;
            # never reuse a hunt_id with substantive work
            hunt_id = f"{base_hunt_id}.r{attempts}"
        try:
            out = hunt_cli.run_hunt(
                target=target,
                program=target,
                in_scope=c["scope"]["in_scope"],
                out_of_scope=c["scope"]["out_of_scope"],
                hunt_id=hunt_id,
                execute=True,
                max_cycles=3,  # 1 starves recon.http (audit tasks
                # outrank it); measured: cycle 1 builds surface,
                # recon runs in later cycles
                base_url=c["scope"].get("endpoint", ""),
                authorization_ref=c["scope"]["authorization_ref"],
                authorization_kind=c["scope"]["authorization_kind"],
                allowed_actions=list(c["scope"]["allowed_actions"]))
            break
        except Exception as exc:  # noqa: BLE001
            last_err = f"{type(exc).__name__}: {exc}"[:300]
            # Transient failures retry within budget. Authorization
            # refusals are returned dicts, never exceptions, so they
            # are never retried.
            # A hunt that filed findings but then raised (e.g. in its
            # own validator tail) still wrote real rows; count them.
            if attempts <= c["max_retries"]:
                time.sleep(5 * attempts)
    counts = _db_counts(hunt_id) if (out.get("ran") or counts_exist(hunt_id)) \
        else {"tool_attempts": 0, "findings": [], "evidence_ids": [],
              "observations": 0}
    status = "completed" if out.get("ran") else (
        "completed" if counts["findings"] else "failed")
    if out.get("state") == "BLOCKED_AUTHORIZATION":
        status = "blocked"
    findings = counts["findings"]
    pv = _parent_validate([f["finding_key"] for f in findings])
    return {
        "agent_id": agent_id,
        "owner": agent_id,
        "parent_task_id": c.get("parent_task_id", ""),
        "subtask_id": c["subtask_id"],
        "status": status,
        "hunt_id": hunt_id,
        "tool_attempt_count": counts["tool_attempts"],
        "findings": findings,
        "evidence_ids": counts["evidence_ids"],
        "observations": counts["observations"],
        "failure_reason": last_err if status == "failed" else (
            out.get("error") if not out.get("ran") else None),
        "duration_ms": round((time.time() - t0) * 1000, 2),
        "parent_validation": pv,
        "ran": bool(out.get("ran")),
    }


def counts_exist(hunt_id: str) -> bool:
    con = sqlite3.connect(str(wks_config.db_path()))
    try:
        return bool(con.execute(
            "SELECT 1 FROM finding WHERE hunt_id=? LIMIT 1",
            (hunt_id,)).fetchone())
    except Exception:
        return False
    finally:
        con.close()


class Coordinator:
    def __init__(self, plan: dict, contracts: list[dict]):
        self.plan = plan
        self.contracts = {c["agent_id"]: c for c in contracts}
        self.locks = TargetLock(_deleg_dir() / "registry.json")
        self.dedupe = DedupeRegistry()
        self.results: dict = {}

    # -- one agent through the real hunt path (canonical DB) ------------
    def run_agent(self, agent_id: str) -> dict:
        c = self.contracts[agent_id]
        self.locks.acquire(self.plan["target"], agent_id)
        try:
            # In-process contracts cannot be forcibly cancelled in CPython.
            # call_bounded reports that honestly: a timed-out worker may still
            # be writing, so no success is inferred and the reason names the
            # bound that was exceeded. The daemon thread cannot hold the CLI
            # open after the parent has declared the timeout.
            t0 = time.time()

            def _fail(status: str, reason: str) -> dict:
                return {
                    "agent_id": agent_id, "owner": agent_id,
                    "parent_task_id": c.get("parent_task_id", ""),
                    "subtask_id": c["subtask_id"],
                    "status": status, "hunt_id": "",
                    "tool_attempt_count": 0, "findings": [],
                    "evidence_ids": [], "observations": 0,
                    "failure_reason": reason,
                    "duration_ms": round((time.time() - t0) * 1000, 2),
                    "parent_validation": {}}

            call = call_bounded(execute_contract, timeout=c["timeout_seconds"],
                                args=(c, self.plan["target"]),
                                label=f"agent:{agent_id}")
            if call["timed_out"]:
                return _fail("timeout", call["error"])
            if not call["ok"]:
                return _fail("failed", call["error"])
            res = call["value"]
            if not isinstance(res, dict):
                return _fail("failed", "execute_contract returned a non-dict result")
            # duplicate-work prevention on real findings (parent-side,
            # deterministic order)
            findings = []
            for f in res["findings"]:
                first = self.dedupe.claim(f["endpoint"], f["class_id"],
                                          agent_id)
                findings.append({**f, "first_claimant": first})
            if findings and not any(f["first_claimant"] for f in findings):
                res["status"] = "deduped"
            res["findings"] = findings
            res.pop("ran", None)
            return res
        finally:
            self.locks.release(self.plan["target"], agent_id)

    # -- one agent in an isolated subprocess (parallel levels) ----------
    def run_agent_isolated(self, agent_id: str) -> dict:
        """Parallel agents get their own WKS_DB file in their own
        process: two run_hunt writers on one sqlite file contend on
        its write lock (measured 'database is locked'), so true
        parallelism requires isolation. The lab target is shared and
        read-only for recon/probe."""
        import os
        import sys
        c = self.contracts[agent_id]
        safe = agent_id.replace(":", "_").replace("/", "_")
        db_file = _deleg_dir() / self.plan["task_id"] / f"{safe}.db"
        db_file.parent.mkdir(parents=True, exist_ok=True)
        contract_file = db_file.with_suffix(".contract.json")
        result_file = db_file.with_suffix(".agent.json")
        contract_file.write_text(json.dumps(
            {"contract": c, "target": self.plan["target"]}), "utf-8")
        for f in (db_file, result_file):
            if f.exists():
                f.unlink()
        # Isolated DB = targeted fixture (schema + agent_role/bug_class/
        # scope_grant seeds only). A full sqlite-backup clone of the
        # 21MB canonical DB timed out (>260s under MSYS); catalog reads
        # + 3 tiny tables take milliseconds. A bare open_db() DB with
        # no seeds dispatches nothing (no agent_role rows), so the
        # seeds are load-bearing, not decorative.
        create_fixture_db(db_file)
        env = dict(os.environ)
        env["WKS_DB"] = str(db_file)
        env["PYTHONPATH"] = str(_root())
        env["WKS_ROOT"] = str(_root())
        t0 = time.time()
        self.locks.acquire(self.plan["target"], agent_id)
        try:
            pr = run_bounded(
                [sys.executable, "-m", "orch.delegation.cli", "run-agent",
                 "--contract", str(contract_file), "--out", str(result_file)],
                timeout=c["timeout_seconds"], env=env, cwd=_root(),
                label=f"agent:{agent_id}")
            timed_out = pr["timed_out"] or pr["cancelled"]
            partial = pr["stderr_tail"] or pr["stdout"][-300:]
            # A result file written before a hang is NOT a completed agent.
            # The old code accepted it and reported success from a run that
            # never terminated — the exact "incomplete work reported as
            # successful" failure this runner exists to prevent.
            if result_file.exists() and not timed_out:
                res = json.loads(result_file.read_text("utf-8"))
            else:
                reason = pr["error"] or f"exit {pr['returncode']}"
                if timed_out:
                    reason = (f"agent exceeded {c['timeout_seconds']}s bound; "
                              f"no result accepted even if a file was written")
                res = {
                    "agent_id": agent_id, "owner": agent_id,
                    "parent_task_id": c.get("parent_task_id", ""),
                    "subtask_id": c["subtask_id"],
                    "status": "timeout" if timed_out else "failed",
                    "hunt_id": "", "tool_attempt_count": 0,
                    "findings": [], "evidence_ids": [],
                    "observations": 0,
                    "failure_reason": f"{reason}: {partial[-300:]}",
                    "duration_ms": pr["duration_ms"],
                    "parent_validation": {}}
            res["execution"] = {
                "timed_out": timed_out, "cancelled": pr["cancelled"],
                "returncode": pr["returncode"], "kill_action": pr["kill_action"],
                "stderr_tail": pr["stderr_tail"],
                "duration_ms": pr["duration_ms"],
                "timeout_s": pr["timeout_s"],
            }
            res.setdefault("started_at", t0)
            res.setdefault("finished_at", time.time())
            res["isolated_db"] = str(db_file)
            # parent-side dedupe claims, deterministic order
            findings = []
            for f in res["findings"]:
                first = self.dedupe.claim(f["endpoint"], f["class_id"],
                                          agent_id)
                findings.append({**f, "first_claimant": first})
            if findings and not any(f["first_claimant"] for f in findings):
                res["status"] = "deduped"
            res["findings"] = findings
            return res
        finally:
            self.locks.release(self.plan["target"], agent_id)

    # -- schedule --------------------------------------------------------
    def run(self) -> dict:
        # Parallel levels run isolated (own process + own DB per
        # agent); single-agent levels run in-process on the canonical
        # DB. Parent validation happens inside each agent process
        # against that process's DB (its findings live there).
        t0 = time.time()
        for level in self.plan["schedule"]:
            if len(level) == 1:
                self.results[level[0]] = self.run_agent(level[0])
            else:
                with ThreadPoolExecutor(max_workers=len(level)) as ex:
                    futs = {ex.submit(self.run_agent_isolated, a): a
                            for a in level}
                    for fut, agent_id in futs.items():
                        try:
                            self.results[agent_id] = fut.result(
                                timeout=self.contracts[agent_id][
                                    "timeout_seconds"] + 60)
                        except TimeoutError:
                            self.results[agent_id] = {
                                "agent_id": agent_id, "owner": agent_id,
                                "parent_task_id": self.contracts[agent_id].get(
                                    "parent_task_id", ""),
                                "subtask_id":
                                    self.contracts[agent_id]["subtask_id"],
                                "status": "timeout", "hunt_id": "",
                                "tool_attempt_count": 0, "findings": [],
                                "evidence_ids": [],
                                "failure_reason": "timeout exceeded",
                                "duration_ms": round(
                                    (time.time() - t0) * 1000, 2),
                                "parent_validation": {}}
                        except Exception as exc:  # noqa: BLE001
                            # One agent's setup failure (e.g. fixture DB
                            # creation) must not crash the whole run:
                            # record it as a failed agent, keep the rest.
                            self.results[agent_id] = {
                                "agent_id": agent_id, "owner": agent_id,
                                "parent_task_id": self.contracts[agent_id].get(
                                    "parent_task_id", ""),
                                "subtask_id":
                                    self.contracts[agent_id]["subtask_id"],
                                "status": "failed", "hunt_id": "",
                                "tool_attempt_count": 0, "findings": [],
                                "evidence_ids": [],
                                "failure_reason": (
                                    f"{type(exc).__name__}: {exc}"[:300]),
                                "duration_ms": round(
                                    (time.time() - t0) * 1000, 2),
                                "parent_validation": {}}
        return {
            "results": self.results,
            "duplicates_prevented": self.dedupe.duplicates_prevented,
            "duration_ms": round((time.time() - t0) * 1000, 2),
            "reconciliation": reconcile(list(self.results.values())),
        }


def reconcile(results: list[dict]) -> dict:
    """Merge agent results: same endpoint+class collapses to ONE
    canonical finding (evidence union, confidence=max, severity=max);
    same endpoint with disjoint classes or clashing verdicts surfaces
    as a contradiction. Nothing is dropped."""
    by_key: dict = {}
    contradictions: list = []
    for r in results:
        for f in r["findings"]:
            key = (_norm_endpoint(f["endpoint"]), (f["class_id"] or "").lower())
            if key not in by_key:
                by_key[key] = {**f, "agents": [r["agent_id"]],
                               "evidence_sources": [r["agent_id"]]}
            else:
                cur = by_key[key]
                cur["agents"].append(r["agent_id"])
                cur["evidence_sources"].append(r["agent_id"])
                cur["confidence"] = max(cur.get("confidence") or 0,
                                        f.get("confidence") or 0)
                if SEVERITY_RANK.get(str(f.get("severity", "")).lower(), 0) > \
                        SEVERITY_RANK.get(str(cur.get("severity", "")).lower(), 0):
                    cur["severity"] = f["severity"]
    # same endpoint, different classes -> contradiction (both kept)
    by_ep: dict = {}
    for (ep, cls), f in by_key.items():
        by_ep.setdefault(ep, []).append(cls)
    for ep, classes in by_ep.items():
        if len(classes) > 1:
            contradictions.append({
                "endpoint": ep,
                "classes_claimed": sorted(classes),
                "note": "same endpoint, disjoint classes from different "
                        "agents; both kept, parent must adjudicate"})
    merged = sorted(by_key.values(),
                    key=lambda f: (f["endpoint"], f.get("class_id", "")))
    return {"merged_findings": merged,
            "contradictions": contradictions,
            "total_findings_received": sum(len(r["findings"]) for r in results),
            "total_findings_merged": len(merged)}
