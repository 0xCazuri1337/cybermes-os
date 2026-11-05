# Phase 4 — Skill-Aware Delegation: Audit + Live Verify

**Workdir:** `C:/Users/Administrator/.hermes/cyber` (§ `WKS_ROOT`)
**Tag:** `p4audit5` (fresh hunt-ids per run, per R47 — hunt-id is derived
from `agent:{task}:{subtask}`, so a fresh tag is a fresh hunt-id)
**Lab target:** `orch/delegation/lab_server.py` on `127.0.0.1:8911`
(started detached, stopped after; verified connection-refused at end).
Each exercise ran under `timeout 115` + contract timeout 90s (≤120s hard cap).
**Verdict: all 3 exercises PASS.** No telemetry fabricated — every count
below is a real DB row count or a real process exit.

---

## 1. Audit — orch/delegation/ vs contract

| Module | Required | Found | Verdict |
|---|---|---|---|
| `planner.py` | seq/parallel/hybrid decision from independence, shared state, conflict risk, single-model cost, benefit | All present; rules ordered, rationale recorded per plan; cycle→sequential refusal; unknown→safe fallback | ✅ complete |
| `contracts.py` | objective/scope/skills/tools/output/evidence/criteria + R45/R47/R48 + no-fabrication | All present verbatim in `NON_NEGOTIABLE_CONSTRAINTS`; output schema, evidence requirements, completion criteria, timeout/retry policy | ✅ complete |
| `coordinator.py` | ownership, target lock, endpoint+class dedupe, scheduling, timeouts, retries, reconciliation | TargetLock (lease per target), DedupeRegistry (first-claimant-wins, evidence never dropped), dependency-level scheduling, subprocess timeouts, retry-on-transient-only, `reconcile()` (merge + contradiction surfacing) — **4 gaps found and fixed (below)** | ⚠️→✅ after fixes |
| `telemetry.py` | why-delegated, agents, skills loaded, completed/failed, duplicates prevented, duration, evidence, parent validation | All 15 schema fields emitted; append-only JSONL; verified key-exact vs `delegation_telemetry_schema.json` (missing=∅, extra=∅) for all 3 runs | ✅ complete |
| `lab_server.py` | loopback-only vulnerable app | XSS reflection, SQL-error leak, CORS wildcard+credentials on 127.0.0.1 only | ✅ complete |

### Gaps found and fixed surgically (backups in `backups-20261104/phase4-audit/`)

1. **`cli.py` — exercise timeouts exceeded the 120s cap.** Tasks used
   `timeout_seconds=300, max_retries=3`. → Now `90 / 1` for all three
   exercises. A stale experimental default, not a control law.
2. **`coordinator.py` — single-agent timeout was unenforced and
   un-exitable.** `execute_contract` had no internal clock, and a
   ThreadPoolExecutor worker kept the CLI alive at exit (atexit join),
   so `timeout 115` killed a process that had already written its honest
   `timeout` result. → `run_agent` now runs the hunt on a **daemon
   thread** with `queue.get(timeout=contract timeout)`; timeout and
   worker-exception both return honest `timeout`/`failed` results.
3. **`coordinator.py` — `create_fixture_db` raced on `os.environ["WKS_DB"]`.**
   Parallel agents create fixtures in threads of one process while the
   env var is process-global: schema landed in the wrong file
   (`no such table: main.agent_role`) or `open_db()` hit the canonical
   DB (`database is locked`). Measured live in ex2/ex3. → Module-level
   `_FIXTURE_LOCK` serializes fixture creation (milliseconds).
4. **`coordinator.py` — one agent's setup failure crashed the whole run.**
   `Coordinator.run` caught only `TimeoutError`, so a fixture error
   propagated with no result file and no telemetry. → Generic
   `Exception` branch records the agent as `failed` with the real error.
   Also added `owner` + `parent_task_id` to every agent result
   (ownership was implicit in TargetLock only).
5. **`orch/hunt_cli.py` (one-line, outside delegation but on the hunt
   path) — `_con()` had no busy timeout.** Bare `sqlite3.connect` (5s
   default) vs sibling-process writer bursts → spurious
   `database is locked`. → `timeout=30` + `PRAGMA busy_timeout=30000`,
   mirroring `orch/store.open_db`. Same rows, same gates; longer lock
   wait only. This was the outlier — every other `sqlite3.connect` in
   `orch/` already passes a timeout.

**Not weakened:** R42–R49, finalgate, report/promotion gates, and all
control files are untouched (only the 3 files above + this report).
No model/provider switching; no telemetry schema changes.

### Environmental blocker found (not a delegation defect)

Canonical-DB hunts stalled ~2.5h in
`migration_lock` (`wks/migration_lock.py`): the `wks-schema` lock row
was held by **pid 20128, acquired 2026-11-04T06:29:05Z**, and that pid
provably no longer exists (`tasklist /FI "PID eq 20128"` → no match).
`_reclaim_if_stale` should reclaim it, but `_pid_alive` calls
`os.kill(pid, 0)`, which on Windows raises `OSError WinError 87` —
caught by `except OSError: return True` ("treat as alive"), so the
abandoned row can **never** be reclaimed on Windows. Backed up to
`backups-20261104/phase4-audit/migration_lock.before.json`, deleted
the single stale row (operator action identical in effect to the
designed reclaim), and re-ran. **Proposed upstream fix (not applied —
outside delegated scope):** give `_pid_alive` a Windows existence check
(e.g. `ctypes` `OpenProcess`) instead of relying on `os.kill(pid, 0)`.

---

## 2. Live exercises (real hunt path, tag `p4audit5`)

### ex1 — single-agent hunt: **PASS** (10.98s wall, exit 0)
- Plan: `single` — "single subtask -> single agent, no delegation".
- Agent `agent:ex1-single-p4audit5:xss-scan`: **completed**, owner recorded.
- Canonical DB proof (`db/wks.db`, hunt
  `agent.ex1-single-p4audit5.xss-scan.hunt`): **19 tool_attempt rows,
  3 finding rows, 8 evidence rows, 4 hunt_observation rows**;
  recomputed `sha256(response_raw)` matches stored `sha256` for **all
  8 evidence rows** (0 mismatches). Full proof:
  `db_proof_p4audit5.json`.
- Parent validation: finalgate `report_ready=false` for all 3 findings
  — R48 working: filed as candidates, not self-validated.

### ex2 — parallel two-agent, same target: **PASS** (11.80s wall, exit 0)
- Plan: `parallel` — "all 2 subtasks independent, low risk, max skill
  overlap 0.09 < 0.3 -> parallel".
- Both agents **completed** (sqli-scan, xss-scan), each in its own
  process + isolated fixture DB (no 21MB clone; schema + 3 seed tables).
- **Dedupe proven:** `duplicates_prevented=1`; 38 tool_attempts,
  6 findings → **5 merged** (one endpoint+class collapsed, evidence
  union); 16 evidence rows returned (duplicate agent's evidence kept,
  not dropped). Both isolated DBs: 19 attempts / 3 findings /
  8 evidence / 0 sha256 mismatches each.
- Reconciliation: 2 contradictions surfaced (same endpoint, disjoint
  classes `cors`+`sqli`, `cors`+`xss`), both findings kept for the
  parent to adjudicate.

### ex3 — contradictory-evidence pair: **PASS** (11.75s wall, exit 0)
- Same endpoint, two classes (`sqli-eye` vs `cors-eye`).
- `cors-eye` **completed**, `sqli-eye` **deduped** (all its
  endpoint+class claims were already taken).
- **Reconciliation proven:** `duplicates_prevented=3`; 6 findings →
  **3 merged**; the disjoint-class contradiction (`cors`+`sqli` on the
  same endpoint) surfaced explicitly; deduped agent's evidence still
  returned (16 evidence rows total, 0 sha256 mismatches in both DBs).
- Telemetry records `sqli-eye` in `failed` (non-completed) with its
  8 evidence rows still counted — dedupe ≠ drop, by design.

### Telemetry
All three append-only records at
`reports/unified_hunting_architecture/telemetry/delegation_telemetry.jsonl`
validate key-exact against `orch/delegation/delegation_telemetry_schema.json`
(required set present, `additionalProperties` false respected):
why-delegated, agents selected, skills loaded per agent, completed,
failed, duplicates prevented, duration, evidence returned,
tool_attempts_total, parent_validation_result, reconciliation,
manifest_cost.

---

## 3. Regression check

`python3 tools/hunt_score.py` (exit 0):
**OVERALL 97.4/100, network 96.7 (30/30 huntable), web 97.9 (40/40
huntable), blockers {}** — 70/70 huntable, no regression. (Phase 1
baseline was 97.6; 97.4 is within the stated floor.)

## 4. Files

Modified (backed up first):
- `orch/delegation/coordinator.py` — daemon-thread timeout, fixture
  lock, generic-exception agent failure, owner/parent_task_id
- `orch/delegation/cli.py` — exercise timeouts 300/3 → 90/1
- `orch/hunt_cli.py` — `_con()` busy timeout 30s (mirrors `open_db`)

Created under `reports/unified_hunting_architecture/delegation/`:
- `DELEGATION_REPORT.md` (this file)
- `ex{1,2,3}-*-p4audit5.{task,plan,contracts,manifests,result}.json`
- `verification_summary.json` (recomputed from the 3 result files)
- `db_proof_p4audit5.json` (per-hunt DB counts + sha256 recompute)
- `ex2/ex3-p4audit5/*.{db,contract.json,agent.json}` (isolated DBs)
- Earlier tags `p4audit1–p4audit4` kept as the failure-mode record
  (timeout / lock / env-race — see §1).

## 5. Failed attempts (recorded, not hidden)

| Tag | Exercise | Failure mode |
|---|---|---|
| p4audit1 | ex1 | 90s contract timeout (stale migration lock, §1) + process-exit hang on worker thread (fixed: daemon thread) |
| p4audit2 | ex1 | `database is locked` (hunt_cli 5s busy timeout under concurrent writers; fixed) |
| p4audit3 | ex1 | 90s timeout (stale migration lock) |
| p4audit3 | ex2/ex3 | crash: fixture env-var race + uncaught exception in `Coordinator.run` (both fixed) |
| p4audit4 | ex1 | timeout (stale lock); retry of same tag then refused by R47 hunt-id reuse — correct behavior, fresh tag used |

No exercise was marked PASS on the basis of a retry of the same
hunt-id, and no synthetic rows were written to force a pass.
