# Phase 6 — Runtime Verification (honest)

Date: 2026-11-04 · Workdir: `C:/Users/Administrator/.hermes/cyber`
Target: local seeded held-out `C:/Users/Administrator/AppData/Local/hermes/cache/scratch/heldout_target.py` (port 18991, detached, PID in `runtime/run-pid.txt`, stopped after run).
Fresh hunt-ids: `runtime-p68-20261104-001/002/003/004`. Hard timeouts: 170s/120s/60s per attempt.

## Claim status key
- **EXECUTED** = real code ran, output observed. **UNPROVEN** = not executed here; what would prove it is stated.

## Hierarchy executed

| Stage | Status | Evidence (exact) |
|---|---|---|
| AGENTS.md discovered | EXECUTED | Routing law read at runtime start; CONTROL untouched. |
| Scope preflight R47 | EXECUTED | `hunt_cli run_hunt`: unknown-action check, hunt-id reuse check, probe requirement, `authorization_gate()` with `passed` key (fail-closed). Hunt 002 grant row: `scope_grant scope_key=runtime-p68-20261104-002 target=127.0.0.1 kind=lab offensive_allowed=1`. A no-grant hunt is refused before target contact (code path `BLOCKED_AUTHORIZATION`). |
| Classification/domain/class skill via loadplan | EXECUTED | `orch.loadplan.cli plan --task-id runtime-p68-20261104-002 --class sqli --class cors` → `status=degraded, selected=12, skipped=117, missing_dependencies=2, cycles=0, check=PASS (12/12)`, manifest at `runtime/runtime-p68-20261104-002.manifest.json`. 131 telemetry records written. |
| OMH plan created (omh_todo) | EXECUTED (cyber-side) / UNPROVEN (TUI tool) | `orch.feedback.cli plan --hunt-id runtime-p68-20261104-002` → `PLAN-runtime-p68-20261104-002-e6f5f4b796e8`, `plan_source=omh`, 8-step todo, exactly-one-active, execution order starts `skills/web/sqli/SKILL.md, skills/web/cors/SKILL.md`. `omh_todo` itself is a Hermes TUI tool, not a Python module — probe honestly records `omh_todo_available:false`. Would prove TUI side: a live Desktop chat turn showing the todo. |
| Delegation contracts | EXECUTED (planner only) | `orch.delegation.cli plan --task-file runtime/runtime-p68-task.json` → `mode=parallel, agents=2, "all 2 subtasks independent, low risk, max skill overlap 0.04 < 0.3"`. `orch/delegation/` was NOT modified (parallel Phase 4 worker). Live multi-agent execution: UNPROVEN here. |
| Hunting (executor) | PARTIAL — timed out | Hunts 001/002: surface_node=2, hunt_observation=5, task=22 rows written; `skill.resolve=completed`, `recon.http/dns=running`, `unknown.research.*=running` at kill time. Both exceeded the 170s hard timeout in the executor cycle (exit 124). `finding=0` — no finding row was produced. Hunt 003 (`--no-execute`) also hung (>120s) and 004 wrote nothing in 60s: `db/wks.db` was intermittently write-locked by the parallel Phase 4 worker (`sqlite3.OperationalError: database is locked`), so executor completion is **UNPROVEN** from this run, not disproven. Would prove it: re-run with an unlocked DB (or sandbox DB) and `--max-cycles 1`. |
| R45 DB-asserted evidence | UNPROVEN for this hunt | No finding → no evidence rows. Direct curl probes (below) are operator evidence, not DB evidence. |
| R48 gates | UNPROVEN for this hunt | Gate code is tested (test_24, test_23); no live gate verdict on a real finding in this run. |
| Feedback rows | EXECUTED | `FB-runtime-p68-20261104-002-b917f50cef73`, outcome `interrupted`, dataset `heldout`, classification `MISSED_VARIANT`, miss+failure preserved (`runtime/runtime-p68-20261104-002.feedback.json`). |

## Direct target probes (operator-observed, not DB evidence)
- `GET /ledger?parcel=abc` → 200, `Warning: You have an error in your SQL syntax… near 'abc' at line 1` (SQLi signal present)
- `GET /harbor` → 200, `Access-Control-Allow-Origin: *` + `Access-Control-Allow-Credentials: true` (CORS flaw present)
- `GET /vault?shard=1044` → 200, `WAYBILL-1044:bob-owned, SECRET CODE G-4471` (IDOR flaw present)
- `GET /entry` → 200 clean control with CSP/HSTS/nosniff/DENY (correctly no flaw)

## Hunt-id reuse (executed)
Re-running hunt-id `runtime-p68-20261104-001` returned `HUNT_ID_REUSE_REFUSED, ran=false, prior_work={surface_node:2, finding:0, hunt_observation:5, task:22}` — stale-observation bleed is refused loudly.

## Conclusion
Routing → loadplan → OMH plan → delegation plan → scope/observation/skill-resolve → feedback are **EXECUTED and DB-asserted**. Live executor completion, R45 evidence rows, and R48 gate verdicts on a real finding are **UNPROVEN** in this run (executor timeout + concurrent DB write-lock), and are not claimed.
