# Final engineering report — implementation + validation lane (2026-11-28)

No commit, no push, no stage, no revert was performed.

## 1. Executive summary

This lane implemented and executed the parts of Phases 9/11-13 that are
disjoint from the still-running baseline/remediation lanes: bounded process
execution, a SQLite transaction/contention policy, config-derived paths,
test-isolation repairs, a real-loopback IDOR E2E, the 0/133 approval-blocker
investigation, a unified health audit, and documentation reconciliation.

Measured headline results: executor gate 21/21 on Windows and WSL; SQLite
bounds 16/16 on both; path portability 15/15 on both; local IDOR E2E 22/22 on
both; existing campaign E2E 38/38; full suite 55 suites — 53 pass directly,
2 are pytest-only and pass under pytest, 0 remaining failures; 615 parsed
checks passed, 0 failed, 0 errors, 0 skipped; canonical DB and git status
unchanged by the suite run.

Two production integrations remain open and are gated: the SQLite policy is
not wired into `wks/store.py`/`orch/store.py`, and no production bridge feeds
approved rows to the report generator. Honest rating: **6.5/10** (section 17).

## 2. Scope, gating and authorization

The lane brief states it is "gated on the baseline and remediation lanes".
Measured evidence during this run: `wks/schema.sql` was modified at 19:03,
`wks/admission.py` at 19:11, `reports/remediation_report_20261128.md` at 20:12,
and `orch/learning_bridge.py` at 19:26 — all while this lane was running.
The remediation lane was therefore still writing at report time. I confined
edits to disjoint files and did not treat mid-flight schema failures (for
example `no such column: dims_state`) as final product defects.

Authorization: the only active test target was `127.0.0.1` inside a
loopback HTTP fixture started by the test itself. No external target, real
credential or production engagement was used. Findings are labelled synthetic.

## 3. Environment and baseline

- Windows host, Python 3.14.9, git-bash/MSYS shell.
- WSL Ubuntu 22.04, Python 3.12.3 (`wsl -d Ubuntu`); a first launch failed with
  `HCS_E_CONNECTION_TIMEOUT` and succeeded after `wsl --shutdown`.
- pytest 9.2.0 installed only in an isolated scratch venv; the default Python
  has no pytest, which explains two apparent suite failures (section 10).
- Baseline run of 42 suites: 10 non-zero exits, 9 sharing `no such column:
  dims_state` from a mid-edit schema, 1 a runner-invocation artifact. Canonical
  DB row census was identical before and after.

## 4. Executor: timeout, cancellation, lifecycle, output, errors

Original problem: `orch/delegation/coordinator.py` used
`subprocess.run(timeout=...)`, which raises `subprocess.TimeoutExpired` — a
`SubprocessError`, not the `TimeoutError` the caller caught — so a timed-out
agent was mislabelled, partial output was discarded, grandchildren survived,
and a result file written before a hang could be reported as success.
`orch/tools.py` had `timeout+10` and a hardcoded 120s with no timeout handling.

Implementation: new `orch/process.py` owns one `run_bounded()` with
configurable clamped timeouts (`WKS_EXEC_TIMEOUT`, 0.5–900s), new-process-group
spawn, `communicate(timeout)`, process-tree kill (`killpg` on POSIX,
`taskkill /T /F` on Windows), partial stdout/stderr retention with dedupe,
cooperative `CancellationToken`, and a fixed-shape result where `ok` is true
only for exit 0 with no timeout/cancel/error. `call_bounded()` reports that a
timed-out daemon worker may still be running and never marks it successful.
Both hot spots now route through it; the coordinator rejects a result file
when the process timed out.

Proving test: `eval/test_executor_bounded.py` (slow fixture, grandchild marker,
cancel timer, non-zero exit, env override, clamping, non-numeric rejection).

Observed: **21/21 PASS on Windows 3.14.9 and 21/21 PASS on WSL 3.12.3**,
including "grandchild killed with tree" and "timeout never ok".

## 5. SQLite: transaction boundaries, contention, atomicity

Original problem: connection setup and timeouts were repeated ad hoc
(`busy_timeout=5000` vs `30000`), transactions were implicit, and a retry
policy could hide non-lock errors.

Implementation: new `orch/sqlite_bounds.py` provides `connect()` (bounded
`busy_timeout`, `isolation_level=None` for deliberate transactions, WAL with
the applied mode recorded, foreign keys, read-only mode), `atomic()` (COMMIT
on normal exit, ROLLBACK and re-raise on ANY exception), and
`retry_on_locked()` (retries only `locked`/`busy` `OperationalError` with
bounded backoff; re-raises everything else immediately). Limits are
configurable and clamped.

Proving test: `eval/test_sqlite_bounds.py` (commit, rollback with re-raise,
reader snapshot under a write transaction, transient vs non-lock errors, two
concurrent writers × 40 rows).

Observed: **16/16 PASS on Windows and 16/16 PASS on WSL**; no writes discarded.

INTEGRATION GAP: `wks/store.py` and `orch/store.py` are being edited by the
remediation lane, so this policy was not wired into them. The module is a
proven, available fix, not an applied production change.

## 6. Path portability

Original problem: eleven active modules carried
`Path("C:/Users/Administrator/.hermes/cyber")`, and `orch.cli._demo_run`
restored `WKS_ROOT` to that literal instead of its prior value.

Implementation: all active modules now derive paths from `wks.config.root()`
at call time; `LoadPlanner`/`DelegationPlanner` take `None` defaults resolved
per instance; module constants became functions; the demo restores the prior
environment value. Removed `DEFAULT_ROOT` from the `orch.loadplan` public API
and replaced it with `default_root()`.

Proving test: `eval/test_path_portability.py` scans active code and probes six
path functions in fresh subprocesses under two different `WKS_ROOT` values.

Observed: **15/15 PASS on Windows and 15/15 PASS on WSL**; zero hardcoded
roots in active modules.

## 7. Test isolation

Three suites timed out because `sandbox()` copied the entire repository
(`.git`, `backups-20261104`, `reports`, `research`) into a temp directory; a
faulthandler dump placed the scheduler hang in `shutil.copy2` at
`eval/test_scheduler.py:46`, not in scheduler logic.

Fix: `eval/test_scheduler.py`, `eval/test_isolation.py` and
`eval/test_twin_control.py` now copy only `wks`, `orch`, `learning_engine`,
`db` and (for isolation) `CONTROL`. Harness-met the existing ownership
boundary instead of disabling it.

Observed: scheduler 21/21 in 119s (was >280s timeout); isolation 9/9 in 10.5s
(was 139s); twin-control all pass in 15.2s (was 112s). Final full suite:
`DB_CHANGED False`, `GIT_CHANGED False`.

## 8. Cross-environment execution

Windows 3.14.9 and WSL Ubuntu 3.12.3 each executed the four new gates
(executor, SQLite, path, E2E) with identical pass counts. The full 55-suite
sweep was run **only on Windows**; cross-platform success is therefore claimed
only for those four gates, not for the whole suite.

## 9. Full suite results (exact)

Runner: every `eval/test_*.py` via `python3 -B -m eval.<name>` under
`WKS_ROOT`; pytest-shaped suites additionally via the isolated pytest venv.
Snapshot: 55 suite files.

| Result | Count |
|---|---:|
| Suites PASSED (direct, rc=0) | 53 |
| Suites FAILED (direct, rc!=0) | 2 (both pytest-only; see section 10) |
| Suites ERRORS / TIMEOUTS | 0 / 0 |
| Pytest-shaped suites run | 9 |
| Pytest suites PASSED / FAILED / ERRORS / SKIPPED | 9 / 0 / 0 / 0 |
| Parsed checks PASSED | 615 |
| Parsed checks FAILED / ERRORS / SKIPPED | 0 / 0 / 0 |
| Canonical DB changed by run | false |
| Git status changed by run | false |

## 10. Failure classification

| Suite | Observed | Classification |
|---|---|---|
| `test_learning_sync.py` | direct rc=1, `ModuleNotFoundError: pytest`; under pytest 6 passed | Runner artifact — wrong interpreter, not a product failure |
| `test_quality_persistence.py` | direct rc=1, same cause; under pytest 9 passed | Runner artifact |
| `test_scheduler.py` (earlier run) | timeout at 150s and 280s | Harness defect — unbounded whole-tree copy; fixed, now 21/21 |
| `test_isolation.py` (earlier run) | timeout at 150s | Harness defect; fixed, now 9/9 |
| `test_twin_control.py` (earlier run) | timeout at 150s | Harness defect; fixed, now all pass |
| Baseline `dims_state` errors (9 suites) | mid-edit canonical schema | Upstream lane transient; not present in final run |

No remaining product failure is known at report time. A low registry path
resolution (0.2426) is flagged as provisional, not a confirmed defect.

## 11. E2E milestone and finding labeling

Two executions:

1. `eval/test_campaign_e2e.py` — existing 38-check synthetic canary E2E,
   re-run and observed **38/38 PASS**, all in a sandbox, no socket.
2. New `eval/test_e2e_idor_fixture.py` — a real in-process HTTP server on
   `127.0.0.1`, engagement package with fail-closed scope checks, class-skill
   hash, bounded real HTTP probes through `CurlAdapter`, twin controls
   (anonymous cross-principal vs protected path vs bogus id), evidence sha256,
   hypothesis differential, report-gate v2 with substantiated Q8, and
   `reportgen.emit` producing `PORTFOLIO.md`/`.json` in a temp dir. Observed
   **22/22 PASS on Windows and 22/22 PASS on WSL**.

Labels: all findings are **SYNTHETIC_LOCAL_FIXTURE / SYNTHETIC_TEST_FIXTURE_CANARY**.
There is **no lab-validated finding and no real authorized finding** from this
lane. The rendered finding is explicitly `asserted` with "NOT independently
verified" — no proof record was fabricated.

## 12. 0/133 approval blocker

Measured: 133 findings — 62 duplicate, 46 rejected, 18 validated, 5
validating, 2 candidate; 51 PRODUCTION_HUNT (18 validated); 80 EVAL_TEST;
2 EXAM_FIXTURE. `finding` has no `approved`, `verification_tier` or `verdict`
column and there is no `proof` table. `reportgen.is_approved` accepts only
`approved=True` or `status="approved"` — neither is producible by the schema.

Actual blocker: **no production bridge** from a canonical finding row to the
approved report-row shape, and no production caller of `proof.bind_proof`.
Only eval fixtures call `reportgen`. This is a fail-closed gate with no
producer, not a neutral data state. Approving the 18 validated rows without a
bound proof would manufacture a false positive, so it was not done. Full
evidence: `reports/blocker_analysis_0_of_133_20261128.md`.

## 13. Documentation and index reconciliation

`eval/health_audit.py::collect()` is the single metrics source;
`reports/health_audit_20261128.json` and `.md` are its projections.
`reports/docs_reconciliation_20261128.md` maps stale claims to measured values
(CONTROL/state.md 65/65 vs 55 suites; AGENTS.md "70 bug classes" vs 133
SKILL.md/507 registry entries; eval/README.md runner lists). `AGENTS.md` was
**not edited**: a prior user guard denied those writes and this lane did not
retry or bypass. Generated skill/knowledge projections were not hand-edited.

## 14. Dirty worktree origins and cleanup

First `git status` showed ~176 modified tracked, 143 untracked and 14 deleted
files; later counts were 190/143. Origins: earlier-phase work (preserved),
this lane's hardening and gates (kept), the in-flight remediation lane
(preserved), and regenerable bytecode. Cleanup removed **10 `__pycache__`
directories / 161 `.pyc` files** with a manifest at scratch
`cleanup_manifest.json`. A stray repo-root `C:/` directory is a full mirror of
the C: drive; it may contain user data and was **not deleted**. No git
add/commit/push/reset was run.

## 15. Unified health audit

`eval/health_audit.py` computes every statistic with an explicit formula,
value, source and `measured`/`scored` flags; unmeasured values are null, never
zero. Overall is the weakest dimension, not an average. Scores:
architecture 0.6667, knowledge 0.7972, skills 0.2426, testing 0.75,
operations 0.3333, security 0.5 → **overall weakest 0.2426**.
Caveat: `registry_paths_existing_ratio` resolves registry paths against the
WKS root; a different install root would change it, so this is provisional.

## 16. Remaining gaps (explicitly incomplete)

1. SQLite policy not integrated into production stores (gated on remediation lane).
2. No production report bridge; 0/133 remains 0/133 by design.
3. Full 55-suite sweep not executed in WSL — only four gates were.
4. No lab-validated or real authorized finding; E2E evidence is synthetic only.
5. AGENTS.md reconciliation blocked by prior user guard.
6. Concurrent-reader/writer behaviour proven only in the isolated bounds test,
   not against the production store.
7. Remediation lane was still writing at report time; final integration
   validation must be repeated after it stops.

## 17. Honest rating: 6.5 / 10

Deductions: -1.0 SQLite hardening not wired into production stores; -1.0 no
report bridge, so the report layer still renders nothing from the corpus;
-0.75 full suite not cross-run in WSL; -0.5 no lab/real finding; -0.25
AGENTS.md blocked plus the registry-root caveat. All work that was done is
backed by executed gates above; nothing incomplete is reported as successful.

## 18. Evidence index and reproduction

| Artifact | Purpose |
|---|---|
| `orch/process.py`, `eval/test_executor_bounded.py` | bounded executor + 21 checks |
| `orch/sqlite_bounds.py`, `eval/test_sqlite_bounds.py` | transaction policy + 16 checks |
| `eval/test_path_portability.py` | 15 relocation checks |
| `eval/test_e2e_idor_fixture.py`, `eval/fixtures/bounded_slow.py` | loopback E2E + slow fixture |
| `eval/test_scheduler.py`, `eval/test_isolation.py`, `eval/test_twin_control.py` | sandbox-copy repairs |
| `eval/health_audit.py`, `reports/health_audit_20261128.{json,md}` | single metrics source |
| `reports/blocker_analysis_0_of_133_20261128.md` | 0/133 investigation |
| `reports/docs_reconciliation_20261128.md` | doc/index reconciliation |
| scratch `final_results2.json`, `final_run2.log` | full-suite raw evidence |
| scratch `cleanup_manifest.json` | reversible cleanup record |

Reproduce from the repo root with `WKS_ROOT` set:

```
python3 -B -m eval.test_executor_bounded
python3 -B -m eval.test_sqlite_bounds
python3 -B -m eval.test_path_portability
python3 -B -m eval.test_e2e_idor_fixture
python3 -B -m eval.health_audit
```

For WSL, prefix `wsl -d Ubuntu -- bash -lc 'cd /mnt/c/... && ...'` with the
POSIX `WKS_ROOT` and `PYTHONPATH`.
