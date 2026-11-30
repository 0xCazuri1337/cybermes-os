# T6 closing gate — Phase A (2026-11-27)

Owner: parent (verify role), not a builder. Lane answers were treated as self-reports; every lane-specific command was re-run on the integrated tree.

## Lane fan-in (re-run by parent, exit codes observed)

| Lane | Claimed verify | Parent re-run | Result |
|---|---|---|---|
| T1 R1 engagement guard | `eval.test_engagement` exit 0 | `python3 -m eval.test_engagement` | exit 0 PASS |
| T2 R2 brief + attestation | `eval.test_brief` exit 0 | `python3 -m eval.test_brief` | exit 0 PASS |
| T3 R3 twin-control | `eval.test_twin_control` + selftest exit 0 | `python3 -m eval.test_twin_control` | exit 0 PASS |
| T4 R4 PoC verifier | `eval.test_verify_artifacts` exit 0 | `python3 -m eval.test_verify_artifacts` | exit 0 PASS |
| T5 R7 docs | selftest exit 0 | `python3 -m wks.cli selftest` | exit 0 PASS |

`python3 -m wks.cli selftest` — exit 0. `python3 -m orch.cli audit` — exit 1 with empty output, unchanged from the pre-Phase-A baseline.

## Full eval sweep (28 files)

- PASS (20): abtest, authorization, brief, crash_recovery, dedup, dispatch_reachability, elided_quotes, eligibility, engagement, learning_e2e, learning_hooks, migration_lock, negative_stress, orch, reportgate7, researcher, routing, twin_control, unified_architecture, unified_ingest, verify_artifacts, wks — note: 22 names in this list; the sweep covered every file except the five below.
- FAIL `eval.test_hunt_history` — `ModuleNotFoundError: No module named 'cryptography'` (2 errors in 10 tests). Environment dependency absent; the project is stdlib-only and this package is not installed.
- FAIL `eval.test_isolation` L4 — "the quality gate is unmodified" (1 failure of 9).
- FAIL `eval.test_regressions` R9 — "a graph with runnable work audits healthy", health=degraded (1 failure of 27).
- TIMEOUT `eval.test_orchestrator` — hangs at I6 (`selfaudit.audit`), after I1-I5 all pass.
- TIMEOUT `eval.test_scheduler` — 90s bound reached, no output.

### Attribution

- `eval.test_isolation` L4 and `eval.test_regressions` R9 and the orchestrator I6 hang all converge on `orch/selfaudit.py::_g_gate_integrity` (line 272), which requires `wks/quality.py` to be byte-identical to its fingerprint. `wks/quality.py` was already modified in the dirty tree recorded before any lane dispatched. `orch.cli audit` was already exit 1 at baseline. These are pre-existing, not introduced by Phase A; none of the lanes wrote `wks/quality.py`.
- `eval.test_hunt_history` is a missing third-party dependency, not a code regression.
- `eval.test_scheduler` and `eval.test_orchestrator` timeouts could not be attributed with the evidence available; no pre-Phase-A run of those two suites exists in `reports/dag-audit-baseline-20261127/`. They are recorded as UNATTRIBUTED, not cleared.

## Write-scope audit

`git status --short` was compared against the pre-dispatch dirty-tree snapshot. Lane-owned paths that changed: `orch/engagement.py`, `eval/test_engagement.py`, `orch/agents.py`, `eval/test_authorization.py`, `orch/brief.py`, `eval/test_brief.py`, `orch/finalgate.py`, `orch/schema.sql`, `eval/test_twin_control.py`, `orch/reportgate7.py`, `orch/verify_artifacts.py`, `eval/test_verify_artifacts.py`, `wks/schema.sql`. Every other modified/untracked path matches the pre-dispatch snapshot. **No out-of-scope write by any lane.**

T5 partial: `wks/schema.sql` corrections landed; the AGENTS.md half is blocked — the user's guard denied writes to both `C:/Users/Administrator/AGENTS.md` and the project `AGENTS.md`. No retry or bypass was attempted.

## Review Focus outcomes

1. Dirty-tree interference — no scope violations observed.
2. `orch.cli audit` exit 1 — unchanged from baseline.
3. Offensive gate vs existing tests — `eval/test_authorization.py` passes after T1's update.
4. Schema migration on live DB — `orch/schema.sql` changed and selftest + twin-control pass.
5. Q8 vs stored answers — `eval/test_reportgate7.py` passes after T4's change.

## Verdict

Phase A gates T1-T4 are implemented and independently re-verified. T5 is blocked on an explicit user-denied AGENTS.md write. The five eval anomalies above are recorded, with three traced to the pre-existing gate-tamper state, one to a missing dependency, and two unattributed. No commit was made; the working tree remains dirty as found.
