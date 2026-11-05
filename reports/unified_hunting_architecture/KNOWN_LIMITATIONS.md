# Known Limitations

1. **Executor timeout:** `orch.hunt_cli` with `--execute` exceeded the 170s hard timeout on the held-out target (exit 124); no finding row was produced. Executor completion, R45 evidence rows, and R48 gate verdicts on a real finding are UNPROVEN in this phase.
2. **DB write-lock contention:** `db/wks.db` is intermittently write-locked under parallel workers (`database is locked`); hunt_cli attempts fail or hang until the lock clears. Retry with backoff works (feedback plan/capture succeeded on attempt 1 after the lock cleared).
3. **pytest unavailable:** neither python3 (3.14.9) nor the Hermes venv has pytest installed; `eval/test_unified_architecture.py` was run via unittest (24/24 pass).
4. **Test docstring count:** `eval/test_unified_architecture.py` header claims "28 scenarios" but the file contains 24 tests; all 24 pass. Left unedited.
5. **Loadplan status `degraded`:** manifests report 2 missing dependencies (explicit, with fallback actions) — never silently ok. Not a failure, but worth tracking.
6. **omh_todo TUI side:** UNPROVEN from here (see OMH_INTEGRATION_REPORT.md).
7. **Pre-existing eval failures:** `test_learning_hooks.py` (5) and `test_migration_lock.py` (collection) — unchanged from baseline, out of scope.
