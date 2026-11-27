# eval/ gate runners

Two gate shapes live here. Do **not** add pytest wrappers to the direct-run
scripts: they are standalone gates by design, and wrapping them makes pytest
repeat a slow run without adding coverage.

## pytest-shaped (collected by `python -m pytest -q eval/`)

`test_dedup.py`, `test_elided_quotes.py`, `test_hunt_history.py`,
`test_learning_e2e.py`, `test_learning_hooks.py`, `test_routing.py`,
`test_unified_architecture.py`, `test_unified_ingest.py`.

Run from the project root:

```
WKS_ROOT=C:/Users/Administrator/.hermes/cyber PYTHONDONTWRITEBYTECODE=1 python -m pytest -q eval/
```

## direct-run gates (no `test_*`; pytest collects zero by design)

Run each from the project root with `WKS_ROOT` set:

```
WKS_ROOT=C:/Users/Administrator/.hermes/cyber PYTHONDONTWRITEBYTECODE=1 python eval/test_wks.py
WKS_ROOT=C:/Users/Administrator/.hermes/cyber PYTHONDONTWRITEBYTECODE=1 python eval/test_migration_lock.py
WKS_ROOT=C:/Users/Administrator/.hermes/cyber PYTHONDONTWRITEBYTECODE=1 python eval/test_learning_hooks.py
WKS_ROOT=C:/Users/Administrator/.hermes/cyber PYTHONDONTWRITEBYTECODE=1 python eval/test_dispatch_reachability.py
WKS_ROOT=C:/Users/Administrator/.hermes/cyber PYTHONDONTWRITEBYTECODE=1 python eval/test_scheduler.py
```

Others of this shape: `test_abtest`, `test_authorization`, `test_crash_recovery`,
`test_eligibility`, `test_isolation`, `test_negative_stress`, `test_orch`,
`test_orchestrator`, `test_regressions`, `test_reportgate7`, `test_researcher`.

Some exit through `sys.exit()` internally, so a naive `assert entrypoint() == 0`
wrapper would not work even if one were wanted. A green `pytest -q eval/` does
**not** exercise these; run the commands above separately.
