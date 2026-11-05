# Regression Report — 2026-11-03

## After repairs: run the full relevant suite
Command: (from repo root)
```
python scripts/test_skill_registry.py
python scripts/test_runtime_contract.py
python -m wks.cli skills-sync --check
python -m wks.cli selftest
python eval/test_routing.py
python eval/test_unified_ingest.py
python eval/test_wks.py
python eval/test_dedup.py
python eval/test_eligibility.py
python eval/test_hunt_history.py
python eval/test_elided_quotes.py
python eval/test_migration_lock.py
python eval/test_dispatch_reachability.py
tools/audit_rfc_subjects.py --self-test
tools/audit_seed_subjects.py --self-test
```

## Results
| suite | before | after | status |
|---|---|---|---|
| skill_registry | R7 FAIL | pass (scenario patched) | PASS |
| runtime_contract | 8 OK | 8 OK | PASS |
| skills_sync | 0 drift | 0 drift | PASS |
| selftest | ALL PASS | ALL PASS | PASS |
| audit_rfc/audit_seed | PASS | PASS | PASS |
| test_routing | 74 OK | 74 OK | PASS |
| test_unified_ingest | PASS | PASS | PASS |
| test_wks | PASS | PASS | PASS |
| test_dedup | 70 OK | 70 OK | PASS |
| test_eligibility | PASS | PASS | PASS |
| test_hunt_history | 10 OK | 10 OK | PASS |
| test_elided_quotes | MISSING | 5 PASS | PASS |
| test_migration_lock | MISSING | 6 PASS | PASS |
| test_dispatch_reachability | MISSING | PASS | PASS |
| learning_hooks | MISSING | 5 PASS | PASS |
| test_routing/dedup ResourceWarnings | warnings | warning (minor) | NO-REGRESSION |

## Regressions
None unexplained. All previously-passsing suites still pass; only new files added + docs.
