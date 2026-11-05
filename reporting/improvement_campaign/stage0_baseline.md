# Stage 0 — Engineering Baseline

Campaign: Cyber System Improvement (7.0 -> 8.5)
Date: 2026-11-03

## Repository
- Path: C:/Users/Administrator/.hermes/cyber
- Branch: main
- HEAD commit: 3328b504d828b549348e4dfcda2664a1746a9523 (Sync repository to cyber folder)
- Previous commit: ea62891e1b00640477d34eaaa99f2d2691d07267 (Upload consolidated Hermes Cyber project)
- Remote: origin https://github.com/0xCazuri1337/cybermes-os.git (fetch/push)
- Tracking: NONE — branch.main has no upstream configured (origin/main == HEAD but not tracked). Recommend `git branch --set-upstream-to=origin/main main`.
- Working tree: CLEAN (git status --porcelain empty).
- Uncommitted changes: none.

## Database backup
- Source: db/wks.db (14,057,472 bytes)
- SHA256: 57a659c0cf8868deb3e86089be1e18f04ed34f58f67ae8a1b218000c98ae7e42
- Backup: E:/bugbounty/cyber-backups/wks-pre-improvement-campaign-20261103.db (verified identical hash)

## Baseline test results
- `python -m wks.cli selftest`: PASS (all T1-T23)
- `python -m wks.cli skills-sync --check`: 0 problem(s)
- eval/test_wks.py: PASS
- eval/test_eligibility.py: PASS
- eval/test_unified_ingest.py: PASS
- eval/test_hunt_history.py: PASS (10 tests)
- eval/test_dedup.py: PASS (70 tests)
- eval/test_routing.py: PASS (74 tests)
- scripts/test_skill_registry.py: 1 FAIL (R6 — "authenticated API with object identifiers" resolves to phishing-simulation + websocket instead of idor; class_router picks websocket on token 'object')
- scripts/test_runtime_contract.py: 5 FAILURES (test_valid_authorization_proceeds expects exit 0, got 2)
- tools/audit_rfc_subjects.py --self-test: PASS after path fix (runtime/state/ manifest); was FAIL due to stale quarantine path
- tools/audit_seed_subjects.py --self-test: PASS
- eval/test_learning_hooks.py: MISSING FILE (referenced in CI)
- eval/test_migration_lock.py: MISSING FILE (referenced in CI)
- eval/test_elided_quotes.py: MISSING FILE (referenced in CI)
- eval/test_dispatch_reachability.py: MISSING FILE (referenced in CI)

## Corpus metrics (db/wks.db)
- Total items: 2086 (active 1554, superseded 532)
- Quality states: high_confidence 1213, supported 5, under_review 867, rejected 1
- Bug classes: 70 (all "planned" status; all 70 have active items; 69/70 have >=1 high_confidence; only service_enumeration_detail has 0 HC)
- Distinct publisher hosts: 230
- Conflicts: 197; fp_case: 88; chains: 79; evidence: 45; sources: 1100; quarantine: 12

## Known environment
- Python: 3.11.15 (venv at C:/Users/Administrator/AppData/Local/hermes/hermes-agent/venv)
- OS: Windows 11, MSYS/bash terminal
- WKS_ROOT must be C:/Users/Administrator/.hermes/cyber
- No model.yaml present; provider policy is §44 (no automatic fallback) in orch/policy.py

## Engineering notes
- Branch tracking not configured (minor).
- Four CI-referenced eval tests absent from repo (engineering reproducibility gap).
- skill_registry R6 routing imprecision (websocket over idor).
- runtime_contract 5 failures need investigation.