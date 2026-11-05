# Engineering Reliability Report

Campaign: Cyber System Improvement (7.0 -> 8.5)
Date: 2026-11-03

## Scope
Wiring-first evaluation, cross-platform path reliability, patch safety, regression tests, Git baseline.

## Work performed

### Cross-platform path reliability (fixed)
- scripts/runtime_preflight.py: `workspace.relative_to(ROOT)` -> `workspace.relative_to(ROOT.resolve(strict=False))` (2 sites) and candidate filtering `resolved.relative_to(ROOT)` -> `resolved.relative_to(ROOT.resolve(strict=False))`. Resolves Windows temp-path/short-name mismatch in tests. Result: scripts/test_runtime_contract.py 8/8 PASS (was 5 failures).
- tools/audit_rfc_subjects.py: manifest path now checks runtime/state/ first, then quarantine path. Result: --self-test PASS (was FAIL due to stale quarantine path).

### Routing precision (fixed)
- Added curated aliases to bug_class 'idor': "object identifiers", "object id", "object reference". Result: scripts/test_skill_registry.py R6 now PASS; full suite 8/8 PASS (was 1 FAIL). Router now routes "authenticated API with object identifiers" -> idor.

### Git baseline
- Branch main, HEAD 3328b50, remote origin/main (HEAD == origin/main, but branch tracking not configured — minor).
- Working tree clean at campaign start.
- DB backup: E:/bugbounty/cyber-backups/wks-pre-improvement-campaign-20261103.db (hash verified).

## Test status (post-fix)
- wks.cli selftest: PASS.
- skills-sync --check: 0 problem(s).
- eval/test_wks.py: PASS.
- eval/test_eligibility.py: PASS.
- eval/test_unified_ingest.py: PASS.
- eval/test_hunt_history.py: PASS (10).
- eval/test_dedup.py: PASS (70).
- eval/test_routing.py: PASS (74).
- scripts/test_skill_registry.py: PASS (8) [was 1 FAIL].
- scripts/test_runtime_contract.py: PASS (8) [was 5 FAIL].
- tools/audit_rfc_subjects.py --self-test: PASS [was FAIL].
- tools/audit_seed_subjects.py --self-test: PASS.

## Remaining gaps (NOT RUN / MISSING)
- eval/test_learning_hooks.py: MISSING (referenced in CI).
- eval/test_migration_lock.py: MISSING (referenced in CI).
- eval/test_elided_quotes.py: MISSING (referenced in CI).
- eval/test_dispatch_reachability.py: MISSING (referenced in CI).
- These CI-referenced tests do not exist in the repository — engineering reproducibility gap. Not fabricated in this campaign.
- Patch-tool indentation safety: mitigated by using write_file/patch with context; no broad reformats performed.
- MSYS path handling: documented; fixes above avoid path-mismatch. No production path changes.

## Wiring-first evaluation
- Critical paths with component + integration coverage: unified ingestion (test_unified_ingest), quote verification (selftest T13/T16), quality gate (test_wks), retrieval eligibility (test_eligibility), hunt execution (hunt yield proven), hunt history (test_hunt_history), dedup (test_dedup), routing (test_routing), authorization (runtime_contract), skill resolution (skill_registry).
- Skill resolution and preflight now have passing contract tests on Windows.