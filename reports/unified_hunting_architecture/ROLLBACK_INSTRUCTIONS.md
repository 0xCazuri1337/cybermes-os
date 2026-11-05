# Rollback Instructions

## Backup taken before Phase 6-8 writes
- `backups-20261104/phase6-8-before-reports-20261104.tar.gz`
- sha256 `4f5d452615d4c3063214db974859b052f4494c32cbffa87308c2f59320dce2bf`
- Contains: `AGENTS.md`, `orch/`, `eval/test_unified_architecture.py`, `reports/unified_hunting_architecture/` (as of 2026-11-04 10:46).
- Earlier full-tree backup: `backups-20261104/phase6-8-before-20261104-20261104093847.tar.gz`
- Phase 1 skills tarball: `backups-20261104/skills-tarball-20261104-phase1-baseline.tar.gz`
- DB snapshot: `backups-20261104/wks.db.before`

## Restore procedure (tarball)
```bash
cd C:/Users/Administrator/.hermes/cyber
# 1. Stop any running hunt/server first (avoid DB lock corruption)
# 2. Verify the tarball hash before extracting
sha256sum backups-20261104/phase6-8-before-reports-20261104.tar.gz
# expected: 4f5d452615d4c3063214db974859b052f4494c32cbffa87308c2f59320dce2bf
# 3. Extract OVER a clean checkout (do not extract in place over a live tree)
tar -xzf backups-20261104/phase6-8-before-reports-20261104.tar.gz -C /tmp/restore-check
# 4. Diff the extracted tree against the live tree, then copy back only the intended dirs
diff -rq /tmp/restore-check C:/Users/Administrator/.hermes/cyber
# 5. Restore the DB separately if needed (stop all writers first)
cp backups-20261104/wks.db.before db/wks.db
# 6. Re-verify after rollback
python -m wks.cli selftest
python tools/hunt_score.py
```

## What this phase changed (rollback scope)
- New report files only under `reports/unified_hunting_architecture/` (RUNTIME_VERIFICATION_REPORT.md, TEST_RESULTS.md, REGRESSION_REPORT.md, PERFORMANCE_REPORT.md, MASTER_IMPLEMENTATION_REPORT.md, BEFORE_AFTER_METRICS.json, KNOWN_LIMITATIONS.md, ROLLBACK_INSTRUCTIONS.md, OMH_INTEGRATION_REPORT.md) + runtime artifacts (`runtime/runtime-p68-*`, `plans/runtime-p68-20261104-002.json`, `telemetry/performance_raw.json`).
- DB rows: hunt rows for `runtime-p68-20261104-001/002/003`, `scope_grant` rows, `omh_plan PLAN-runtime-p68-20261104-002-*`, `hunt_feedback FB-runtime-p68-20261104-002-*`, 131 load telemetry records. Rollback of DB state = restore `wks.db.before` (step 5) or delete those rows.
- No code, skill, CONTROL, or `orch/delegation/` file was modified. R42–R49 unchanged.
