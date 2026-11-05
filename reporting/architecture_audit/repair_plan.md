# Repair Plan — Critical / High / Medium / Low

## CRITICAL
- None blocking. (Baseline is functional; defects are test-suite and data-hygiene.)

## HIGH
- R7 scenario false-positive: `test_skill_registry.py` test scenario "quantum surface" matched 9 skills,
  so the assertion "unroutable -> exit non-zero" failed. FIX: scenario -> "quantum gravitational neodymium telegraphy"
  (genuinely unroutable; exit=1, paths=0). Verified.
- Undo migration_lock test bug: second acquisition must use a `with` block and the holder must sleep, else test
  measures nothing (fixed; PASS).
- Elided-quotes unit-test bug: `_find_elided` requires the elision marker in the page; test page lacked it
  (fixed; PASS).

## MEDIUM
- 3 CI-referenced eval test files missing (elided_quotes, dispatch_reachability, migration_lock) -> created
  and verified PASS. learning_hooks (CI-referenced) -> created and verified PASS.
  All four now present; CI suite 10/10 green.
- test_routing.py / test_dedup.py ResourceWarning (unclosed db in harness) -> close connection in teardown.
- bug_class_domain.json left as a stray artifact (renamed coverage_matrix.json).

## LOW
- pytest_cache boilerplate (gitignored) duplicates 10-54 copies of .gitignore/CACHEDIR.TAG/README.md per test dir;
  reduce by adding pytest_cache/exclude to pyproject/.gitignore and clearing caches.
- git metadata inconsistent (complete .git/ but CLI rejects it) — record; restore from snapshot if a commit is needed.
- wks/routing.py / migration_lock.py test harnesses leak db connections (ResourceWarning).

## Nothing deleted
- No file removed. Duplicates kept as documented shared libraries / pointer stubs.
- `network/active-directory` nested under `areas/` (not flattened) — intentional (SPEC_SLUG layout).
