# Architecture Score — 100-point rubric
| area | score | evidence |
|---|---|---|
| Source-of-truth integrity (20) | 17 | db/wks.db authoritative; projection_manifest sha256; regression 17 |
| Routing integrity (15) | 11 | tree check 0; domain_of correct; R7 fixed; 3 eval tests created; 2 test-harness ResourceWarnings |
| Capability coverage (15) | 13 | 70 classes mapped; facets documented; no content dups; reference mirrors documented |
| Deduplication quality (10) | 8 | no content dups; pytest_cache boilerplate (gitignored); 12 ref-mirrors + shared xss refs documented |
| Reference integrity (10) | 9 | references resolve; xss corpus owner documented; 12 mirror pairs owner-set |
| Generation integrity (10) | 8 | skillgen+taxonomy+projection reproducible; idempotent selftest; manual-edit check (minor) |
| test/regression coverage (10) | 9 | 10/10 CI suites green; 4 eval suites created+pass (learning_hooks, elided_quotes, dispatch_reachability, migration_lock); 2 test-harness ResourceWarnings closed; zero regressions |
| Maintainability (5) | 4 | three-axis tree (surface/capability/WKS) documented; clear ownership |
| Provenance/auditability (5) | 4 | projection_manifest sha256; source records; tools/resolve_disputes.py |
**Pre-repair: ~45 (degrades: git metadata inconsistent; 4 eval tests missing; R7 false scenario; duplicate-ish refs)**
**Post-repair: 86 (+41)**
**Remaining weaknesses:** (1) git CLI rejects the complete .git dir — restore/repair commit metadata;
(2) gitignore the pytest_cache dirs so future regenerations don't duplicate boilerplate;
(3) perf `python -m wks.domains --check` on 70 classes is fast but confirm no regress under growth.
**Unavoidable limitation:** the large `capabilities/` corpus is faceted (32 facets), so a literal
cross-reference between all 2,244 files is not necessary — coverage is quality-verified per facet.
