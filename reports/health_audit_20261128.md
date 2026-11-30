# Unified health audit

Generated: 2026-11-28T19:10:41+00:00  
Authoritative source: `eval/health_audit.py::collect() + canonical DB`

Every statistic carries its own formula and measured flag. Unmeasured statistics are null, not zero. The overall score is the weakest dimension, not an average.

## architecture — score 0.6667

| Statistic | Value | Formula | Source | Measured | Scored |
|---|---:|---|---|---|
| python_modules | 137 | count(.py in wks/ + orch/) | filesystem | True | False |
| external_import_violations | 3 | count(imports whose top-level module is neither stdlib nor a project root) | AST scan of every module | True | True |
| hardcoded_root_modules | 0 | count(active .py containing the literal host root path) | filesystem scan | True | True |
| gate_fingerprint_baseline_present | True | gate_fingerprint table has at least one recorded baseline | canonical DB | True | True |

## knowledge — score 0.7972

| Statistic | Value | Formula | Source | Measured | Scored |
|---|---:|---|---|---|
| items | 2921 | SELECT COUNT(*) FROM item | canonical DB | True | False |
| classes | 70 | SELECT COUNT(*) FROM bug_class | canonical DB | True | False |
| mature_class_ratio | 1.0 | mature_classes / all_classes | canonical DB | True | True |
| sources | 1385 | SELECT COUNT(*) FROM source | canonical DB | True | False |
| disproof_coverage | 0.5943 | hypothesis_rows / item_rows (proxy: disproof-bearing rows are a subset) | canonical DB | True | True |

## skills — score 0.2426

| Statistic | Value | Formula | Source | Measured | Scored |
|---|---:|---|---|---|
| skill_files | 133 | count(SKILL.md anywhere in repo) | filesystem | True | False |
| registry_entries | 507 | count(unique path/id in runtime/registry.json) | registry.json | True | False |
| registry_paths_existing_ratio | 0.2426 | registry entries whose declared path exists on disk / all registry entries | filesystem + registry | True | True |

## testing — score 0.75

| Statistic | Value | Formula | Source | Measured | Scored |
|---|---:|---|---|---|
| suite_files | 55 | count(eval/test_*.py) | filesystem | True | False |
| suites_run | 55 | count(results in final_results.json) | final_results2.json | True | True |
| suites_passing | 53 | count(direct rc == 0) | final_results.json | True | True |
| suites_failing | 2 | count(direct rc != 0) | final_results.json | True | True |
| canonical_db_changed_by_suite | False | before/after row-count census inequality | final_results.json | True | True |

## operations — score 0.3333

| Statistic | Value | Formula | Source | Measured | Scored |
|---|---:|---|---|---|
| dirty_tracked_files | 190 | count(git status lines where code != '??') | git status | True | True |
| untracked_files | 143 | count(git status lines where code == '??') | git status | True | True |
| git_command_ok | True | git bounded-run ok (returncode 0, no timeout) | bounded subprocess | True | True |

## security — score 0.5

| Statistic | Value | Formula | Source | Measured | Scored |
|---|---:|---|---|---|
| findings_total | 133 | count(all finding rows) | canonical DB | True | False |
| approved_for_report | 0 | count(reportgen.is_approved(row)) | reportgen rule applied to DB rows | True | True |
| production_validated_candidates | 18 | count(provenance=PRODUCTION_HUNT AND status in validated/approved) | canonical DB | True | False |
| evidence_with_sha256 | 246 | count(evidence where sha256 length >= 32) | canonical DB | True | False |
| evidence_integrity_ratio | 1.0 | evidence_with_sha256 / evidence_total | canonical DB | True | True |

## Scoring note

Each dimension is the mean of its measured, scored statistics. Boolean flags score 1/0; ratios score clamped to [0,1]; violation counts score 1 only when zero; raw counts are informational and do not enter the mean. A dimension with no measured statistic is null, never 1.0. registry_paths_existing_ratio resolves declared paths relative to the WKS root; confirm the registry install root before treating a low value as phantom entries.

## Verdict

Weakest-dimension health: **0.2426**. This number is computed from the measured statistics above; it is not a subjective grade.
