# Documentation / index reconciliation — 2026-11-28

Authoritative source for every number below: `reports/health_audit_20261128.json`,
produced by `eval/health_audit.py::collect()` from the canonical DB and the
filesystem. No number in this report is hand-entered from a stale document.

## Measured values (single source)

| Area | Statistic | Value |
|---|---|---:|
| knowledge | items / classes / sources | 2921 / 70 / 1385 |
| knowledge | mature_class_ratio | 1.0 |
| knowledge | hypothesis:item proxy | 0.5943 |
| skills | SKILL.md files / registry entries | 133 / 507 |
| skills | registry paths resolving under WKS root | 0.2426 (see caveat) |
| testing | suite files / direct pass / direct fail | 55 / 53 / 2 |
| testing | pytest-only suites, all passing | 9 |
| testing | canonical DB changed by suite run | false |
| operations | dirty tracked / untracked | 190 / 143 |
| security | findings / approved / PRODUCTION_HUNT validated | 133 / 0 / 18 |
| security | evidence sha256 integrity | 1.0 (246/246) |
| architecture | hardcoded root paths in active code | 0 |

## Stale claims found

| Document | Claim | Measured reality | Action |
|---|---|---|---|
| `CONTROL/state.md` | "whole suite 65/65 files passed" (2026-11-02) | 55 suite files today; 53 direct + 2 pytest-only all pass | Report points to health audit; state.md is a dated log, not a current metric |
| `CONTROL/state.md` | corpus "157 active items", "8 of 15 classes" (Phase 13, explicitly kept for history) | 2921 items, 70 classes | Left as history; the "Live state (regenerated 2026-11-05)" block is the current one |
| `AGENTS.md` | "skills/ is the sole active Skills root (70 bug classes)" | 133 SKILL.md files; 507 registry entries | NOT EDITED — previous user guard denied AGENTS.md writes; needs explicit consent |
| `eval/README.md` | names only 8 pytest-shaped suites and 5 direct-run gates | 9 pytest-shaped suites, 46 direct-run gates today | Needs doc owner update; runner list is produced by the suite collector |
| `runtime/registry.json` | 507 declared entries | only 24.26% resolve as paths under the WKS root | Provisional: confirm whether the registry install root is the Hermes skills dir rather than this repo before calling these phantoms |

## What was deliberately NOT changed

- `AGENTS.md`: a prior user guard denied writes; this lane did not retry or bypass it.
- `skills/**`, `domains/**`, `knowledge/**` projections: generated from `db/wks.db`;
  editing them by hand would recreate the drift defect this project already fixed.
- `CONTROL/*.md` other than the mutable state log: constitution, not a metric surface.
- Any of the remediation lane's in-flight files (`wks/admission.py`,
  `wks/quality_migration.py`, `wks/regate.py`, `wks/schema.sql`, …).

## Dirty worktree: origin and treatment

| Origin | Evidence | Treatment |
|---|---|---|
| Pre-existing modifications from earlier phases (~190 tracked lines) | present in the first `git status` at lane start | preserved; no revert, no stage, no commit |
| This lane's hardening and gates | `orch/process.py`, `orch/sqlite_bounds.py`, `eval/test_*_bounded.py`, path edits, `eval/test_scheduler.py` sandbox fix | kept; all proven by executed gates |
| Remediation lane in flight (mtimes 19:03–20:12) | `wks/admission.py`, `wks/quality_migration.py`, `wks/regate.py`, `eval/test_admission.py`, `wks/schema.sql` | preserved; this lane is gated on them |
| Regenerable bytecode | 10 `__pycache__` dirs / 161 `.pyc` files | removed; manifest at scratch `cleanup_manifest.json` |
| Stray `C:/` mirror at repo root | contains a full copy of the C: drive including system files, created by a malformed path | NOT removed: may contain user data; needs owner review |

No user data file was deleted, and no git operation (add/commit/push/reset) was run.
