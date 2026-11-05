# Generation Integrity Audit

## Pipeline reviewed
`wks/skillgen.py` (312 lines) → `tools/taxonomy/taxonomy_write.py` → `db/wks.db`
→ `projection_manifest` → generated `SKILL.md` + `DIGEST.md` (+ CLASS.md/HUNT.md)
in the class directory.

## Source of truth
- The ON-DISK TREE split is DERIVED from `db/wks.db` on every call
  (`wks.domains.domain_of`, `class_rel`, `class_split`, `class_dir_unmapped`).
  It is never a literal list and never goes stale.
- `projection_manifest` (210 rows) records every generated artifact (skill + knowledge)
  with a sha256, generated_at timestamp. Provenance preserved.
- `db/wks.db` is the canonical database (committed to the repo per .gitignore).
  `*.db`, `*.db-wal`, `*.db-shm` gitignored; `db/wks.db` itself committed.

## What is generated vs hand-authored
- CLASS.md, DIGEST.md, SKILL.md, HISTORY.md, HUNT.md = generated (reproduced from
  db + skillgen) — see each class dir root.
- `chains/*.auto.01.md`, `assessment/COMPETENCY.md`, topic files, scripts/agent.py
  = generated from templates with the shared boilerplate (sha ~54-copy match).
- `references/api-reference.md` under `<class>/references` and under the
  `<class>/<procedure>/references` variants = the SAME content duplicated in two
  on-disk locations (see `duplication_report.md`).

## Manual-edit detection
- Generated files MUST NOT be manually edited. The CI gate `wks.cli selftest`
  verifies canonical files are untouched by refused projections.
- No evidence of a generator being overwritten by a manual edit was found, BUT:
  - `skills/web/assessment` and `skills/web/topics` contain hand-authored files
    (e.g. `session-2026-10-04-harvest.md`, `refuted-claims.md`) layered ON TOP of
    generated pages. These are additive evidence, not overrides — confirm their
    content never claims to supersede the canonical CLASS.md.

## Determinism & reproducibility
- Generated artifact hashes in `projection_manifest` are sha256; `wks.cli selftest`
  (rc=0, ALL WKS GATE TESTS PASS) asserts idempotency ("a second identical refresh
  must change nothing") and that refused projections do not write anything.
- `python -m wks.domains --check` → `tree check: 0 problem(s)` — reproducible split.

## Defects
- (minor) `wks/migration_lock.py:167` and `wks/routing.py:217` leak db connections
  in test harnesses (ResourceWarning). No functional impact.
- Duplicated reference files: `<class>/references/api-reference.md` appears in BOTH
  a `references/` folder and a `<procedure>/references/` folder for the same class
  (12 pairs, exact SHA match). Prefer one canonical owner; the secondary is a
  "pointer/second copy".
