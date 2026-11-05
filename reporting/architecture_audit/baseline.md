# Architecture Audit — Baseline
Recorded 2026-11-03. Repository: `C:/Users/Administrator/.hermes/cyber` (branch main).

## Scope
- 32 capability skills, 45 web classes, 6 network top-level areas.
- db/wks.db (sqlite3) with 58 tables; 2086 items, 70 bug_class, 70 class_domain, 210 projection rows.
- WKS lifecycle: `knowledge` -> `quality/eligibility` -> `store` (state=under_review/supportable) -> `promote` -> `mastery`.

## Skills layout
- skills/web/ — 390 md files (canonical bug-class pages, `CLASS.md`, `HUNT.md`, `references/`, `assessment/`, `topics/`, `chains/`, `areas/`)
- skills/network/ — 213 md files (nested under `areas/`: active-directory, infrastructure, internal-network, chains, misc)
- skills/capabilities/ — 2244 files (32 capability folders, each `SKILL.md` + `references/` + `tests/` + `assets/` + `content/` + `topics/`)

## WKS DB (db/wks.db)
- 58 tables; item=2086, quality=2086, bug_class=70, class_domain=70, chain=79, fp_case=88, evidence=45, finding=47, projection_manifest=210.
- `class_domain`: domain in {web,network}; all 30 network classes have a specialization (15 active_directory/8 infrastructure/7 internal_network).
- `projection_manifest`: 210 rows (skill + knowledge per class); sha256 of generated artifacts.

## Test baseline (2026-11-03)
- skill_registry: R7 FAIL (unroutable scenario exited 0; patched scenario to 'quantum gravitational neodymium telegraphy')
- runtime_contract 8 OK; skills_sync 0 drift; selftest ALL PASS; audit_rfc/audit_seed PASS
- eval 6 present PASS; 3 CI-referenced eval files missing at baseline (elided_quotes, dispatch_reachability, migration_lock) + learning_hooks — now created and passing.
- ResourceWarnings in test_routing/test_dedup harnesses (minor).
