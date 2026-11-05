# Final Architecture — Cyber OS

## What each folder is
- `skills/web/` — canonical bug-class pages, the **web/API/client/identity/business/infra surface**,
  classified via `class_domain.domain='web'`. One canonical `CLASS.md` per class.
- `skills/network/` — internal-network, infrastructure, active-directory (specializations under the
  `network` surface, `class_domain.domain='network'`). Skills live under `<area>/` (active-directory/, etc.).
- `skills/capabilities/` — executable capability grid (facet axis): `api`, `identity`(authn+authz), `cloud`,
  `recon`, `offensive-testing`, `serverless`, etc. Each `capabilities/<name>/SKILL.md` is the operational playbook.
- `wks/` — the core engine (routing, taxonomy, skillgen, quality/eligibility, store, pipeline, dedup,
  migration_lock, verify_quotes, disproof, resolver, phasegen, etc.). `db/wks.db` is the canonical knowledge DB.
- `reporting/architecture_audit/` — this audit's deliverables.

## Routing pipeline
`bug_class` (surface) + `class_domain` (domain + specialization) -> `domain_of` -> `class_rel`/`class_split`
derive the on-disk folder (`skills/<web|network>/...`), which the router (`wks/routing.py`) uses.
`skillgen`/`taxonomy_write` project generated `SKILL.md` + `DIGEST.md` into the class dir; `projection_manifest`
records sha256 per artifact.

## Source of truth
WKS DB (`db/wks.db`) on-disk is canonical. `web/`+`network/` CLASS.md pages are canonical generated knowledge.
`capabilities/` playbooks are operational summaries (never canonical).

## Duplication policy (canonical-once + pointer-stub)
- Canonical home: one place per concept (CLASS.md for each class; shared refs under `web/<class>/references/`).
- Secondary copies become concise pointer stubs (12 reference-file mirror pairs documented).
- Deliberate de-duplication: pytest_cache boilerplate (test caching, gitignored), XSS shared reference corpus.

## Quality gates
- `skill_registry`: every skill a real file; every route -> registered skill; unroutable -> exit non-zero (R7).
- `test_wks.py` gate: unsourced stub never promoted; fabricated refs rejected; social sources blocked (2026-10-04 fixes).
- `test_routing.py` 74 scenarios; `test_eligibility.py` state-machine; `test_unified_ingest.py`; `test_dedup.py`.
- `wks.cli selftest`: idempotent generate, refused projections don't write (ALL PASS).
- `python -m wks.domains --check`: tree-vs-db consistency (`0 problem(s)`).

## Duplication vs capability vs class
- No content duplicate between web/capabilities. XSS pair `web/xss/SKILL.md` (ee40be8bd65b) !=
  `capabilities/xss/SKILL.md` (c187bd60d894) — intentional separation, not duplication.
