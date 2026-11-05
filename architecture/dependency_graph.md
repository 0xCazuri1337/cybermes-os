# Architecture Dependency Graph — Cyber OS

## Scope
This is the dependency graph for the Cyber OS architecture (the canonical bug-hunting curriculum). It is derived from the on-disk tree, the WKS knowledge DB (`db/wks.db`, 72 tables), and the routing/skill-generation code in `wks/`. It is the graph behind `reporting/architecture_audit/final_architecture.md`.

## Three axes (no content duplicate across axes)

```mermaid
graph TD
  subgraph AXIS_SURFACE["Surface / domain axis (what layer the flaw is on)"]
    WEB["skills/web/  -- 390 files, all CLASS.md / SKILL.md (surface=web)"]
    NET["skills/network/  -- 213 files, internal-network / AD specializations (surface=network)"]
  end
  subgraph AXIS_CAP["Capability / facet axis (how to test)"]
    CAP["skills/capabilities/  -- 2244 files, 1287 md, facet grid: api, identity, cloud, recon, offensive-testing, serverless, ..."]
  end
  subgraph AXIS_CORE["Core + canonical knowledge (the WKS engine)"]
    WKS["wks/  -- code: routing, taxonomy, skillgen, quality, store, pipeline, dedup, migration_lock, verify_quotes, disproof, resolver, phasegen"]
    DB["db/wks.db  -- canonical knowledge DB, 72 tables"]
  end
  subgraph AXIS_ARTIF["Audit deliverables"]
    REP["reporting/architecture_audit/  -- final_architecture / duplication_report / final_score"]
  end
```

## Dependency edges (the graph)

```mermaid
graph LR
  B[bug_class: surface, cwe, owasp] --> CD[class_domain: domain + specialization]
  CD --> DOMAIN-of
  DOMAIN-of -->|"derives on-disk folder"| F[skills/<web|network>/<area>/]
  F -->|skillgen+taxonomy_write| SK[SKILL.md + DIGEST.md]
  SK --> PM[projection_manifest: sha256 per artifact]
  PM --> DB
  CD -->|class_rel / class_split| F
  SK --> SR[skill_registry: every route -> registered skill]
  SR -->|unroutable -> exit non-zero (R7)| ROUTER[wks/routing.py]
  ROUTER --> DB
  QUAL[wks/quality.py] -->|gate_fingerprint| DB
  TEST[test_wks.py / test_routing.py / test_eligibility.py / test_unified_ingest.py / test_dedup.py] -->|CI gates| WKS
  REP --> REP2[reports: architecture / duplication / rubric]
```

## Source of truth
- `db/wks.db` on-disk is the canonical knowledge store (bug_class, item, source, quality, chain, chain_step, chain_edge, conflict, fp_case, task, run, routing_decision, projection_manifest, class_domain, dedup_decision, route, ... + 5 FTS tables + sqlite_sequence = 72 tables).
- `web/` / `network/` `CLASS.md` pages are canonical generated knowledge.
- `capabilities/` playbooks are operational summaries — never canonical.

## Duplication policy (canonical-once + pointer-stub)
- One canonical home per concept (`CLASS.md` per class; shared refs under `web/<class>/references/`).
- Secondary copies become concise pointer stubs (the api-reference mirror pairs under `capabilities/*`).
- `pytest_cache` boilerplate (gitignored) and the XSS shared-reference corpus are deliberate de-duplication.

## Quality gates
1. `skill_registry`: every skill a real file; every route registered; unroutable → exit non-zero.
2. `test_wks.py`: unsourced stub never promoted; fabricated refs rejected; social sources blocked.
3. `test_routing.py` (74 scenarios); `test_eligibility.py` (state machine); `test_unified_ingest.py`; `test_dedup.py`.
4. `wks.cli selftest`: idempotent generate; refused projections do not write.
5. `python -m wks.domains --check`: tree-vs-db consistency (0 problems).
