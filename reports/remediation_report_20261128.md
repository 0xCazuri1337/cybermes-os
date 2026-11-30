# Remediation report — master-prompt Phases 2–8 and 10

Date: 2026-11-28. Canonical root: `C:/Users/Administrator/.hermes/cyber`.
Gate: this lane started only after `reports/master_audit_baseline_20261128.md` was published. No commit, push, sync, canonical-knowledge deletion or authorization weakening was performed. Existing uncommitted work was preserved; every DB change was made after a WAL-safe backup.

## Phase 2 — Quality-score persistence (IMPLEMENTED / TESTED)

- Root cause reproduced (red witness, exit 1): `quality.assess` computed ten non-zero dimensions; the five-argument `store.set_state` stored all ten as 0.0. `assess_all`, `pipeline.ingest_claim` and `orch.selfaudit._f_knowledge_gate_alive` all used that path.
- Changes: `wks/store.py:set_state` accepts `dims`, `dims_state`, `provenance`, `assessed_at`; validates exactly ten keys in 0..1 and refuses a score that disagrees with the weighted vector; legacy callers preserve an existing COMPUTED flag. `wks/quality.py` adds `QUALITY_ENGINE_VERSION`, `persist()` and `verify_persistence()`; all three write paths now call `persist()`. `wks/schema.sql` adds `dims_state` (`UNCOMPUTED|COMPUTED`) and `dims_provenance` with an index.
- Migration: `wks/quality_migration.py` `up`/`down`, migration lock + ledger `quality_dimension_migration`, additive `ALTER TABLE`, no backfill of invented scores. Ledger recorded `review:GATE-QDIMS-20261128 owner reviewed …`. Down refuses while COMPUTED rows exist unless explicitly forced on a copy.
- Backups: `db/wks.db.before-quality-dims-20261128T173829Z` (SHA256 `96085222f6f76f3a0a3208831ed7d7270588e3db03b7d4d74381387009140d15`, integrity ok, 2,921 items) and `db/wks.db.before-index-repair-20261128T174842Z` (SHA256 `99754415253db7f7a83bc4e528c9cb2afe6642f900c50692ee8be417f0c8a64a`).
- Preservation check: all 2,921 pre-existing quality rows matched the backup on all ten dimensions, score, state, reasons and timestamp; 0 mismatches. The migration only changed schema shape.
- Re-gate: `python -m wks.regate --apply --out reports/quality_dim_remediation_20261128.json` over 2,342 active items: **reassessed 2,341, rejected 1, downgraded 0, pending 0, unable 0**; states after: 2,323 high_confidence, 18 supported, 1 rejected.
- Read-back: 2,342/2,342 COMPUTED vectors re-assessed at their recorded timestamp; **0 mismatches**, 0 NULL or out-of-range dimensions, 0 all-zero COMPUTED vectors; all carry provenance `wks.quality.assess/v2`. The remaining 579 rows are superseded history and stay `UNCOMPUTED` — a historical zero was not invented into an assessment.
- Gate integrity: reviewed diff of `wks/config.py`, `wks/quality.py`, `wks/schema.sql`, `wks/taxonomy.py`, `wks/store.py`, `wks/domains.py`; fingerprints re-baselined with the recorded reason. `orch.cli audit` then reported healthy 21/21, thresholds unchanged.
- Tests: `eval/test_quality_persistence.py` 8 passed; red witness exit 1 before the fix, green exit 0 after.

## Phase 3 — Admission metrics and detectors (IMPLEMENTED / TESTED)

- `wks/admission.py` computes exact duplicates (normalised hash), bounded semantic candidates (token Jaccard, review-only), source-ref state (MISSING_FIELD vs EMPTY_FIELD vs PRESENT), truncation, domain candidates, contradiction candidates and a quarantine plan. It never merges or rewrites a record.
- Recomputed canonical population (2,342 active items, `reports/admission_metrics_20261128.json`): source_refs PRESENT 2,342; truncated 8; unique hashes 2,338; 4 exact duplicate groups (largest 2); 2 semantic candidates; unresolved domains 0; confidence mean 0.875, median 0.8815; median claim length 194.
- The archived 512-entry corpus (`reports/admission_metrics_htb512_20261128.json`) has `source_refs` absent in **all 512** records — MISSING_FIELD, not empty. The baseline's "349/636 empty source_refs" and the other six 636-unit figures were **NOT REPRODUCED** by the baseline audit and are not quoted as current facts.
- Quarantine: 214 unique candidates appended to `quarantine` (`table_name=admission_candidate`): 200 contradiction candidates (bounded), 8 truncated, 4 exact duplicates, 2 semantic candidates. Re-run inserted 0 (`idempotent: true`). Item count stayed 2,921; no merge, dedup flag or claim was changed by this path.
- Tests: `eval/test_admission.py` 6 passed.

## Phase 4 — Derived-index integrity (IMPLEMENTED / TESTED)

- The claimed "35 orphan knowledge-index entries" was **NOT REPRODUCED** in the baseline; the only stored 35 is a stale dependency-graph `unresolved_ref_count`. Actual canonical defect: 5 dangling `item_source` links for items 1959–1963 plus their citations.
- `wks/index_integrity.py` audits orphan citations, FTS/quality/class_domain/conflict/chain references; repair quarantines each orphan citation verbatim, re-checks under the write that the item is still absent, removes only that dangling link, and rebuilds FTS from canonical items. It never deletes an `item`, `source`, `quality` or `conflict` row.
- Applied once: 5 quarantined, 5 links removed, index consistent; second run 0 quarantined / 0 removed / idempotent (`reports/index_integrity_repair_20261128.json`). FTS 2,921 rows = 2,921 items; 0 FTS orphans/missing; 0 quality orphans; 0 invalid class_domain, conflict or chain_step references.
- Tests: `eval/test_index_integrity.py` 3 passed.

## Phase 5 — Taxonomy, counts and maturity (IMPLEMENTED / TESTED; STORED COLUMN PARTIAL)

- `wks/taxonomy_reconcile.py` publishes explicit definitions, a per-class cross-reference and objective maturity checks (`reports/taxonomy_reconciliation_20261128.json`): 70 `bug_class` rows; 70 `COMPETENCY.md` files on disk; 54 = 38 existing + 16 proposed in a planning corpus; 485 = stale 2026-11-05 inventory artifact; 105 SKILL.md (40 web / 30 network / 35 capabilities); 70 generated; 0 hunt-named skills under `skills/`; 35 stale unresolved dependency refs. 70 classes and 70 `class_domain` rows.
- Objective criteria require: on-disk methodology and skill files, ≥12 active items, ≥4 gated items with COMPUTED dimensions, ≥2 FP rules, ≥1 chain, all 12 sections, resolvable dependencies. Result: **0 mature / 70 researching**; legacy `bug_class.status` still reads 70 mature. The published report supersedes the stored claim; rewriting the stored column and its sync path is recorded as PARTIAL, not done, to avoid changing gate semantics without a further reviewed fingerprint.
- Tests: `eval/test_taxonomy_reconcile.py` 4 passed.

## Phase 6 — Skill units (IMPLEMENTED / TESTED; SECTION UPGRADE PARTIAL)

- `wks/skill_audit.py` validates all 105 units against the 12 canonical sections using explicit, named synonyms, gate coverage, status vocabulary (`READY`, `METHODOLOGY_ONLY`, `CHECKLIST`, `SKELETON`) and dependency refs; it is a measurer, not a promoter. Observed: 82 CHECKLIST, 18 METHODOLOGY_ONLY, 5 SKELETON, **0 READY**; 24 without an integrated gate; 31 unresolved dependency refs; 5 stub-like.
- Root causes fixed in the generator: `wks/skillgen.py` now emits `can_authorize: false` and `execution_allowed: false` in frontmatter and no longer crashes on an unmapped class (`None / "HUNT.md"` raised TypeError; `except NameError` could not catch it). `wks/skill_upgrade.py` added the two flags additively to all 105 existing SKILL.md files without rewriting any section or status. Re-audit: 0 missing auth flags; status distribution unchanged.
- The 12 canonical section headings are not yet present in generated skills: they use equivalent headings (`Validation bar`, `Evidence requirements`, …). Filling genuinely absent sections (Remediation, Gaps, Provenance) with real sourced content requires knowledge the corpus does not yet contain, so no stub sections or fake promotions were added. This is recorded as PARTIAL.
- Tests: `eval/test_skill_governance.py` 4 passed.

## Phase 7 — Learning-to-skill sync (IMPLEMENTED / TESTED)

Read-only lane findings were reproduced and fixed at root:
- `orch/lifecycle.py`: an inferred legacy `validated` state with no `finding_state` row took the no-op branch before the promotion gate; now the gate runs for inferred states. `queue_revalidation` uses a unique key and plain INSERT; two queues for one finding produce two rows with both reasons intact.
- `learning_engine/engine.py`: `after_triage` applied its score delta on every repeated call (0.6 → 0.1 → 0.0 from one feedback row); it now applies once per feedback key. A rejected/ineligible lesson also updates `finding_lesson.outcome='rejected'` under the ORCH owner.
- `orch/feedback/maturation.py`: `create_promotion_request` no longer INSERT OR REPLACEs a decided request back to PENDING; proposal fields update while pending, decided requests are immutable.
- `learning_engine/engine.py:approved_skill_target` + `update_hook`: a skill refresh now requires a maturation record at APPROVED_PROMOTION/VERSIONED_UPDATE with a recorded approver for the **matching** class `skill_ref`, no contradictory PENDING request, and a successful lesson→corpus projection. Unapproved writes and mismatched skill refs fail closed.
- `orch/learning_bridge.py`: `_link_lesson` no longer rewrites `recorded_at` on repeat calls.
- Tests: `eval/test_learning_sync.py` 6 passed; direct-run `eval/test_learning_e2e.py` PASS=54 FAIL=0 after its fixture was repaired to seed an approval and assert the unapproved refusal.

## Phase 8 — Discovery, loading, routing and fail-closed (IMPLEMENTED / PARTIAL)

- `orch/skill_resolver.py` failed with an uncaught exception when the registry loader itself failed; it now returns a deferred, `ok=False` verdict like a missing registry. `resolve_for_surface` was exercised against the real registry: it selects a class/domain route, reads the file, records sha256/bytes/head, and defers unreadable or missing skills.
- Tests `eval/test_skill_routing_integration.py` 5 passed: scenario derivation (class → domain → signals), content actually loaded and recorded, unreadable skill deferred, registry failure fail-closed, and loading does not grant scope (0 grant rows).
- A bounded retry of the routing research lane (after the first attempt hit HTTP 429) confirmed multi-skill `resolve_for_hunt`: 2 skills applied across 2 surfaces, 2 recorded resolution rows, all applied=1, no scope/grant writes. It also confirmed `LoadPlanner.plan` orders dependencies before dependents and reports missing refs and cycles explicitly.
- It REFUTED the "never claims complete with an unloadable dependency" edge case: a dependency edge to a path absent from the inventory was only recorded in `skipped` while the manifest stayed `status=ok`. Fixed in `orch/loadplan/planner.py`: any `unresolvable` skip now sets `status=degraded`. Regression `eval/test_loadplan_failclosed.py` (2 passed), including a clean-manifest control.
- PARTIAL / NOT VERIFIED here: >1 skill resolved *per single surface* (the resolver applied one per surface at `limit=4`) and every competency-to-skill pairing were not exhaustively exercised. Discovery, loading, execution and authorization remain separate operations; no authorization gate was loosened.

## Phase 10 — Tests, isolation and evidence (IMPLEMENTED / TESTED)

- Two full-suite-only defects were found and fixed at root:
  1. `eval/test_unified_architecture.py` relied on a leaked `WKS_ROOT`; it now passes the real project root explicitly to `LoadPlanner(ROOT)` / `DelegationPlanner(ROOT)`. 13 errors/3 failures → 24 passed.
  2. `wks/ownership.py` keyed installed authorizers by connection `id` only; a recycled id restored a stale authorizer onto a new connection, causing "not authorized" in later tests. `_INSTALLED` now stores the connection object and identity is checked; real restrictions are still enforced. New regression `eval/test_ownership_id_reuse.py`.
- Final results after all addendum fixes: `python -m pytest -q eval/` → **255 passed, 0 failed, 0 errors** (exit 0, 42.97 s). `python -m wks.cli selftest` → ALL WKS GATE TESTS PASS (exit 0). `python -m orch.cli audit` → healthy 21/21 (exit 0). `python -m wks.cli metrics` → exit 0, 2,342 items (frozen snapshot, integrity ok). `eval/test_learning_e2e.py` → 54/0. Canonical DB `PRAGMA integrity_check` → ok; 2,921 item rows unchanged from both backups.
- New/updated tests: `test_quality_persistence`, `test_admission`, `test_index_integrity`, `test_taxonomy_reconcile`, `test_skill_governance`, `test_learning_sync`, `test_skill_routing_integration`, `test_ownership_id_reuse`, plus repairs to `test_learning_e2e` and `test_unified_architecture`.

## Addendum — late skill/taxonomy research lane (read-only, returned after the report)

An independent read-only lane confirmed the published provenance: 485 is a stale inventory artifact (REFUTED as a current count), 105 SKILL.md is CONFIRMED (35 capabilities / 30 network / 40 web), 70 generated files are CONFIRMED, 54 competencies and 54 hunting skills are historical/NOT REPRODUCED. It also found that the historic 259 ungated / 59 stub / 11 naming-mismatch / 35 missing-dependency figures came from an uncommitted one-off scan; its own current-tree heuristic found 5 ungated and 5 stub-like files, 0 hand-authored naming mismatches and no committed dependency detector. That differs from this lane's audit (24 without an integrated gate, 31 stale-graph dependency refs) because the heuristics and denominators differ; both are reported rather than collapsed into one number. Before this remediation the lane found no module owning the four-level status vocabulary, the 12-section schema or the two authorization flags — those are now owned by `wks/skill_audit.py`, `wks/skill_upgrade.py` and `wks/skillgen.py`, with no skill promoted.

That lane also found three legacy repair tools calling the five-argument `store.set_state` after `quality.assess`, which would discard computed dimensions on their next run. Fixed to call `quality.persist`: `tools/link_reviewed_second_sources.py`, `tools/repair_cve_templates.py`, `tools/repair_subdomain_takeover_quotes.py`. Regression: `eval/test_quality_persistence.py::test_legacy_tools_do_not_drop_gate_dimensions` scans `tools/*.py` and fails if the old call returns. `python -m py_compile` passed on all three; full suite re-run after this change is recorded below.

## Not checked

- No live network egress, real authorized hunt, or external registry: all operational probes used isolated in-memory/temp databases, the canonical read-only store or local skill files.
- Objective maturity column rewrite (`bug_class.status`) not applied; the published reconciliation report is the authoritative distribution.
- The 12 canonical section headings were not backfilled into 105 skill files; synonyms were mapped and gaps reported instead of fabricating content.
- Legacy 579 superseded quality rows remain UNCOMPUTED by design; they were not re-assessed or deleted.
- Sub-agent delegation and >1 skill per single surface were not exercised; WSL/Linux execution was not exercised in this lane.
- The first routing research lane failed on HTTP 429; the bounded retry completed and its findings (including the fail-open dependency defect) are incorporated above.
- All three research lanes ultimately returned: learning-sync, skill/taxonomy census, and the bounded routing retry. Their findings are reflected above; a failed first routing attempt produced no evidence and was replaced by the retry.
