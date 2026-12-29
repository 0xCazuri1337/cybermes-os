# PHASE 2 — REVISION 2 REVIEW

**Date**: 2026-11-30
**Stage**: B — Runtime Architecture & Contracts Design
**Revision**: 2 (corrects Revision 1 per the R2-01..R2-09 list)
**Baseline inspected**: `cyber-v3/db/v3_wks.db` (79 user tables, Phase 1 snapshot), read-only
**Status**: COMPLETE — documentation-only correction; no implementation or database writes.

---

## 1. What changed between Revision 1 and Revision 2

Revision 1 (already correcting Revision 0) fixed the Python shadowing names, the eligibility `all(checks)` tuple bug, the SQLite isolation-level wording, and the contradictory `quality_gate` vs `quality_gate_definition` table naming. Rev 2 (R2-01..R2-09) closes the remaining defects: crash recovery completeness, the apply-protocol fragmentation, target identity, snapshot immutability, version initialization, three-valued eligibility, source independence, authority tiers, and the JSON Schema validation policy.

---

## 2. R2 issue register

Each entry lists the original defect, the correction, the exact sections changed, and any unresolved limitation.

### R2-01 — Crash-safe Markdown/SQLite recovery

- **Original defect**: Rev 1 defined only a 4-row recovery matrix and declared `pending_file_write.state='staged'` → finalize-safe after replace, which is unsafe because the target may already contain new content while the DB still says `staged`. It also never specified how a pending row identifies its proposal, target, or pre-snapshot.
- **Correction**: New §7.2 defines a full 10-row crash-recovery matrix; new R2-01 rules require inspecting target/temp/expected/pre-snapshot hashes before any decision; new §7.2.5 makes `pending_file_write.proposal_id` + `target_entity_type`/`target_entity_id` (or `target_path`) + `pre_snapshot_id` the recoverable key for every non-committed operation.
- **Sections changed**: Runtime Design §10 (new), §7.2 (recast); Contracts §7.2 (recast), §7.2.4–7.2.5; Revision 2 Review §5.
- **Unresolved limitation**: the exact recovery *implementation* (functions in `sqlite_store`/`versioning`/`audit`) belongs to Stage C; this Revision 2 only specifies the protocol and its idempotency.

### R2-02 — One unified apply protocol

- **Original defect**: Rev 1 described Apply in two places (Contracts §5.2 as one DB transaction; Contracts §7 as a separate staged file-write transaction) with no single source of truth, risking conflicting state descriptions.
- **Correction**: New §5.2 defines one authoritative 9-step Apply Protocol with named commits (`txn-G/I/F/S/R`), an explicit commit map, a case matrix (SQLite-only / Markdown-only / combined / item / skill-capability), and §5.2.4 defining rollback as a post-commit new transaction. §7.1 maps the same steps onto the Markdown/SQLite protocol.
- **Sections changed**: Runtime Design §9 (new); Contracts §5.2, §5.2.2–5.2.4 (recast), §7.1 (recast); §7.2 retained from Rev 1; Revision 2 Review §4.
- **Unresolved limitation**: the `txn-R` rollback path is not executed here; Stage C implements and tests it.

### R2-03 — Stable target identity for all entity types

- **Original defect**: Rev 1 used `improvement_proposal.target_id INTEGER NOT NULL` and `content_snapshot.entity_id INTEGER`; insufficient for Markdown files / Skills / Capabilities whose identity is a canonical path, and the two fields could not express both DB and path identities without ambiguity.
- **Correction**: New §2.3/§9 target identity model using `target_entity_type` + `target_entity_id` (DB entities) OR `target_entity_type='markdown'` + `target_path` (non-polymorphic). New `target_registry` table with `target_entity_type`/`target_entity_id`/`target_path`/`created_at`/`actor`; `pending_file_write` expanded with proposal_id, pre_snapshot_id, tmp_path, expected_sha, state. Path traversal and case rules documented in the Contracts table.
- **Sections changed**: Runtime Design §3.3.7; Contracts §2.3 (DDL + R2-03 block), §9; Revision 2 Review §4.
- **Unresolved limitation**: `target_registry` FK fallbacks are documented for clarity only; whether `markdown` gets a real integer PK in a future `markdown_registry` refactor is an open V3 design question, not a Rev 2 blocker.

### R2-04 — Enforce snapshot immutability

- **Original defect**: Rev 1 declared `content_snapshot` immutable but enforced nothing in DDL; a buggy application could UPDATE/DELETE a snapshot.
- **Correction**: Proposed DDL now documents INSTEAD OF/BEFORE `UPDATE`/`DELETE` triggers on `content_snapshot` that `RAISE(ABORT)`. Corrections are always a *new* snapshot. Indefinite retention, unprunable referenced snapshots, backup/archival requirements, and a `sha256`-based integrity verification procedure are all stated.
- **Sections changed**: Runtime Design §3.3.1 (immutability note); Contracts §2.3 (comment), §4.2; Revision 2 Review §4.
- **Unresolved limitation**: the `BEFORE UPDATE` semantics for a version *pointer* table (`item.version`) are intentionally separate from snapshot immutability; the item-version consistency check in R2-05 is documented in prose, not in a trigger.

### R2-05 — Safe initial version state

- **Original defect**: Rev 1 proposed `item.version TEXT DEFAULT 'v0.0.0-00000000'`, which is a fake hash and contradicts the content-addressed snapshot design.
- **Correction**: R2-05 sets `item.version TEXT DEFAULT NULL`, initializes the 2,921 existing items without changing their content (NULL is the valid initial state), assigns the first real version only when a matching post snapshot exists, and requires SHA8 to come from the actual stored `content_sha256`. Stale version pointers escalate; no migration is executed in this revision.
- **Sections changed**: Runtime Design §5 (retention + R2-05 block); Contracts §6.1 (R2-05); Revision 2 Review §4.
- **Unresolved limitation**: `item.version` consistency is a runtime check, not a DB constraint (allowed by the requirement to avoid destructive validation).

### R2-06 — Correct eligibility types and three-valued evaluation

- **Original defect**: Rev 1 declared `checks: dict[str, bool]` while its own evaluator allowed `None` for unknown results, silently conflating FAIL and ESCALATE.
- **Correction**: New §5.1 replaces the dict with explicit values `PASS | FAIL | ESCALATE`; requires all PASS for eligibility; any FAIL blocks; any ESCALATE blocks automatic application; defines SG004 open-conflict → ESCALATE (not a mixture); defines engine error → ESCALATE, never PASS/FAIL; adds four test specifications for all-pass, single-failure, unknown-escalation, and mixed/error outcomes; and mandates consistent PASS/FAIL/ESCALATE terminology across eligibility, gate evaluation, proposal states, and audit actions.
- **Sections changed**: Runtime Design §4.3, §4.4; Contracts §5.1 (recast), §4.4; Revision 2 Review §3.
- **Unresolved limitation**: the Stage C implementation of these semantics remains to be written; the test specs are contractual.

### R2-07 — Source independence implementable

- **Original defect**: Rev 1 listed source-independence factors but left them as descriptive prose.
- **Correction**: New §4.4 (and Contracts §4) define a deterministic, implementable contract: normalized source identity, versioned organization-alias mapping, registrable-domain resolution, publisher normalization, syndication detection, identical-content-hash handling, unknown-ownership behavior, manual override + audit, and idempotence guarantees. Two domains are independent only when their owning organizations differ; unknown ownership never counts as corroboration.
- **Sections changed**: Runtime Design §4.4; Contracts §4 (semantics clarifications); Revision 2 Review §4.
- **Unresolved limitation**: the alias table and registrable-domain resolver are implementation, not design — Stage C.

### R2-08 — Authority tiers precisely

- **Original defect**: Rev 1 referenced `authority >= tier-2` without a mapping, and the real `source.authority INTEGER` is not documented in V2.
- **Correction**: New §4.4 (and Contracts §4) define the numeric tier scale (0 unknown, 1 unverified, 2 registry/collector-authoritative, 3 publisher-verified, 4 institutional), list the source properties that determine a tier, state that `source.authority` is an existing column whose scale V2 does not formally document, and mark the discovered gap as a versioned mapping proposal requiring explicit approval before implementation. Authority ≠ independence; the two gates (SG001, SG002) remain distinct.
- **Sections changed**: Runtime Design §4.4; Contracts §4 (SG001 note); Revision 2 Review §3.
- **Unresolved limitation**: the numeric scale and `source.authority` semantics need V2 confirmation — do not implement until the V2 source says otherwise.

### R2-09 — Complete JSON Schema validation policy

- **Original defect**: Rev 1's schema gave `additionalProperties`/`required`/`unknown-field` no policy, and did not say how schema versions are tracked or how generated JSON stays a projection.
- **Correction**: New §13 defines `additionalProperties: false` for the knowledge-item projection and every generated record schema, nullable-field unions, schema-versioning rules, unknown-field rejection with reporting, URI-format validation via `FormatChecker`, separate schemas per entity type, schema-migration auditing, and regeneration-only rules for JSON.
- **Sections changed**: Contracts §13 (new); Runtime Design §2.2 (cross-ref); Revision 2 Review §4.
- **Unresolved limitation**: generated-JSON `additionalProperties: false` may reject future optional fields; schema-change approval is part of Stage C's migration gates.

---

## 3. Cross-document consistency

The three Revision 2 documents agree on:

- Module architecture (15 modules + `__init__.py` = 16 files)
- Format ownership: Markdown / SQLite / YAML (descriptors) / JSON (generated projection) / SQLite target identity
- Target identity model and the `pending_file_write` key columns
- Snapshot schema + immutability trigger contract
- Apply protocol steps and commit mapping
- Crash-recovery matrix (§7.2.4)
- PASS/FAIL/ESCALATE eligibility semantics
- 10-gate semantics and groups
- `item.version` NULL initialization
- Audit chain and triggers
- Additive-only migration boundary

No competing definitions of the same protocol exist.

---

## 4. Verification evidence (read-only, executed 2026-11-30)

| Check | Result |
|---|---|
| `PRAGMA integrity_check` | `ok` |
| User tables (`sqlite_master`) | 79 |
| `item` rows | 2921 |
| `source` rows | 1385 |
| `evidence` rows | 246 |
| `quality` rows | 2921 |
| `conflict` rows | 199 |
| Phase-2 tables present (`improvement_proposal`/`audit_log`/`markdown_registry`/`target_registry`) | none (additive only) |
| V2 files / DBs changed | none |
| Python implementation files created | none |
| Migrations executed | none |
| All three Revision 2 documents exist | §14 — yes (Runtime Design, Contracts, Revision 2 Review) |

Note: these checks are executed; the three-document consistency is asserted in §3 and must be re-checked by the Stage C test suite. The proposed triggers, schema, and recovery protocol are design contracts only, not yet runtime-verified.
