# Phase 3A — Migration Mapping

## CyberMes V3

**Date**: 2026-12-01
**Phase**: 3A Architecture & Migration Readiness Assessment

---

## 1. V2-to-V3 Content Category Mappings — Three-Operation Separation

The following mappings define three **independent operations**. No operation assumes the others; each is idempotent and can be run alone or in sequence.

### 1A. Existing Structured Records — Database Snapshot Reconciliation

| Aspect | Action | V3 Behavior |
|--------|--------|-------------|
| **Identity** | Reconcile V3 records against V2 snapshot identity (`item:<id>`, `source:<id>`, `evidence:<id>`) | Preserve existing V3 IDs; never reassign from V2 |
| **Change Detection** | Compare V2 snapshot hash vs current V3 record | If V3 record matches V2 snapshot → no action; if changed → escalate to `revalidation_queue` |
| **Missing Records** | Check V3 for rows absent from V2 snapshot | Insert only records proven absent from V3 (Operation 1C); do not blindly reinsert V2 data |
| **Relationships** | Verify foreign-key integrity (item→source, item→evidence) | Preserve existing relationships; do not auto-repair broken links |
| **Rollback** | Per-item snapshot restore from `content_snapshot` | Restore Markdown + SQLite record from pre-migration snapshot; audit_log entry recorded |

**Key Rule**: Operation 1A never blindly copies V2 tables into V3. It only reconciles, detects changes, and preserves existing V3 identities.

### 1B. Authored Filesystem Content — Markdown Migration

| Aspect | Action | V3 Behavior |
|--------|--------|-------------|
| **Source Location** | `knowledge/`, `skills/`, `CONTROL/`, `wks/methodology/` | Eligible content migrated to `markdown/canonical/` or `markdown/historical/` |
| **Transformation** | Extract prose; add frontmatter (`title`, `domain`, `version`, `knowledge_refs`) | Markdown prose is authoritative; SQLite record is derived cache |
| **Identity** | Content hash (sha256) of authored prose | `target_registry.id` = `markdown:<hash>`; preserves content identity independent of V2 item.id |
| **Provenance** | Source URLs in original content | Preserved in `source` table via `item_source` links; never assumed from V2 snapshot |
| **Linking to Structured Records** | Each Markdown file linked to existing V3 item via `item_source` | If item exists → link; if not → create new item (Operation 1C) with content hash as identity |
| **Rollback** | content_snapshot restore + audit_log entry | Restore Markdown from snapshot; SQLite record recomputed from restored Markdown |

**Key Rule**: Operation 1B migrates authored content into Markdown, links to existing structured records where identity matches, and creates new records only when content hash has no V3 counterpart.

### 1C. New Structured Records — Idempotent Insertion

| Aspect | Action | V3 Behavior |
|--------|--------|-------------|
| **Insert Condition** | Only where record proven absent from V3 | `SELECT COUNT(*) FROM item WHERE ...` = 0 before insert |
| **Identity** | Content hash (sha256) for authored; V2 PK preserved where identity established | New records use content hash as primary identity; V2 `item.id` preserved only where identity mapping exists |
| **Foreign-Key Relationships** | Explicitly set; validate against existing V3 rows | `item_source`, `evidence` links validated before insert; orphans escalated |
| **Idempotent Re-run** | Same operation safe to repeat | No duplicate rows; UNIQUE constraints on hash/identity columns prevent re-insertion |
| **Conflict Handling** | If V3 row exists with different hash → escalate to `revalidation_queue` | Do not auto-merge; human review required |

**Key Rule**: Operation 1C inserts structured records **only** where V3 has no existing counterpart. Uses content hash as identity. Idempotent — safe to re-run.

### 1.1 Knowledge Articles → V3 Knowledge (revised with 1A/1B/1C)

| Aspect | Operation | Notes |
|--------|-----------|-------|
| Authored prose | 1B: Extract to Markdown + frontmatter | Markdown authoritative; DB derived |
| V2 item.id preservation | 1A: Reconcile identity mapping | Preserve where identity mapping exists; new items use hash |
| V2 item_source links | 1A: Reconcile existing links | Preserve; if missing → 1B creates link from Markdown provenance |
| Evidence records | 1A: Reconcile; 1C: Insert if absent | Same PKs preserved where possible |
| Quality gates | 1A/1B/1C: All apply post-migration | V3 gates applied after each operation |

### 1.2 Research/Learning Notes → V3 Historical (corrected)

| Aspect | Determination | V3 Behavior |
|--------|---------------|-------------|
| **Known research note with verified source** | Source metadata present + quality gates pass | `HISTORICAL` — migrate as historical (read-only) |
| **Known research note without verified source** | No source metadata or gates fail | `UNMAPPED` — require escalation before classification |
| **Learning note (skill/capability related)** | Linked to skill/capability with valid metadata | Retain as knowledge (not historical) if quality gates pass |
| **Ambiguous or unknown status** | No clear source metadata or lifecycle signal | `UNMAPPED` — do not auto-classify as HISTORICAL; require escalation |
| **Direct copy with frontmatter** | Only if status determinable from frontmatter + source | Mark as historical ONLY if status confirmed; otherwise UNMAPPED |

**Key Rule**: Research/learning notes are **not** automatically HISTORICAL. Classification depends on verified source metadata and content status. Unknown/ambiguous → UNMAPPED or escalation.

### 1.3 Methodologies/Procedures → V3 Knowledge

| Aspect | Operation | Notes |
|--------|-----------|-------|
| Source location | `skills/`, `CONTROL/`, `wks/methodology/` | Same 1A/1B/1C operations apply |
| Transformation | Extract procedure text → Markdown + frontmatter | 1B: Markdown authoritative |
| Identity | Content hash + skill/capability ID | 1C: Insert only if hash absent from V3 |
| Original ID preservation | Where identity mapping established | 1A: Preserve V2 ID where mapping exists |

### 1.4 Evidence/Source Records → V3 Evidence/Sources (revised)

| Aspect | Operation | Notes |
|--------|-----------|-------|
| **Existing V3 records** | 1A: Reconcile against V2 snapshot | Preserve IDs; detect changes; never blindly reinsert |
| **New evidence/source rows** | 1C: Insert only where absent | Content hash as identity; FK relationships validated |
| **D7 fail-safe** | All source authority gates escalate | SG001-SG003 return `escalated` until D7 resolved |

### 1.5 Skills → V3 Skills (revised with 1A/1B/1C)

| Aspect | Operation | Notes |
|--------|-----------|-------|
| Skill files (1572) | 1B: Migrate eligible to `markdown/skills/` | Frontmatter parsed; identity = content hash |
| V3 skill system | Not yet present | DEFERRED to Phase 3D; 1C inserts only where V3 counterpart absent |
| Identity | Content hash | New skills use hash; existing V3 skill IDs preserved by 1A |

### 1.6 Capabilities → V3 Capabilities (revised with 1A/1B/1C)

| Aspect | Operation | Notes |
|--------|-----------|-------|
| Capability files | 1B: Migrate eligible to `markdown/capabilities/` | Same operations as skills |
| V3 capability system | Not yet present | DEFERRED to Phase 3D |

### 1.7 Historical/Superseded Content → V3 Historical

| Aspect | Action | V3 Behavior |
|--------|--------|-------------|
| Source location | `knowledge/activity/`, `.versions/`, `.staged/` | Same 1A/1B/1C operations; status=HISTORICAL if eligible |
| Transformation | Direct copy to `markdown/historical/` | Read-only after migration |
| Status determination | Via verified source metadata | Not auto-HISTORICAL (see 1.2 correction) |

### 1.8 Quarantined Content → V3 Quarantined (strengthened)

| Aspect | Action | V3 Behavior |
|--------|--------|-------------|
| **Source location** | `quarantine` table (794 rows) | Quarantined items identified |
| **Transformation** | Direct copy to `markdown/proposals/` with `quarantined` flag | **Isolated** — see Section 3 |
| **Status** | QUARANTINED | **Must not** enter active knowledge retrieval, skill loading, or capability execution |
| **Key Isolation Rules** (see Section 3) | — | Quarantined content excluded from all active systems |

---

## 2. Migration Eligibility States

| State | Migration | Improvement | Activation | Description |
|-------|-----------|-------------|------------|-------------|
| `READY_FOR_MIGRATION` | YES | Optional | After migration + gates | Content passes all quality gates |
| `NEEDS_IMPROVEMENT` | Deferred | Required first | After improvement + gates | Content fails quality gates |
| `DUPLICATE` | Skip | N/A | N/A | Duplicate of existing content |
| `CONTRADICTORY` | Escalate | Human required | Blocked | Unresolved contradiction |
| `HISTORICAL` | YES (as historical) | No | No | Superseded content |
| `REJECTED` | No | No | No | Failed quality assessment |
| `QUARANTINED` | Yes (quarantined) | No | No | Quarantined in V2 — isolated in V3 |
| `UNMAPPED` | No | No | No | Cannot be safely mapped |

---

## 3. Quarantine Isolation (strengthened)

Quarantined content must remain **outside** all active systems:

| System | Quarantined Content Allowed | Violation |
|--------|---------------------------|-----------|
| **Active Knowledge Retrieval** | No | Returns `escalated`; never serves quarantined content |
| **Skill Loading** | No | Skill loader rejects quarantined references |
| **Capability Execution** | No | Capability executor blocks on quarantined inputs |
| **Autonomous Promotion** | No | No auto-promotion from quarantined status |
| **Proposals Directory** | No | `markdown/proposals/` containing quarantined content does NOT make it eligible for review or activation — quarantined flag is explicit and isolation-enforced |

**Enforcement**: Quarantined flag in SQLite `item` table + Markdown frontmatter `status: QUARANTINED`. Both must be present for isolation; either alone is insufficient.

---

## 4. Cross-Resource Rollback (defined)

Per-item rollback must preserve consistency across **all** resources:

| Resource | Rollback Action | Consistency Requirement |
|----------|----------------|------------------------|
| **Markdown files** | Restore from `content_snapshot` | Snapshot = pre-migration Markdown + frontmatter |
| **SQLite records** | Recompute from restored Markdown | SQLite `item`/`evidence`/`item_source` derived from restored Markdown; not independent |
| **Registry entries** | Sync with SQLite + Markdown | `target_registry.id` entries reconciled; no orphaned registry rows |
| **Evidence/provenance** | Restore from snapshot audit chain | `evidence.sha256` + `item_source.links` restored from snapshot; hash verification |
| **Audit history** | Append rollback entry + preserve original | `audit_log` entry: `rollback from snapshot <snapshot_id> at <timestamp>`; original data preserved |

**Partial Failure Recovery**:

| Failure Point | Recovery Behavior |
|---------------|-------------------|
| Markdown write succeeded, SQLite failed | Rollback Markdown from snapshot; re-apply SQLite from recomputed state |
| SQLite write succeeded, Markdown failed | Re-read SQLite; regenerate Markdown from SQLite (authoritative derived cache) — **then** verify hash match |
| Both succeeded but provenance links broken | Escalate to `revalidation_queue`; human review required — do not auto-repair |
| Snapshot itself corrupted | Use V2 original (read-only) as fallback; mark item `REJECTED` until manual repair |

**Key Rule**: Rollback is **per-item** and **cross-resource** — Markdown, SQLite, registry, and evidence must all be consistent after rollback. No partial states.

---

## 5. D7 Deferral (unchanged, fail-closed)

### 5.1 Affected Mappings

The following mappings are **DEFERRED** due to unverified Source Authority semantics:

- **Source quality gates** (SG001, SG002, SG003): Source authority tier boundary unconfirmed
- **Source independence assessment**: Syndication signal semantics unconfirmed
- **Evidence sufficiency**: Minimum authoritative source count unconfirmed

### 5.2 Fail-Safe Behavior

Until D7 is resolved:
- Gates affected by source authority return `escalated` (not `pass`)
- No source is automatically classified as "authoritative"
- Source independence assessment reports observed values but does not auto-approve
- Quarantined content isolation (Section 3) is **independent** of D7 status

---

*Cross-references: PHASE_3A_BASELINE_REPORT.md §6, PHASE_3A_QUALITY_AND_CURATION_POLICY.md §2-4*

---

## Correction Note (added)

### Changes Applied

1. **Separated Three-Operation Migration Model** (Section 1): Restructured from single "migrate everything" model to explicit Operation 1A (database snapshot reconciliation), Operation 1B (authored content markdown migration), Operation 1C (new structured records idempotent insertion). Each operation is independent, idempotent, and has explicit "never blindly reinsert" and "insert only where absent" rules.

2. **Corrected Research/Learning Classification** (Section 1.2): Removed automatic HISTORICAL classification for all research/learning notes. Classification now depends on verified source metadata and content status. Unknown/ambiguous status → UNMAPPED or escalation — not auto-HISTORICAL.

3. **Strengthened Quarantine Isolation** (Section 1.8 + new Section 3): Explicitly defines quarantined content exclusion from active knowledge retrieval, skill loading, capability execution, and autonomous promotion. Proposals directory does not implicitly make quarantined content eligible for review or activation — quarantined flag + isolation enforcement required.

4. **Defined Cross-Resource Rollback** (Section 4): Specifies per-item rollback consistency across Markdown files, SQLite records, registry entries, evidence/provenance relationships, and audit history. Defines recovery behavior for partial failures (markdown-only, sqlite-only, provenance broken, snapshot corrupted).

5. **Updated All Subsections**: All category mappings (1.1–1.8) revised to reference the 1A/1B/1C operations and incorporate the above corrections.

### Unresolved Assumptions

- D7 Source Authority resolution scope not defined (remains DEFERRED, fail-closed)
- V3 skill/capability system existence assumed for 1C operations — not yet present (Phase 3D)
- V3 `content_snapshot` table schema assumed consistent with V2 snapshot format
- Quarantine flag enforcement assumed in V3 SQLite schema and Markdown frontmatter parsing
- No V2 semantic gaps invented — only mappings confirmed by verified V2→V3 identity

### Remaining Requirements

- D7 Source Authority verification (separate task, remain fail-closed until resolved)
- V3 skill/capability system implementation (Phase 3D)
- Migration engine implementation (Phase 3B) to execute 1A/1B/1C operations
- V3 database schema verification against assumed tables/columns
