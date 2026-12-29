# Phase 3A — Quality & Curation Policy

## CyberMes V3

**Date**: 2026-12-01
**Phase**: 3A Architecture & Migration Readiness Assessment

---

## 1. Migration Eligibility States

| State | Migration | Improvement | Activation | Description |
|-------|-----------|-------------|------------|-------------|
| `READY_FOR_MIGRATION` | YES | Optional | After migration + gates | Content passes all quality gates |
| `NEEDS_IMPROVEMENT` | Deferred | Required first | After improvement + gates | Content fails quality gates |
| `DUPLICATE` | Skip | N/A | N/A | Duplicate of existing content |
| `CONTRADICTORY` | Escalate | Human required | Blocked | Unresolved contradiction |
| `HISTORICAL` | YES (as historical) | No | No | Superseded content |
| `REJECTED` | No | No | No | Failed quality assessment |
| `QUARANTINED` | Yes (quarantined) | No | No | Quarantined in V2 |
| `UNMAPPED` | No | No | No | Cannot be safely mapped |

---

## 2. State Transition Rules

### 2.1 READY_FOR_MIGRATION

- All quality dimensions ≥ threshold
- All gates (SG001-SG010) pass
- No unresolved conflicts
- Evidence verified (quote verification passed)
- Source provenance complete

### 2.2 NEEDS_IMPROVEMENT

- One or more quality dimensions below threshold
- Gates fail (but not contradicted)
- Improvement proposal auto-generated
- Requires autonomous improvement cycle (gated)

### 2.3 DUPLICATE

- Content hash matches existing canonical item
- Same source + same normalized body
- Skip migration; link to existing canonical
- Recorded in `dedup_decision` table

### 2.4 CONTRADICTORY

- Unresolved conflict in `conflict` table
- Requires human escalation
- Blocks migration and activation
- Cannot be auto-resolved

### 2.5 HISTORICAL

- Superseded by newer content
- Migrated as historical (read-only)
- Not used in retrieval
- Preserved for audit trail

### 2.6 REJECTED

- Failed quality assessment (score below minimum)
- No improvement path (or improvement failed)
- Not migrated
- Recorded for audit

### 2.7 QUARANTINED

- Quarantined in V2 (794 rows in `quarantine` table)
- Migrated as quarantined (not used in retrieval)
- Can be re-evaluated later

### 2.8 UNMAPPED

- Cannot be safely mapped to V3 structure
- No destination identified
- Requires manual review
- Recorded in `revalidation_queue`

---

## 3. Quality Gate Alignment (SG001-SG010)

| Gate | Rule | Fail-Safe |
|------|------|-----------|
| SG001 | Source authority ≥ minimum (D7 deferred) | Escalate |
| SG002 | Source independence ≥ threshold (D7 deferred) | Escalate |
| SG003 | Evidence sufficiency (≥2 authoritative sources) | Escalate |
| SG004 | Quote verification passed | Block |
| SG005 | No unresolved conflicts | Escalate |
| SG006 | Quality score ≥ 0.6 | Block (NEEDS_IMPROVEMENT) |
| SG007 | No fabricated evidence | Block (REJECTED) |
| SG008 | Audit chain intact | Block |
| SG009 | Version snapshot exists | Block |
| SG010 | Target registry entry exists | Block |

---

## 4. Full Autonomy Policy Alignment

### 4.1 Automatic Changes

- Automatic changes only after strict Quality Gates pass
- Versioning, audit trail, and rollback are mandatory
- Unresolved material contradictions require human escalation
- No fabricated evidence or unsupported promotion
- Destructive actions require explicit authorization

### 4.2 Improvement Lifecycle

1. **Assessment**: Quality gate evaluation
2. **Proposal**: Auto-generated improvement proposal
3. **Review**: Gate evaluation (autonomous or human)
4. **Apply**: If gates pass, apply with versioning + audit
5. **Rollback**: Available if issues discovered

### 4.3 Escalation Triggers

- Unresolved contradiction (CONTRADICTORY state)
- Source authority unverified (D7 deferred)
- Quality score below 0.4 (likely REJECTED)
- Evidence verification failed (quote not found)
- Audit chain broken (SG008 fail)

---

## 5. Migration vs Improvement vs Activation

These are **three distinct lifecycle outcomes**:

| Outcome | What It Does | When It Happens | Authority |
|---------|-------------|-----------------|-----------|
| **Migration** | Moves content from V2 to V3 | After eligibility check | System (gated) |
| **Improvement** | Enhances content quality | After migration + gates | Autonomous (gated) |
| **Activation** | Makes content usable in hunting | After migration + improvement + gates | System (gated) |

### 5.1 Separation Rules

1. Migration does NOT improve content
2. Improvement does NOT activate content
3. Activation does NOT migrate content
4. Each outcome has independent gate requirements
5. Rollback affects one outcome at a time

---

*Cross-references: PHASE_3A_MIGRATION_MAPPING.md §2, PHASE_2_CONTRACTS.md §3*