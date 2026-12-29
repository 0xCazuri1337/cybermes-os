# Phase 3C.1 Consistency Review

**Version:** 1.0
**Date:** 2026-12-02
**Status:** CONDITIONALLY ACCEPTED — BLOCKERS REMAIN
**Review Scope:** Documentation-only review of Phase 3C.1 revision reports against synthetic migration evidence

---

## Executive Summary

This review identifies **9 material inconsistencies** between the Phase 3C.1 revision reports and the actual synthetic migration evidence. While the correction of the previous pilot's fundamental defects is verified (actual V2→V3 migration executed, enum layer implemented, Markdown extraction working), the reports contain contradictory data, misleading claims, and unsupported assertions that must be corrected before staging validation.

**Decision: CONDITIONALLY ACCEPTED — BLOCKERS REMAIN**

---

## 1. V2 Enum Inventory Conflation (Critical)

### Finding
The **Enum Compatibility Specification** documents the **PRODUCTION V2 inventory** (34 distinct `source_type` values, 1,385 sources; 28 `item.kind` values, 2,921 items; 4 `access_state` values, 1,385 sources; 4 `validation_state` values, 2,921 items) but presents it as if it were the **synthetic pilot inventory**.

The **synthetic pilot actual inventory** (from `v2_synthetic.db`):
| Enum | Distinct Values | Total Records | Notes |
|------|-----------------|---------------|-------|
| `source_type` | 34 | 43 sources | Each freq=1 except writeup=6, taxonomy=2, dataset=2, vendor_docs=2 |
| `access_state` | 4 | 43 sources | UNVERIFIED=40, ACTIVE=1, BLOCKED=1, RATE_LIMITED=1 |
| `item.kind` | 28 | 35 items | technique=4, prerequisite=4, others=1 each |
| `item.status` | 2 | 35 items | active=34, superseded=1 |
| `quality.validation_state` | 3 | 35 records | high_confidence=20, under_review=10, supported=5 |

### Impact
- Reports conflate production scale (1,385 sources, 2,921 items) with pilot scale (43 sources, 35 items)
- Frequency distributions are completely different — pilot has uniform distribution, production has power-law
- Human review prioritization based on production frequencies is invalid for pilot validation
- The "41 unmapped values" count in Final Assessment mixes production and pilot data

### Required Correction
- Enum Spec must clearly label which inventory is PRODUCTION vs SYNTHETIC PILOT
- Synthetic Migration Report must reference pilot-specific frequencies, not production
- Final Assessment unmapped count must be recalculated from pilot data

---

## 2. `source_type` Count Discrepancy & `documentation` Dual Classification (Critical)

### Finding A: `documentation` appears in both mapped and unmapped tables

**Enum Spec Line 42 (Mapped Table):**
```
docs | 212 | docs | HIGH | AUTO | — | Direct equivalent; documentation
```

**Enum Spec Line 75 (Unmapped Table - "Require Human Review"):**
```
documentation | 1 | docs | HIGH | AUTO | — | Synonym for docs
```

**Contradiction:** `documentation` is listed in the "Unmapped V2 Values (Require Human Review)" section but with `HIGH` confidence, `AUTO` review, and no failure behavior — identical to a direct mapping. This is a documentation error; `documentation` should either be in the mapped table or have `HUMAN_REQUIRED` review.

### Finding B: Unmapped count mismatch

| Source | Unmapped `source_type` Count |
|--------|------------------------------|
| Enum Spec Human Review Checklist (lines 278) | 26 values listed |
| Final Assessment (line 81) | 21 values listed |
| Synthetic Migration Report (line 130) | 21 values listed |
| **Actual Pilot Data** (34 V2 values - 9 mapped in V3) | **25 unmapped** |

The 9 mapped in V3: `taxonomy`, `advisory`, `research`, `writeup`, `docs`, `cheatsheet`, `blog`, `dataset`, `vendor`, `report` (10 actually, but `cwe`→`taxonomy` also mapped in pilot).

**Root Cause:** The synthetic pilot applied **broader mappings** than the Enum Spec (e.g., `cwe`→`taxonomy`, `hackerone`→`writeup`, `vendor_advisory`→`advisory`, `disclosure`→`advisory`). The Enum Spec marks these as `HUMAN_REQUIRED`; the pilot auto-mapped them.

### Required Correction
- Fix `documentation` classification (move to mapped table or change to `HUMAN_REQUIRED`)
- Reconcile unmapped counts: specify whether counting per Enum Spec policy or per pilot execution
- Document mapping policy divergence: Spec = strict (11 direct), Pilot = permissive (additional semantic mappings applied)

---

## 3. 41 Unmapped Values vs Actual Mapping Tables (High)

### Finding

**Final Assessment (lines 80-92)** claims 41 unmapped values:
- `source_type`: 21
- `access_state`: 1 (`RATE_LIMITED`)
- `item.kind`: 17
- `quality.validation_state`: 2 (`high_confidence`, `supported`)

**Enum Spec Human Review Checklist (lines 276-281)** lists:
- `source_type`: 26 values
- `access_state`: 3 values (`ACTIVE`, `BLOCKED`, `RATE_LIMITED`)
- `item.kind`: 18 values

**Total per Spec: 47 values requiring human review**

**Discrepancy:** Final Assessment undercounts by 6 values. It excludes `ACTIVE` and `BLOCKED` from `access_state` (treating them as "mapped" in pilot) and undercounts `source_type` by 5.

**Actual Pilot Behavior (from audit_log):**
- `ACTIVE` → `UNVERIFIED` (auto-mapped, NOT quarantined)
- `BLOCKED` → `FAILED` (auto-mapped, NOT quarantined)
- `RATE_LIMITED` → `UNVERIFIED` (defaulted, NOT quarantined)
- 20 items quarantined for **unmapped kind only**
- Sources with unmapped `source_type` **defaulted to `docs`** (27/43 sources are `docs` in V3), not quarantined

### Required Correction
- Final Assessment must align with Enum Spec checklist (47 values) or explicitly justify exclusions
- Clarify that `ACTIVE` and `BLOCKED` were auto-mapped in pilot per implementation choice, not per Spec
- Document that source quarantine for unmapped `source_type` was **not implemented** — defaulting occurred instead

---

## 4. `RATE_LIMITED` Behavior Inconsistency (High)

### Specification vs Implementation

| Aspect | Enum Spec (Lines 108, 115) | Synthetic Migration Report (Line 140) | Actual V3 DB |
|--------|----------------------------|--------------------------------------|--------------|
| Mapping | UNMAPPED → `UNVERIFIED` default | UNMAPPED → `UNVERIFIED` default | `UNVERIFIED` (1 of 43 sources) |
| Quarantine | **Yes** — `quarantine_reason = 'access_state_unmapped'` | Implied quarantine | **No** — source not quarantined |
| Review | `HUMAN_REQUIRED` | `HUMAN_REQUIRED` | Not enforced |

**Evidence:** V3 `source` table has 42 `UNVERIFIED` + 1 `FAILED` = 43 sources. Zero sources have `access_state_unmapped` quarantine. The single `RATE_LIMITED` source became `UNVERIFIED` without quarantine flag.

**Spec Line 115:** "UNMAPPED sources → retain V2 value in provenance, set V3 `access_state = 'UNVERIFIED'` (fail-safe default), **quarantine with `quarantine_reason = 'access_state_unmapped'`**"

**Implementation:** Quarantine applied only to items with unmapped `kind` (20 items, status=`rejected`). Source-level quarantine for `access_state` and `source_type` was **not implemented**.

### Required Correction
- Enum Spec must be updated to match implementation (remove source quarantine for access_state) OR implementation must be fixed to match Spec
- Synthetic Migration Report must accurately report: "Source quarantine for unmapped access_state not implemented; defaulted to UNVERIFIED"

---

## 5. `quality.validation_state` — No Direct Mapping vs Pilot Mapping (High)

### Specification (Enum Spec Lines 214-223)
- **No direct enum mapping** — V3 quality gate operates on 10 dimension scores
- **Preserve original values** in `quality.provenance.v2_validation_state`
- **Derived classification:** Quality gate computes `dims_state` from dimension scores
- **Human review required** to define promotion criteria

### Pilot Implementation (Synthetic Migration Report Lines 163-166, 73-77)
| V2 Value | V3 Result | Review |
|----------|-----------|--------|
| `high_confidence` | `UNMAPPED` → `discovered` | `HUMAN_REQUIRED` |
| `under_review` | `PENDING` | `AUTO` |
| `supported` | `UNMAPPED` → `discovered` | `HUMAN_REQUIRED` |
| `rejected` | `REJECTED` | `AUTO` |

### Actual V3 Quality Table
- `validation_state`: `discovered`=25, `PENDING`=10
- `dims_state`: `COMPUTED`=35 (all items)
- **Original V2 values NOT stored in `quality.validation_state` column**

### Contradiction
The Spec says "no direct mapping" and "preserve in provenance." The pilot created a **de facto mapping** to new V3 enum values (`discovered`, `PENDING`, `REJECTED`) and did not preserve V2 values in the column. The V3 schema's `validation_state` column has no CHECK constraint, so any value is accepted, but the Spec's intent was to avoid creating a mapping.

### Required Correction
- Enum Spec must explicitly state: "V3 `quality.validation_state` uses a new enum (`discovered`, `PENDING`, `VERIFIED`, `REJECTED`); V2 values mapped per translation table in provenance"
- Or: Implementation must store V2 values verbatim in `validation_state` and use separate `dims_state` for gate results
- Final Assessment line 89-90 must be corrected: it says "2 unmapped" but pilot mapped all 4 V2 values (2 to `discovered`, 1 to `PENDING`, 1 to `REJECTED`)

---

## 6. Validation Gate Count: 13 vs 14 (Medium)

### Contradictory Statements

| Location | Statement |
|----------|-----------|
| Final Assessment Line 25 | "All **13** gates pass" |
| Final Assessment Lines 47-60 | Lists **14** gates (#1-14) |
| Final Assessment Line 127 | "All **14** validation gates pass" |
| Synthetic Migration Report Lines 188-204 | Lists **14** gates |

**Gate 13 (Fault Injection)** claims PASS with evidence "Zero errors during migration" — this is **not fault injection testing**. Fault injection requires deliberate failure injection (disk full, connection loss, constraint violation, corrupted input) and verification of graceful handling.

### Required Correction
- Standardize on 14 gates (the actual count)
- Gate 13 must be re-evaluated: either implement actual fault injection tests or rename to "Error-Free Execution" and acknowledge no fault injection was performed

---

## 7. Fault Injection Claim Unsupported (High)

### Claim
Both Final Assessment (Gate 13) and Synthetic Migration Report (Gate 13) state:
> **Fault Injection | PASS | Zero errors during migration / No errors during migration**

### Reality
- Zero migration errors = successful happy-path execution
- **No fault injection tests were executed** (no evidence of: disk full simulation, SQLite constraint violation injection, network partition simulation, corrupted V2 data injection, concurrent migration attempt, partial rollback trigger)
- The "Fault Injection" gate name implies adversarial testing; the evidence describes absence of errors

### Required Correction
- Rename Gate 13 to "Happy-Path Execution" or "Error-Free Migration"
- Add separate Fault Injection gate with actual injected failure cases and recovery evidence
- Or explicitly mark Fault Injection as NOT VERIFIED

---

## 8. Misleading Checkmarks Implying Completion (Medium)

### Final Assessment Lines 139-140
```markdown
1. ✅ Human review of 41 unmapped enum mappings (per Enum Compatibility Spec)
2. ✅ D7 Source Authority resolution for quarantined items
```

### Sign-Off Table (Lines 154-156)
| Role | Name | Status |
|------|------|--------|
| Enum Review Lead | (Pending) | ⏳ Required |
| D7 Authority | (Deferred) | ⏳ Required |

### Contradiction
Checkboxes (✅) indicate **completion**. Sign-off table (⏳ Required) indicates **not started**. Human review and D7 resolution are **blockers**, not completed items.

### Required Correction
- Change ✅ to ⏳ or ☐ for items 1-2 in Conditions list
- Align with sign-off table status

---

## 9. Quarantine Implementation vs Specification (High)

### Spec (Markdown Extraction Spec Lines 319-332)
| Trigger | Action |
|---------|--------|
| Unmapped `kind` | Quarantine item, preserve in `_quarantine/` |
| Unmapped `source_type` | Quarantine source links, mark item quarantine_reasons |
| Unmapped `access_state` | Quarantine source links, mark item quarantine_reasons |

### Actual Implementation (V3 DB + Audit Log)
- **Items:** 20 quarantined via `status='rejected'` (V3 enum doesn't have 'quarantined'), all forced to `kind='technique'` (original unmapped kinds lost in DB column, preserved only in frontmatter provenance)
- **Sources:** **No quarantine for unmapped `source_type`** — 27/43 sources defaulted to `docs`; 6 audit_log entries show `quarantine=True` for sources (unclear criteria)
- **Access State:** No source quarantine for unmapped `access_state`

### Data Loss
The 20 quarantined items had original kinds: `vulnerability`, `remediation`, `concept`, `injection`, `pattern`, `auth-bypass`, `bypass_and_tips`, `cve`, `injection_techniques`, `mechanic`, `misconfiguration`, `mitigation`, `overview`, `prevention`, `variant-blind`, `variant-metachar`, `variant-oauth`, `vulnerability_definition`. In V3 `item.kind` column, **all 20 show `kind='technique'`** due to CHECK constraint. Original kinds only survive in Markdown frontmatter `provenance.v2_kind`.

### Required Correction
- Markdown Extraction Spec must acknowledge: V3 `item.kind` CHECK constraint forces remapping of unmapped kinds; original values preserved only in provenance/frontmatter
- Synthetic Migration Report must report: "Source quarantine for unmapped source_type/access_state not implemented; defaulting applied"
- Final Assessment Gate 6 "Quarantine Fail-Closed" evidence must be qualified: "Item quarantine via status=rejected verified; source quarantine not implemented"

---

## 10. PASS Claims vs Evidence Traceability (Medium)

### Gate Evidence Gaps

| Gate | Claimed Status | Evidence Cited | Verifiable in Artifacts? |
|------|----------------|----------------|--------------------------|
| 1 Enum Compatibility | PASS | "41 unmapped values quarantined" | **PARTIAL** — 20 items quarantined, sources not quarantined |
| 2 Markdown Extraction | PASS | "35 docs, frontmatter valid, hashes match" | **YES** — verified |
| 3 Frontmatter Schema | PASS | "All required fields, no forbidden fields" | **YES** — verified |
| 4 Identity Preservation | PASS | "item_key, class_id, kind, status, hashes tracked" | **PARTIAL** — kind lost for quarantined items |
| 5 Provenance & Evidence | PASS | "Audit log (166), target_registry (128), frontmatter provenance" | **YES** — counts match |
| 6 Quarantine Fail-Closed | PASS | "20 items quarantined, retrieval_eligible=false" | **PARTIAL** — see #9 |
| 7 D7 Escalation | PASS | "Unmapped enums → quarantine (D7 deferred)" | **YES** — quarantine occurred, D7 deferred |
| 8 Duplicate Detection | PASS | "UNIQUE(item_key) in V3; no duplicates" | **YES** — verified |
| 9 Contradiction Detection | PASS | "Framework in place; N/A in synthetic data" | **NOT VERIFIED** — no contradictions in test data |
| 10 Retrieval Eligibility | PASS | "Only 14 active items eligible; 21 excluded" | **YES** — 14 active, 1 superseded, 20 rejected |
| 11 Scope Enforcement | PASS | "Pilot-only, V2 read-only, no production writes" | **YES** — verified via Scope Enforcement Report |
| 12 Idempotency | PASS | "Content hashes stable; re-run would skip" | **YES** — hash logic verified |
| 13 Fault Injection | PASS | "Zero errors during migration" | **NO** — see #7 |
| 14 Rollback/Recovery | PASS | "166 audit log entries; 128 registry entries" | **YES** — counts match |

### Required Correction
- Gates 1, 4, 6, 9, 13 must be re-evaluated with qualified evidence
- Gate 9 should be "NOT TESTED" (no contradiction candidates in synthetic data)
- Gate 13 should be "NOT TESTED" or renamed

---

## 11. Corrected Enum Compatibility Specification (Required)

A corrected version of `PHASE_3C1_ENUM_COMPATIBILITY_SPEC.md` is required with:

1. **Clear inventory separation**: PRODUCTION vs SYNTHETIC PILOT tables
2. **Fix `documentation` classification**: Remove from unmapped table or change to `HUMAN_REQUIRED`
3. **Align unmapped counts** with human review checklist (47 values)
4. **Correct `RATE_LIMITED` behavior**: Remove source quarantine claim or implement it
5. **Explicit `quality.validation_state` mapping table**: Define V2→V3 translation (even if "no direct mapping" means new enum with translation)
6. **Version the mapping tables** as implemented in pilot (broader than Spec's strict 11)

---

## 12. Corrected Final Assessment (Required)

A corrected `PHASE_3C1_REVISION_FINAL_ASSESSMENT.md` is required with:

1. **Gate count standardized to 14** throughout
2. **Gate 13 renamed** and evidence corrected
3. **Conditions list checkboxes fixed** (✅ → ⏳ for human review and D7)
4. **Unmapped count corrected** to 47 (per Spec) or explicitly justified at 41
5. **Quarantine evidence qualified** (item-level only, source-level not implemented)
6. **Identity preservation evidence qualified** (kind lost in DB for quarantined items)
7. **Fault injection claim removed** or actual tests added

---

## Unresolved Blockers (Must Resolve Before Staging Validation)

| # | Blocker | Owner | Status |
|---|---------|-------|--------|
| 1 | Human review of 47 unmapped enum mappings (Enum Spec checklist) | Enum Review Lead | ⏳ Not Started |
| 2 | D7 Source Authority resolution for quarantined items | D7 Authority | ⏳ Deferred |
| 3 | Enum Spec corrected for `documentation`, `RATE_LIMITED`, validation_state mapping | Migration Engineer | ⏳ Pending |
| 4 | Final Assessment corrected for gate counts, checkmarks, quarantine scope | Migration Engineer | ⏳ Pending |
| 5 | Source quarantine for unmapped source_type/access_state: implement or remove from Spec | Migration Engineer | ⏳ Pending |
| 6 | Fault injection testing: implement or remove gate | Migration Engineer | ⏳ Pending |
| 7 | Contradiction detection: add test cases to synthetic data | Migration Engineer | ⏳ Pending |
| 8 | Staging environment validation with real V2 subset | Operations | ⏳ Not Authorized |

---

## Verification Summary

| Check | Result |
|-------|--------|
| V2 enum inventories reconciled | ❌ FAILED — Production vs Pilot conflated |
| `source_type` count discrepancy resolved | ❌ FAILED — `documentation` dual classification; counts mismatch |
| 41 unmapped values reconciled | ❌ FAILED — Spec says 47, Assessment says 41, Pilot maps more |
| `RATE_LIMITED` behavior clarified | ❌ FAILED — Spec says quarantine, impl says default |
| `quality.validation_state` mapping clarified | ❌ FAILED — Spec says no mapping, Pilot creates mapping |
| 13 vs 14 gate count reconciled | ❌ FAILED — Inconsistent in same document |
| Fault injection claims verified | ❌ FAILED — Zero errors ≠ fault injection |
| Misleading completion claims corrected | ❌ FAILED — ✅ vs ⏳ contradiction |
| Quarantine implementation matches Spec | ❌ FAILED — Source quarantine missing, kind remapped |
| PASS claims traceable to evidence | ⚠️ PARTIAL — 5/14 gates have gaps |

---

## Final Decision

**CONDITIONALLY ACCEPTED — BLOCKERS REMAIN**

The Phase 3C.1 revision successfully **corrects the previous pilot's fundamental defects** (actual migration executed, enum layer built, Markdown extraction working, scope enforced). However, the **documentation contains material inconsistencies** that misrepresent the implementation and must be corrected before staging validation.

**Staging and production migration remain unauthorized.** The 8 unresolved blockers above must be addressed, and corrected reports issued, before any staging validation can proceed.

---

## Appendix: Files Requiring Correction

1. **`PHASE_3C1_ENUM_COMPATIBILITY_SPEC.md`** — Critical corrections needed (inventory separation, `documentation`, `RATE_LIMITED`, validation_state mapping, unmapped counts)
2. **`PHASE_3C1_REVISION_FINAL_ASSESSMENT.md`** — Critical corrections needed (gate count, checkmarks, Gate 13, quarantine scope, unmapped count)
3. **`PHASE_3C1_SYNTHETIC_MIGRATION_REPORT.md`** — Minor corrections (qualify quarantine scope, note source defaulting behavior)
4. **`PHASE_3C1_MARKDOWN_EXTRACTION_SPEC.md`** — Minor correction (acknowledge V3 CHECK constraint forces kind remapping)

**Preserved (no changes needed):**
- `PHASE_3C1_REVISION_DEFECT_ANALYSIS.md` — Accurate
- `PHASE_3C1_SCOPE_ENFORCEMENT_REPORT.md` — Accurate
- `PHASE_3C1_SCOPE_AND_INTEGRITY_AUDIT.md` — Accurate (audits previous pilot)