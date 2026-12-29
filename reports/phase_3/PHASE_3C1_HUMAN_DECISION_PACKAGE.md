# Phase 3C.1 Human Decision Package — Consolidated

**Version:** 3.0  
**Date:** 2026-12-02  
**Status:** READY FOR SIGN-OFF — All 31 Semantic Mappings + D7 Authority Decisions  
**Policy:** Strict — Exact = AUTO, Semantic = ALLOWLIST, Unknown = QUARANTINE  
**Production DB:** `C:/Users/Administrator/.hermes/cyber/db/wks.db`  

---

## Executive Summary

| Metric | Count | Impact |
|--------|-------|--------|
| **Semantic mappings requiring allowlist approval** | 31 | Gate all non-exact migrations |
| **ACTIVE access_state sources (88% of production)** | 1,223 | **Critical path** — must resolve before migration |
| **Quarantined sources: `reference` + `practitioner`** | 114 (63 + 51) | Sources orphaned; D7 tickets required |
| **Quarantined items: 17 unknown `item.kind` values** | 131 | Items forced to `rejected`+`technique`; D7 tickets required |
| **Auto-approved exact mappings** | 22 | 1,247 sources (90%), 2,790 items (95.5%), 128 access states (9.2%) |

**Migration remains UNAUTHORIZED until all decisions below are signed.**

---

## Consolidated Decision Table (49 Decision Rows)

| Decision ID | Category | Affected Count | Proposed Treatment | Required Approver | Dependencies | Consequence of Deferral |
|-------------|----------|----------------|---------------------|-------------------|--------------|-------------------------|
| **SEMANTIC SOURCE_TYPE MAPPINGS (24) — ALLOWLIST REQUIRED** |
| DEC-SRC-001 | source_type: taxonomy cluster | 24 (`cwe`) | Map `cwe` → `taxonomy` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 24 sources quarantined; CWE content unmigratable |
| DEC-SRC-002 | source_type: taxonomy cluster | 38 (`standard`) | Map `standard` → `taxonomy` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 38 sources quarantined |
| DEC-SRC-003 | source_type: taxonomy cluster | 10 (`standards_body`) | Map `standards_body` → `taxonomy` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 10 sources quarantined |
| DEC-SRC-004 | source_type: taxonomy cluster | 1 (`standards`) | Map `standards` → `taxonomy` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 1 source quarantined |
| DEC-SRC-005 | source_type: taxonomy cluster | 1 (`standards_guideline`) | Map `standards_guideline` → `taxonomy` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 1 source quarantined |
| DEC-SRC-006 | source_type: taxonomy cluster | 1 (`weakness_db`) | Map `weakness_db` → `taxonomy` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 1 source quarantined |
| DEC-SRC-007 | source_type: research cluster | 29 (`primary`) | Map `primary` → `research` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 29 sources quarantined; "primary" ambiguous |
| DEC-SRC-008 | source_type: research cluster | 2 (`research_doc`) | Map `research_doc` → `research` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 2 sources quarantined |
| DEC-SRC-009 | source_type: research cluster | 1 (`lab`) | Map `lab` → `research` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 1 source quarantined; "lab" could be CTF |
| DEC-SRC-010 | source_type: writeup cluster | 4 (`hackerone`) | Map `hackerone` → `writeup` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 4 sources quarantined |
| DEC-SRC-011 | source_type: writeup cluster | 3 (`practitioner_guide`) | Map `practitioner_guide` → `writeup` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 3 sources quarantined |
| DEC-SRC-012 | source_type: writeup cluster | 1 (`bug_bounty_guide`) | Map `bug_bounty_guide` → `writeup` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 1 source quarantined |
| DEC-SRC-013 | source_type: docs cluster | 1 (`documentation`) | Map `documentation` → `docs` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 1 source quarantined |
| DEC-SRC-014 | source_type: docs cluster | 7 (`vendor_docs`) | Map `vendor_docs` → `docs` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 7 sources quarantined |
| DEC-SRC-015 | source_type: docs cluster | 1 (`rfc`) | Map `rfc` → `docs` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 1 source quarantined |
| DEC-SRC-016 | source_type: docs cluster | 1 (`guidance`) | Map `guidance` → `docs` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 1 source quarantined |
| DEC-SRC-017 | source_type: docs cluster | 2 (`industry_guidance`) | Map `industry_guidance` → `docs` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 2 sources quarantined |
| DEC-SRC-018 | source_type: docs cluster | 2 (`index`) | Map `index` → `docs` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 2 sources quarantined; could be catalog |
| DEC-SRC-019 | source_type: docs cluster | 8 (`web`) | Map `web` → `docs` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 8 sources quarantined; broad category |
| DEC-SRC-020 | source_type: docs cluster | 1 (`code`) | Map `code` → `docs` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 1 source quarantined; HIGH risk — code ≠ docs |
| DEC-SRC-021 | source_type: advisory cluster | 11 (`vendor_advisory`) | Map `vendor_advisory` → `advisory` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 11 sources quarantined |
| DEC-SRC-022 | source_type: advisory cluster | 1 (`disclosure`) | Map `disclosure` → `advisory` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 1 source quarantined |
| DEC-SRC-023 | source_type: blog cluster | 1 (`security_blog`) | Map `security_blog` → `blog` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 1 source quarantined |
| DEC-SRC-024 | source_type: blog cluster | 2 (`news`) | Map `news` → `blog` | Enum Review Lead + D7 Authority | Allowlist v3.0 sign-off | 2 sources quarantined; MEDIUM risk — news ≠ blog |
| **SEMANTIC ACCESS_STATE MAPPINGS (3) — ALLOWLIST REQUIRED** |
| DEC-ACC-001 | access_state: ACTIVE | **1,223 (88%)** | **Option A — DECIDED (Project Owner):** Map `ACTIVE` → `UNVERIFIED` via explicitly approved, versioned allowlist entry. Preserve original V2 value `ACTIVE` and full provenance. Never infer `VERIFIED` from `ACTIVE`. No V3 schema changes. | **D7 Authority** (sign-off pending) | Allowlist v3.0 entry added; D7 Authority countersign required | **MIGRATION UNBLOCKED** pending D7 Authority countersign; 1,223 sources now have approved migration path |
|| DEC-ACC-002 | access_state: BLOCKED | 27 | **Option A (RECOMMENDED — APPROVE):** Map `BLOCKED` → `FAILED` via allowlist. Safe with provenance. No conditions. No schema change.<br>**Option B:** Add `BLOCKED` to V3 enum (schema change) — NOT RECOMMENDED | D7 Authority | Allowlist v3.0 sign-off | 27 sources quarantined; access denied state lost ||
|| DEC-ACC-003 | access_state: RATE_LIMITED | 7 | **Option A (CONDITIONAL):** Map `RATE_LIMITED` → `UNVERIFIED` via allowlist — ONLY APPROVED WITH mandatory scheduler provenance integration. Bare Option A REJECTED.<br>**Option B (RECOMMENDED — DEFER):** Add `RATE_LIMITED` to V3 enum (schema change) | D7 Authority | Allowlist v3.0 sign-off OR V3 enum schema change | 7 sources quarantined ||
| **SEMANTIC VALIDATION_STATE MAPPINGS (4) — ALLOWLIST REQUIRED** |
| DEC-VAL-001 | validation_state: high_confidence | 2,578 (88%) | Map `high_confidence` → `discovered` | Enum Review Lead + Quality Gate Owner | Allowlist v3.0 sign-off; promotion criteria | 2,578 items stuck in `PENDING_REVIEW`; no path to `VERIFIED` |
| DEC-VAL-002 | validation_state: under_review | 324 | Map `under_review` → `PENDING` | Enum Review Lead + Quality Gate Owner | Allowlist v3.0 sign-off | 324 items stuck in `PENDING_REVIEW` |
| DEC-VAL-003 | validation_state: supported | 18 | Map `supported` → `discovered` | Enum Review Lead + Quality Gate Owner | Allowlist v3.0 sign-off | 18 items stuck in `PENDING_REVIEW` |
| DEC-VAL-004 | validation_state: rejected | 1 | Map `rejected` → `REJECTED` | Enum Review Lead + Quality Gate Owner | Allowlist v3.0 sign-off | 1 item stuck in `PENDING_REVIEW` |
| **QUARANTINE: UNKNOWN SOURCE_TYPE (2) — D7 AUTHORITY REQUIRED** |
| DEC-QSRC-001 | source_type: reference | 63 | **QUARANTINE** — Source NOT migrated; D7 ticket for re-classification | D7 Authority | D7 ticket creation; re-classification to known source_type | 63 sources orphaned; all linked items lose source reference |
| DEC-QSRC-002 | source_type: practitioner | 51 | **QUARANTINE** — Source NOT migrated; D7 ticket for re-classification | D7 Authority | D7 ticket creation; re-classification to known source_type | 51 sources orphaned; all linked items lose source reference |
| **QUARANTINE: UNKNOWN ITEM.KIND (17) — D7 AUTHORITY REQUIRED** |
| DEC-QKIND-001 | item.kind: vulnerability | 9 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 9 items misclassified as `technique`; original kind in provenance |
| DEC-QKIND-002 | item.kind: remediation | 3 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 3 items misclassified as `technique` |
| DEC-QKIND-003 | item.kind: concept | 2 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 2 items misclassified as `technique` |
| DEC-QKIND-004 | item.kind: injection | 2 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 2 items misclassified as `technique` |
| DEC-QKIND-005 | item.kind: pattern | 2 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 2 items misclassified as `technique` |
| DEC-QKIND-006 | item.kind: auth-bypass | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-007 | item.kind: bypass_and_tips | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-008 | item.kind: cve | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-009 | item.kind: injection_techniques | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-010 | item.kind: mechanic | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-011 | item.kind: misconfiguration | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-012 | item.kind: mitigation | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-013 | item.kind: overview | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-014 | item.kind: prevention | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-015 | item.kind: variant-blind | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-016 | item.kind: variant-metachar | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-017 | item.kind: variant-oauth | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |
| DEC-QKIND-018 | item.kind: vulnerability_definition | 1 | **QUARANTINE** — Item inserted as `rejected` + `kind=technique`; D7 ticket | D7 Authority | D7 ticket creation; re-classification to known kind | 1 item misclassified as `technique` |

---

## D7 Source Authority Decisions Required (Critical Path)

### 1. ACTIVE access_state Resolution (DEC-ACC-001) — **DECIDED (Project Owner), AWAITING D7 COUNTERSIGN**

| Aspect | Detail |
|--------|--------|
| **Affected** | 1,223 sources (88.3% of 1,385 total) |
| **Current V2 Value** | `ACTIVE` (not in V3 enum) |
| **V3 Enum Values** | `UNVERIFIED`, `FAILED` |
| **Decision (Project Owner)** | **Option A selected:** Map `ACTIVE` → `UNVERIFIED` via explicitly approved, versioned allowlist entry. Original V2 value `ACTIVE` preserved with full provenance. Never infer `VERIFIED` from `ACTIVE`. No V3 schema changes. |
| **Status** | Project Owner decision recorded; **D7 Authority countersign pending** |
| **Required Sign-off** | D7 Authority (sole countersign authority) |
| **Effect** | Migration unblocked pending D7 Authority countersign; 1,223 sources now have approved migration path |

### 2. Reference & Practitioner Source Quarantine (DEC-QSRC-001, DEC-QSRC-002)

| Aspect | Detail |
|--------|--------|
| **Affected** | 114 sources (63 `reference` + 51 `practitioner`) |
| **Current V2 Values** | `reference` (63), `practitioner` (51) — both UNKNOWN in V3 |
| **Quarantine Behavior** | Source row NOT inserted; `quarantine_reason='source_type_unmapped'`; items orphaned |
| **Provenance** | Original value preserved in `audit_log.details` |
| **Required Action** | D7 Authority creates re-classification tickets; sources mapped to known type post-review |
| **Consequence of Deferral** | 114 sources + all linked items permanently excluded from V3 |

### 3. Unknown item.kind Quarantine (DEC-QKIND-001 through DEC-QKIND-018)

| Aspect | Detail |
|--------|--------|
| **Affected** | 131 items across 17 unknown kind values |
| **Quarantine Behavior** | Item inserted with `status='rejected'`, `kind='technique'` (forced by CHECK constraint); original kind in `provenance.v2_kind` |
| **Required Action** | D7 Authority creates 17 re-classification tickets (one per unknown kind) |
| **Consequence of Deferral** | 131 items permanently misclassified as `technique`; search/retrieval degraded |

### 4. Validation State Promotion Criteria (DEC-VAL-001 through DEC-VAL-004)

| Aspect | Detail |
|--------|--------|
| **Affected** | 2,921 items (100% — all require translation) |
| **Current State** | All items will have `dims_state='PENDING_REVIEW'` post-migration |
| **Missing** | Thresholds for `discovered` → `VERIFIED` promotion |
| **Required Action** | Quality Gate Owner defines promotion criteria (evidence count, source diversity, review depth) |
| **Consequence of Deferral** | No items can reach `VERIFIED`; quality gate effectively disabled |

### 5. BLOCKED access_state Resolution (DEC-ACC-002) — **RECOMMEND APPROVE Option A**

| Aspect | Detail |
|--------|--------|
| **Affected** | 27 sources |
| **Current V2 Value** | `BLOCKED` (not in V3 enum) |
| **V3 Enum Values** | `UNVERIFIED`, `FAILED` |
| **Recommendation** | **Option A — APPROVE:** Map `BLOCKED` → `FAILED` via explicitly approved, versioned allowlist entry. Safe with provenance preserved. No conditions. No V3 schema changes. **Option B (Add `BLOCKED` to V3 enum) — NOT RECOMMENDED** — schema change unnecessary for a terminal access-denied state. |
| **Status** | Awaiting D7 Authority decision |
| **Required Sign-off** | D7 Authority (sole authority for access_state mappings) |
| **Effect** | 27 sources unblocked for migration; access-denied semantics preserved in `FAILED` |

### 6. RATE_LIMITED access_state Resolution (DEC-ACC-003) — **RECOMMEND DEFER to Option B OR CONDITIONAL Option A**

| Aspect | Detail |
|--------|--------|
| **Affected** | 7 sources |
| **Current V2 Value** | `RATE_LIMITED` (not in V3 enum) |
| **V3 Enum Values** | `UNVERIFIED`, `FAILED` |
| **Recommendation** | **Option A — CONDITIONAL APPROVAL ONLY:** Map `RATE_LIMITED` → `UNVERIFIED` via allowlist **ONLY IF** mandatory scheduler provenance integration is implemented (rate-limit context must survive migration). **Bare Option A (mapping without provenance) — REJECTED** — loses operational signal that distinguishes transient rate-limit from permanent failure. **Option B (RECOMMENDED — DEFER):** Add `RATE_LIMITED` to V3 enum via schema change — preserves the distinct transient state without loss. |
| **Status** | Awaiting D7 Authority decision |
| **Required Sign-off** | D7 Authority (sole authority for access_state mappings) |
| **Effect** | 7 sources unblocked; operational fidelity of rate-limit signal preserved |

---

## Sign-off Matrix

| Decision Group | Decisions | Required Signatures | Status |
|----------------|-----------|---------------------|--------|
| Semantic source_type (24) | DEC-SRC-001 to DEC-SRC-024 | Enum Review Lead + D7 Authority | ⏳ PENDING |
| Semantic access_state (3) | DEC-ACC-001 to DEC-ACC-003 | **D7 Authority** (critical) | ⏳ PENDING |
| Semantic validation_state (4) | DEC-VAL-001 to DEC-VAL-004 | Enum Review Lead + Quality Gate Owner | ⏳ PENDING |
| Quarantine source_type (2) | DEC-QSRC-001, DEC-QSRC-002 | D7 Authority | ⏳ PENDING |
| Quarantine item.kind (18) | DEC-QKIND-001 to DEC-QKIND-018 | D7 Authority | ⏳ PENDING |
| **Allowlist v3.0 Document** | All 31 semantic mappings | Enum Review Lead + D7 Authority | ⏳ PENDING |

---

## Production Migration Authorization Gate

**Migration is NOT AUTHORIZED until ALL of the following are complete:**

1. ☐ `PHASE_3C1_ALLOWLIST_v3.0.yaml` signed by **Enum Review Lead** + **D7 Authority**
2. ☐ **ACTIVE access_state** resolved (DEC-ACC-001) by **D7 Authority**
3. ☐ D7 tickets created for **114 quarantined sources** (DEC-QSRC-001, DEC-QSRC-002)
4. ☐ D7 tickets created for **131 quarantined items** (DEC-QKIND-001 to DEC-QKIND-018)
5. ☐ **Validation state promotion criteria** defined by **Quality Gate Owner**
6. ☐ Focused tests (`test_strict_enum_policy.py` — 31 tests) passing in staging
7. ☐ **Operations** authorization for production migration

---

## Files Referenced

| File | Purpose |
|------|---------|
| `PHASE_3C1_ENUM_COMPATIBILITY_SPEC_v3.0.md` | Strict policy spec, production frequencies, 73-row decision table, allowlist, quarantine rules, D7 fail-closed rules |
| `PHASE_3C1_HUMAN_REVIEW_TABLE_v3.0.md` | 73-row decision table with sign-off columns (AUTO/ALLOWLIST/QUARANTINE) |
| `PHASE_3C1_ALLOWLIST_v3.0.yaml` | Versioned allowlist (31 semantic mappings) requiring Enum Review Lead + D7 signatures |
| `PHASE_3C1_IMPLEMENTATION_REPORT.md` | Implementation status, test results (31/31 passing), remaining blockers |
| `test_strict_enum_policy.py` | 31 focused tests covering all policy rules |

---

## Appendix: Original V2 → Proposed V3 Mapping Summary (31 Semantic Mappings)

| # | V2 Value | Enum | Freq | V3 Target | Risk | Status |
|---|----------|------|------|-----------|------|--------|
| 1 | `cwe` | source_type | 24 | `taxonomy` | LOW | ⏳ ALLOWLIST |
| 2 | `standard` | source_type | 38 | `taxonomy` | LOW | ⏳ ALLOWLIST |
| 3 | `standards_body` | source_type | 10 | `taxonomy` | LOW | ⏳ ALLOWLIST |
| 4 | `standards` | source_type | 1 | `taxonomy` | LOW | ⏳ ALLOWLIST |
| 5 | `standards_guideline` | source_type | 1 | `taxonomy` | LOW | ⏳ ALLOWLIST |
| 6 | `weakness_db` | source_type | 1 | `taxonomy` | LOW | ⏳ ALLOWLIST |
| 7 | `primary` | source_type | 29 | `research` | MEDIUM | ⏳ ALLOWLIST |
| 8 | `research_doc` | source_type | 2 | `research` | LOW | ⏳ ALLOWLIST |
| 9 | `lab` | source_type | 1 | `research` | MEDIUM | ⏳ ALLOWLIST |
| 10 | `hackerone` | source_type | 4 | `writeup` | LOW | ⏳ ALLOWLIST |
| 11 | `practitioner_guide` | source_type | 3 | `writeup` | LOW | ⏳ ALLOWLIST |
| 12 | `bug_bounty_guide` | source_type | 1 | `writeup` | LOW | ⏳ ALLOWLIST |
| 13 | `documentation` | source_type | 1 | `docs` | LOW | ⏳ ALLOWLIST |
| 14 | `vendor_docs` | source_type | 7 | `docs` | LOW | ⏳ ALLOWLIST |
| 15 | `rfc` | source_type | 1 | `docs` | LOW | ⏳ ALLOWLIST |
| 16 | `guidance` | source_type | 1 | `docs` | LOW | ⏳ ALLOWLIST |
| 17 | `industry_guidance` | source_type | 2 | `docs` | LOW | ⏳ ALLOWLIST |
| 18 | `index` | source_type | 2 | `docs` | MEDIUM | ⏳ ALLOWLIST |
| 19 | `web` | source_type | 8 | `docs` | MEDIUM | ⏳ ALLOWLIST |
| 20 | `code` | source_type | 1 | `docs` | HIGH | ⏳ ALLOWLIST |
| 21 | `vendor_advisory` | source_type | 11 | `advisory` | LOW | ⏳ ALLOWLIST |
| 22 | `disclosure` | source_type | 1 | `advisory` | LOW | ⏳ ALLOWLIST |
| 23 | `security_blog` | source_type | 1 | `blog` | LOW | ⏳ ALLOWLIST |
| 24 | `news` | source_type | 2 | `blog` | MEDIUM | ⏳ ALLOWLIST |
| 25 | `ACTIVE` | access_state | 1,223 | `UNVERIFIED`* | CRITICAL | ✅ **DECIDED (Project Owner)** — Option A via allowlist; D7 countersign pending |
| 26 | `BLOCKED` | access_state | 27 | `FAILED`* | HIGH | ⏳ ALLOWLIST |
| 27 | `RATE_LIMITED` | access_state | 7 | `UNVERIFIED`* | MEDIUM | ⏳ ALLOWLIST |
| 28 | `high_confidence` | validation_state | 2,578 | `discovered` | HIGH | ⏳ ALLOWLIST |
| 29 | `under_review` | validation_state | 324 | `PENDING` | MEDIUM | ⏳ ALLOWLIST |
| 30 | `supported` | validation_state | 18 | `discovered` | LOW | ⏳ ALLOWLIST |
| 31 | `rejected` | validation_state | 1 | `REJECTED` | LOW | ⏳ ALLOWLIST |

*Or add to V3 enum (Option B — requires schema change)

---

## Decision Log

| Decision ID | Date | Decider | Decision | Status | Notes |
|-------------|------|---------|----------|--------|-------|
| DEC-ACC-001 | 2026-12-02 | Project Owner | Map legacy `ACTIVE` → V3 `UNVERIFIED` via explicitly approved, versioned allowlist entry. Preserve original V2 value `ACTIVE` and full provenance. Never infer `VERIFIED` from `ACTIVE`. No V3 schema changes. | **Awaiting D7 Authority countersign** | Migration unblocked pending D7 countersign; 1,223 sources have approved path |
| DEC-ACC-002 | 2026-12-02 | D7 Authority (pending) | **RECOMMEND APPROVE Option A:** Map legacy `BLOCKED` → V3 `FAILED` via explicitly approved, versioned allowlist entry. Preserve original V2 value `BLOCKED` and full provenance. Safe with provenance. No conditions. No V3 schema changes. Option B (enum addition) not recommended. | **Awaiting D7 Authority decision** | 27 sources unblocked; access-denied semantics preserved in `FAILED` |
| DEC-ACC-003 | 2026-12-02 | D7 Authority (pending) | **RECOMMEND DEFER to Option B (add `RATE_LIMITED` to V3 enum) OR CONDITIONAL Option A:** Option A (Map `RATE_LIMITED` → `UNVERIFIED` via allowlist) ONLY APPROVED WITH mandatory scheduler provenance integration. Bare Option A REJECTED — loses operational signal distinguishing transient rate-limit from permanent failure. Option B preserves distinct transient state via schema change. | **Awaiting D7 Authority decision** | 7 sources unblocked; operational fidelity of rate-limit signal preserved |

---

**Prepared for:** Enum Review Lead, D7 Authority, Quality Gate Owner, Operations  
**Next Action:** **D7 Authority to countersign DEC-ACC-001 immediately**; then schedule full sign-off review for remaining 48 decisions