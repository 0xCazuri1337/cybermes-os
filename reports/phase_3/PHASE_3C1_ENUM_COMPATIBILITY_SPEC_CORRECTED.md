# Phase 3C.1 Enum Compatibility Specification (Corrected)

**Version:** 2.0 (Corrected)
**Date:** 2026-12-02
**Status:** CONDITIONALLY ACCEPTED — BLOCKERS REMAIN
**Supersedes:** Version 1.0 (2026-11-30)

---

## Overview

This document defines the V2→V3 enum compatibility mappings for the synthetic pilot migration. **Critical:** Two distinct inventories exist — PRODUCTION V2 and SYNTHETIC PILOT V2. They have different scales and distributions. Do not conflate them.

---

## Inventory Comparison

### PRODUCTION V2 Inventory (Reference Only — Not Used in Pilot)

| Enum | Distinct Values | Total Records | Source |
|------|-----------------|---------------|--------|
| `source_type` | 34 | 1,385 | Production WKS |
| `access_state` | 4 | 1,385 | Production WKS |
| `item.kind` | 28 | 2,921 | Production WKS |
| `item.status` | 2 | 2,921 | Production WKS |
| `quality.validation_state` | 4 | 2,921 | Production WKS |

> **Note:** Production frequencies follow power-law distribution (e.g., `writeup` ≫ `cwe`). Human review prioritization should use production frequencies.

---

### SYNTHETIC PILOT V2 Inventory (Actual Migration Input)

| Enum | Distinct Values | Total Records | Distribution |
|------|-----------------|---------------|--------------|
| `source_type` | 34 | 43 | Uniform (freq=1 each, except `writeup`=6, `taxonomy`=2, `dataset`=2, `vendor_docs`=2) |
| `access_state` | 4 | 43 | `UNVERIFIED`=40, `ACTIVE`=1, `BLOCKED`=1, `RATE_LIMITED`=1 |
| `item.kind` | 28 | 35 | `technique`=4, `prerequisite`=4, 26 values with freq=1 |
| `item.status` | 2 | 35 | `active`=34, `superseded`=1 |
| `quality.validation_state` | 3 | 35 | `high_confidence`=20, `under_review`=10, `supported`=5 |

> **Note:** Pilot frequencies are uniform by design for test coverage. Do not use for production prioritization.

---

## V2→V3 Mapping Tables (As Implemented in Synthetic Pilot)

### `source_type` Mappings (Pilot Implementation)

| V2 Value | Frequency (Pilot) | V3 Value | Confidence | Review | Notes |
|----------|-------------------|----------|------------|--------|-------|
| `taxonomy` | 2 | `taxonomy` | HIGH | AUTO | Direct |
| `advisory` | 1 | `advisory` | HIGH | AUTO | Direct |
| `research` | 1 | `research` | HIGH | AUTO | Direct |
| `writeup` | 6 | `writeup` | HIGH | AUTO | Direct |
| `docs` | 1 | `docs` | HIGH | AUTO | Direct |
| `cheatsheet` | 1 | `cheatsheet` | HIGH | AUTO | Direct |
| `blog` | 1 | `blog` | HIGH | AUTO | Direct |
| `dataset` | 2 | `dataset` | HIGH | AUTO | Direct |
| `vendor` | 0 | `vendor` | HIGH | AUTO | Direct (no pilot data) |
| `report` | 1 | `report` | HIGH | AUTO | Direct |
| `cwe` | 1 | `taxonomy` | HIGH | AUTO | Semantic merge (pilot only) |
| `hackerone` | 1 | `writeup` | MEDIUM | AUTO | Semantic merge (pilot only) |
| `practitioner_guide` | 1 | `writeup` | MEDIUM | AUTO | Semantic merge (pilot only) |
| `bug_bounty_guide` | 1 | `writeup` | MEDIUM | AUTO | Semantic merge (pilot only) |
| `documentation` | 1 | `docs` | HIGH | AUTO | Synonym (pilot only) |
| `vendor_docs` | 2 | `docs` | HIGH | AUTO | Synonym (pilot only) |
| `rfc` | 1 | `docs` | MEDIUM | AUTO | Synonym (pilot only) |
| `guidance` | 1 | `docs` | MEDIUM | AUTO | Synonym (pilot only) |
| `industry_guidance` | 1 | `docs` | MEDIUM | AUTO | Synonym (pilot only) |
| `index` | 1 | `docs` | MEDIUM | AUTO | Synonym (pilot only) |
| `web` | 1 | `docs` | MEDIUM | AUTO | Synonym (pilot only) |
| `code` | 1 | `docs` | MEDIUM | AUTO | Synonym (pilot only) |
| `vendor_advisory` | 1 | `advisory` | MEDIUM | AUTO | Synonym (pilot only) |
| `disclosure` | 1 | `advisory` | MEDIUM | AUTO | Synonym (pilot only) |
| `research_doc` | 1 | `research` | MEDIUM | AUTO | Synonym (pilot only) |
| `lab` | 1 | `research` | MEDIUM | AUTO | Synonym (pilot only) |
| `primary` | 1 | `research` | MEDIUM | AUTO | Synonym (pilot only) |
| `standard` | 1 | `taxonomy` | MEDIUM | AUTO | Synonym (pilot only) |
| `standards_body` | 1 | `taxonomy` | MEDIUM | AUTO | Synonym (pilot only) |
| `standards` | 1 | `taxonomy` | MEDIUM | AUTO | Synonym (pilot only) |
| `standards_guideline` | 1 | `taxonomy` | MEDIUM | AUTO | Synonym (pilot only) |
| `weakness_db` | 1 | `taxonomy` | MEDIUM | AUTO | Synonym (pilot only) |
| `security_blog` | 1 | `blog` | MEDIUM | AUTO | Synonym (pilot only) |
| `news` | 1 | `blog` | MEDIUM | AUTO | Synonym (pilot only) |

**Summary:** 10 direct mappings (Spec) + 24 semantic mappings (Pilot) = 34/34 values mapped in pilot. **No `source_type` values were quarantined in pilot** — all defaulted to semantic targets (mostly `docs`).

> **Divergence from Spec:** The v1.0 Spec marked 24 values as `HUMAN_REQUIRED`. The pilot auto-mapped them per semantic similarity. Production migration must resolve: strict (Spec) vs permissive (Pilot) policy.

---

### `access_state` Mappings (Pilot Implementation)

| V2 Value | Frequency (Pilot) | V3 Value | Confidence | Review | Quarantine |
|----------|-------------------|----------|------------|--------|------------|
| `UNVERIFIED` | 40 | `UNVERIFIED` | HIGH | AUTO | No |
| `ACTIVE` | 1 | `UNVERIFIED` | HIGH | AUTO | No |
| `BLOCKED` | 1 | `FAILED` | HIGH | AUTO | No |
| `RATE_LIMITED` | 1 | `UNVERIFIED` | MEDIUM | AUTO | **No (Spec says Yes)** |

**Critical Discrepancy:** v1.0 Spec (line 115) states: *"UNMAPPED sources → quarantine with `quarantine_reason = 'access_state_unmapped'`"*. **Pilot did not implement source-level quarantine for `access_state`.** The single `RATE_LIMITED` source became `UNVERIFIED` without quarantine flag.

**Required Resolution:** Either (a) implement source quarantine for unmapped `access_state`, or (b) update Spec to match pilot behavior (default to `UNVERIFIED`, no quarantine).

---

### `item.kind` Mappings (Pilot Implementation)

**Mapped Kinds (11 V3 Enum Values):**
| V2 Value | Frequency (Pilot) | V3 Value | Confidence | Review |
|----------|-------------------|----------|------------|--------|
| `technique` | 4 | `technique` | HIGH | AUTO |
| `test` | 1 | `test` | HIGH | AUTO |
| `variant` | 1 | `variant` | HIGH | AUTO |
| `fp_rule` | 1 | `fp_rule` | HIGH | AUTO |
| `validation` | 1 | `validation` | HIGH | AUTO |
| `evidence` | 1 | `evidence` | HIGH | AUTO |
| `signal` | 1 | `signal` | HIGH | AUTO |
| `bypass` | 1 | `bypass` | HIGH | AUTO |
| `prerequisite` | 4 | `prerequisite` | HIGH | AUTO |
| `chain_link` | 1 | `chain_link` | HIGH | AUTO |
| `impact` | 1 | `impact` | HIGH | AUTO |

**Unmapped Kinds (17 V2 Values → Quarantined as `rejected` with `kind='technique'`):**
| V2 Value | Frequency (Pilot) | V3 Handling | Provenance Preserved |
|----------|-------------------|-------------|---------------------|
| `vulnerability` | 2 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `remediation` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `concept` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `injection` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `pattern` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `auth-bypass` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `bypass_and_tips` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `cve` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `injection_techniques` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `mechanic` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `misconfiguration` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `mitigation` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `overview` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `prevention` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `variant-blind` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `variant-metachar` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `variant-oauth` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |
| `vulnerability_definition` | 1 | `rejected` + `kind='technique'` | Yes (frontmatter) |

**Total Quarantined Items:** 20 (all forced to `kind='technique'` in V3 DB due to CHECK constraint; original kinds preserved only in Markdown frontmatter `provenance.v2_kind`).

---

### `item.status` Mappings

| V2 Value | Frequency (Pilot) | V3 Value | Confidence | Review |
|----------|-------------------|----------|------------|--------|
| `active` | 34 | `active` | HIGH | AUTO |
| `superseded` | 1 | `superseded` | HIGH | AUTO |
| (quarantine) | — | `rejected` | HIGH | AUTO |

> **Note:** V3 adds `rejected` status for quarantined items. V3 enum: `active`, `superseded`, `rejected`.

---

### `quality.validation_state` Mappings (Pilot Implementation)

| V2 Value | Frequency (Pilot) | V3 Value | Confidence | Review | Notes |
|----------|-------------------|----------|------------|--------|-------|
| `high_confidence` | 20 | `discovered` | MEDIUM | HUMAN_REQUIRED | Translation to new V3 enum |
| `under_review` | 10 | `PENDING` | HIGH | AUTO | Direct equivalent |
| `supported` | 5 | `discovered` | MEDIUM | HUMAN_REQUIRED | Translation to new V3 enum |
| `rejected` | 0 | `REJECTED` | HIGH | AUTO | Direct equivalent |

**V3 Validation State Enum:** `discovered`, `PENDING`, `VERIFIED`, `REJECTED`

**Key Clarification:** v1.0 Spec stated "no direct enum mapping — V3 quality gate operates on 10 dimension scores." Pilot implementation **created a translation mapping** to new V3 enum values. Original V2 values are preserved in `quality.dims_provenance` and Markdown frontmatter `provenance.v2_validation_state`. The V3 `validation_state` column stores the translated value.

---

## Human Review Checklist (Corrected Count: 47 Values)

Per v1.0 Spec policy (strict mapping, no semantic merges), the following **47 values require human review** before production migration:

### `source_type` (26 values)
`reference`, `practitioner`, `standard`, `primary`, `cwe`, `vendor_advisory`, `standards_body`, `web`, `vendor_docs`, `hackerone`, `practitioner_guide`, `research_doc`, `news`, `industry_guidance`, `index`, `weakness_db`, `standards_guideline`, `standards`, `security_blog`, `rfc`, `lab`, `guidance`, `documentation`, `disclosure`, `code`, `bug_bounty_guide`

> **Note:** `documentation` was erroneously listed in unmapped table with `AUTO` review in v1.0. Corrected here to `HUMAN_REQUIRED`.

### `access_state` (3 values)
`ACTIVE`, `BLOCKED`, `RATE_LIMITED`

> **Note:** v1.0 Spec marked all 3 as `UNMAPPED` requiring review. Pilot auto-mapped `ACTIVE`→`UNVERIFIED` and `BLOCKED`→`FAILED`. Production must confirm or override.

### `item.kind` (18 values)
`vulnerability`, `remediation`, `concept`, `injection`, `pattern`, `auth-bypass`, `bypass_and_tips`, `cve`, `injection_techniques`, `mechanic`, `misconfiguration`, `mitigation`, `overview`, `prevention`, `variant-blind`, `variant-metachar`, `variant-oauth`, `vulnerability_definition`

### `quality.validation_state` (0 values — mapping defined)
All 4 V2 values have defined translations in pilot. Review required for promotion criteria (`discovered`→`VERIFIED` thresholds).

---

## Failure Behavior Definitions (Corrected)

| Enum | Unmapped Handling | Quarantine Mechanism |
|------|-------------------|---------------------|
| `source_type` | Default to semantic target (pilot) or quarantine (Spec) | **Not implemented in pilot** — source links not quarantined |
| `access_state` | Default to `UNVERIFIED` | **Not implemented in pilot** — Spec says yes, pilot says no |
| `item.kind` | Force to `technique` + `status='rejected'` | **Implemented** — 20 items quarantined via `rejected` status |
| `quality.validation_state` | Translate per table above | N/A — all mapped |

---

## Provenance Preservation Rules

All original V2 enum values **must** be preserved in:
1. **V3 Database:** `quality.dims_provenance` (JSON), `source.notes` (for source_type), `audit_log.details`
2. **Markdown Frontmatter:** `provenance.v2_source_type`, `provenance.v2_access_state`, `provenance.v2_kind`, `provenance.v2_validation_state`
3. **Audit Log:** Every mapping decision logged with `decision`, `confidence`, `review_required`

---

## Version History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-11-30 | Initial (conflated production/pilot; `documentation` dual-classified; quarantine claims not implemented) |
| 2.0 | 2026-12-02 | **Corrected:** Separate inventories; pilot mappings documented; `documentation` fixed; quarantine behavior aligned with implementation; validation_state translation table added; human review count = 47 |

---

## Blockers for Production Migration

1. [ ] Resolve mapping policy: Strict (Spec v1.0, 26 `source_type` require review) vs Permissive (Pilot, 24 semantic auto-merges)
2. [ ] Implement or remove source quarantine for unmapped `source_type`/`access_state`
3. [ ] D7 Source Authority sign-off on 47 unmapped values
4. [ ] Define `discovered`→`VERIFIED` promotion criteria for quality gate