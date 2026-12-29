# Phase 3C.1 Enum Compatibility Specification

**Version:** 1.0
**Date:** 2026-12-02
**Status:** DRAFT — Requires Human Review for Ambiguous Mappings
**Scope:** V2 (CyberMes V2) → V3 (CyberMes V3) enum mapping layer

---

## Executive Summary

This specification defines the versioned compatibility mapping between V2 enum values and V3 enum constraints for five critical enum columns. The mapping layer is **mandatory** for all migration operations and must be applied before any V2 data is written to V3.

**Key Principles:**
- Preserve original V2 values in provenance (never discard)
- Map only semantically equivalent values with HIGH/MEDIUM confidence
- Unknown/ambiguous values remain explicitly UNMAPPED (fail-closed)
- Never invent defaults; never infer VERIFIED from ACTIVE; never infer Source Authority
- Mapping decisions are deterministic, testable, auditable, and reversible
- Separate classification from verification and source authority

---

## 1. source_type Mapping

### 1.1 V3 Enum Definition
```sql
source_type TEXT NOT NULL CHECK (source_type IN (
    'taxonomy', 'advisory', 'research', 'writeup', 'report',
    'docs', 'cheatsheet', 'blog', 'social', 'dataset', 'vendor'
))
```

### 1.2 Inventory Separation — PRODUCTION vs SYNTHETIC PILOT

**⚠️ CRITICAL: This specification documents TWO inventories. Do not conflate them.**

| Inventory | Sources | Distinct Values | Purpose |
|-----------|---------|-----------------|---------|
| **PRODUCTION (V2 CyberMes)** | 1,385 | 34 | Human review prioritization; production migration planning |
| **SYNTHETIC PILOT (v2_synthetic.db)** | 43 | 34 | Validation testing; gate evidence |

#### 1.2.1 PRODUCTION Inventory (1,385 sources, 34 distinct values)

| V2 Value | Frequency | V3 Target | Confidence | Review | Failure Behavior | Semantic Justification |
|----------|-----------|-----------|------------|--------|------------------|------------------------|
| taxonomy | 125 | taxonomy | HIGH | AUTO | — | Direct equivalent; classification framework |
| advisory | 6 | advisory | HIGH | AUTO | — | Direct equivalent; security advisory |
| research | 338 | research | HIGH | AUTO | — | Direct equivalent; research publication |
| writeup | 329 | writeup | HIGH | AUTO | — | Direct equivalent; bug writeup |
| docs | 212 | docs | HIGH | AUTO | — | Direct equivalent; documentation |
| cheatsheet | 79 | cheatsheet | HIGH | AUTO | — | Direct equivalent; quick reference |
| blog | 16 | blog | HIGH | AUTO | — | Direct equivalent; blog post |
| dataset | 4 | dataset | HIGH | AUTO | — | Direct equivalent; dataset |
| vendor | 1 | vendor | HIGH | AUTO | — | Direct equivalent; vendor publication |
| report | 8 | report | HIGH | AUTO | — | Direct equivalent; report |
| reference | 63 | docs / cheatsheet | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Generic reference material; could be docs or cheatsheet |
| practitioner | 51 | writeup / docs | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Practitioner guide; overlaps writeup and docs |
| standard | 38 | taxonomy / docs | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Standard/specification; could be taxonomy or docs |
| primary | 29 | research / advisory | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Primary source; could be research or advisory |
| cwe | 24 | taxonomy | MEDIUM | HUMAN_REQUIRED | UNMAPPED | CWE reference; maps to taxonomy framework |
| vendor_advisory | 11 | advisory | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Vendor-specific advisory; subset of advisory |
| standards_body | 10 | taxonomy / vendor | LOW | HUMAN_REQUIRED | UNMAPPED | Standards organization; could be taxonomy or vendor |
| web | 8 | blog / reference | LOW | HUMAN_REQUIRED | UNMAPPED | Generic web resource; ambiguous |
| vendor_docs | 7 | docs / vendor | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Vendor documentation; could be docs or vendor |
| hackerone | 4 | writeup / report | MEDIUM | HUMAN_REQUIRED | UNMAPPED | HackerOne report; could be writeup or report |
| practitioner_guide | 3 | writeup / docs | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Practitioner guide; overlaps writeup and docs |
| research_doc | 2 | research / docs | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Research document; could be research or docs |
| news | 2 | blog / reference | LOW | HUMAN_REQUIRED | UNMAPPED | News article; could be blog or reference |
| industry_guidance | 2 | docs / advisory | LOW | HUMAN_REQUIRED | UNMAPPED | Industry guidance; could be docs or advisory |
| index | 2 | reference | LOW | HUMAN_REQUIRED | UNMAPPED | Index/listing; maps to reference |
| weakness_db | 1 | taxonomy | LOW | HUMAN_REQUIRED | UNMAPPED | Weakness database; maps to taxonomy |
| standards_guideline | 1 | taxonomy / docs | LOW | HUMAN_REQUIRED | UNMAPPED | Standards guideline; could be taxonomy or docs |
| standards | 1 | taxonomy | LOW | HUMAN_REQUIRED | UNMAPPED | Standards; maps to taxonomy |
| security_blog | 1 | blog | LOW | HUMAN_REQUIRED | UNMAPPED | Security blog; maps to blog |
| rfc | 1 | taxonomy / reference | LOW | HUMAN_REQUIRED | UNMAPPED | RFC; could be taxonomy or reference |
| lab | 1 | writeup / research | LOW | HUMAN_REQUIRED | UNMAPPED | Lab exercise; could be writeup or research |
| guidance | 1 | docs / advisory | LOW | HUMAN_REQUIRED | UNMAPPED | Guidance document; could be docs or advisory |
| disclosure | 1 | advisory / report | LOW | HUMAN_REQUIRED | UNMAPPED | Disclosure; could be advisory or report |
| code | 1 | reference | LOW | HUMAN_REQUIRED | UNMAPPED | Source code; maps to reference |
| bug_bounty_guide | 1 | writeup / docs | LOW | HUMAN_REQUIRED | UNMAPPED | Bug bounty guide; could be writeup or docs |

#### 1.2.2 SYNTHETIC PILOT Inventory (43 sources, 34 distinct values)

| V2 Value | Frequency (Pilot) | V3 Result (Pilot) | Notes |
|----------|-------------------|-------------------|-------|
| taxonomy | 2 | taxonomy | Direct mapped |
| advisory | 1 | advisory | Direct mapped |
| research | 1 | research | Direct mapped |
| writeup | 6 | writeup | Direct mapped |
| docs | 6 | docs | Direct mapped |
| cheatsheet | 1 | cheatsheet | Direct mapped |
| blog | 1 | blog | Direct mapped |
| dataset | 2 | dataset | Direct mapped |
| vendor | 1 | vendor | Direct mapped |
| report | 1 | report | Direct mapped |
| cwe | 1 | taxonomy | Semantic mapping applied (pilot broader than Spec) |
| vendor_advisory | 1 | advisory | Semantic mapping applied |
| disclosure | 1 | advisory | Semantic mapping applied |
| hackerone | 1 | writeup | Semantic mapping applied |
| All other 24 values | 1 each | UNMAPPED | Correctly quarantined per Spec |

**Key Divergence:** The synthetic pilot applied **broader semantic mappings** than the Enum Spec (e.g., `cwe`→`taxonomy`, `hackerone`→`writeup`, `vendor_advisory`→`advisory`, `disclosure`→`advisory`). The Spec marks these as `HUMAN_REQUIRED`; the pilot auto-mapped them. This is a **policy divergence** that must be reconciled before production migration.

### 1.3 Mapping Rules
- **Direct mappings (11/34 = 32%):** Applied automatically with HIGH confidence
- **Ambiguous mappings (23/34 = 68%):** Require human review; remain UNMAPPED until resolved
- **Provenance:** Original V2 `source_type` stored in `source.provenance.v2_source_type`
- **Failure:** UNMAPPED sources → quarantined with `quarantine_reason = 'source_type_unmapped'` (**SPEC POLICY**)
- **⚠️ IMPLEMENTATION NOTE:** The synthetic pilot implementation **did not quarantine sources** for unmapped `source_type` — it defaulted 14 unmapped sources to `docs`. Source quarantine for `source_type` is **NOT IMPLEMENTED**. Spec and implementation must be aligned before production.

---

## 2. access_state Mapping

### 2.1 V3 Enum Definition
```sql
access_state TEXT NOT NULL DEFAULT 'UNVERIFIED'
-- Implicit enum: UNVERIFIED | VERIFIED | FAILED | MOVED
```

### 2.2 Complete V2 Inventory (4 distinct values, 1,385 sources)

| V2 Value | Frequency | V3 Target | Confidence | Review | Failure Behavior | Semantic Justification |
|----------|-----------|-----------|------------|--------|------------------|------------------------|
| UNVERIFIED | 128 | UNVERIFIED | HIGH | AUTO | — | Direct equivalent; not yet verified |

### 2.3 Unmapped V2 Values (Require Human Review)

| V2 Value | Frequency | Proposed V3 Target | Confidence | Review | Failure Behavior | Semantic Justification |
|----------|-----------|-------------------|------------|--------|------------------|------------------------|
| ACTIVE | 1,223 | VERIFIED / UNVERIFIED | AMBIGUOUS | HUMAN_REQUIRED | UNMAPPED | **Critical:** ACTIVE ≠ VERIFIED. Was accessible at retrieval time but not re-verified. Never infer VERIFIED. |
| BLOCKED | 27 | FAILED | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Explicitly blocked; maps to FAILED |
| RATE_LIMITED | 7 | UNVERIFIED | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Rate limited; not verified, not failed |

### 2.4 Mapping Rules
- **UNVERIFIED (128/1,385 = 9%):** Direct mapping
- **ACTIVE (1,223/1,385 = 88%):** **Never auto-map to VERIFIED.** Requires explicit re-verification policy decision. Remains UNMAPPED until human decision.
- **BLOCKED, RATE_LIMITED:** Require human review
- **Provenance:** Original V2 `access_state` stored in `source.provenance.v2_access_state`
- **Failure:** UNMAPPED sources → retain V2 value in provenance, set V3 `access_state = 'UNVERIFIED'` (fail-safe default)
- **⚠️ IMPLEMENTATION NOTE:** The synthetic pilot implementation **did not quarantine sources** for unmapped `access_state` — the single `RATE_LIMITED` source became `UNVERIFIED` without quarantine flag. The Spec previously claimed quarantine with `quarantine_reason = 'access_state_unmapped'`; this was **NOT IMPLEMENTED**. Spec and implementation must be aligned before production.

---

## 3. item.kind Mapping

### 3.1 V3 Enum Definition
```sql
kind TEXT NOT NULL CHECK (kind IN (
    'prerequisite', 'signal', 'technique', 'test', 'validation',
    'fp_rule', 'evidence', 'impact', 'variant', 'bypass', 'chain_link'
))
```

### 3.2 Complete V2 Inventory (28 distinct values, 2,921 items)

| V2 Value | Frequency | V3 Target | Confidence | Review | Failure Behavior | Semantic Justification |
|----------|-----------|-----------|------------|--------|------------------|------------------------|
| technique | 1,131 | technique | HIGH | AUTO | — | Direct equivalent |
| test | 444 | test | HIGH | AUTO | — | Direct equivalent |
| variant | 309 | variant | HIGH | AUTO | — | Direct equivalent |
| fp_rule | 257 | fp_rule | HIGH | AUTO | — | Direct equivalent |
| validation | 159 | validation | HIGH | AUTO | — | Direct equivalent |
| evidence | 142 | evidence | HIGH | AUTO | — | Direct equivalent |
| signal | 111 | signal | HIGH | AUTO | — | Direct equivalent |
| bypass | 107 | bypass | HIGH | AUTO | — | Direct equivalent |
| prerequisite | 105 | prerequisite | HIGH | AUTO | — | Direct equivalent |
| chain_link | 67 | chain_link | HIGH | AUTO | — | Direct equivalent |
| impact | 58 | impact | HIGH | AUTO | — | Direct equivalent |

### 3.3 Unmapped V2 Values (Require Human Review)

| V2 Value | Frequency | Proposed V3 Target | Confidence | Review | Failure Behavior | Semantic Justification |
|----------|-----------|-------------------|------------|--------|------------------|------------------------|
| vulnerability | 9 | technique / evidence | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Vulnerability description; could be technique or evidence |
| remediation | 3 | validation / technique | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Remediation guidance; could be validation or technique |
| concept | 2 | prerequisite / signal | LOW | HUMAN_REQUIRED | UNMAPPED | Conceptual explanation; could be prerequisite or signal |
| injection | 2 | technique | LOW | HUMAN_REQUIRED | UNMAPPED | Injection technique; maps to technique |
| pattern | 2 | technique / signal | LOW | HUMAN_REQUIRED | UNMAPPED | Attack pattern; could be technique or signal |
| auth-bypass | 1 | bypass | MEDIUM | HUMAN_REQUIRED | UNMAPPED | Auth bypass; maps to bypass |
| bypass_and_tips | 1 | bypass / technique | LOW | HUMAN_REQUIRED | UNMAPPED | Bypass with tips; could be bypass or technique |
| cve | 1 | evidence / reference | LOW | HUMAN_REQUIRED | UNMAPPED | CVE reference; could be evidence or external reference |
| injection_techniques | 1 | technique | LOW | HUMAN_REQUIRED | UNMAPPED | Injection techniques; maps to technique |
| mechanic | 1 | technique / signal | LOW | HUMAN_REQUIRED | UNMAPPED | Mechanism explanation; could be technique or signal |
| misconfiguration | 1 | technique / evidence | LOW | HUMAN_REQUIRED | UNMAPPED | Misconfiguration finding; could be technique or evidence |
| mitigation | 1 | validation / technique | LOW | HUMAN_REQUIRED | UNMAPPED | Mitigation guidance; could be validation or technique |
| overview | 1 | prerequisite / signal | LOW | HUMAN_REQUIRED | UNMAPPED | Overview; could be prerequisite or signal |
| prevention | 1 | validation / technique | LOW | HUMAN_REQUIRED | UNMAPPED | Prevention guidance; could be validation or technique |
| variant-blind | 1 | variant / technique | LOW | HUMAN_REQUIRED | UNMAPPED | Blind variant; could be variant or technique |
| variant-metachar | 1 | variant / technique | LOW | HUMAN_REQUIRED | UNMAPPED | Metachar variant; could be variant or technique |
| variant-oauth | 1 | variant / technique | LOW | HUMAN_REQUIRED | UNMAPPED | OAuth variant; could be variant or technique |
| vulnerability_definition | 1 | technique / evidence | LOW | HUMAN_REQUIRED | UNMAPPED | Vulnerability definition; could be technique or evidence |

### 3.4 Mapping Rules
- **Direct mappings (11/28 = 39%):** Applied automatically with HIGH confidence
- **Ambiguous mappings (17/28 = 61%):** Require human review; remain UNMAPPED until resolved
- **Provenance:** Original V2 `kind` stored in `item.provenance.v2_kind`
- **Failure:** UNMAPPED items → quarantined with `quarantine_reason = 'kind_unmapped'`

---

## 4. item.status Mapping

### 4.1 V3 Enum Definition
```sql
status TEXT NOT NULL DEFAULT 'active' CHECK (status IN (
    'active', 'superseded', 'rejected', 'outdated'
))
```

### 4.2 Complete V2 Inventory (2 distinct values, 2,921 items)

| V2 Value | Frequency | V3 Target | Confidence | Review | Failure Behavior |
|----------|-----------|-----------|------------|--------|------------------|
| active | 2,342 | active | HIGH | AUTO | — |
| superseded | 579 | superseded | HIGH | AUTO | — |

### 4.3 Unmapped V2 Values
- None in current data. V3 adds `rejected` and `outdated` for future use.

### 4.4 Mapping Rules
- **100% compatible** for existing data
- **Provenance:** Original V2 `status` stored in `item.provenance.v2_status`

---

## 5. quality.validation_state Mapping

### 5.1 V3 Schema
```sql
validation_state TEXT NOT NULL DEFAULT 'discovered'
dims_state TEXT NOT NULL DEFAULT 'UNCOMPUTED'
-- No explicit CHECK constraint in V3 schema; gate logic validates separately
```

### 5.2 Complete V2 Inventory (4 distinct values, 2,921 items)

| V2 Value | Frequency | V3 Target | Confidence | Review | Failure Behavior | Semantic Justification |
|----------|-----------|-----------|------------|--------|------------------|------------------------|
| high_confidence | 2,578 | VERIFIED (implied) | INDIRECT | HUMAN_REQUIRED | Keep as-is | V3 quality gate validates dimensions, not this field directly |
| under_review | 324 | UNVERIFIED (implied) | INDIRECT | HUMAN_REQUIRED | Keep as-is | Under review = not yet validated |
| supported | 18 | VERIFIED (implied) | INDIRECT | HUMAN_REQUIRED | Keep as-is | Supported by evidence |
| rejected | 1 | FAILED (implied) | INDIRECT | HUMAN_REQUIRED | Keep as-is | Explicitly rejected |

### 5.3 Explicit V3 quality.validation_state Enum Mapping Table

| V2 validation_state | V3 dims_state | Promotion Path | Gate Threshold | Notes |
|---------------------|---------------|----------------|----------------|-------|
| high_confidence | PASSED (if all 10 dims PASS) | discovered → VERIFIED | 0 blocking tags | Requires full gate pass |
| supported | PASSED (if all 10 dims PASS) | discovered → VERIFIED | 0 blocking tags | Requires full gate pass |
| under_review | COMPUTED (if dims computed) | discovered → VERIFIED | ≤1 non-blocking tag | Partial evidence |
| rejected | FAILED | REJECTED | FABRICATED_REFS or UNFALSIFIABLE_CLAIM | Terminal |

**Note:** V3 quality gate operates on 10 dimension scores, not `validation_state` directly. The table above defines the **promotion policy** from V2 states to V3 gate outcomes. This policy is defined in `PHASE_3C1_VALIDATION_PROMOTION_POLICY_PROPOSAL.md` and requires Quality Gate Owner + Enum Review Lead + D7 Authority approval.

### 5.4 Mapping Rules
- **No direct enum mapping** — V3 quality gate operates on 10 dimension scores, not `validation_state`
- **Preserve original values** in `quality.provenance.v2_validation_state`
- **Derived classification:** Quality gate computes `dims_state` (UNCOMPUTED/COMPUTED/PASSED/FAILED) from dimension scores
- **Human review required** to define promotion criteria from V2 states to V3 gate outcomes

---

## 6. Implementation Requirements

### 6.1 Mapping Layer API
```python
@dataclass
class EnumMapping:
    v2_value: str
    v3_value: Optional[str]  # None = UNMAPPED
    confidence: Literal["HIGH", "MEDIUM", "LOW", "AMBIGUOUS"]
    review_required: bool
    failure_behavior: Literal["UNMAPPED", "QUARANTINE", "REJECT"]
    justification: str

def get_enum_mapping(enum_name: str, v2_value: str) -> EnumMapping:
    """Return mapping decision for a V2 enum value."""
    # Load from versioned mapping tables (JSON/YAML)
    pass

def apply_enum_mappings(v2_row: dict, table_name: str) -> tuple[dict, list[str]]:
    """Apply enum mappings to a V2 row, return (mapped_row, quarantine_reasons)."""
    pass
```

### 6.2 Versioned Mapping Tables
Store as `lib/migration/enum_mappings/v1/`:
- `source_type.yaml`
- `access_state.yaml`
- `item_kind.yaml`
- `item_status.yaml`
- `quality_validation_state.yaml`

Each mapping table is versioned and immutable. New versions require human review and audit trail.

### 6.3 Quarantine Integration
```python
QUARANTINE_REASONS = {
    "source_type_unmapped",
    "access_state_unmapped",
    "kind_unmapped",
    "validation_state_unmapped",
}
```

---

## 7. Human Review Checklist

### Required Decisions (Before Migration)

| Enum | V2 Values | Decision Required |
|------|-----------|-------------------|
| source_type | reference (63), practitioner (51), standard (38), primary (29), cwe (24), vendor_advisory (11), standards_body (10), web (8), vendor_docs (7), hackerone (4), practitioner_guide (3), research_doc (2), news (2), industry_guidance (2), index (2), weakness_db (1), standards_guideline (1), standards (1), security_blog (1), rfc (1), lab (1), guidance (1), disclosure (1), code (1), bug_bounty_guide (1) | Map each to V3 enum or keep UNMAPPED |
| access_state | ACTIVE (1,223), BLOCKED (27), RATE_LIMITED (7) | Policy: re-verification requirement for ACTIVE; BLOCKED→FAILED; RATE_LIMITED→UNVERIFIED |
| item.kind | vulnerability (9), remediation (3), concept (2), injection (2), pattern (2), auth-bypass (1), bypass_and_tips (1), cve (1), injection_techniques (1), mechanic (1), misconfiguration (1), mitigation (1), overview (1), prevention (1), variant-blind (1), variant-metachar (1), variant-oauth (1), vulnerability_definition (1) | Map each to V3 enum or keep UNMAPPED |

**Total HUMAN_REQUIRED values:** 24 (source_type) + 3 (access_state) + 17 (item.kind) = **47 values** across 3 enums.

---

## 8. Audit Trail

| Field | Description |
|-------|-------------|
| `migration_audit_trail.enum_mapping_applied` | JSON: {enum_name, v2_value, v3_value, confidence, review_status, applied_at} |
| `source.provenance.v2_source_type` | Original V2 value |
| `source.provenance.v2_access_state` | Original V2 value |
| `item.provenance.v2_kind` | Original V2 value |
| `item.provenance.v2_status` | Original V2 value |
| `quality.provenance.v2_validation_state` | Original V2 value |

---

## 9. Test Cases

```python
def test_source_type_mapping():
    assert get_enum_mapping("source_type", "taxonomy").v3_value == "taxonomy"
    assert get_enum_mapping("source_type", "research").v3_value == "research"
    assert get_enum_mapping("source_type", "reference").v3_value is None  # UNMAPPED
    assert get_enum_mapping("source_type", "unknown_xyz").v3_value is None

def test_access_state_mapping():
    assert get_enum_mapping("access_state", "UNVERIFIED").v3_value == "UNVERIFIED"
    assert get_enum_mapping("access_state", "ACTIVE").v3_value is None  # Never auto-map

def test_kind_mapping():
    assert get_enum_mapping("item.kind", "technique").v3_value == "technique"
    assert get_enum_mapping("item.kind", "vulnerability").v3_value is None

def test_unmapped_quarantine():
    row = {"source_type": "reference", "access_state": "ACTIVE", "kind": "technique"}
    mapped, reasons = apply_enum_mappings(row, "source")
    assert "source_type_unmapped" in reasons
    assert "access_state_unmapped" in reasons
    assert mapped["source_type"] == "reference"  # Preserved in provenance
```

---

## 10. Rollback Procedure

1. Remove enum mapping layer from migration pipeline
2. Restore V3 target from pre-migration snapshot
3. Verify no V3 records have mapped enum values (all should be original V2 or UNMAPPED)
4. Audit trail preserves all mapping decisions for re-application

---

**End of Specification**

*This document must be reviewed and approved by human operator before migration execution. All HUMAN_REQUIRED mappings remain UNMAPPED until explicitly resolved.*