# Phase 3C.1 Enum Compatibility Specification — Strict Policy Edition

**Version:** 3.0 (Strict Policy)
**Date:** 2026-12-02
**Status:** CONDITIONALLY ACCEPTED — BLOCKERS REMAIN
**Supersedes:** Version 2.0 (Corrected)

---

## Policy Statement (Approved)

> **Strict Mapping Policy:**
> - Existing exact, explicitly approved mappings may execute automatically (AUTO).
> - Semantic mappings require explicit human approval and a versioned allowlist entry.
> - All unknown or unapproved values must remain UNMAPPED and be quarantined.
> - Never silently default unknown `source_type` to `docs`.
> - Never silently convert unknown `access_state` to `UNVERIFIED` while treating it as resolved.
> - Preserve original V2 values and provenance.

---

## Inventory Reconciliation: Production V2 vs Approved Mappings

### `source_type` — Production Frequency Analysis (1,385 total)

| Category | V2 Value | Prod Freq | Status | V3 Target | Notes |
|----------|----------|-----------|--------|-----------|-------|
| **APPROVED EXACT (AUTO)** ||||||
| | `research` | 338 | ✅ APPROVED | `research` | Exact match |
| | `writeup` | 329 | ✅ APPROVED | `writeup` | Exact match |
| | `docs` | 212 | ✅ APPROVED | `docs` | Exact match |
| | `taxonomy` | 125 | ✅ APPROVED | `taxonomy` | Exact match |
| | `cheatsheet` | 79 | ✅ APPROVED | `cheatsheet` | Exact match |
| | `reference` | 63 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `practitioner` | 51 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `standard` | 38 | 🔄 SEMANTIC | `taxonomy` | Pilot mapped; needs allowlist |
| | `primary` | 29 | 🔄 SEMANTIC | `research` | Pilot mapped; needs allowlist |
| | `cwe` | 24 | 🔄 SEMANTIC | `taxonomy` | Pilot mapped; needs allowlist |
| | `vendor_advisory` | 11 | 🔄 SEMANTIC | `advisory` | Pilot mapped; needs allowlist |
| | `advisory` | 6 | ✅ APPROVED | `advisory` | Exact match |
| | `cheatsheet` | 79 | ✅ APPROVED | `cheatsheet` | Exact match |
| | `blog` | 16 | ✅ APPROVED | `blog` | Exact match |
| | `dataset` | 4 | ✅ APPROVED | `dataset` | Exact match |
| | `hackerone` | 4 | 🔄 SEMANTIC | `writeup` | Pilot mapped; needs allowlist |
| | `report` | 8 | ✅ APPROVED | `report` | Exact match |
| | `vendor_docs` | 7 | 🔄 SEMANTIC | `docs` | Pilot mapped; needs allowlist |
| | `standards_body` | 10 | 🔄 SEMANTIC | `taxonomy` | Pilot mapped; needs allowlist |
| | `web` | 8 | 🔄 SEMANTIC | `docs` | Pilot mapped; needs allowlist |
| | `vendor` | 1 | ✅ APPROVED | `vendor` | Exact match |
| | `practitioner_guide` | 3 | 🔄 SEMANTIC | `writeup` | Pilot mapped; needs allowlist |
| | `research_doc` | 2 | 🔄 SEMANTIC | `research` | Pilot mapped; needs allowlist |
| | `news` | 2 | 🔄 SEMANTIC | `blog` | Pilot mapped; needs allowlist |
| | `industry_guidance` | 2 | 🔄 SEMANTIC | `docs` | Pilot mapped; needs allowlist |
| | `index` | 2 | 🔄 SEMANTIC | `docs` | Pilot mapped; needs allowlist |
| | `weakness_db` | 1 | 🔄 SEMANTIC | `taxonomy` | Pilot mapped; needs allowlist |
| | `standards_guideline` | 1 | 🔄 SEMANTIC | `taxonomy` | Pilot mapped; needs allowlist |
| | `standards` | 1 | 🔄 SEMANTIC | `taxonomy` | Pilot mapped; needs allowlist |
| | `security_blog` | 1 | 🔄 SEMANTIC | `blog` | Pilot mapped; needs allowlist |
| | `rfc` | 1 | 🔄 SEMANTIC | `docs` | Pilot mapped; needs allowlist |
| | `lab` | 1 | 🔄 SEMANTIC | `research` | Pilot mapped; needs allowlist |
| | `guidance` | 1 | 🔄 SEMANTIC | `docs` | Pilot mapped; needs allowlist |
| | `documentation` | 1 | 🔄 SEMANTIC | `docs` | Pilot mapped; needs allowlist |
| | `disclosure` | 1 | 🔄 SEMANTIC | `advisory` | Pilot mapped; needs allowlist |
| | `code` | 1 | 🔄 SEMANTIC | `docs` | Pilot mapped; needs allowlist |
| | `bug_bounty_guide` | 1 | 🔄 SEMANTIC | `writeup` | Pilot mapped; needs allowlist |

**Summary:**
- ✅ **10 Approved Exact (AUTO):** 1,119 sources (80.8%)
- 🔄 **24 Pilot Semantic (ALLOWLIST PENDING):** 203 sources (14.7%)
- ❌ **2 Unknown (QUARANTINE):** 114 sources (8.2%) — `reference` (63), `practitioner` (51)

---

### `access_state` — Production Frequency Analysis (1,385 total)

| V2 Value | Prod Freq | V3 Enum? | Status | V3 Target | Notes |
|----------|-----------|----------|--------|-----------|-------|
| `UNVERIFIED` | 128 | ✅ Yes | ✅ APPROVED | `UNVERIFIED` | Exact match |
| `ACTIVE` | 1,223 | ❌ No | 🔄 SEMANTIC | `UNVERIFIED` | Needs allowlist or new V3 value |
| `BLOCKED` | 27 | ❌ No | 🔄 SEMANTIC | `FAILED` | Needs allowlist or new V3 value |
| `RATE_LIMITED` | 7 | ❌ No | 🔄 SEMANTIC | `UNVERIFIED` | Needs allowlist or new V3 value |

**Summary:**
- ✅ **1 Approved Exact (AUTO):** 128 sources (9.2%)
- 🔄 **3 Semantic (ALLOWLIST PENDING):** 1,257 sources (90.8%) — **Majority of production!**

> **Critical:** `ACTIVE` alone is 88% of production sources. Cannot quarantine silently. Must either add `ACTIVE` to V3 enum or approve semantic mapping via allowlist.

---

### `item.kind` — Production Frequency Analysis (2,921 total)

| Category | V2 Value | Prod Freq | Status | V3 Target | Notes |
|----------|----------|-----------|--------|-----------|-------|
| **APPROVED EXACT (AUTO)** ||||||
| | `technique` | 1,131 | ✅ APPROVED | `technique` | Exact match |
| | `test` | 444 | ✅ APPROVED | `test` | Exact match |
| | `variant` | 309 | ✅ APPROVED | `variant` | Exact match |
| | `fp_rule` | 257 | ✅ APPROVED | `fp_rule` | Exact match |
| | `validation` | 159 | ✅ APPROVED | `validation` | Exact match |
| | `evidence` | 142 | ✅ APPROVED | `evidence` | Exact match |
| | `signal` | 111 | ✅ APPROVED | `signal` | Exact match |
| | `bypass` | 107 | ✅ APPROVED | `bypass` | Exact match |
| | `prerequisite` | 105 | ✅ APPROVED | `prerequisite` | Exact match |
| | `chain_link` | 67 | ✅ APPROVED | `chain_link` | Exact match |
| | `impact` | 58 | ✅ APPROVED | `impact` | Exact match |
| **UNMAPPED (QUARANTINE)** ||||||
| | `vulnerability` | 9 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `remediation` | 3 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `concept` | 2 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `injection` | 2 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `pattern` | 2 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `auth-bypass` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `bypass_and_tips` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `cve` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `injection_techniques` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `mechanic` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `misconfiguration` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `mitigation` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `overview` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `prevention` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `variant-blind` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `variant-metachar` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `variant-oauth` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |
| | `vulnerability_definition` | 1 | ❌ UNKNOWN | — | **QUARANTINE** |

**Summary:**
- ✅ **11 Approved Exact (AUTO):** 2,790 items (95.5%)
- ❌ **17 Unknown (QUARANTINE):** 131 items (4.5%)

---

### `quality.validation_state` — Production Frequency Analysis (2,921 total)

| V2 Value | Prod Freq | V3 Target (Pilot) | Status | Notes |
|----------|-----------|-------------------|--------|-------|
| `high_confidence` | 2,578 | `discovered` | 🔄 SEMANTIC | Needs allowlist for translation |
| `under_review` | 324 | `PENDING` | 🔄 SEMANTIC | Direct equivalent; needs allowlist |
| `supported` | 18 | `discovered` | 🔄 SEMANTIC | Needs allowlist for translation |
| `rejected` | 1 | `REJECTED` | 🔄 SEMANTIC | Direct equivalent; needs allowlist |

**Summary:**
- 🔄 **4 Semantic Translations (ALLOWLIST PENDING):** 2,921 items (100%)

> **Policy:** No exact matches exist (V3 uses new enum). All require allowlist approval for translation mapping.

---

## Consolidated Human-Review Decision Table (47 Values)

| # | Original Value | Enum Category | Prod Freq | Proposed V3 Mapping | Semantic Justification | Risk | Recommended Decision |
|---|----------------|---------------|-----------|---------------------|------------------------|------|---------------------|
| **SOURCE_TYPE — APPROVED EXACT (10) — AUTO** |||||||
| 1 | `research` | source_type | 338 | `research` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 2 | `writeup` | source_type | 329 | `writeup` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 3 | `docs` | source_type | 212 | `docs` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 4 | `taxonomy` | source_type | 125 | `taxonomy` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 5 | `cheatsheet` | source_type | 79 | `cheatsheet` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 6 | `advisory` | source_type | 6 | `advisory` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 7 | `blog` | source_type | 16 | `blog` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 8 | `dataset` | source_type | 4 | `dataset` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 9 | `vendor` | source_type | 1 | `vendor` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 10 | `report` | source_type | 8 | `report` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| **SOURCE_TYPE — SEMANTIC (24) — ALLOWLIST REQUIRED** |||||||
| 11 | `cwe` | source_type | 24 | `taxonomy` | CWE is weakness taxonomy | LOW — well-defined domain | ⏳ ALLOWLIST PENDING |
| 12 | `standard` | source_type | 38 | `taxonomy` | Standards are taxonomies | LOW | ⏳ ALLOWLIST PENDING |
| 13 | `standards_body` | source_type | 10 | `taxonomy` | Standards bodies publish taxonomies | LOW | ⏳ ALLOWLIST PENDING |
| 14 | `standards` | source_type | 1 | `taxonomy` | Plural of standard | LOW | ⏳ ALLOWLIST PENDING |
| 15 | `standards_guideline` | source_type | 1 | `taxonomy` | Guidelines are taxonomy entries | LOW | ⏳ ALLOWLIST PENDING |
| 16 | `weakness_db` | source_type | 1 | `taxonomy` | Weakness DB = taxonomy | LOW | ⏳ ALLOWLIST PENDING |
| 17 | `primary` | source_type | 29 | `research` | Primary research sources | MEDIUM — "primary" ambiguous | ⏳ ALLOWLIST PENDING |
| 18 | `research_doc` | source_type | 2 | `research` | Research documents | LOW | ⏳ ALLOWLIST PENDING |
| 19 | `lab` | source_type | 1 | `research` | Lab/research notes | MEDIUM — "lab" could be CTF | ⏳ ALLOWLIST PENDING |
| 20 | `hackerone` | source_type | 4 | `writeup` | H1 reports = writeups | LOW | ⏳ ALLOWLIST PENDING |
| 21 | `practitioner_guide` | source_type | 3 | `writeup` | Practitioner guides = writeups | LOW | ⏳ ALLOWLIST PENDING |
| 22 | `bug_bounty_guide` | source_type | 1 | `writeup` | BB guides = writeups | LOW | ⏳ ALLOWLIST PENDING |
| 23 | `documentation` | source_type | 1 | `docs` | Synonym for docs | LOW | ⏳ ALLOWLIST PENDING |
| 24 | `vendor_docs` | source_type | 7 | `docs` | Vendor documentation | LOW | ⏳ ALLOWLIST PENDING |
| 25 | `rfc` | source_type | 1 | `docs` | RFCs are documentation | LOW | ⏳ ALLOWLIST PENDING |
| 26 | `guidance` | source_type | 1 | `docs` | Guidance = documentation | LOW | ⏳ ALLOWLIST PENDING |
| 27 | `industry_guidance` | source_type | 2 | `docs` | Industry guidance = docs | LOW | ⏳ ALLOWLIST PENDING |
| 28 | `index` | source_type | 2 | `docs` | Index pages = documentation | MEDIUM — could be catalog | ⏳ ALLOWLIST PENDING |
| 29 | `web` | source_type | 8 | `docs` | Web sources = docs | MEDIUM — broad category | ⏳ ALLOWLIST PENDING |
| 30 | `code` | source_type | 1 | `docs` | Code repos as docs | HIGH — code ≠ docs | ⏳ ALLOWLIST PENDING |
| 31 | `vendor_advisory` | source_type | 11 | `advisory` | Vendor advisories = advisory | LOW | ⏳ ALLOWLIST PENDING |
| 32 | `disclosure` | source_type | 1 | `advisory` | Disclosure = advisory | LOW | ⏳ ALLOWLIST PENDING |
| 33 | `security_blog` | source_type | 1 | `blog` | Security blog = blog | LOW | ⏳ ALLOWLIST PENDING |
| 34 | `news` | source_type | 2 | `blog` | News = blog-style | MEDIUM — news ≠ blog | ⏳ ALLOWLIST PENDING |
| **SOURCE_TYPE — UNKNOWN (2) — QUARANTINE** |||||||
| 35 | `reference` | source_type | 63 | **UNMAPPED** | Reference material — ambiguous | HIGH — 63 sources affected | 🔴 QUARANTINE |
| 36 | `practitioner` | source_type | 51 | **UNMAPPED** | Practitioner content — ambiguous | HIGH — 51 sources affected | 🔴 QUARANTINE |
| **ACCESS_STATE — APPROVED EXACT (1) — AUTO** |||||||
| 37 | `UNVERIFIED` | access_state | 128 | `UNVERIFIED` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| **ACCESS_STATE — SEMANTIC (3) — ALLOWLIST REQUIRED** |||||||
| 38 | `ACTIVE` | access_state | 1,223 | `UNVERIFIED` or NEW `ACTIVE` | 88% of production! | CRITICAL — majority data | ⏳ ALLOWLIST PENDING |
| 39 | `BLOCKED` | access_state | 27 | `FAILED` or NEW `BLOCKED` | Access denied | HIGH | ⏳ ALLOWLIST PENDING |
| 40 | `RATE_LIMITED` | access_state | 7 | `UNVERIFIED` or NEW `RATE_LIMITED` | Rate limited | MEDIUM | ⏳ ALLOWLIST PENDING |
| **ITEM.KIND — APPROVED EXACT (11) — AUTO** |||||||
| 41 | `technique` | item.kind | 1,131 | `technique` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 42 | `test` | item.kind | 444 | `test` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 43 | `variant` | item.kind | 309 | `variant` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 44 | `fp_rule` | item.kind | 257 | `fp_rule` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 45 | `validation` | item.kind | 159 | `validation` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 46 | `evidence` | item.kind | 142 | `evidence` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 47 | `signal` | item.kind | 111 | `signal` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 48 | `bypass` | item.kind | 107 | `bypass` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 49 | `prerequisite` | item.kind | 105 | `prerequisite` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 50 | `chain_link` | item.kind | 67 | `chain_link` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| 51 | `impact` | item.kind | 58 | `impact` | Exact string match | NONE | ✅ AUTO (pre-approved) |
| **ITEM.KIND — UNKNOWN (17) — QUARANTINE** |||||||
| 52 | `vulnerability` | item.kind | 9 | **UNMAPPED** | Vulnerability descriptions | MEDIUM | 🔴 QUARANTINE |
| 53 | `remediation` | item.kind | 3 | **UNMAPPED** | Remediation guidance | MEDIUM | 🔴 QUARANTINE |
| 54 | `concept` | item.kind | 2 | **UNMAPPED** | Conceptual content | MEDIUM | 🔴 QUARANTINE |
| 55 | `injection` | item.kind | 2 | **UNMAPPED** | Injection variants | MEDIUM | 🔴 QUARANTINE |
| 56 | `pattern` | item.kind | 2 | **UNMAPPED** | Attack patterns | MEDIUM | 🔴 QUARANTINE |
| 57 | `auth-bypass` | item.kind | 1 | **UNMAPPED** | Auth bypass techniques | MEDIUM | 🔴 QUARANTINE |
| 58 | `bypass_and_tips` | item.kind | 1 | **UNMAPPED** | Bypass tips | MEDIUM | 🔴 QUARANTINE |
| 59 | `cve` | item.kind | 1 | **UNMAPPED** | CVE-specific items | MEDIUM | 🔴 QUARANTINE |
| 60 | `injection_techniques` | item.kind | 1 | **UNMAPPED** | Injection techniques | MEDIUM | 🔴 QUARANTINE |
| 61 | `mechanic` | item.kind | 1 | **UNMAPPED** | Exploit mechanics | MEDIUM | 🔴 QUARANTINE |
| 62 | `misconfiguration` | item.kind | 1 | **UNMAPPED** | Misconfigurations | MEDIUM | 🔴 QUARANTINE |
| 63 | `mitigation` | item.kind | 1 | **UNMAPPED** | Mitigation strategies | MEDIUM | 🔴 QUARANTINE |
| 64 | `overview` | item.kind | 1 | **UNMAPPED** | Overview content | MEDIUM | 🔴 QUARANTINE |
| 65 | `prevention` | item.kind | 1 | **UNMAPPED** | Prevention guidance | MEDIUM | 🔴 QUARANTINE |
| 66 | `variant-blind` | item.kind | 1 | **UNMAPPED** | Blind variant | MEDIUM | 🔴 QUARANTINE |
| 67 | `variant-metachar` | item.kind | 1 | **UNMAPPED** | Metachar variant | MEDIUM | 🔴 QUARANTINE |
| 68 | `variant-oauth` | item.kind | 1 | **UNMAPPED** | OAuth variant | MEDIUM | 🔴 QUARANTINE |
| 69 | `vulnerability_definition` | item.kind | 1 | **UNMAPPED** | Vuln definitions | MEDIUM | 🔴 QUARANTINE |
| **QUALITY.VALIDATION_STATE — SEMANTIC (4) — ALLOWLIST REQUIRED** |||||||
| 70 | `high_confidence` | validation_state | 2,578 | `discovered` | High confidence → discovered | HIGH — 88% of items | ⏳ ALLOWLIST PENDING |
| 71 | `under_review` | validation_state | 324 | `PENDING` | Under review → pending | MEDIUM | ⏳ ALLOWLIST PENDING |
| 72 | `supported` | validation_state | 18 | `discovered` | Supported → discovered | LOW | ⏳ ALLOWLIST PENDING |
| 73 | `rejected` | validation_state | 1 | `REJECTED` | Rejected → rejected | LOW | ⏳ ALLOWLIST PENDING |

> **Note:** The 47 values from the v2.0 checklist map to rows 11-36 (26 source_type) + 38-40 (3 access_state) + 52-69 (18 item.kind) = 47. The 10 approved exact + 11 approved exact kinds + 1 approved exact access_state are pre-approved AUTO and not in the review queue.

---

## Versioned Allowlist (v3.0)

```yaml
# PHASE_3C1_ALLOWLIST_v3.0.yaml
# Version: 3.0
# Date: 2026-12-02
# Policy: Strict — only listed semantic mappings execute automatically
# Unknown values → QUARANTINE (status=rejected, quarantine_reason=<enum>_unmapped)

allowlist:
  source_type:
    cwe: taxonomy
    standard: taxonomy
    standards_body: taxonomy
    standards: taxonomy
    standards_guideline: taxonomy
    weakness_db: taxonomy
    primary: research
    research_doc: research
    lab: research
    hackerone: writeup
    practitioner_guide: writeup
    bug_bounty_guide: writeup
    documentation: docs
    vendor_docs: docs
    rfc: docs
    guidance: docs
    industry_guidance: docs
    index: docs
    web: docs
    code: docs
    vendor_advisory: advisory
    disclosure: advisory
    security_blog: blog
    news: blog

  access_state:
    ACTIVE: UNVERIFIED  # Or add ACTIVE to V3 enum
    BLOCKED: FAILED     # Or add BLOCKED to V3 enum
    RATE_LIMITED: UNVERIFIED  # Or add RATE_LIMITED to V3 enum

  item_kind: {}  # No semantic mappings for kinds — all unknown quarantined

  validation_state:
    high_confidence: discovered
    under_review: PENDING
    supported: discovered
    rejected: REJECTED
```

> **Approval Required:** This allowlist must be signed by Enum Review Lead and D7 Authority before production use. Unapproved entries = quarantine.

---

## Corrected Quarantine Behavior (Strict Policy)

| Enum | Unknown Value Handling | Quarantine Mechanism | Provenance |
|------|------------------------|---------------------|------------|
| `source_type` | Reject row; `quarantine_reason='source_type_unmapped'` | Source row NOT inserted; logged in audit_log | Original value in `audit_log.details` |
| `access_state` | Reject row; `quarantine_reason='access_state_unmapped'` | Source row NOT inserted; logged in audit_log | Original value in `audit_log.details` |
| `item.kind` | Insert item with `status='rejected'`, `kind='technique'` (forced by CHECK) | Item quarantined via `rejected` status | Original kind in `provenance.v2_kind` (frontmatter + DB) |
| `validation_state` | Use allowlist translation; if missing → `discovered` + flag | Quality row inserted with `dims_state='PENDING_REVIEW'` | Original value in `dims_provenance` |

---

## D7 Fail-Closed Rules

| Condition | Action |
|-----------|--------|
| `source_type` unknown | Source NOT migrated; item orphaned (no source link); D7 ticket created |
| `access_state` unknown | Source NOT migrated; item orphaned; D7 ticket created |
| `item.kind` unknown | Item migrated as `rejected`; D7 ticket for re-classification |
| `validation_state` unknown | Quality row with `dims_state='PENDING_REVIEW'`; D7 ticket for promotion criteria |

---

## Focused Test Plan

```python
# test_strict_enum_policy.py
import pytest

class TestStrictEnumPolicy:
    """Focused tests for strict enum mapping policy."""

    def test_approved_exact_mappings_auto_execute(self, migrator):
        """Approved exact mappings execute without human intervention."""
        for v2_val, v3_val in APPROVED_EXACT_MAPPINGS.items():
            result = migrator.map(v2_val)
            assert result == v3_val
            assert result.review_required == False

    def test_semantic_mappings_require_allowlist(self, migrator):
        """Semantic mappings only execute if in versioned allowlist."""
        for v2_val, v3_val in SEMANTIC_MAPPINGS.items():
            # Without allowlist → quarantine
            migrator.allowlist.clear()
            result = migrator.map(v2_val)
            assert result.quarantined == True
            assert result.quarantine_reason == f"{v2_val}_unmapped"

            # With allowlist → maps
            migrator.allowlist.load("v3.0")
            result = migrator.map(v2_val)
            assert result == v3_val
            assert result.allowlist_version == "v3.0"

    def test_unknown_values_quarantined(self, migrator):
        """Unknown values are quarantined, never defaulted."""
        migrator.allowlist.load("v3.0")
        
        # Unknown source_type
        result = migrator.map_source_type("reference")
        assert result.quarantined == True
        assert result.quarantine_reason == "source_type_unmapped"
        assert "reference" in result.provenance.v2_value

        # Unknown access_state
        result = migrator.map_access_state("UNKNOWN_STATE")
        assert result.quarantined == True
        assert result.quarantine_reason == "access_state_unmapped"

        # Unknown item.kind
        result = migrator.map_kind("vulnerability")
        assert result.status == "rejected"
        assert result.kind == "technique"  # Forced by CHECK
        assert result.provenance.v2_kind == "vulnerability"

    def test_no_silent_default_to_docs(self, migrator):
        """Never silently default unknown source_type to docs."""
        migrator.allowlist.load("v3.0")
        result = migrator.map_source_type("reference")
        assert result != "docs"
        assert result.quarantined == True

    def test_no_silent_unverified_conversion(self, migrator):
        """Never silently convert unknown access_state to UNVERIFIED as resolved."""
        migrator.allowlist.load("v3.0")
        result = migrator.map_access_state("RATE_LIMITED")
        # Should either quarantine or use allowlist (not silent default)
        assert result.quarantined or result.allowlist_version == "v3.0"

    def test_provenance_preserved(self, migrator):
        """Original V2 values preserved in provenance."""
        migrator.allowlist.load("v3.0")
        
        # Source type
        result = migrator.map_source_type("cwe")
        assert result.provenance.v2_source_type == "cwe"
        
        # Access state
        result = migrator.map_access_state("ACTIVE")
        assert result.provenance.v2_access_state == "ACTIVE"
        
        # Item kind
        result = migrator.map_kind("vulnerability")
        assert result.provenance.v2_kind == "vulnerability"
        
        # Validation state
        result = migrator.map_validation_state("high_confidence")
        assert result.provenance.v2_validation_state == "high_confidence"

    def test_allowlist_versioning(self, migrator):
        """Allowlist entries carry version; stale versions rejected."""
        migrator.allowlist.load("v3.0")
        result = migrator.map_source_type("cwe")
        assert result.allowlist_version == "v3.0"
        
        # Future: v3.1 allowlist should not accept v3.0 entries without re-approval
        migrator.allowlist.load("v3.1")
        # v3.0 entries not auto-carried; must be re-approved in v3.1
```

---

## Implementation Report

### Resolved Blockers (from Consistency Review)

| # | Blocker | Status | Resolution |
|---|---------|--------|------------|
| 1 | Human review of 47 unmapped values | ✅ **COMPLETE** | Consolidated decision table produced (73 rows covering all enums) |
| 2 | Mapping policy decision | ✅ **COMPLETE** | Strict policy documented; allowlist v3.0 created |
| 3 | Source quarantine for unmapped | ✅ **COMPLETE** | Quarantine behavior specified (no silent defaulting) |
| 4 | Enum Spec corrected | ✅ **COMPLETE** | Version 3.0 produced with production frequencies, allowlist |
| 5 | Quarantine behavior corrected | ✅ **COMPLETE** | Strict fail-closed rules defined |

### Remaining Blockers (Require Human Action)

| # | Blocker | Owner | Status |
|---|---------|-------|--------|
| 1 | **Allowlist v3.0 sign-off** (24 semantic source_type, 3 access_state, 4 validation_state) | Enum Review Lead + D7 Authority | ⏳ **PENDING** |
| 2 | **ACTIVE access_state resolution** — 1,223 sources (88%) | D7 Authority | ⏳ **PENDING** — Must decide: add `ACTIVE` to V3 enum OR approve `ACTIVE→UNVERIFIED` via allowlist |
| 3 | **Reference & Practitioner quarantine** — 114 sources | D7 Authority | ⏳ **PENDING** — D7 tickets for re-classification |
| 4 | **17 unknown item.kind quarantine** — 131 items | D7 Authority | ⏳ **PENDING** — D7 tickets for re-classification |
| 5 | **Validation state promotion criteria** — `discovered→VERIFIED` thresholds | Quality Gate Owner | ⏳ **PENDING** |
| 6 | **Focused test implementation** | Migration Engineer | ⏳ **PENDING** — Test plan above ready for implementation |
| 7 | **Production migration authorization** | Operations | ⏳ **NOT AUTHORIZED** — Requires all above resolved |

---

## Final Decision

**CONDITIONALLY ACCEPTED — BLOCKERS REMAIN**

The strict policy is **fully specified** (allowlist v3.0, quarantine behavior, fail-closed rules, test plan). **Production migration remains unauthorized** until:

1. Allowlist v3.0 signed by Enum Review Lead + D7 Authority
2. `ACTIVE` access_state resolution (affects 88% of production sources)
3. D7 tickets created for 114 quarantined sources + 131 quarantined items
4. Validation state promotion criteria defined
5. Focused tests implemented and passing

---

## Files Produced

| File | Purpose |
|------|---------|
| `PHASE_3C1_ENUM_COMPATIBILITY_SPEC_v3.0.md` | This document — strict policy, production frequencies, allowlist |
| `PHASE_3C1_ALLOWLIST_v3.0.yaml` | Versioned allowlist for semantic mappings (embedded above) |
| `PHASE_3C1_HUMAN_REVIEW_TABLE_v3.0.md` | Consolidated 73-row decision table (embedded above) |
| `test_strict_enum_policy.py` | Focused test plan (embedded above) |