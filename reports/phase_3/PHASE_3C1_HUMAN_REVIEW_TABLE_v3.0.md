# Phase 3C.1 Human Review Decision Table (v3.0 Strict Policy)

**Version:** 3.0
**Date:** 2026-12-02
**Status:** READY FOR REVIEW — Allowlist v3.0 Pending Sign-off
**Policy:** Strict — Exact = AUTO, Semantic = ALLOWLIST, Unknown = QUARANTINE

---

## Decision Table (73 Rows)

| # | Original Value | Enum Category | Prod Freq | Proposed V3 Mapping | Semantic Justification | Risk | Recommended Decision | Sign-off |
|---|----------------|---------------|-----------|---------------------|------------------------|------|---------------------|----------|
| 1 | `research` | source_type | 338 | `research` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 2 | `writeup` | source_type | 329 | `writeup` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 3 | `docs` | source_type | 212 | `docs` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 4 | `taxonomy` | source_type | 125 | `taxonomy` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 5 | `cheatsheet` | source_type | 79 | `cheatsheet` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 6 | `advisory` | source_type | 6 | `advisory` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 7 | `blog` | source_type | 16 | `blog` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 8 | `dataset` | source_type | 4 | `dataset` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 9 | `vendor` | source_type | 1 | `vendor` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 10 | `report` | source_type | 8 | `report` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 11 | `cwe` | source_type | 24 | `taxonomy` | CWE is weakness taxonomy | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 12 | `standard` | source_type | 38 | `taxonomy` | Standards are taxonomies | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 13 | `standards_body` | source_type | 10 | `taxonomy` | Standards bodies publish taxonomies | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 14 | `standards` | source_type | 1 | `taxonomy` | Plural of standard | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 15 | `standards_guideline` | source_type | 1 | `taxonomy` | Guidelines are taxonomy entries | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 16 | `weakness_db` | source_type | 1 | `taxonomy` | Weakness DB = taxonomy | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 17 | `primary` | source_type | 29 | `research` | Primary research sources | MEDIUM | ⏳ ALLOWLIST PENDING | [ ] |
| 18 | `research_doc` | source_type | 2 | `research` | Research documents | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 19 | `lab` | source_type | 1 | `research` | Lab/research notes | MEDIUM | ⏳ ALLOWLIST PENDING | [ ] |
| 20 | `hackerone` | source_type | 4 | `writeup` | H1 reports = writeups | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 21 | `practitioner_guide` | source_type | 3 | `writeup` | Practitioner guides = writeups | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 22 | `bug_bounty_guide` | source_type | 1 | `writeup` | BB guides = writeups | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 23 | `documentation` | source_type | 1 | `docs` | Synonym for docs | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 24 | `vendor_docs` | source_type | 7 | `docs` | Vendor documentation | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 25 | `rfc` | source_type | 1 | `docs` | RFCs are documentation | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 26 | `guidance` | source_type | 1 | `docs` | Guidance = documentation | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 27 | `industry_guidance` | source_type | 2 | `docs` | Industry guidance = docs | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 28 | `index` | source_type | 2 | `docs` | Index pages = documentation | MEDIUM | ⏳ ALLOWLIST PENDING | [ ] |
| 29 | `web` | source_type | 8 | `docs` | Web sources = docs | MEDIUM | ⏳ ALLOWLIST PENDING | [ ] |
| 30 | `code` | source_type | 1 | `docs` | Code repos as docs | HIGH | ⏳ ALLOWLIST PENDING | [ ] |
| 31 | `vendor_advisory` | source_type | 11 | `advisory` | Vendor advisories = advisory | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 32 | `disclosure` | source_type | 1 | `advisory` | Disclosure = advisory | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 33 | `security_blog` | source_type | 1 | `blog` | Security blog = blog | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 34 | `news` | source_type | 2 | `blog` | News = blog-style | MEDIUM | ⏳ ALLOWLIST PENDING | [ ] |
| 35 | `reference` | source_type | 63 | **UNMAPPED** | Reference material — ambiguous | HIGH | 🔴 QUARANTINE | [ ] |
| 36 | `practitioner` | source_type | 51 | **UNMAPPED** | Practitioner content — ambiguous | HIGH | 🔴 QUARANTINE | [ ] |
| 37 | `UNVERIFIED` | access_state | 128 | `UNVERIFIED` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 38 | `ACTIVE` | access_state | 1,223 | `UNVERIFIED` or NEW `ACTIVE` | 88% of production! | CRITICAL | ⏳ ALLOWLIST PENDING | [ ] |
| 39 | `BLOCKED` | access_state | 27 | `FAILED` or NEW `BLOCKED` | Access denied | HIGH | ⏳ ALLOWLIST PENDING | [ ] |
| 40 | `RATE_LIMITED` | access_state | 7 | `UNVERIFIED` or NEW `RATE_LIMITED` | Rate limited | MEDIUM | ⏳ ALLOWLIST PENDING | [ ] |
| 41 | `technique` | item.kind | 1,131 | `technique` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 42 | `test` | item.kind | 444 | `test` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 43 | `variant` | item.kind | 309 | `variant` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 44 | `fp_rule` | item.kind | 257 | `fp_rule` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 45 | `validation` | item.kind | 159 | `validation` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 46 | `evidence` | item.kind | 142 | `evidence` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 47 | `signal` | item.kind | 111 | `signal` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 48 | `bypass` | item.kind | 107 | `bypass` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 49 | `prerequisite` | item.kind | 105 | `prerequisite` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 50 | `chain_link` | item.kind | 67 | `chain_link` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 51 | `impact` | item.kind | 58 | `impact` | Exact string match | NONE | ✅ AUTO (pre-approved) | [ ] |
| 52 | `vulnerability` | item.kind | 9 | **UNMAPPED** | Vulnerability descriptions | MEDIUM | 🔴 QUARANTINE | [ ] |
| 53 | `remediation` | item.kind | 3 | **UNMAPPED** | Remediation guidance | MEDIUM | 🔴 QUARANTINE | [ ] |
| 54 | `concept` | item.kind | 2 | **UNMAPPED** | Conceptual content | MEDIUM | 🔴 QUARANTINE | [ ] |
| 55 | `injection` | item.kind | 2 | **UNMAPPED** | Injection variants | MEDIUM | 🔴 QUARANTINE | [ ] |
| 56 | `pattern` | item.kind | 2 | **UNMAPPED** | Attack patterns | MEDIUM | 🔴 QUARANTINE | [ ] |
| 57 | `auth-bypass` | item.kind | 1 | **UNMAPPED** | Auth bypass techniques | MEDIUM | 🔴 QUARANTINE | [ ] |
| 58 | `bypass_and_tips` | item.kind | 1 | **UNMAPPED** | Bypass tips | MEDIUM | 🔴 QUARANTINE | [ ] |
| 59 | `cve` | item.kind | 1 | **UNMAPPED** | CVE-specific items | MEDIUM | 🔴 QUARANTINE | [ ] |
| 60 | `injection_techniques` | item.kind | 1 | **UNMAPPED** | Injection techniques | MEDIUM | 🔴 QUARANTINE | [ ] |
| 61 | `mechanic` | item.kind | 1 | **UNMAPPED** | Exploit mechanics | MEDIUM | 🔴 QUARANTINE | [ ] |
| 62 | `misconfiguration` | item.kind | 1 | **UNMAPPED** | Misconfigurations | MEDIUM | 🔴 QUARANTINE | [ ] |
| 63 | `mitigation` | item.kind | 1 | **UNMAPPED** | Mitigation strategies | MEDIUM | 🔴 QUARANTINE | [ ] |
| 64 | `overview` | item.kind | 1 | **UNMAPPED** | Overview content | MEDIUM | 🔴 QUARANTINE | [ ] |
| 65 | `prevention` | item.kind | 1 | **UNMAPPED** | Prevention guidance | MEDIUM | 🔴 QUARANTINE | [ ] |
| 66 | `variant-blind` | item.kind | 1 | **UNMAPPED** | Blind variant | MEDIUM | 🔴 QUARANTINE | [ ] |
| 67 | `variant-metachar` | item.kind | 1 | **UNMAPPED** | Metachar variant | MEDIUM | 🔴 QUARANTINE | [ ] |
| 68 | `variant-oauth` | item.kind | 1 | **UNMAPPED** | OAuth variant | MEDIUM | 🔴 QUARANTINE | [ ] |
| 69 | `vulnerability_definition` | item.kind | 1 | **UNMAPPED** | Vuln definitions | MEDIUM | 🔴 QUARANTINE | [ ] |
| 70 | `high_confidence` | validation_state | 2,578 | `discovered` | High confidence → discovered | HIGH | ⏳ ALLOWLIST PENDING | [ ] |
| 71 | `under_review` | validation_state | 324 | `PENDING` | Under review → pending | MEDIUM | ⏳ ALLOWLIST PENDING | [ ] |
| 72 | `supported` | validation_state | 18 | `discovered` | Supported → discovered | LOW | ⏳ ALLOWLIST PENDING | [ ] |
| 73 | `rejected` | validation_state | 1 | `REJECTED` | Rejected → rejected | LOW | ⏳ ALLOWLIST PENDING | [ ] |

---

## Sign-off Requirements

| Role | Required For | Status |
|------|--------------|--------|
| **Enum Review Lead** | All ALLOWLIST PENDING rows (11-34, 38-40, 70-73) | ⏳ PENDING |
| **D7 Authority** | All QUARANTINE rows (35-36, 52-69) + ACTIVE access_state (38) | ⏳ PENDING |
| **Quality Gate Owner** | Validation state promotion criteria (70-73) | ⏳ PENDING |

---

## Summary by Category

| Category | AUTO (Pre-approved) | ALLOWLIST PENDING | QUARANTINE | Total |
|----------|---------------------|-------------------|------------|-------|
| `source_type` | 10 | 24 | 2 | 36 |
| `access_state` | 1 | 3 | 0 | 4 |
| `item.kind` | 11 | 0 | 17 | 28 |
| `validation_state` | 0 | 4 | 0 | 4 |
| **TOTAL** | **22** | **31** | **19** | **72*** |

*One row (UNVERIFIED access_state) counted in both AUTO and total. Actual distinct values: 72.

---

## Production Impact

| Decision | Sources Affected | Items Affected |
|----------|------------------|----------------|
| AUTO (22 values) | 1,247 (90.0%) | 2,790 (95.5%) |
| ALLOWLIST PENDING (31 values) | 203 sources + 1,257 sources (access_state) + 2,921 items (validation) | 2,921 |
| QUARANTINE (19 values) | 114 sources | 131 items |

**Critical Path:** `ACTIVE` access_state (1,223 sources = 88%) MUST be resolved before migration.