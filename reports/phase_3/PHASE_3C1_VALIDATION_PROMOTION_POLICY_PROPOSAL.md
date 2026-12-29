# Phase 3C.1 Validation Promotion Policy Proposal

**Version:** 1.0 (Proposal)
**Date:** 2026-12-02
**Status:** DRAFT — FOR REVIEW
**Depends on:** `PHASE_3C1_ENUM_COMPATIBILITY_SPEC_v3.0.md`, `wks/quality.py` (quality gate v2)

---

## Purpose

Define **explicit, testable, auditable criteria** for promoting items through the V3 `validation_state` enum:

| State | Source | Meaning |
|-------|--------|---------|
| `discovered` | Initial (maps from V2 `high_confidence` + `supported`) | Passes quality gate; evidence exists but not independently verified |
| `PENDING` | Initial (maps from V2 `under_review`) | Blocked by quality gate; awaiting evidence remediation |
| `VERIFIED` | **Promotion target** | Independently corroborated; meets all promotion criteria |
| `REJECTED` | Initial (maps from V2 `rejected`) / **Demotion target** | Unpromotable evidence (fabricated refs, unfalsifiable) or revoked |

**No existing records are promoted by this policy.** It defines the *criteria* for future promotions only.

---

## 1. Evidence Thresholds per Promotion

### 1.1 `discovered` → `VERIFIED` (Primary Promotion Path)

An item in `discovered` may be promoted to `VERIFIED` **iff all** of the following are satisfied:

| Criterion | Threshold | Verification Method |
|-----------|-----------|---------------------|
| **Minimum independent publishers** | ≥ 2 distinct publisher organisations (not hostnames) | `quality.py` corroboration gate: `len(publishers) >= 2` |
| **Quote verification** | ≥ 2 verbatim quotes, each from a different publisher org | `item_source.quote` non-null; `publisher_org(host)` distinct |
| **Quote length** | Each quote ≥ 80 characters (substantive paragraph) | `LENGTH(quote) >= 80` |
| **Class-specific vocabulary** | Each quote contains ≥ 1 term from `CLASS_VOCAB[class_id]` | `is_class_specific()` from `quality.py` (both conditions) |
| **No cross-class boilerplate** | Zero quotes shared verbatim with other classes | `_cross_class_reuse()` returns empty |
| **Recency** | At least one supporting source ≤ 3 years old | `MAX(retrieved_at) >= today - 3 years` |
| **Disproof quality** | Disproof names a concrete falsifying test (not boilerplate) | `disproof_module.reason_for()` returns None |
| **Reproducibility signals** | Claim+body contains ≥ 3 procedural terms | `reproducibility >= 0.75` (4+ signals) |
| **Quality score** | Current gate score ≥ `STATE_THRESHOLDS["high_confidence"]` | Re-computed at promotion time |

### 1.2 `PENDING` → `discovered` (Remediation Path)

An item in `PENDING` may be promoted to `discovered` **iff**:

| Criterion | Threshold |
|-----------|-----------|
| All blocking gate reasons resolved | `assess()` returns empty `tags & _BLOCKING_TAGS` |
| Minimum sources met | `len(substantive_ev) >= MIN_SOURCES` (default 2) |
| Minimum publisher orgs met | `len(orgs) >= MIN_PUBLISHER_HOSTS` (default 2) |
| No fabricated refs | `has_fabricated_refs()` returns empty |
| Claim is falsifiable | `_VAGUE` and `_UNFALSIFIABLE` patterns not matched |

### 1.3 `REJECTED` → `PENDING` (Appeal Path)

**Exceptional only.** Requires:

| Requirement | Detail |
|-------------|--------|
| **New evidence** | ≥ 2 new sources not previously assessed |
| **Root cause fixed** | Original reject reason (FABRICATED_REFS / UNFALSIFIABLE_CLAIM) demonstrably resolved |
| **Reviewer approval** | Quality Gate Owner + Enum Review Lead dual sign-off |
| **Audit trail** | Full re-assessment logged with `promotion_appeal=true` |

---

## 2. Quote Verification Requirements

### 2.1 Verbatim Quote Standard

| Requirement | Rule |
|-------------|------|
| **Exact match** | Quote must exist verbatim in source HTML/text at `source.url` |
| **Locator** | `item_source.locator` must resolve to the quote (CSS selector, XPath, or byte offset) |
| **Retrieval timestamp** | `retrieved_at` ≤ promotion date; re-verified at promotion time |
| **No ellipsis** | Quote may not contain `...` or `[...]` unless present in source |
| **Context window** | Optional: store ±200 chars for audit; not scored |

### 2.2 Automated Verification (CI Gate)

Before any promotion, the following **must pass** in CI:

```python
# Pseudocode for promotion pre-flight
def verify_quotes_for_promotion(con, item_id):
    for src in get_sources(con, item_id):
        # 1. Fetch current page
        current = fetch(src.url, timeout=10)
        # 2. Verify quote exists at locator
        assert locate_quote(current, src.locator) == src.quote
        # 3. Verify publisher org unchanged
        assert publisher_org(src.url) == src.publisher
    return True
```

**Failure = promotion blocked.** No manual override.

### 2.3 Quote Freshness

| Source Age | Action |
|------------|--------|
| ≤ 1 year | Full credit |
| 1–3 years | Accepted; flag for refresh within 12 months |
| > 3 years | **Not counted** toward corroboration; requires fresh source |

---

## 3. Cross-Source Corroboration Rules

### 3.1 Independence Definition

| Level | Definition | Counts as Separate Publisher? |
|-------|------------|------------------------------|
| **Organisation** | `publisher_org(host)` — e.g., `microsoft.com`, `google.com` | **YES** |
| **Subdomain** | `www.microsoft.com` vs `learn.microsoft.com` | NO (same org) |
| **Platform** | `github.com/user1` vs `github.com/user2` | NO (same platform) |
| **CDN/Builder** | `notion.site`, `gitbook.io`, `substack.com` | **EXCLUDED** (config.is_builder_host) |

### 3.2 Minimum Corroboration Matrix

| Promotion | Min Publisher Orgs | Min Quotes | Quote Distribution |
|-----------|-------------------|------------|-------------------|
| `discovered` → `VERIFIED` | 2 | 2 | 1 per org (min) |
| `VERIFIED` maintenance | 2 | 2 | Ongoing; re-verify annually |

### 3.3 Source Type Diversity Bonus (Optional)

Not required, but **recorded** for audit:

| Source Type Mix | Note |
|-----------------|------|
| `report` + `writeup` | Real-world demonstration + practitioner analysis |
| `research` + `advisory` | Root-cause + vendor acknowledgement |
| `taxonomy` + `docs` | Classification + implementation detail |

---

## 4. Reviewer Roles & Authority

| Role | Scope | Authority | Sign-off Required For |
|------|-------|-----------|----------------------|
| **Quality Gate Owner** | Gate logic, thresholds, automated checks | Approve/reject promotion criteria changes; veto automated promotion | Criteria changes, threshold changes, gate version bumps |
| **Enum Review Lead** | `validation_state` enum integrity, allowlist | Approve state transitions that affect enum semantics | `REJECTED` appeals, new enum values, allowlist updates |
| **Domain Curator** | Specific bug class(es) | Recommend promotion within class; flag anomalies | Class-specific promotions (recorded, not veto) |
| **D7 Authority** | Production migration, quarantine resolution | Final authority on production data changes | Quarantine releases, mass promotions, schema migrations |

### 4.1 Promotion Decision Matrix

| Transition | Automated Gate | Human Review | Required Sign-offs |
|------------|----------------|--------------|-------------------|
| `discovered` → `VERIFIED` | ✅ All criteria pass | ✅ Domain Curator recommends | Quality Gate Owner (gate pass) + Domain Curator |
| `PENDING` → `discovered` | ✅ All blocking reasons clear | ✅ Domain Curator confirms remediation | Quality Gate Owner |
| `REJECTED` → `PENDING` | ❌ Never automated | ✅ Mandatory | Quality Gate Owner + Enum Review Lead + D7 Authority |
| `VERIFIED` → `REJECTED` (revocation) | ✅ Automated trigger | ✅ Mandatory notification | Quality Gate Owner (trigger) + Enum Review Lead (confirm) |

### 4.2 No Single-Person Promotion

**Rule:** No promotion executes with only one sign-off. Minimum two distinct roles from the table above.

---

## 5. Downgrade / Revocation Behavior

### 5.1 Automatic Revocation Triggers (`VERIFIED` → `REJECTED`)

| Trigger | Detection | Action |
|---------|-----------|--------|
| **Quote rot** | Verification fetch fails (404, content changed, quote missing) | Auto-demote to `REJECTED`; create D7 ticket |
| **Publisher org consolidation** | Two orgs merge; distinct count drops < 2 | Auto-demote to `REJECTED`; create D7 ticket |
| **Disproof invalidated** | New source demonstrates claim is false | Auto-demote to `REJECTED`; create D7 ticket |
| **Fabricated ref discovered** | Post-hoc audit finds `FABRICATED_REFS` | Immediate `REJECTED`; audit log entry |

### 5.2 Manual Downgrade (`VERIFIED` → `discovered`)

| Condition | Process |
|-----------|---------|
| Evidence thins but not broken (e.g., one source ages out >3y, no replacement) | Domain Curator proposes; Quality Gate Owner approves; state → `discovered`; audit trail records reason |
| Class re-classification | Item moved to different class; re-gated from scratch |

### 5.3 `REJECTED` Is Terminal (Except Appeal)

- No automatic path from `REJECTED` → `discovered`
- Appeal path (§1.3) requires **new evidence** + **dual sign-off** + **full re-gate**

---

## 6. Audit Trail Requirements

### 6.1 Promotion Record (Immutable Append-Only)

Every promotion writes a row to `promotion_audit_log`:

```sql
CREATE TABLE promotion_audit_log (
    id INTEGER PRIMARY KEY,
    item_id INTEGER NOT NULL REFERENCES item(id),
    from_state TEXT NOT NULL,          -- 'discovered', 'PENDING', 'REJECTED'
    to_state TEXT NOT NULL,            -- 'VERIFIED', 'discovered', 'REJECTED'
    triggered_by TEXT NOT NULL,        -- 'auto_gate', 'manual_review', 'revocation', 'appeal'
    reviewer_role TEXT NOT NULL,       -- 'quality_gate_owner', 'enum_review_lead', 'domain_curator', 'd7_authority'
    reviewer_id TEXT NOT NULL,         -- stable identifier
    criteria_snapshot JSON NOT NULL,   -- full gate output at promotion time
    quotes_verified JSON NOT NULL,     -- [{source_id, quote, locator, verified_at, publisher_org}]
    gate_version TEXT NOT NULL,        -- QUALITY_ENGINE_VERSION
    allowlist_version TEXT,            -- if enum translation involved
    notes TEXT,
    created_at TIMESTAMP DEFAULT (datetime('now')),
    -- Immutable: no UPDATE, no DELETE
);
```

### 6.2 Required Fields per Promotion

| Field | `discovered→VERIFIED` | `PENDING→discovered` | `REJECTED→PENDING` | Revocation |
|-------|----------------------|---------------------|-------------------|------------|
| `criteria_snapshot` | Full `assess()` output | Full `assess()` output | Full `assess()` + appeal evidence | Last `assess()` + trigger detail |
| `quotes_verified` | All promoting quotes | New quotes since last gate | All new quotes | Failed quote details |
| `reviewer_role` | 2 distinct roles | 1 role (Quality Gate Owner) | 3 distinct roles | Quality Gate Owner (auto) + Enum Review Lead |
| `notes` | Optional | Remediation summary | Root cause + fix | Trigger classification |

### 6.3 Audit Query API (Read-Only)

```python
def get_promotion_history(con, item_id):
    return con.execute("""
        SELECT from_state, to_state, triggered_by, reviewer_role,
               reviewer_id, gate_version, allowlist_version, notes, created_at
        FROM promotion_audit_log
        WHERE item_id = ?
        ORDER BY created_at
    """, (item_id,)).fetchall()
```

### 6.4 Integrity Constraints

- **No gaps:** Every state change in `quality.validation_state` must have a corresponding `promotion_audit_log` row (enforced by trigger or application logic)
- **No orphan promotions:** `item_id` must exist and be `status='active'`
- **Version pinning:** `gate_version` and `allowlist_version` recorded at promotion time; re-verification uses those versions

---

## 7. Integration with Existing Quality Gate

### 7.1 Gate Output → Promotion Eligibility

| Quality Gate State | V3 `validation_state` | Promotion Eligible To |
|--------------------|----------------------|----------------------|
| `high_confidence` | `discovered` | `VERIFIED` (if criteria met) |
| `supported` | `discovered` | `VERIFIED` (if criteria met) |
| `under_review` | `PENDING` | `discovered` (if blocking reasons clear) |
| `rejected` | `REJECTED` | `PENDING` (appeal only) |
| `discovered` | `discovered` | `VERIFIED` (if criteria met) |

### 7.2 Promotion Does Not Bypass Gate

- Promotion **re-runs** `assess()` at promotion time with `today=promotion_date`
- If re-run fails any hard gate → promotion blocked
- `criteria_snapshot` stores the passing gate output

### 7.3 Configuration Constants (Single Source of Truth)

All thresholds referenced in this policy **must** be defined in `wks/config.py`:

```python
# wks/config.py — promotion thresholds (additions)
PROMOTION_MIN_PUBLISHER_ORGS = 2
PROMOTION_MIN_QUOTE_CHARS = 80
PROMOTION_MIN_QUOTES = 2
PROMOTION_MAX_SOURCE_AGE_YEARS = 3
PROMOTION_MIN_REPRODUCIBILITY = 0.75
PROMOTION_MIN_SCORE = STATE_THRESHOLDS["high_confidence"]  # reuse existing
```

**No magic numbers in policy.** All thresholds import from `config`.

---

## 8. Testability & Verification

### 8.1 Automated Promotion Tests (CI)

```python
# test_promotion_policy.py
import pytest

class TestPromotionPolicy:
    def test_discovered_to_verified_requires_two_publisher_orgs(self, con, item_factory):
        item = item_factory(state="discovered", publishers=["org1.com"], quotes=2)
        assert not eligible_for_verified(con, item.id)
        
        item = item_factory(state="discovered", publishers=["org1.com", "org2.com"], quotes=2)
        assert eligible_for_verified(con, item.id)

    def test_quote_length_threshold(self, con, item_factory):
        item = item_factory(state="discovered", quotes=["a"*79, "b"*80])
        assert not eligible_for_verified(con, item.id)
        
        item = item_factory(state="discovered", quotes=["a"*80, "b"*80])
        assert eligible_for_verified(con, item.id)

    def test_cross_class_boilerplate_blocks(self, con, item_factory):
        # Quote shared with another class, no class-specific vocab
        item = item_factory(state="discovered", shared_quote=True, class_vocab_match=False)
        assert not eligible_for_verified(con, item.id)

    def test_revocation_on_quote_rot(self, con, item_factory, mock_fetch):
        item = item_factory(state="VERIFIED")
        mock_fetch.return_value = "content without the quote"
        run_revocation_check(con)
        assert get_state(con, item.id) == "REJECTED"

    def test_audit_log_immutable(self, con):
        log_id = write_promotion_log(con, ...)
        with pytest.raises(IntegrityError):
            con.execute("UPDATE promotion_audit_log SET notes='tampered' WHERE id=?", (log_id,))
```

### 8.2 Manual Verification Checklist (Per Promotion)

- [ ] `assess()` re-run passes with current `today`
- [ ] All promoting quotes verified live via fetch + locator
- [ ] Publisher orgs ≥ 2, distinct, non-builder
- [ ] Each quote ≥ 80 chars, contains class vocabulary
- [ ] No cross-class boilerplate on promoting quotes
- [ ] Disproof passes `disproof_module.reason_for() == None`
- [ ] Recency: at least one source ≤ 3 years
- [ ] Two distinct reviewer sign-offs recorded
- [ ] `promotion_audit_log` row written with full snapshot

---

## 9. Open Decisions (Require Human Resolution)

| # | Decision | Options | Owner |
|---|----------|---------|-------|
| 1 | **VERIFIED recency window** | 3 years (proposed) vs 2 vs 5 | Quality Gate Owner |
| 2 | **Quote length minimum** | 80 chars (proposed) vs 120 vs 60 | Quality Gate Owner |
| 3 | **Reproducibility threshold** | 0.75 (proposed) vs 0.5 vs 1.0 | Quality Gate Owner |
| 4 | **Appeal path existence** | Allow `REJECTED→PENDING` (proposed) vs permanent terminal | Enum Review Lead + D7 Authority |
| 5 | **Domain Curator role scope** | Per-class vs per-domain vs global | D7 Authority |
| 6 | **Automated revocation frequency** | Daily vs weekly vs on-demand | Quality Gate Owner |

---

## 10. Implementation Checklist

| Task | Status | Owner |
|------|--------|-------|
| Add promotion thresholds to `wks/config.py` | ☐ Pending | Quality Gate Owner |
| Create `promotion_audit_log` table + migration | ☐ Pending | Migration Engineer |
| Implement `eligible_for_verified(con, item_id)` function | ☐ Pending | Migration Engineer |
| Implement `verify_quotes_live(con, item_id)` function | ☐ Pending | Migration Engineer |
| Implement revocation checker (quote rot, org consolidation) | ☐ Pending | Migration Engineer |
| Add audit log trigger / application write path | ☐ Pending | Migration Engineer |
| Write promotion policy tests (`test_promotion_policy.py`) | ☐ Pending | Migration Engineer |
| Integrate promotion check into `assess_all()` / CLI | ☐ Pending | Migration Engineer |
| Document reviewer identities / stable IDs | ☐ Pending | D7 Authority |
| Sign-off on open decisions (§9) | ☐ Pending | Quality Gate Owner + Enum Review Lead + D7 Authority |

---

## 11. Version History

| Version | Date | Author | Change |
|---------|------|--------|--------|
| 1.0 | 2026-12-02 | [Author] | Initial proposal — integrates with quality gate v2, V3 enum spec |

---

**END OF PROPOSAL**

*This document defines criteria only. No promotions executed. All thresholds reference `wks/config.py` constants. Audit trail is immutable append-only. Two-role minimum for every promotion.*