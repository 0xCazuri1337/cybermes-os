# Phase 3C.1 Approval Authority Matrix

**Date:** 2026-12-02
**Status:** READ-ONLY PREPARATION — Not yet ratified
**Source:** PHASE_3C1_IMPLEMENTATION_REPORT.md (6 blockers), PHASE_3C1_UNRESOLVED_BLOCKERS.md (8 blockers)

---

## Roles Defined

| Role | Scope | Accountability |
|------|-------|----------------|
| **Enum Review Lead** | Semantic mapping correctness, enum taxonomy integrity | Approves/rejects allowlist semantic mappings; owns the 47-value human review checklist |
| **D7 Authority** | Production data adjudication, quarantine resolution | Resolves ACTIVE access_state; creates D7 tickets for quarantined sources/items; decides schema vs. mapping for ACTIVE |
| **Quality Gate Owner** | Validation state transitions, promotion thresholds | Defines and signs off `discovered`→`VERIFIED` promotion criteria; owns Gate 9/13 test adequacy |
| **Operations** | Production migration authorization, rollout | Final go/no-go for production migration; owns rollback plan and monitoring |

---

## Decision Categories & Approval Requirements

### 1. Allowlist Semantic Mappings (31 mappings in `PHASE_3C1_ALLOWLIST_v3.0.yaml`)

| Decision | Required Approvers | Signature Type | Escalation |
|----------|-------------------|----------------|------------|
| Approve allowlist v3.0 (all 24 source_type + 3 access_state + 4 validation_state semantic mappings) | **Enum Review Lead** + **D7 Authority** (BOTH) | Dual wet-ink / digital signature on `PHASE_3C1_ALLOWLIST_v3.0.yaml` | If Enum Review Lead and D7 Authority disagree → **Operations** casts tie-breaking vote |
| Approve allowlist v3.1+ (future versions) | **Enum Review Lead** + **D7 Authority** (BOTH) | Dual signature on new version file | Same as above |
| Reject specific mapping (return to quarantine) | **Enum Review Lead** OR **D7 Authority** (EITHER) | Single signature with written rationale | Other role may override with counter-signature + rationale |

### 2. ACTIVE access_state Resolution (1,223 sources = 88% of production)

| Decision | Required Approvers | Signature Type | Escalation |
|----------|-------------------|----------------|------------|
| Option A: Map ACTIVE → UNVERIFIED via allowlist (add ACTIVE to access_state semantic mappings) | **D7 Authority** (sole) | Written decision memo + allowlist entry | **Operations** must co-sign if migration timeline affected |
| Option B: Add ACTIVE to V3 enum schema (schema migration) | **D7 Authority** + **Enum Review Lead** (BOTH) | Dual signature on schema change request + migration plan | **Operations** must approve deployment window |
| Defer ACTIVE resolution (extend quarantine) | **D7 Authority** (sole) | Written deferral with expiry date | **Operations** must be notified; automatic escalation at expiry |

### 3. Quarantined Source Handling (114 sources: reference & practitioner)

| Decision | Required Approvers | Signature Type | Escalation |
|----------|-------------------|----------------|------------|
| Create D7 adjudication tickets for all 114 sources | **D7 Authority** (sole) | Ticket batch creation confirmation | None — D7 Authority owns execution |
| Bulk reclassify quarantined sources (e.g., reference → docs) | **D7 Authority** + **Enum Review Lead** (BOTH) | Dual signature on reclassification spec | **Operations** notified for impact assessment |
| Accept source quarantine as permanent (orphan items) | **D7 Authority** + **Operations** (BOTH) | Dual signature on acceptance memo | **Quality Gate Owner** informed for metrics |

### 4. Quarantined Item Handling (131 items: 17 unknown item.kind)

| Decision | Required Approvers | Signature Type | Escalation |
|----------|-------------------|----------------|------------|
| Create D7 adjudication tickets for all 131 items | **D7 Authority** (sole) | Ticket batch creation confirmation | None — D7 Authority owns execution |
| Reclassify specific item.kind values to allowed enum | **D7 Authority** + **Enum Review Lead** (BOTH) | Dual signature per item.kind value | **Operations** notified if >10 items affected |
| Accept item rejection (technique field populated) | **D7 Authority** (sole) | Written acceptance per batch | **Quality Gate Owner** informed for metrics |

### 5. Validation Promotion Criteria (`discovered` → `VERIFIED`)

| Decision | Required Approvers | Signature Type | Escalation |
|----------|-------------------|----------------|------------|
| Define promotion thresholds (evidence count, source diversity, recency, human review) | **Quality Gate Owner** (sole authorship) + **Enum Review Lead** (review) + **D7 Authority** (review) | **Quality Gate Owner** signs spec; **Enum Review Lead** + **D7 Authority** countersign review | **Operations** must approve if thresholds affect migration volume |
| Approve promotion criteria spec document | **Quality Gate Owner** + **Enum Review Lead** + **D7 Authority** (ALL THREE) | Triple signature on criteria spec | **Operations** tie-break if any reviewer objects |
| Modify criteria post-approval | Same as initial approval | Same as initial approval | Same as initial approval |

### 6. Production Migration Authorization

| Decision | Required Approvers | Signature Type | Escalation |
|----------|-------------------|----------------|------------|
| Authorize full production migration | **Operations** (sole authority) | **Operations** signs migration authorization **only after** verifying all 5 categories above have documented approvals | N/A — Operations is final authority |
| Authorize phased/canary migration | **Operations** + **D7 Authority** (BOTH) | Dual signature on phased plan | **Enum Review Lead** + **Quality Gate Owner** informed |
| Rollback production migration | **Operations** (sole) | Immediate verbal + written within 1 hour | **D7 Authority** notified immediately; **Quality Gate Owner** for root cause |

---

## RACI Matrix

| Decision Category | Enum Review Lead | D7 Authority | Quality Gate Owner | Operations |
|-------------------|:----------------:|:------------:|:------------------:|:----------:|
| Allowlist v3.0 sign-off | **A** / R | **A** / R | I | I |
| ACTIVE access_state resolution | C (Option B) / I (Option A) | **A** / R | I | C |
| Quarantined source handling | C | **A** / R | I | C (permanent acceptance) |
| Quarantined item handling | C | **A** / R | I | I |
| Validation promotion criteria | C | C | **A** / R | A (final migration impact) |
| Production migration authorization | I | C | C | **A** / R |

**Legend:** R = Responsible (does the work), A = Accountable (final approval), C = Consulted (input required), I = Informed (notified after)

---

## Escalation Path

```
Level 1: Role-Level Resolution
├── Enum Review Lead ↔ D7 Authority disagreements on allowlist mappings
├── D7 Authority ↔ Quality Gate Owner disagreements on quarantine scope
└── Quality Gate Owner ↔ Operations disagreements on promotion thresholds

Level 2: Operations Mediation (binding)
├── Any Level 1 deadlock → Operations casts deciding vote
├── Operations documents rationale in decision log
└── All parties notified within 24 hours

Level 3: Executive Override (extraordinary)
├── Only if Level 2 fails or violates policy
├── Requires written request to executive sponsor
├── 48-hour response SLA
└── Decision logged with full audit trail
```

---

## Signature Resolution Rules (Overlapping Authorities)

1. **Dual-signature decisions** (Allowlist, Option B ACTIVE, Source reclassification, Item reclassification, Promotion criteria):
   - Both signatures required; order does not matter
   - Missing signature = decision NOT approved
   - Either party may veto with written rationale

2. **Single-signature decisions** (Option A ACTIVE, D7 tickets, Item rejection, Migration auth, Rollback):
   - Named role has sole authority
   - Other roles are Consulted/Informed per RACI
   - No veto from other roles

3. **Triple-signature decisions** (Promotion criteria approval):
   - All three signatures required
   - Any missing signature = decision NOT approved
   - Operations holds tie-breaking vote if one reviewer objects

4. **Signature validity**:
   - Digital signatures on version-controlled files (Git commit + GPG) OR wet-ink on printed decision record
   - Email approval with explicit "I approve [decision]" + date accepted
   - Verbal approvals must be memorialized in writing within 4 hours

---

## Blocking Dependencies (Must Resolve in Order)

```
1. Allowlist v3.0 sign-off (Enum Review Lead + D7 Authority)
       │
       ├──→ 2. ACTIVE access_state resolution (D7 Authority) ← depends on allowlist if Option A
       │
       ├──→ 3. Quarantined source handling (D7 Authority) ← independent but D7 capacity
       │
       ├──→ 4. Quarantined item handling (D7 Authority) ← independent but D7 capacity
       │
       └──→ 5. Validation promotion criteria (Quality Gate Owner + Enum Review Lead + D7 Authority)
                │
                └──→ 6. Production migration authorization (Operations) ← requires 1-5 complete
```

---

## Decision Log Template (Per Decision)

```markdown
## Decision: [Category] — [Specific Decision]
**Date:** YYYY-MM-DD
**Decision Category:** [1-6 from above]
**Approvers:** [Names + Roles]
**Signatures:** [Method + References]
**Rationale:** [Written justification]
**Dissenting Views:** [If any, with names]
**Effective Date:** [Immediate or scheduled]
**Expiry/Review Date:** [If applicable]
**Operations Notification:** [Date + method]
```

---

## Readiness Checklist (Pre-Migration)

- [ ] Allowlist v3.0 signed by Enum Review Lead + D7 Authority
- [ ] ACTIVE access_state resolution documented + signed by D7 Authority
- [ ] 114 quarantined sources: D7 tickets created + disposition documented
- [ ] 131 quarantined items: D7 tickets created + disposition documented
- [ ] Validation promotion criteria spec signed by Quality Gate Owner + Enum Review Lead + D7 Authority
- [ ] Operations migration authorization signed (after verifying all above)
- [ ] Rollback plan documented and tested
- [ ] Monitoring/alerting configured for migration

---

**Next Action:** Enum Review Lead and D7 Authority to schedule allowlist v3.0 review session.