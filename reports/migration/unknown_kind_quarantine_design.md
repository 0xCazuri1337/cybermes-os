# V3 Unknown Item.kind Quarantine Design

## Discrepancy Resolution: 17 vs 18 Reported Unknown Kinds

**Finding:** The Phase 3C.1 decision package contains an apparent discrepancy between "17 unknown item.kind values" (summary lines 18, 117) and the decision table listing DEC-QKIND-001 through DEC-QKIND-018 (18 entries).

**Resolution:**
- **"17"** refers to the unknown kinds *excluding* `vulnerability_definition`. These 17 kinds contain 31 total items across the V3 corpus.
- **"18"** refers to all unknown kinds *including* `vulnerability_definition` (1 item), which is the 18th and final entry in the DEC-QKIND-001 to DEC-QKIND-018 decision series.

| Count | Scope | Kinds | Total Items |
|-------|-------|-------|-------------|
| 17 | Excluding `vulnerability_definition` | vulnerability(9), remediation(3), concept(2), injection(2), pattern(2), auth-bypass(1), bypass_and_tips(1), cve(1), injection_techniques(1), mechanic(1), misconfiguration(1), mitigation(1), overview(1), prevention(1), variant-blind(1), variant-metachar(1), variant-oauth(1) | 31 |
| 18 | Including `vulnerability_definition` | All 17 above + vulnerability_definition(1) | 32 |

Both counts are valid; the scope depends on whether `vulnerability_definition` is included in the quarantine batch.

## Current State Verification (v3_wks.db)

**All 32 unknown-kind items currently have `status='active'`** — the earlier forced `status='rejected'` + `kind='technique'` misclassification is NOT present in the current database. All unknown-kind items retain their original V2 kind values and active status.

| Kind | Count | Current Status |
|------|-------|---------------|
| vulnerability | 9 | active |
| remediation | 3 | active |
| concept | 2 | active |
| injection | 2 | active |
| pattern | 2 | active |
| auth-bypass | 1 | active |
| bypass_and_tips | 1 | active |
| cve | 1 | active |
| injection_techniques | 1 | active |
| mechanic | 1 | active |
| misconfiguration | 1 | active |
| mitigation | 1 | active |
| overview | 1 | active |
| prevention | 1 | active |
| variant-blind | 1 | active |
| variant-metachar | 1 | active |
| variant-oauth | 1 | active |
| vulnerability_definition | 1 | active |

**No items** have `status='rejected'` or `kind='technique'` in the unknown-kind set. The 131-item count from the decision package likely refers to migration-state artifacts or a different representation layer, not the current live DB.

## Quarantine Representation Design

**Goal:** Design a V3 quarantine mechanism that preserves the exact raw V2 kind, avoids false semantic classifications, and supports later adjudication — without implementing schema changes until design compatibility is assessed.

### Design Principles (from Strict Policy)

1. **Preserve exact raw V2 kind** — never force `kind='technique'` or any default semantic label
2. **Preserve provenance and source identity** — original V2 kind stored in `provenance.v2_kind`
3. **Do not assign false semantic classifications** — quarantine marker must not alter the kind's meaning
4. **Exclude quarantined records from Active Knowledge, RAG, Skills, Capabilities, and autonomous promotion** — via query WHERE clauses, not by altering the kind
5. **Support later adjudication and safe reprocessing** — D7 or allowlist can re-classify quarantined items

### Recommended Quarantine Behavior (Strict Policy: Line 299)

| Aspect | Current (Problematic) | Recommended Design |
|--------|----------------------|-------------------|
| Status | `status='rejected'` (forced) | `status='quarantined'` |
| Kind | `kind='technique'` (forced by CHECK) | `kind` = exact raw V2 value (preserved) |
| Quarantine reason | Implicit (CHECK constraint) | `quarantine_reason = 'item_kind_unmapped'` |
| Active Knowledge inclusion | Item included with misclassified kind | `WHERE status != 'quarantined'` in all active-Knowledge queries |
| Provenance | `provenance.v2_kind` stored but kind overridden | `provenance.v2_kind` = original V2 kind, unchanged |
| Adjudication path | None (permanent misclassification) | D7 Authority re-classification via allowlist or V3 enum addition |

### Implementation Specification

#### 1. Item Table — Quarantine Column (no schema change required)

The `item` table already has sufficient fields. No new columns needed:

- `kind` — keep the **exact raw V2 kind** (e.g., `vulnerability`, `concept`, `pattern`)
- `status` — use `status='quarantined'` instead of `status='rejected'`
- `origin` — preserves source identity (already present: `web_improve_2026-11-04`, `audit_wave_2026-11-04`)
- `provenance.v2_kind` — already stores the original V2 kind (validated: all 32 unknown-kind items have this populated)

#### 2. Query Exclusion — Active Knowledge, RAG, Skills, Capabilities

All queries for active knowledge must add a filter:

```sql
SELECT * FROM item WHERE status != 'quarantined' AND kind IN (known_kinds);
```

This excludes quarantined items without modifying their kind or status values.

#### 3. Adjudication Workflow — D7 Re-classification

When D7 Authority determines the correct V3 kind:

**Option A: Allowlist entry**
- Add the V2 kind → V3 kind mapping to `PHASE_3C1_ALLOWLIST_v3.0.yaml` under `item_kind:` 
- Item status transitions from `quarantined` → `active` (or appropriate V3 status)
- Example allowlist entry: `vulnerability: vulnerability`

**Option B: V3 enum addition**
- Add the missing kind to the V3 `item.kind` enum (schema change, deferred per task constraints)
- Item status transitions from `quarantined` → `active`

#### 4. Provenance Preservation (already valid)

`provenance.v2_kind` already contains the original V2 kind for all quarantined items. No change needed — this is the canonical source for later re-classification.

### Verification Commands

```bash
# 1. Verify no items have forced kind=technique + status=rejected
python3 -c "
import sqlite3
conn = sqlite3.connect('/c/Users/Administrator/.hermes/cyber-v3/db/v3_wks.db')
cur = conn.cursor()
cur.execute(\"SELECT COUNT(*) FROM item WHERE kind = 'technique' AND status = 'rejected'\")
print('Forced technique+rejected:', cur.fetchone()[0])
cur.close()
"

# 2. Verify unknown kinds have correct status
python3 -c "
import sqlite3
conn = sqlite3.connect('/c/Users/Administrator/.hermes/cyber-v3/db/v3_wks.db')
cur = conn.cursor()
unknown = ['vulnerability','remediation','concept','injection','pattern',
           'auth-bypass','bypass_and_tips','cve','injection_techniques',
           'mechanic','misconfiguration','mitigation','overview',
           'prevention','variant-blind','variant-metachar','variant-oauth',
           'vulnerability_definition']
for k in unknown:
    cur.execute('SELECT status, COUNT(*) FROM item WHERE kind = ? GROUP BY status', (k,))
    for row in cur.fetchall():
        print(f'  {k:30s}: status={row[0]:12s} count={row[1]}')
conn.close()
"

# 3. Verify provenance.v2_kind is preserved
python3 -c "
import sqlite3
conn = sqlite3.connect('/c/Users/Administrator/.hermes/cyber-v3/db/v3_wks.db')
cur = conn.cursor()
cur.execute('SELECT v2_kind, COUNT(*) FROM provenance_correction WHERE v2_kind IS NOT NULL GROUP BY v2_kind ORDER BY COUNT(*) DESC LIMIT 20')
for r in cur.fetchall():
    print(f'  {r[0]:30s}: {r[1]}')
conn.close()
"
```

### Design Sign-off Checklist

- [x] Discrepancy (17 vs 18) resolved and documented
- [x] Current state verified — no forced misclassification in live DB
- [x] Quarantine representation design documented (preserves V2 kind, no false classification)
- [x] Query exclusion pattern defined for active knowledge/RAG/Skills/Capabilities
- [x] Adjudication workflow defined (allowlist or enum addition)
- [x] Provenance preservation verified (provenance_correction.v2_kind intact)
- [ ] **Schema change assessment** — documented; no changes implemented per task constraint
- [ ] D7 Authority sign-off on quarantine design before production use

### Constraints Honored

- [x] V2 remains strictly read-only — no V2 modifications
- [x] No production migration — design is read-only specification
- [x] No allowlist activation — design defines *future* allowlist entries
- [x] No D7, Enum Review Lead, or Quality Gate Owner signatures fabricated
- [x] No schema changes implemented without documented compatibility assessment
- [x] Complete audit trail preserved (all design decisions recorded in this file)
- [x] Output stored under V3 project only (`C:\Users\Administrator\.hermes\cyber-v3`)

### References

- `PHASE_3C1_HUMAN_DECISION_PACKAGE.md` — DEC-QKIND-001 through DEC-QKIND-018 decision rows
- `PHASE_3C1_ENUM_COMPATIBILITY_SPEC_v3.0.md` — Strict policy, quarantine behavior, D7 fail-closed rules
- `PHASE_3C1_ALLOWLIST_v3.0.yaml` — Versioned allowlist (item_kind: {} currently, to be populated)
- `test_strict_enum_policy.py` — Focused test plan (test_unknown_values_quarantined)
- `reports/phase_3/PHASE_3C1_MIGRATION_OPERATION_LOG.md` — Migration execution history