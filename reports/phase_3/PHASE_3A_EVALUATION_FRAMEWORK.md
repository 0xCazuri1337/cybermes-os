# Phase 3A — Evaluation Framework

## CyberMes V3

**Date**: 2026-12-01
**Phase**: 3A Architecture & Migration Readiness Assessment

---

## 1. Knowledge Evaluation Criteria

### 1.1 Provenance Completeness

- **Metric**: % of items with ≥1 source linked via `item_source`
- **Baseline (V2)**: 2,921 items / 6,473 item_source links ≈ 2.2 sources/item
- **Target**: 100% of migrated items have ≥1 source
- **Measurement**: `SELECT COUNT(*) FROM item WHERE NOT EXISTS (SELECT 1 FROM item_source WHERE item_id=item.id)`

### 1.2 Evidence Integrity

- **Metric**: % of evidence records with valid sha256 hash
- **Baseline (V2)**: 246 evidence records (hash verification status unknown)
- **Target**: 100% of evidence has verified sha256
- **Measurement**: `SELECT COUNT(*) FROM evidence WHERE hash IS NULL OR hash = ''`

### 1.3 Quality Gate Results

- **Metric**: % of items passing all 10 gates (SG001-SG010)
- **Baseline (V2)**: 2,921 items with quality assessments (pass rate unknown — D7 deferred)
- **Target**: ≥80% of migrated items pass all gates
- **Measurement**: `SELECT COUNT(*) FROM quality WHERE score >= 0.6`

### 1.4 Duplicate Handling

- **Metric**: % of duplicates detected and resolved
- **Baseline (V2)**: 0 dedup decisions recorded; `canonical_group` has 0 rows
- **Target**: 100% of duplicates detected during migration
- **Measurement**: Content hash comparison across all migrated items

### 1.5 Contradiction Handling

- **Metric**: % of conflicts resolved (not escalated)
- **Baseline (V2)**: 199 open conflicts
- **Target**: 0 unresolved contradictions in activated content
- **Measurement**: `SELECT COUNT(*) FROM conflict WHERE resolved = 0`

### 1.6 Retrieval Accuracy

- **Metric**: Probe hit rate (relevant results in top-5)
- **Baseline (V2)**: 8/8 probes pass (WKS metrics)
- **Target**: ≥85% paraphrased retrieval accuracy
- **Measurement**: `wks.cli probe` (8 probes)

---

## 2. Skill Evaluation Criteria

### 2.1 Routing Accuracy

- **Metric**: % of tasks routed to correct skill
- **Baseline**: N/A (no V3 skill system)
- **Target**: ≥90% correct routing
- **Measurement**: Test suite with 50+ labeled task→skill pairs

### 2.2 Correct Loading

- **Metric**: % of skills that load without error
- **Baseline**: N/A
- **Target**: 100% load success
- **Measurement**: Load all skills, count successes

### 2.3 Knowledge Coverage

- **Metric**: % of skill knowledge_refs that resolve
- **Baseline**: N/A
- **Target**: 100% resolution
- **Measurement**: For each skill, verify all refs exist in SQLite

### 2.4 Expected Reasoning Behavior

- **Metric**: % of skills producing expected output on test inputs
- **Baseline**: N/A
- **Target**: ≥85% pass rate
- **Measurement**: Test suite with 20+ scenarios per skill

### 2.5 Negative Tests

- **Metric**: % of invalid inputs correctly rejected
- **Baseline**: N/A
- **Target**: 100% rejection rate
- **Measurement**: Test suite with 10+ invalid inputs per skill

---

## 3. Capability Evaluation Criteria

### 3.1 Input/Output Contracts

- **Metric**: % of capabilities with validated schemas
- **Baseline**: N/A
- **Target**: 100% schema validation
- **Measurement**: JSON Schema validation of all capability I/O

### 3.2 Functional Correctness

- **Metric**: % of capabilities passing functional tests
- **Baseline**: N/A
- **Target**: ≥90% pass rate
- **Measurement**: Test suite with 10+ scenarios per capability

### 3.3 Authorization Enforcement

- **Metric**: % of out-of-scope executions rejected
- **Baseline**: N/A
- **Target**: 100% rejection
- **Measurement**: Test suite with 5+ out-of-scope scenarios per capability

### 3.4 Failure Handling

- **Metric**: % of failures handled gracefully (no crash, audit logged)
- **Baseline**: N/A
- **Target**: 100% graceful handling
- **Measurement**: Test suite with 5+ failure scenarios per capability

### 3.5 Recovery Behavior

- **Metric**: % of interrupted operations recoverable
- **Baseline**: N/A
- **Target**: 100% recovery
- **Measurement**: Fault injection tests (D2-D6 pattern)

---

## 4. Campaign Runtime Evaluation Criteria

### 4.1 Scope Validation

- **Metric**: % of out-of-scope targets rejected
- **Baseline**: N/A
- **Target**: 100% rejection
- **Measurement**: Test suite with 10+ scope violation scenarios

### 4.2 State Transitions

- **Metric**: % of valid state transitions allowed, invalid rejected
- **Baseline**: N/A
- **Target**: 100% correctness
- **Measurement**: State machine test suite

### 4.3 Evidence Collection

- **Metric**: % of evidence with valid sha256 + provenance
- **Baseline**: V2 has 246 evidence records
- **Target**: 100% valid
- **Measurement**: Evidence hash verification

### 4.4 Session History

- **Metric**: % of operations recorded in audit trail
- **Baseline**: V2 has audit_log (hash-linked)
- **Target**: 100% coverage
- **Measurement**: Audit chain verification

### 4.5 Delegation

- **Metric**: % of delegated tasks completing successfully
- **Baseline**: V2 has 3,111 tasks, 984 task deps
- **Target**: ≥95% completion
- **Measurement**: Task completion rate

### 4.6 Reporting

- **Metric**: % of campaigns producing valid reports
- **Baseline**: N/A
- **Target**: 100% report generation
- **Measurement**: Report schema validation

### 4.7 Recovery and Audit

- **Metric**: % of interrupted campaigns recoverable
- **Baseline**: N/A
- **Target**: 100% recovery
- **Measurement**: Fault injection tests

---

## 5. Test Datasets

### 5.1 Knowledge Test Dataset

- 50 known-good items (should pass all gates)
- 50 known-bad items (should fail specific gates)
- 20 duplicate pairs (should be detected)
- 10 contradictory pairs (should be flagged)

### 5.2 Skill Test Dataset

- 50 labeled task→skill pairs
- 20 invalid task descriptions
- 10 edge cases (ambiguous routing)

### 5.3 Capability Test Dataset

- 20 valid input sets per capability
- 10 invalid input sets per capability
- 5 out-of-scope scenarios per capability

### 5.4 Campaign Test Dataset

- 5 valid campaign configurations
- 5 invalid configurations (scope violations)
- 3 interrupted campaign scenarios

---

## 6. Measurable Thresholds Summary

| Category | Metric | Baseline | Target |
|----------|--------|----------|--------|
| Knowledge | Provenance completeness | 2.2 sources/item | 100% |
| Knowledge | Evidence integrity | Unknown | 100% |
| Knowledge | Quality gate pass | Unknown (D7) | ≥80% |
| Knowledge | Duplicate detection | 0% | 100% |
| Knowledge | Contradiction resolution | 199 open | 0 unresolved |
| Knowledge | Retrieval accuracy | 8/8 probes | ≥85% paraphrased |
| Skills | Routing accuracy | N/A | ≥90% |
| Skills | Load success | N/A | 100% |
| Skills | Knowledge coverage | N/A | 100% |
| Capabilities | Schema validation | N/A | 100% |
| Capabilities | Functional correctness | N/A | ≥90% |
| Capabilities | Authorization enforcement | N/A | 100% |
| Campaigns | Scope validation | N/A | 100% |
| Campaigns | Recovery | N/A | 100% |

---

*Cross-references: PHASE_3A_BASELINE_REPORT.md §5, PHASE_2_FINAL_VERIFICATION_REPORT.md*