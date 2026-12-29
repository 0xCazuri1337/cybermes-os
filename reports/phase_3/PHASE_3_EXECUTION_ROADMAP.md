# Phase 3 — Execution Roadmap

## CyberMes V3

**Date**: 2026-12-01
**Phase**: 3A Architecture & Migration Readiness Assessment

---

## Phase 3A — Architecture & Readiness (CURRENT)

**Status**: IN PROGRESS
**Objective**: Produce architectural and operational blueprint for Phase 3

**Prerequisites**: Phase 2 complete (PASS CONDITIONAL)
**Deliverables**: 9 reports (this document + 8 others)
**Dependencies**: None
**Tests**: Read-only assessment (no new tests)
**Acceptance**: All 9 reports created, GO/CONDITIONAL GO/NO-GO recommendation
**Risks**: D7 unresolved (DEFERRED)
**Blockers**: None (assessment only)

---

## Phase 3B — Migration Engine

**Objective**: Build V2-to-V3 migration engine

**Prerequisites**: Phase 3A complete
**Deliverables**:
- Migration engine (Python, in V3)
- Migration CLI (`python -m wks.migrate`)
- Migration state tracking (`migration_lock` table)
- Idempotent re-run support
- Per-item rollback

**Dependencies**: V3 lib/, V2 read-only access
**Implementation Tasks**:
1. Design migration engine architecture
2. Implement migration engine core
3. Implement V2 read-only connector
4. Implement per-item migration with transaction boundaries
5. Implement interrupted migration recovery
6. Implement conflict detection
7. Implement rollback support
8. Write migration tests (D2-D6 pattern)

**Tests**: 30+ tests (migration, recovery, conflict, rollback)
**Acceptance**: Migration engine passes all tests; V2 unchanged
**Risks**: V2 schema changes; partial migration
**Blockers**: D7 may affect source-related migration

---

## Phase 3C — Knowledge Migration & Curation

**Objective**: Migrate V2 knowledge to V3 and curate

**Prerequisites**: Phase 3B complete
**Deliverables**:
- Migrated knowledge items (2,921 items)
- Migrated sources (1,385) and evidence (246)
- Quality gate evaluation results
- Duplicate detection results
- Conflict resolution report

**Dependencies**: Migration engine (3B)
**Implementation Tasks**:
1. Run migration for all eligible items
2. Evaluate quality gates for each migrated item
3. Detect and resolve duplicates
4. Flag contradictions for human escalation
5. Generate migration report
6. Verify V2 unchanged

**Tests**: Migration verification tests; quality gate tests
**Acceptance**: ≥80% items pass all gates; V2 unchanged
**Risks**: Quality gate false negatives (D7); large data volume
**Blockers**: D7 resolution may be needed for source gates

---

## Phase 3D — Hunting OS Construction

**Objective**: Build skill/capability/campaign system in V3

**Prerequisites**: Phase 3C complete
**Deliverables**:
- Skill loading and routing system
- Capability execution framework
- Campaign runtime (scope, state, evidence, reporting)
- Hermes/OMH integration

**Dependencies**: Migrated knowledge (3C); Skills/Capabilities architecture (3A)
**Implementation Tasks**:
1. Implement skill loader and router
2. Implement capability executor with authorization
3. Implement campaign lifecycle (state machine)
4. Implement scope enforcement
5. Implement evidence collection pipeline
6. Implement reporting
7. Integrate with Hermes/OMH
8. Write comprehensive tests

**Tests**: 50+ tests (skill, capability, campaign, integration)
**Acceptance**: All tests pass; end-to-end campaign works
**Risks**: Complex integration; scope enforcement bugs
**Blockers**: None (architecture defined in 3A)

---

## Phase 3E — Integration & Evaluation

**Objective**: Integrate and evaluate complete Hunting OS

**Prerequisites**: Phase 3D complete
**Deliverables**:
- End-to-end integration tests
- Performance benchmarks
- Evaluation report (all metrics from 3A framework)
- Documentation

**Dependencies**: Hunting OS (3D)
**Implementation Tasks**:
1. Run evaluation framework (all metrics)
2. Performance testing (load, stress)
3. End-to-end campaign test
4. Documentation update
5. Final verification

**Tests**: 30+ integration tests
**Acceptance**: All metrics meet targets; performance acceptable
**Risks**: Performance issues; integration bugs
**Blockers**: None

---

## Phase 3F — Final Acceptance

**Objective**: Final acceptance and handoff

**Prerequisites**: Phase 3E complete
**Deliverables**:
- Final acceptance report
- Updated documentation
- Handoff to operational use

**Dependencies**: Integration & Evaluation (3E)
**Implementation Tasks**:
1. Final verification (all tests pass)
2. Documentation review
3. Operational readiness check
4. Handoff

**Tests**: Full test suite
**Acceptance**: All tests pass; documentation complete
**Risks**: None significant
**Blockers**: None

---

## Dependency Graph

```
3A (current) → 3B → 3C → 3D → 3E → 3F
```

No parallelization possible — each phase depends on the previous.

---

## Risk Summary

| Phase | Primary Risk | Mitigation |
|-------|-------------|------------|
| 3B | Partial migration | Idempotent re-run; per-item rollback |
| 3C | Quality gate false negatives | D7 resolution; fail-safe escalation |
| 3D | Complex integration | Incremental testing; UNROUTED fallback |
| 3E | Performance | Baseline measurement; optimization |
| 3F | Documentation gaps | Continuous documentation |

---

*Cross-references: PHASE_3A_OPERATIONAL_READINESS.md, PHASE_3A_BASELINE_REPORT.md*