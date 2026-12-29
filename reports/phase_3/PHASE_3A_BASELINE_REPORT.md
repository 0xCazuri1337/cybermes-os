# Phase 3A — Architecture Baseline Report

## CyberMes V3

**Date**: 2026-12-01
**Phase**: 3A Architecture & Migration Readiness Assessment
**Status**: COMPLETE (read-only assessment)

---

## 1. V2 Architecture Baseline

### 1.1 V2 Root: `C:/Users/Administrator/.hermes/cyber`

V2 is a mature Web & API Hunting Knowledge System (WKS) with the following top-level structure:

| Directory | Content | Files |
|-----------|---------|-------|
| `knowledge/` | Knowledge articles, incoming, materials, activity | ~2003 files |
| `skills/` | Capabilities, hunting skills, network skills | ~1572 files |
| `CONTROL/` | Hand-authored control files (OPERATOR, rules, state) | 12 files |
| `lib/` | Python runtime (758 modules) | 758 files |
| `wks/` | CLI, ingest, gate, retrieval, taxonomy | ~30 files |
| `orch/` | Orchestration, OMH CLI | ~10 files |
| `db/` | SQLite database (79 tables) | 1 file |
| `tools/` | Utility scripts | ~50 files |
| `eval/` | Evaluation fixtures | ~10 files |
| `tests/` | Test infrastructure | ~20 files |

### 1.2 V2 Database (`db/wks.db`)

**79 tables**, key data volumes:
- `item`: 2,921 knowledge items
- `source`: 1,385 sources
- `evidence`: 246 evidence records
- `quality`: 2,921 quality assessments (10 dimensions each)
- `conflict`: 199 open conflicts
- `bug_class`: 70 bug classes (WEB + NETWORK)
- `hunt`: 264 hunt records
- `task`: 3,111 tasks
- `item_fts`: 2,921 FTS5 entries

### 1.3 V2 Knowledge Architecture

- **Knowledge articles**: `knowledge/` directory with 2,003 files
- **Skills**: `skills/` with capabilities (25+ domains), network skills, web skills
- **Capabilities**: `skills/capabilities/` — 25+ capability domains with references and tests
- **CONTROL files**: `CONTROL/` — 12 hand-authored files defining operational rules

### 1.4 V2 Runtime

- Python 3.14, stdlib only
- SQLite + FTS5 canonical store
- WKS CLI: `python -m wks.cli {selftest, seed, sources, verify-seeds, gaps, search, metrics, probe, cycle, overnight, report}`
- Orchestration: `orch/omh_cli.py`
- Quality gate: 10 dimensions + SG001-SG010 gates

---

## 2. V3 Architecture Baseline

### 2.1 V3 Root: `C:/Users/Administrator/.hermes/cyber-v3`

V3 is the evolution target with the following structure:

| Directory | Content | Status |
|-----------|---------|--------|
| `lib/` | 16 Python modules (runtime) | IMPLEMENTED (Stage C) |
| `db/` | V3 database (96 tables: 79 V2 + 17 V3) | ACTIVE |
| `markdown/` | Markdown-first foundation (canonical/generated/historical/proposals/registry) | PARTIALLY POPULATED |
| `knowledge/` | EMPTY | NOT POPULATED |
| `skills/` | EMPTY | NOT POPULATED |
| `wks/` | EMPTY | NOT POPULATED |
| `orch/` | EMPTY | NOT POPULATED |
| `governance/` | EMPTY | NOT POPULATED |
| `reports/` | Phase 2 reports + Phase 3 (this) | ACTIVE |
| `tests/` | 148 tests (D1-D6 + Stage C) | ACTIVE |

### 2.2 V3 Database (`db/v3_wks.db`)

**96 tables**: 79 from V2 baseline + 17 V3-specific tables (target_registry, content_snapshot, audit_log, quality_gate_definition, gate_evaluation, improvement_proposal, pending_file_write, rollback_event, schema_migration, markdown_registry, etc.)

### 2.3 V3 Runtime (`lib/`)

16 modules implementing:
- **config**: V3 root resolution, V2/V3 isolation guards
- **utils**: hashing, canonical paths, atomic writes, versioning
- **sqlite_store**: connection management, transactions, migrations
- **registry**: target_registry + markdown_registry CRUD
- **knowledge**: item/source/quality/conflict records
- **evidence**: evidence hash + provenance + source independence
- **quality**: 10-dimension assessment + SG001-SG010 gates
- **versioning**: immutable content_snapshot create/restore
- **audit**: hash-linked append-only audit chain
- **autonomous**: proposal lifecycle, eligibility, apply, rollback
- **orchestration**: lifecycle integration
- **md_parser**: Markdown + YAML frontmatter parsing
- **yaml_utils**: safe YAML load/dump
- **json_schema**: JSON Schema 2020-12 validation
- **logging_config**: operational logging

### 2.4 V3 Markdown Registry

- `markdown/registry/registry.db`: 2,619 entries (A=116, B=303, C=2,192, D=8)
- Categories: A (canonical), B (generated), C (historical), D (quarantined)

---

## 3. Architectural Inconsistencies Identified

### 3.1 V2/V3 Structural Mismatch

| Aspect | V2 | V3 | Inconsistency |
|--------|----|----|---------------|
| Knowledge storage | SQLite + filesystem | SQLite + Markdown-first | Different primary content store |
| Quality assessment | 10 dimensions in DB | Same 10 dims but V3 gates | V3 adds gate layer not in V2 |
| Content versioning | None (item.version added later) | content_snapshot + version | V3 has versioning V2 lacks |
| Audit trail | Basic event table | Hash-linked audit_log | V3 stronger audit |
| Source authority | 1..4 scale (unverified semantics) | Same scale (deferred) | D7 not resolved |
| Skill system | 1572 skill files | Empty skills/ dir | V3 not populated |
| Capability system | 25+ capability domains | Empty capabilities | V3 not populated |

### 3.2 V3 Runtime Gaps

- `knowledge/`, `skills/`, `wks/`, `orch/`, `governance/` are all EMPTY in V3
- No V2-to-V3 migration engine exists
- No skill/capability loading mechanism in V3
- No campaign runtime exists in either V2 or V3

### 3.3 V2/V3 Shared Concerns

- Both use Python 3.14, stdlib only
- Both use SQLite as canonical store
- V3 extends V2 schema but does not replace it
- V3 lib/ is self-contained; does not import from V2

---

## 4. Existing V3 Runtime APIs (Available for Phase 3)

| Module | Key Functions | Phase 3 Relevance |
|--------|--------------|-------------------|
| `config` | `load_paths()`, `assert_inside()`, `assert_not_v2()` | Path isolation |
| `sqlite_store` | `connect()`, `transaction()`, `apply_migrations()` | DB operations |
| `registry` | `register_target()`, `lookup_target()`, `list_targets()` | Identity management |
| `knowledge` | `get_item()`, `update_item()`, `create_item()` | Knowledge CRUD |
| `quality` | `assess_item()`, `run_gates()` | Quality assessment |
| `versioning` | `create_snapshot()`, `restore_snapshot()` | Versioning |
| `audit` | `append_entry()`, `verify_chain()` | Audit trail |
| `autonomous` | `create_proposal()`, `apply_proposal()`, `rollback()` | Autonomous improvements |
| `orchestration` | `run_lifecycle()` | Integration entry point |
| `md_parser` | `parse_markdown()`, `extract_frontmatter()` | Markdown processing |
| `yaml_utils` | `load_yaml()`, `validate_frontmatter()` | YAML processing |
| `json_schema` | `validate()`, `check_formats()` | Schema validation |

---

## 5. Test Coverage

### V3 Tests (148 total)

| Test File | Tests | Coverage |
|-----------|-------|----------|
| `test_foundation.py` | 20 | Foundation/integration |
| `test_knowledge_evidence.py` | 12 | Knowledge/evidence |
| `test_orchestration.py` | 8 | Orchestration |
| `test_persistence_registry.py` | 15 | Persistence/registry |
| `test_quality.py` | 12 | Quality |
| `test_versioning_audit_recovery.py` | 10 | Versioning/audit/recovery |
| `test_d1_quality_engine.py` | 37 | Quality engine (D1) |
| `test_d2_d5_fault_injection.py` | 27 | Fault injection (D2-D6) |

### Known Test Gaps

- No migration engine tests
- No skill/capability tests
- No campaign runtime tests
- No V2-to-V3 integration tests
- No performance/load tests

---

## 6. Known Limitations

1. **D7 Source Authority**: NOT VERIFIED — authority scale semantics unconfirmed
2. **Empty V3 directories**: `knowledge/`, `skills/`, `wks/`, `orch/`, `governance/` are empty
3. **No migration engine**: No V2-to-V3 data migration tooling exists
4. **No skill system**: Skills directory empty in V3
5. **No capability system**: Capabilities not implemented in V3
6. **No campaign runtime**: No hunting engagement orchestration exists
7. **No V2 write protection at DB level**: Protection is at Python level only

---

*Cross-references: PHASE_2_BASELINE.md, PHASE_2_CONTRACTS.md, PHASE_2_FINAL_VERIFICATION_REPORT.md*