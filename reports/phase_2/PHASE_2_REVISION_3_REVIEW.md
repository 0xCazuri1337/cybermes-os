# PHASE 2 — REVISION 3 REVIEW

**Date**: 2026-11-30
**Stage**: B — Runtime Architecture & Contracts Design
**Revision**: 3 (corrects Revision 2 per the R3-01..R3-09 list)
**Baseline inspected**: `cyber-v3/db/v3_wks.db` (79 user tables, Phase 1 snapshot), read-only
**Status**: COMPLETE — documentation only; no implementation or database writes.

---

## 1. What changed between Revision 2 and Revision 3

Rev 2 (R2-01..R2-09) closed the crash recovery, apply protocol, target identity, snapshot immutability, version initialization, three-valued eligibility, source-independence, authority tiers, and JSON Schema gaps. Rev 3 (R3-01..R3-09) closes the final contract defects: unambiguous target identity, separation of DB-only and filesystem operations, precise transaction boundaries, reconstruction-capable recovery, SG004 single outcome, the JSON Schema contract aligned to the actual DB, snapshot/audit integrity triggers, Markdown/item.body ownership, and closure of the `source.authority` external dependency.

---

## 2. Issue register (R3-01..R3-09)

Each entry: original defect (Rev 2 / Rev 1), correction, exact sections changed, unresolved limitation.

### R3-01 — Complete target identity

- **Original defect** (Rev 2): `improvement_proposal.target_entity_type` + `target_entity_id` + `target_path` were a weakly-defined polymorphic identity that could be ambiguous (e.g., same `target_entity_id` across types, or markdown with no path), and `target_registry` referenced entities without a stable canonical id.
- **Correction**: `target_registry.id` = canonical stable identity (`item:123`, `markdown:recon/foo.md`, `skill:42`, `cap:9`); real integer `target_entity_id` preserved for DB entities; canonical relative `target_path` for markdown/capabilities/skills. `improvement_proposal`, `content_snapshot`, `pending_file_write`, `audit_log` all reference `target_registry.id` by real FK. Composite uniques (`target_entity_type+target_entity_id`, `target_entity_type+target_path`) eliminate ambiguity.
- **Sections changed**: Runtime Design §3.3.1, §3.5; Contracts §4.1–4.3 + §9; Revision 3 Review §3.
- **Unresolved limitation**: a future migration of `markdown` to a real integer PK (a V3 direction) is an open question here, not blocked by Rev 3.

### R3-02 — Separate DB-only and filesystem operations

- **Original defect** (Rev 2): `pending_file_write` was the only durable operation intent, so an SQLite-only modification still carried a `target_path`, a temp file, and a "fake file-write record".
- **Correction**: `pending_file_write` = filesystem operations only. SQLite-only modifications never carry a `target_path`, temp file, or file-write record. `improvement_proposal` is the generic durable proposal/operation intent. SQLite-only mod = `txn-G→txn-I→txn-S→txn-POST→txn-C`. File ops additionally create `pending_file_write` (R3-02). Real FK `target_registry_id` where valid; polymorphic references (item+source+markdown rows) cannot use ordinary multi-table FK, hence `target_registry.id` as the single integrated reference.
- **Sections changed**: Runtime Design §3.3.4, §7.1; Contracts §4.4, §6.2, §8.2; Revision 3 Review §4.
- **Unresolved limitation**: the exact DDL generation of `improvement_proposal` vs `pending_file_write` row set is Stage C work.

### R3-03 — Correct transaction boundaries

- **Original defect** (Rev 2): §6 named transactions but the Apply Protocol (§5.2/Rev 2 §9) still implied SQLite+filesystem could share an atomic commit boundary.
- **Correction**: named transactions now have a precise purpose and commit boundary (Rev 3 §6 table): `txn-G` gate eval + durable rejection; `txn-P` pre snapshot; `txn-I` intent; `txn-S` SQLite update; `txn-POST` post snapshot + verification; `txn-F` filesystem replace; `txn-R` post-commit rollback; `txn-C` completion. The rejected gate record is committed inside `txn-G` and is never discarded by a later file/SQLite failure. Filesystem replacement records intent then completion (§8.2). Explicit stage table and "no atomicity across SQLite + filesystem".
- **Sections changed**: Runtime Design §6, §9; Contracts §6.2; Revision 3 Review §4.
- **Unresolved limitation**: `txn-C` and `txn-R` commit-log paths are Stage C implementation detail.

### R3-04 — Make recovery genuinely reconstructable

- **Original defect** (Rev 2): recovery trusted `expected_sha` + `target hash` comparison; `expected_sha` alone cannot recreate file content if the file is lost or the DB row is gone.
- **Correction**: `pending_file_write.staged_content` + `staged_content_sha256` holds the exact intended new content, written before replacement. Recovery: rebuild temp from `staged_content`, verify `sha256(staged_content)==staged_content_sha256`, replace. Idempotency via UNIQUE(`proposal_id`); state machine with explicit per-state actor; crash-before-temp corrected; missing/corrupt temp, missing pre-snapshot, and external-modification handled; externally modified target never overwritten automatically.
- **Sections changed**: Runtime Design §7.3; Contracts §8.3; Revision 3 Review §5.
- **Unresolved limitation**: `staged_content` text storage for very large files is noted as BLOB-equivalent; the pipe code is Stage C.

### R3-05 — Correct three-valued eligibility and SG004

- **Original defect** (Rev 2): checks list mixed `no_open_conflict` (PASS/FAIL) and `sg004_reset` (ESCALATE) for the same open-conflict condition, producing a contradictory FAIL+ESCALATE.
- **Correction**: single authoritative check `no_open_conflict` = PASS if 0 open conflicts, ESCALATE if >0. Open conflict ⇒ exactly one outcome: ESCALATE. Unknown/unverifiable and engine errors ⇒ ESCALATE. Gate results + reasons persisted in `improvement_proposal.gate_results` + `gate_evaluation`. Python example, gate table, proposal states, and tests all aligned.
- **Sections changed**: Runtime Design §4.1; Contracts §6.1; Revision 3 Review §3.
- **Unresolved limitation**: the `gate_evaluation` result enum still uses 4 values (pass/fail/escalated/error); this is consistent and intentional.

### R3-06 — Complete JSON Schema contracts

- **Original defect** (Rev 2 §2.2): `additionalProperties` not applied at root or nested objects; `version` schema pattern per string schema (line-clobbered `\\d` in original); unknown fields and FormatChecker not specified; schema not mapped to actual DB fields.
- **Correction**: `additionalProperties: false` at root and every nested object; `version` is nullable (`["string","null"]`) matching DB; per-entity required/fields defined for item/source/evidence/skill/capability/markdown; FormatChecker behavior (`uri`/`date-time` enabled only when FormatChecker passed); schema fields 1:1 with §4 DDL; migration re-validation against the frozen schema; generated JSON remains a projection.
- **Sections changed**: Runtime Design §3.6 → refers to Contracts §2.2; Contracts §2.2, §2.3 (now §2.2+§14); Revision 3 Review §3.
- **Unresolved limitation**: the frozen-schema test suite is Stage C.

### R3-07 — Enforce snapshot and audit integrity

- **Original defect** (Rev 2): `content_snapshot` immutability was documented but no triggers in DDL.
- **Correction**: `content_snapshot` `BEFORE UPDATE`/`BEFORE DELETE` triggers `RAISE(ABORT)`; `audit_log` append-only triggers. Referenced snapshots cannot be pruned by ordinary DML. Canonical audit payload defined (fixed key order, `json.dumps(sort_keys=True, ensure_ascii=False, separators=(",", ":"))`, UTF-8, null→JSON null); `entry_hash` = sha256 of payload excluding itself; audit `action` values include `verify`; triggers are defense-in-depth, not a security boundary against a privileged actor; backup + chain verification documented.
- **Sections changed**: Runtime Design §8.2; Contracts §4.8; Revision 3 Review §4.
- **Unresolved limitation**: the exact payload-to-`entry_hash` unit test is Stage C.

### R3-08 — Resolve field ownership and promotion authority

- **Original defect** (Rev 2): `item.body` ownership vs `item.claim` vs Markdown prose was not explicitly resolved; Full Autonomy policy vs routine human approval was not tied to promotion lifecycle.
- **Correction**: Markdown = knowledge content (authoritative); `item.claim` and `item.body` are both derived; Markdown prose wins on divergence. Full Autonomy: routine improvements passing all gates need no routine human approval. Human escalation mandatory only for unresolved material contradictions, security/governance invariant violations, and destructive/irreversible actions. Routine improvements use the existing `promotion_request` + gate gates, not an automatic-approval requirement.
- **Sections changed**: Runtime Design §2; Contracts §1; Revision 3 Review §3.
- **Unresolved limitation**: no Stage C work; policy-only.

### R3-09 — Close remaining external dependencies

- **Original defect** (Rev 2): `source.authority` mapping was presented in detail (SG001) without reading V2 evidence for its actual semantics/values.
- **Correction**: `source.authority` mapping is marked NOT IMPLEMENTABLE until V2 semantics + values are confirmed read-only. No V2 authority scale invented. Complete source-independence implementation contract included in Runtime Design §3.6 and Contracts §4: normalization, organization aliases, registrable-domain handling, syndication detection, identical-content-hash, unknown ownership, audited overrides. If a dependency cannot be confirmed from V2, it is a Stage C prerequisite, not resolved.
- **Sections changed**: Runtime Design §3.6; Contracts §4; Revision 3 Review §4.
- **Unresolved limitation**: V2 `source.authority` values: Stage C prerequisite — no Stage C here.

---

## 3. Before/after transaction diagrams (R3-03)

**Before (Rev 2 Apply — conflicted dual path):**

```
Contracts §5.2:  txn-G (DB+snapshot)
                                          txn-F (filesystem)
Contracts §7:     txn-F (staged)                  txn-S (SQLite updates)
```
Competing stages, no single phase map; a file-op required both `target_path` and a "fake file-write".

**After (Rev 3 — single phase, named boundaries):**

```
  t0  t1  t2  t3  t4  t5  t6  t7
  G   P   I   F   S   POST C   R(rollback-only)
  └gate evals+rejection      ├─SQLite update ├─file replace ├─post+verify ├─commit
  (audit reject record persist)
```

| Named transaction | Commit boundary | Purpose |
|---|---|---|
| `txn-G` | before apply | gate eval + durable rejection |
| `txn-P` | separate | pre snapshot |
| `txn-I` | separate | intent row |
| `txn-F` | separate | file replace |
| `txn-S` | separate | SQLite update |
| `txn-POST` | separate | post snapshot + verification |
| `txn-C` | separate | completion + verify audit |
| `txn-R` | post-commit | rollback |

No transaction claims atomicity across SQLite + filesystem.

---

## 4. Final target identity model (R3-01)

- Canonical stable identity = `target_registry.id` (`item:123`, `markdown:recon/foo.md`, `skill:42`, `cap:9`).
- Unified FK reference = `target_registry.id` across `improvement_proposal`, `content_snapshot`, `pending_file_write`, `audit_log`.
- Real integer identities preserved for DB entities (`target_entity_id`); canonical relative paths for markdown / capabilities / skills.
- No ambiguous entity_id + path combinations. Skill/capability canonical source paths + real DB PK.
- Also: snapshot restore uses content only; no path at restore time.

---

## 5. Final crash-recovery matrix (R3-04)

Recovery idempotent via UNIQUE(`proposal_id`). `staged_content` + `staged_content_sha256` is the durable exact intended content. State machine actor per transition:

| from → to | actor |
|---|---|
| `staged` → `reconstructed` | System |
| `staged`/`reconstructed` → `replaced` | System |
| `replaced` → `committed` | System |
| `staged`/`replaced` → `abandoned` | Human |

| Scenario | Handling |
|---|---|
| Crash before temp file | `staged` ⇒ rebuild temp from `staged_content`, sha-verify ⇒ `reconstructed` |
| Missing temp file | same as above |
| Corrupted temp file | rebuild from `staged_content` (sha256 verify), then replace |
| Missing pre-snapshot | escalate (cannot rollback/verify) |
| Unexpected external target modify | stop auto recovery, escalate; never overwrite |
| Repeated recovery | idempotent: committed row ⇒ no-op; no duplicate snapshots/audit |

---

## 6. Cross-document consistency checklist (Rev 3)

| Check | Runtime Design | Contracts | Review |
|---|---|---|---|
| Target identity canonical = `target_registry.id` | §3.5 ✓ | §9 ✓ | §3 ✓ |
| `pending_file_write` file-only | §7.1 ✓ | §4.4 ✓ | §4 ✓ |
| Named transaction boundaries | §6 ✓ | §6.2 ✓ | §4 ✓ |
| No SQLite+filesystem atomicity | §6 ✓ | §6.2 ✓ | §4 ✓ |
| SG004 single ESCALATE | §4.1 ✓ | §6.1 ✓ | §3 ✓ |
| Recovery `staged_content` | §7.3 ✓ | §8.3 ✓ | §5 ✓ |
| Audit payload deterministic | §8.2 ✓ | — | — |
| JSON Schema policy | — | §2.2 ✓ | — |
| Source-independence contract | §3.6 ✓ | §4 ✓ | §3 ✓ |
| Ownership (Markdown/audit) | §2 ✓ | §1 ✓ | §1 ✓ |

---

## 7. Read-only verification evidence (executed 2026-11-30)

| Check | Result |
|---|---|
| `PRAGMA integrity_check` | `ok` |
| User tables (`sqlite_master`) | 79 |
| `item` rows | 2921 |
| `source` rows | 1385 |
| `evidence` rows | 246 |
| `quality` rows | 2921 |
| `conflict` rows | 199 |
| Phase-2 tables present (`target_registry`/`improvement_proposal`/`pending_file_write` etc.) | none (additive only) |
| V2 files / DBs changed | none |
| Python implementation files created | none |
| Migrations executed | none |
| All three Revision 3 documents exist | §15 — yes |

Note: triggers, schema, and recovery are design contracts only; Stage C implementation + runtime verification remains.

---

## 8. Work intentionally deferred to Stage C (not Stage B)

- `item.version` ADD COLUMN SQL (R2-05; deferred by explicit decision).
- Target-registry FK expansion + row insertion code.
- `staged_content` BLOB/char pipe for very large files (R3-04).
- Gate-evaluation `gate_evaluation`/`gate_results` persistence code (R3-05).
- Recovery code (`txn-T` reconstruct) and `pending_file_write` commit path (txn-C).
- JSON Schema freeze + FormatChecker + migration-revalidation test suite (R3-06).
- `content_snapshot` trigger + audit payload unit tests (R3-07).
- Source-independence / `source.authority` V2 evidence collection (R3-09) — Stage C prerequisite; explicit NOT IMPLEMENTABLE.
- Artifact: `pending_file_write` staging and `content_snapshot` restore code (R3-04); `rollback_event` integration (R3-03/R3-04).
