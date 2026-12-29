# PHASE 2 RUNTIME DESIGN — CyberMes OS V3 (Revision 3)

**Date**: 2026-11-30
**Stage**: B — Runtime Architecture & Contracts Design
**Revision**: 3 (corrects Revision 2 per `PHASE_2_REVISION_3_REVIEW.md`; R3-01..R3-09 applied)
**Baseline**: `cyber-v3/db/v3_wks.db` — 79 user tables, inspected read-only
**Status**: COMPLETE — documentation only, no implementation. Read-only verification executed (§15).

---

## 1. Module Architecture (15 modules + `__init__.py`)

(Unchanged from Rev 2.) 15 modules + `__init__.py` = 16 files: `config`, `md_parser`, `yaml_utils`, `json_schema`, `sqlite_store`, `registry`, `knowledge`, `evidence`, `quality`, `versioning`, `audit`, `autonomous`, `orchestration`, `logging_config`, `utils`, plus `__init__.py`. Revision 3 changes no modules; it changes the contracts those modules must satisfy.

### 1.1 Module diagram (Rev 2)

```
C:/Users/Administrator/.hermes/cyber-v3/lib/
├── __init__.py
├── config.py            # V3 root resolution, paths, feature flags
├── md_parser.py         # Markdown parse + frontmatter extract
├── yaml_utils.py        # Safe YAML load/dump
├── json_schema.py       # JSON Schema 2020-12 validation
├── sqlite_store.py      # Connection/txn/migration layer
├── registry.py          # markdown_registry + target_registry CRUD
├── knowledge.py         # item/source/quality/chain records
├── evidence.py          # evidence hash + provenance + independence
├── quality.py           # 10-dim assessment + gate evaluation
├── versioning.py        # content_snapshot create/restore
├── audit.py             # audit_log append + chain verification
├── autonomous.py        # proposal lifecycle, eligibility, apply/rollback
├── orchestration.py     # capability contracts, delegation
├── logging_config.py    # operational logging
└── utils.py             # hashing, path + serialization helpers
```

### 1.2 Module responsibilities (Rev 2) — unchanged.

### 1.3 Dependency inventory (Rev 2) — unchanged.

---

## 2. Definitive field-level ownership matrix (R3-08)

(Identical in `PHASE_2_CONTRACTS.md` §1 and `PHASE_2_REVISION_3_REVIEW.md` §1.)

| Field / data | Authoritative owner | Derived / projection | Write authority | Validation |
|---|---|---|---|---|
| Markdown content (claim prose, procedures, body) | **Markdown** | `item.claim`, `item.body` (derived), generated JSON | Human; Autonomous (gated) | Markdown structure + frontmatter schema |
| Structured lifecycle (`item.status`, `item.version`, conflict.status, timestamps) | **SQLite** | Markdown report | System; Autonomous (gated) | `promotion_requirement` |
| Version history | **SQLite** `content_snapshot` | JSON export | System | immutable, hash-addressed |
| Quality (10 dims + score) | **SQLite** `quality` | JSON/Markdown report | System; Autonomous (gated) | dim ranges; groups A/B/C |
| Evidence + `sha256` | **SQLite** `evidence` | JSON validated | System; Autonomous (gated) | hash + provenance |
| Source + `access_state` | **SQLite** `source` | JSON | System | access_state enum |
| Citation provenance | **SQLite** `evidence` + `audit_log` | JSON/Markdown | System | hash-linked chain |
| Contradictions | **SQLite** `conflict` (extended) | JSON/Markdown | System; **not** auto-resolved | escalation rules |
| Promotion authority | **SQLite** `promotion_request` + `promotion_requirement`; Full Autonomy gates | JSON | System (gated); Human escalation for exceptional items | state machine |
| Audit history | **SQLite** `audit_log` (hash-linked) | export | System (append-only) | chain verification |
| Target identity | **SQLite** `target_registry` | JSON | System (gated) | §3.5 |
| Registry ownership | **SQLite** `markdown_registry` | JSON | System; Autonomous (gated) | category + path unique |

**Binding rules:** Markdown = knowledge content (authoritative). SQLite = authoritative for all structured lifecycle/version/quality/audit/evidence/registry/target identity. Generated JSON = validated projection only. `item.claim` and `item.body` are **derived** from Markdown; Markdown prose is authoritative over them on divergence.

### 2.1 Normalization conventions (R3-01)

- **Path normalization:** canonical relative path = `os.path.normpath(candidate.strip())`, then `os.path.normcase` for Windows case-insensitive storage/comparison. No leading `/`, no backslashes, no drive letter. Absolute or `..`-containing paths are rejected.
- **Identifier canonical form:** `target_id` = `<TYPE>:<id>` (e.g., `item:123`, `markdown:recon/foo.md`, `skill:42`, `cap:9`) used as the stable reference everywhere.
- Windows case sensitivity: filesystem-level case-insensitive — all path keys compared with `os.path.normcase`.
- Snapshot restoration: content is stored in `content_snapshot.content`; snapshots never reference a path at restore time.

---

## 3. Database architecture

### 3.1 Connection + pragmas

**File**: `cyber-v3/db/v3_wks.db`

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;       -- per connection
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;
```

### 3.2 Reused existing tables (unchanged authority)

`item`, `quality`, `source`, `evidence`, `conflict`, `promotion_requirement`, `promotion_request` + `skill_version_ledger`, `gate_fingerprint`, `projection_manifest`, `item_source`, `class_domain`, `chain*`, `finding*`, `hunt*`. No new columns added to existing tables.

### 3.3 New additive tables (Rev 3)

#### 3.3.1 `target_registry` — canonical stable identity (R3-01)

```sql
CREATE TABLE target_registry (
    id                  TEXT PRIMARY KEY,          -- e.g. 'item:123', 'markdown:recon/foo.md'
    target_entity_type  TEXT NOT NULL CHECK(target_entity_type IN ('item','source','finding','skill','capability','markdown')),
    target_entity_id    INTEGER,                   -- real DB PK (DB entities) or NULL (markdown)
    target_path         TEXT,                      -- canonical relative path (markdown); NULL for DB entities
    created_at          TEXT NOT NULL,
    actor               TEXT NOT NULL,
    UNIQUE (target_entity_type, target_entity_id),
    UNIQUE (target_entity_type, target_path)
);
```

- `target_registry.id` IS the canonical stable identity. Referenced by FK in `improvement_proposal`, `content_snapshot`, `pending_file_write`, `audit_log`.
- DB entities keep real integer PKs (`target_entity_id`). Markdown paths stored `normcase`, uniqueness via `target_entity_type + target_path`.
- `skill` and `capability`: real integer PK (`target_entity_id`) plus canonical source path (`target_path`) such as `skills/slug/SKILL.md` / `capabilities/<name>.md`. The DB row is authoritative; the path is the canonical source location.

#### 3.3.2 `improvement_proposal` (R3-01/02/03)

```sql
CREATE TABLE improvement_proposal (
    id                 TEXT PRIMARY KEY,
    target_registry_id TEXT NOT NULL REFERENCES target_registry(id),
    proposed_change    TEXT NOT NULL,       -- JSON (schema-validated)
    evidence_ids       TEXT NOT NULL,       -- JSON array of evidence.id
    rationale          TEXT NOT NULL,
    eligibility_status TEXT NOT NULL CHECK(eligibility_status IN ('pending','eligible','ineligible','escalated','applied','rolled_back','interrupted')),
    gate_results       TEXT,                 -- JSON snapshot of evaluations (R3-05)
    created_at         TEXT NOT NULL,
    applied_at         TEXT,
    rolled_back_at     TEXT,
    actor              TEXT NOT NULL
);
```
`target_entity_type`/`target_entity_id` replaced by a real FK `target_registry_id` — no polymorphism, no ambiguity.

#### 3.3.3 `content_snapshot` (R3-01/04/07)

```sql
CREATE TABLE content_snapshot (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    target_registry_id TEXT NOT NULL REFERENCES target_registry(id),
    version          TEXT NOT NULL,        -- vX.Y.Z-<sha8>
    content_sha256   TEXT NOT NULL,
    content          TEXT NOT NULL,
    prev_snapshot_id INTEGER REFERENCES content_snapshot(id),
    created_at       TEXT NOT NULL,
    actor            TEXT NOT NULL,
    reason           TEXT
);
```
Immutability enforced by triggers (§3.3.8 / R3-07). Snapshots are the durable store of intended content (R3-04).

#### 3.3.4 `pending_file_write` — filesystem ops only (R3-02, R3-04)

```sql
CREATE TABLE pending_file_write (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id            TEXT NOT NULL REFERENCES improvement_proposal(id),
    target_registry_id     TEXT NOT NULL REFERENCES target_registry(id),
    staged_content         TEXT NOT NULL,          -- exact intended new content (R3-04)
    staged_content_sha256  TEXT NOT NULL,
    staged_content_len     INTEGER NOT NULL,
    temp_path              TEXT,                   -- staging filename (R3-02)
    state                  TEXT NOT NULL CHECK(state IN ('staged','reconstructed','replaced','committed','abandoned')),
    created_at             TEXT NOT NULL,
    completed_at           TEXT,
    UNIQUE (proposal_id)
);
```

- Only operations that actually touch a file create a row; SQLite-only operations never do.
- `staged_content` + `staged_content_sha256` are the exact intended content, durable before replacement (R3-04). `expected_sha` removed — it cannot recreate content.
- UNIQUE(`proposal_id`) makes re-runsdetect an in-progress operation (R3-04 idempotency).

> Note: `staged_content` holds the exact content for file-backed operations. For very large files it may be stored as a BLOB equivalent; the SHA256 + length are always persisted.

#### 3.3.5 `quality_gate_definition`

Single canonical gate table (no `quality_gate`/`quality_gate_definition` split). Same as Rev 2: `id`, `name`, `gate_group`, `dimension`, `pass_condition`, `fail_condition`, `escalation_condition`, `threshold_json`, `enabled`.

#### 3.3.6 `gate_evaluation`

Per-gate results: `id`, `proposal_id` FK, `gate_id`, `result` ∈ pass|fail|escalated|error, `detail`, `evaluated_at`.

#### 3.3.7 `rollback_event`

Durable rollback records: `id`, `proposal_id`, `restored_snapshot_id`, `reason`, `before_sha`, `after_sha`, `at`, `actor`.

#### 3.3.8 `audit_log` + immutability triggers (R3-07)

```sql
CREATE TABLE audit_log (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_hash   TEXT NOT NULL,
    ts           TEXT NOT NULL,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL CHECK(action IN ('create','update','delete','apply','rollback','escalate','verify','migrate')),
    entity_type  TEXT NOT NULL,
    entity_id    TEXT NOT NULL,
    before_hash  TEXT,
    after_hash   TEXT,
    evidence_ref TEXT
);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER cs_no_update BEFORE UPDATE ON content_snapshot
BEGIN SELECT RAISE(ABORT, 'content_snapshot is immutable'); END;
CREATE TRIGGER cs_no_delete BEFORE DELETE ON content_snapshot
BEGIN SELECT RAISE(ABORT, 'content_snapshot is immutable'); END;
```

#### 3.3.9 `schema_migration`

Versioned additive-migration ledger (not executed in Stage B): `id`, `version`, `applied_at`, `note`.

### 3.4 Additive `ADD COLUMN` (not executed)

- `conflict` + `escalated_at TEXT`, `sla_deadline TEXT`.
- `item.version` is deferred to the Stage C migration draft (R2-05; Stage C drafts the SQL only — no execution here).

### 3.5 Final target identity model (R3-01)

- Canonical stable identity = `target_registry.id`.
- Unified FK reference = `target_registry.id` in `improvement_proposal`, `content_snapshot`, `pending_file_write`, `audit_log`.
- Real integer IDs preserved for DB entities (`target_entity_id`). Canonical relative paths for markdown / capabilities / skills (`target_path`).
- No ambiguous entity_id + path combinations — composite uniques enforce single meaning.
- Snapshots restore content purely from `content_snapshot.content`; no path at restore time.

### 3.6 Source independence & authority contract (R3-09)

Design-exact contract, marked NOT IMPLEMENTABLE until V2 `source.authority` semantics/values are confirmed read-only (R3-09). Full detail is in `PHASE_2_CONTRACTS.md` §4; summary here:

- **Source identity normalization**: `target_registry.target_entity_id` for DB sources; canonical path for Markdown sources.
- **Organization alias mapping** and **registrable-domain resolution** — together with **syndication detection** (shared byline/wire text, identical `content_hash`, same publisher) and **identical-content-hash** handling.
- **Unknown ownership**: never counts as corroboration; escalates/open review.
- **Manual override and audit**: overrides recorded in `audit_log` (action='verify'/'escalate').
- **Deterministic results**: pure function of source rows + alias table.
- **Authority tiers** (SG001) — R2-08 numeric mapping; `source.authority` scale is V2 evidence not yet confirmed and is thus marked NOT IMPLEMENTABLE (R3-09).

---

## 4. Autonomous Knowledge Quality Engine

**Lifecycle** (unchanged from Rev 2):

```
DRAFT → ELIGIBILITY → GATE_EVALUATION → APPLIED → VERIFIED
                         │                  │
                         ├─ REJECTED        └─ REGRESSION → ROLLED_BACK
                         └─ ESCALATED
```

### 4.1 Eligibility (R3-05 three-valued + SG004)

`EligibilityResult{eligible, checks, failed, escalation_reasons, details}`; values **PASS / FAIL / ESCALATE**.

Single authoritative conflict check `no_open_conflict`:
- PASS when open conflicts == 0
- ESCALATE when ≥1 open conflict (never FAIL)

Python example (R3-05 aligned):

```python
checks: dict[str, str] = {
    "target_exists":             "PASS" if target_exists(t) else "FAIL",
    "evidence_attached":         "PASS" if evidence else "FAIL",
    "rationale_provided":        "PASS" if rationale else "FAIL",
    "no_open_conflict":          "ESCALATE" if open_conflicts(target) > 0 else "PASS",
    "schema_valid":              "PASS" if schema_ok(chunk) else "FAIL",
    "evidence_sufficiency":      "PASS" if sufficient else "FAIL",
    "claim_traceability":        "PASS" if claimed_in_evidence else "FAIL",
    "rollback_snapshot_stored":  "PASS" if pre_snapshot else "FAIL",
}
failed    = [k for k, v in checks.items() if v == "FAIL"]
escalation = [k for k, v in checks.items() if v == "ESCALATE"]
eligible  = not failed and not escalation
```

- Open conflict ⇒ exactly ONE result: ESCALATE. A check is either FAIL (protocol failure) or ESCALATE (open conflict), never both.
- Unknown/unverifiable and engine error ⇒ ESCALATE (never PASS/FAIL).
- Gate results + escalation reasons persist in `improvement_proposal.gate_results` (R3-05).

### 4.2 Quality gates (SG004 re-mapped)

| Gate | Group | Pass | Fail | Escalate |
|---|---|---|---|---|
| SG001 source_credibility | B | each source authority ≥ tier-2 OR ≥2 independent owners | unknown authority, no corroboration | authority unresolvable |
| SG002 evidence_sufficiency | B | ≥2 independent owners OR 1 authoritative + 1 independent | <2 independent and no authoritative | corroboration indeterminate |
| SG003 claim_traceability | B | 100% claims → `evidence.id`, `sha256` match | any unmapped claim | hash unavailable |
| SG004 conflict_free | B | open conflicts == 0 | (n/a) | ≥1 open conflict |
| SG005 schema_compliance | C | JSON valid (2020-12) | invalid | engine error |
| SG006 quality_regression | C,A | post ≥ pre on changed A/B dims | any drop | dims missing |
| SG007 version_integrity | C | sha256(content)==snapshot.content_sha256 | mismatch | snapshot missing |
| SG008 audit_completeness | C | hash chain intact | broken chain | unverifiable |
| SG009 reference_integrity | C | every internal ref resolves | broken ref | target offline |
| SG010 provenance_validity | B | evidence sha256+provenance present/consistent | forged/absent | contested |

**Semantics:** SG004 open conflict ⇒ ESCALATE (single outcome). `access_state` is a status, not validity. Score ≠ correctness.

---

## 5. Snapshots & versioning (R3-01/04/07)

- Immutable `content_snapshot` (triggers §3.3.8); corrections = new snapshots only.
- Pre/post pairs; `improvement_proposal.pre_snapshot_id` points to pre.
- `version = vM.m.p-<sha8>`; SHA8 derived from actual stored `content_sha256`.
- Indefinite retention; snapshots are unprunable (only a schema migration can remove the row, and only after verification).
- Rollback = new transaction after commit (Rev 2 retained).

---

## 6. Transaction & operation boundaries (R3-03)

All operations decompose into precision-named transactions. No operation claims cross-filesystem/SQLite atomicity.

| Named transaction | Purpose | Commit boundary |
|---|---|---|
| `txn-G` Gate evaluation & rejection | Evaluate gates; durably record PASS/FAIL/ESCALATE + reasons + diagnostics; on FAIL/ESCALATE never apply | Atomic; commit before any apply step; a gate FAIL is never rolled back |
| `txn-P` Pre-change snapshot | `content_snapshot` (pre) for the target | Atomic |
| `txn-I` Durable operation intent | `improvement_proposal` row (+ `pending_file_write` for file ops) | Atomic |
| `txn-S` SQLite target update | Update target rows + quality + audit | Atomic |
| `txn-POST` Post-change snapshot + final verification | Post snapshot; verify hash + regression + chain; set `applied_at` | Atomic |
| `txn-F` Filesystem replacement | `os.replace(tmp, target)` (file ops only) | Atomic |
| `txn-R` Post-commit rollback | New transaction; restore from pre snapshot; `rollback_event` + `audit_log` | Atomic, on original commit |
| `txn-C` Completion | audit_log(action='verify') + set `pending_file_write.state='committed'` | Atomic |

**Stage separation (R3-03):** durable rejection/escalation is recorded inside `txn-G` and is **not discarded** on later file failure. `txn-F` and `txn-S` are each atomic but never share a commit boundary. Each named transaction commits exactly once, only on success.

---

## 7. Write coordination & crash recovery (R3-01/02/04)

### 7.1 Which operations create `pending_file_write`

- Operations whose authoritative storage is a **file**: Markdown knowledge files, generated JSON projections, generated reports.
- **SQLite-only operations never create a row** (`txn-G`→`txn-S`→`txn-POST`→`txn-C` only).

### 7.2 Single apply protocol (stages 0–7) (R3-03)

0. Eligibility + gates (`txn-G`) ⇒ `eligible` or blocked, with gate diagnostics recorded.
1. Pre-change snapshot (`txn-P`).
2. Operation intent (`txn-I`).
3. Filesystem replacement (`txn-F`) for file ops; no-op for SQLite-only.
4. SQLite target update (`txn-S`).
5. Post snapshot + final verification (`txn-POST`).
6. Commit + completion (`txn-C`).
7. Post-commit rollback (`txn-R`) if needed.

### 7.3 R3-04 — Recovery reconstructable

`pending_file_write.staged_content` + `staged_content_sha256` is the durable exact intended content, written before replacement. `expected_sha` removed — cannot recreate content.

Recovery is idempotent via durable op id = `proposal_id` (UNIQUE). Re-running recovery queries `pending_file_write` first; a committed row ⇒ no-op. Missing/corrupted temp file ⇒ rebuild from `staged_content`, verify `sha256(staged_content) == staged_content_sha256`, retry replace. Missing pre-snapshot ⇒ escalate. Unexpected external modification ⇒ stop and escalate (never overwrite).

State machine (explicit actor per transition):

| State | Transition | Actor |
|---|---|---|
| `staged` | → `reconstructed` (build temp from staged_content) | System |
| `staged`/`reconstructed` | → `replaced` (os.replace) | System |
| `replaced` | → `committed` (post + verify + audit) | System |
| `staged`/`replaced` | → `abandoned` (deliberate no-retry) | Human (or explicit no-retry policy) |

Scenario handling (R3-04):
- **Crash before temp file:** `staged` ⇒ rebuild from staged_content → `reconstructed` (System). Corrected from Rev 2 (assumed no temp).
- **Missing temp file:** same as above.
- **Corrupted temp file:** rebuild from staged_content (sha256 verified), then replace.
- **Missing pre-snapshot:** escalate.
- **Unexpected external target modification:** stop automatic recovery, escalate.
- **Repeated recovery:** idempotent — every state passes through `pending_file_write`; no duplicate snapshots/audit.

---

## 8. Audit & provenance integrity (R3-07)

### 8.1 Append-only + immutability

`audit_no_update`/`audit_no_delete` on `audit_log`; `cs_no_update`/`cs_no_delete` on `content_snapshot`. Limits: these are defense-in-depth, **not** a security boundary — a privileged actor who can alter the DB or drop triggers defeats them. Integrity is also verified by chainwalk + backup/validation.

### 8.2 Canonical audit payload (deterministic)

`entry_hash = sha256(canonical_payload)` where canonical_payload is JSON of these fields in fixed order (payload excludes `entry_hash` itself):

```text
{
  "prev_hash": <string>,
  "ts": <string>,
  "actor": <string>,
  "action": <string>,
  "entity_type": <string>,
  "entity_id": <string>,
  "before_hash": <string|null>,
  "after_hash": <string|null>,
  "evidence_ref": <string|null>
}
```

Serialization: `json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")`; `entry_hash` = sha256 hexdigest of that byte string. Nulls serialize to JSON `null`.

### 8.3 `audit_log.action` values

`create, update, delete, apply, rollback, escalate, verify, migrate`. The `verify` action records final verification (R3-03 completion).

---

## 9. Apply protocol — single unified path (R3-03)

One authoritative Apply Protocol (stages 0–7 in §7.2). A failed gate is recorded in `txn-G` as `ineligible`/`escalated` + diagnostics, and is **never** rolled back. The protocol never spans SQLite and filesystem atomically.

---

## 10. Failure handling

(Standard table; Rev 2 retained, updated to the named transaction boundaries in §6.)

---

## 11. Testing contracts

**Module (Stage C)** — fixtures must be temp roots/temp DBs only. **Integration (Stage D)** additions per R3-01..R3-04, R3-07:

| Test | Pass criteria |
|---|---|
| target identity unambiguous | no ambiguous entity_id+path across registry/proposal/snapshot/pending_file_write/audit_log |
| file-op-only pending_file_write | SQLite-only ops never create a row; file ops do |
| staged_content reconstructable | sha256(staged_content)==staged_content_sha256; missing/corrupt temp rebuilt, never from hash alone |
| idempotency | re-running recovery is a no-op; no duplicate snapshots/audit |
| SG004 single outcome | open conflict ⇒ exactly ESCALATE; no FAIL+ESCALATE mixture |
| audit payload determinism | entry_hash matches canonical payload bytes exactly |
| exact JSON schema policy (R3-06) | additionalProperties:false everywhere; nullable version; no invented fields |

---

## 12. Source independence & authority contract (R3-09)

Design-exact contract; NOT IMPLEMENTABLE until V2 `source.authority` semantics/values confirmed read-only (R3-09). Full detail in `PHASE_2_CONTRACTS.md` §4; summary: source identity normalization, org-alias mapping, registrable-domain resolution, syndication detection, identical-content-hash, unknown ownership, audited override.

---

## 13. Verification evidence (read-only, executed 2026-11-30)

| Check | Result |
|---|---|
| `PRAGMA integrity_check` | `ok` |
| User tables (`sqlite_master`) | 79 |
| `item` rows | 2921 |
| `source` rows | 1385 |
| `evidence` rows | 246 |
| `quality` rows | 2921 |
| `conflict` rows | 199 |
| Phase-2 tables present | none (additive only) |
| V2 files / DBs changed | none |
| Python implementation files created | none |
| Migrations executed | none |
| All three Revision 3 documents exist | §16 — yes |
