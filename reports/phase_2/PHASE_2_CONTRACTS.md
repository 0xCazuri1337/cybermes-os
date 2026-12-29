# PHASE 2 CONTRACTS — CyberMes OS V3 (Revision 3)

**Date**: 2026-11-30
**Stage**: B — Runtime Architecture & Contracts Design
**Revision**: 3 (corrects Revision 2 per `PHASE_2_REVISION_3_REVIEW.md`; R3-01..R3-09 applied)
**Status**: COMPLETE — documentation only, no implementation. Read-only verification executed (§16).

---

## 1. Definitive field-level ownership matrix (R3-08)

(Identical in `PHASE_2_RUNTIME_DESIGN.md` §2 and `PHASE_2_REVISION_3_REVIEW.md` §1.)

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
| Target identity | **SQLite** `target_registry` | JSON | System (gated) | §9 final model |
| Registry ownership | **SQLite** `markdown_registry` | JSON | System; Autonomous (gated) | category + path unique |

**Binding rules:** Markdown = knowledge content (authoritative). SQLite = authoritative for all structured lifecycle/version/quality/audit/evidence/registry/target identity. Generated JSON = validated projection only. `item.claim` and `item.body` are **derived** from Markdown; Markdown prose is authoritative over them on divergence.

---

## 2. Normalization & identifier semantics (R3-01)

- **Path normalization:** canonical relative path = `os.path.normpath(candidate.strip())`, then `os.path.normcase` for Windows case-insensitive storage/comparison. No leading `/`, no backslashes, no drive letter. Absolute or `..`-containing paths are rejected.
- **Identifier canonical form:** `target_id` = `<TYPE>:<id>` (e.g., `item:123`, `markdown:recon/foo.md`, `skill:42`, `cap:9`) used as the stable reference everywhere.
- Windows case sensitivity: filesystem-level case-insensitive — all path keys compared with `os.path.normcase`.
- Snapshot restoration uses `content_snapshot.content`; snapshots never reference a path at restore time.

---

## 3. Validation schemas (R3-06)

### 2.1 Frontmatter (YAML) — unchanged (non-authoritative descriptors)

```yaml
# Descriptors only. MUST NOT contain status/version/confidence/quality/approval_status.
title: string
tags: string[]
canonical_source: string        # pointer to the authoritative Markdown path
class_id: string                # cross-reference convenience; SQLite is authoritative
notes: string                   # free text
```

A frontmatter key duplicating a SQLite-owned field is ignored (SQLite wins), not an error.

### 2.2 JSON Schema policy (R3-06)

| Policy | Value |
|---|---|
| `additionalProperties` | **false** at root and at every nested object (source items, quality object, and any generated record object) |
| Required / nullable | `version` is nullable to match the DB: `"type": ["string", "null"]` |
| Required fields & types | per entity schema (below): item, source, finding, skill, capability, markdown |
| Schema versioning | `$id` versioned; generated JSON carries `$schema`; breaking change bumps major; additive changes minor |
| Migration validation | every projection is re-validated against the promoted frozen schema before the schema is published; validation errors recorded in `schema_migration.note` |
| Schema matching DB | schema fields map 1:1 to §3 DDL; no invented fields; `format` fields (`uri`, `date-time`) use `FormatChecker` |
| Generated JSON | **never authoritative**; regenerated from SQLite+Markdown only |

**Per-entity schemas** (all `additionalProperties: false`):

- `item`: `id` (integer), `item_key` (string), `class_id` (string), `claim` (string, minLength 1), `status` (string), `body` (string — derived cache), `version` (nullable `string` pattern `^v\d+\.\d+\.\d+-[a-f0-9]{8}$`), `quality` (object), `sources` (array of `SourceRef`), `updated_at` (date-time).
- `source`: `id` (integer), `url` (uri), `host` (string), `publisher` (string), `source_type` (string), `authority` (integer — scale TBD; NOT IMPLEMENTABLE until V2 confirmed), `content_hash` (string, 64 hex), `access_state` (enum), `access_checked_at`, `access_detail`.
- `evidence`: `id` (integer), `finding_id` (integer), `kind` (string), `sha256` (64-hex), `provenance` (string), `captured_at`, `class_id`, `item_id`.
- `skill`, `capability`: `id` (integer), `target_registry_id` (string), `class_id`, `status`, `content_sha256` (64-hex), `path` (canonical relative path).
- `markdown`: `target_registry_id` (string), `path` (canonical relative path), `content_sha256` (64-hex), `content` (string).
- `source` `item` `evidence` `skill`/`capability` (knowledge) items: `version` nullable.

### 2.3 JSON Schema example (item)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://cybermes.os/schemas/knowledge-item-v1.json",
  "additionalProperties": false,
  "type": "object",
  "required": ["id", "item_key", "class_id", "claim", "status", "quality", "sources", "updated_at"],
  "properties": {
    "id": {"type": "integer"},
    "item_key": {"type": "string"},
    "class_id": {"type": "string"},
    "claim": {"type": "string", "minLength": 1},
    "status": {"type": "string"},
    "body": {"type": "string"},
    "version": {"anyOf": [{"type": "string", "pattern": "^v\\d+\\.\\d+\\.\\d+-[a-f0-9]{8}$"}, {"type": "null"}]},
    "quality": {"type": "object"},
    "sources": {"type": "array"},
    "updated_at": {"type": "string", "format": "date-time"}
  }
}
```

**FormatChecker behavior** (R3-06): `format` validation is activated by passing a `FormatChecker()` to `jsonschema.validate()`; `uri` and `date-time` checks are enabled under FormatChecker; disabled by default. Tests cover both modes and a `format`-invalid instance (R3-06).

---

## 4. SQLite DDL (Rev 3, final)

### 4.1 `target_registry`

```sql
CREATE TABLE target_registry (
    id                  TEXT PRIMARY KEY,          -- canonical stable identity
    target_entity_type  TEXT NOT NULL CHECK(target_entity_type IN ('item','source','finding','skill','capability','markdown')),
    target_entity_id    INTEGER,                   -- real DB PK; NULL for markdown
    target_path         TEXT,                      -- canonical relative path (markdown); NULL for DB entities
    created_at          TEXT NOT NULL,
    actor               TEXT NOT NULL,
    UNIQUE (target_entity_type, target_entity_id),
    UNIQUE (target_entity_type, target_path)
);
```

### 4.2 `improvement_proposal`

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

### 4.3 `content_snapshot`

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

### 4.4 `pending_file_write` — filesystem ops only (R3-02/03/04)

```sql
CREATE TABLE pending_file_write (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id            TEXT NOT NULL REFERENCES improvement_proposal(id),
    target_registry_id     TEXT NOT NULL REFERENCES target_registry(id),
    staged_content         TEXT NOT NULL,
    staged_content_sha256  TEXT NOT NULL,
    staged_content_len     INTEGER NOT NULL,
    temp_path              TEXT,                   -- staging filename (R3-02)
    state                  TEXT NOT NULL CHECK(state IN ('staged','reconstructed','replaced','committed','abandoned')),
    created_at             TEXT NOT NULL,
    completed_at           TEXT,
    UNIQUE (proposal_id)
);
```

Only file-touching operations create a row. SQLite-only operations never do. `staged_content` is the exact intended content, durable before replacement (R3-04).

### 4.5 `quality_gate_definition`

```sql
CREATE TABLE quality_gate_definition (
    id                  TEXT PRIMARY KEY,    -- SG001..SG010
    name                TEXT NOT NULL,
    gate_group          TEXT NOT NULL CHECK(gate_group IN ('content','evidence','structural')),
    dimension           TEXT,                -- maps to a quality column when applicable
    pass_condition      TEXT NOT NULL,
    fail_condition      TEXT NOT NULL,
    escalation_condition TEXT NOT NULL,
    threshold_json      TEXT,
    enabled             INTEGER NOT NULL DEFAULT 1
);
```

### 4.6 `gate_evaluation`

```sql
CREATE TABLE gate_evaluation (
    id           TEXT PRIMARY KEY,
    proposal_id  TEXT NOT NULL REFERENCES improvement_proposal(id),
    gate_id      TEXT NOT NULL REFERENCES quality_gate_definition(id),
    result       TEXT NOT NULL CHECK(result IN ('pass','fail','escalated','error')),
    detail       TEXT,
    evaluated_at TEXT NOT NULL
);
```

### 4.7 `rollback_event`

```sql
CREATE TABLE rollback_event (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id          TEXT NOT NULL REFERENCES improvement_proposal(id),
    restored_snapshot_id INTEGER NOT NULL REFERENCES content_snapshot(id),
    reason               TEXT NOT NULL,
    before_sha           TEXT NOT NULL,
    after_sha            TEXT NOT NULL,
    at                   TEXT NOT NULL,
    actor                TEXT NOT NULL
);
```

### 4.8 `audit_log` + immutability triggers (R3-07)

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

### 4.9 `schema_migration`

```sql
CREATE TABLE schema_migration (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    version    TEXT NOT NULL UNIQUE,
    applied_at TEXT NOT NULL,
    note       TEXT
);
```

### 4.10 `quality_gate_definition`, `gate_evaluation`, `rollback_event`

(See 4.5–4.7 — unchanged from Rev 2, retained.)

---

## 5. Lifecycle contracts

### 5.1 Knowledge item lifecycle

Driven by `item.status` and constrained by **`promotion_requirement`** (`to_state`, `requires_evidence`, `requires_reason`) — not a new bespoke state machine.

```
<status_a> → <status_b>   allowed only if promotion_requirement(to_state=<status_b>) satisfied
                        (requires_evidence ⇒ evidence present; requires_reason ⇒ reason recorded)
```

Every accepted transition records: pre/post `content_snapshot`, `item.version` bump, `audit_log` entry.

### 5.2 Autonomous improvement lifecycle

```
DRAFT → ELIGIBILITY → GATE_EVALUATION → APPLIED → VERIFIED
                         ├─ REJECTED
                         ├─ ESCALATED
                         └─ (crash) INTERRUPTED → recover per §7.2
```

APPLIED requires: eligibility PASS (all gates), all SG gates pass, pre-snapshot present. Post-apply regression ⇒ `ROLLED_BACK` (§6).

### 5.3 Version lifecycle (R2-05)

`vMAJOR.MINOR.PATCH-<sha8>`. Major = claim/meaning change, minor = material enrichment, patch = clarity/typo/evidence-only. `item.version` is NULL until first valid version (R2-05). History = `content_snapshot` rows. Skill promotion keeps using `promotion_request.version_before/after` + `skill_version_ledger`.

---

## 6. Autonomous modification contracts

### 6.1 Eligibility evaluation — R3-05 correct three-valued semantics

```python
from dataclasses import dataclass

@dataclass
class EligibilityResult:
    eligible: bool
    checks: dict[str, str]            # name -> "PASS" | "FAIL" | "ESCALATE"
    failed: list[str]                 # names with result FAIL
    escalation_reasons: list[str]     # names with result ESCALATE
    details: dict[str, object]        # machine-readable per-check detail

def evaluate_eligibility(proposal) -> EligibilityResult:
    checks: dict[str, str] = {
        "target_exists":             "PASS" if target_exists(proposal.target_registry_id) else "FAIL",
        "evidence_attached":         "PASS" if proposal.evidence_ids else "FAIL",
        "rationale_provided":        "PASS" if proposal.rationale and proposal.rationale.strip() else "FAIL",
        "no_open_conflict":          "ESCALATE" if open_conflict_count(proposal.target_registry_id) > 0 else "PASS",
        "schema_valid":              "PASS" if json_schema_valid(proposal.proposed_change) else "FAIL",
        "evidence_sufficiency":      "PASS" if evidence_sufficiency_ok(proposal.evidence_ids) else "FAIL",
        "claim_traceability":        "PASS" if claim_traceability_ok(proposal.proposed_change, proposal.evidence_ids) else "FAIL",
        "rollback_snapshot_stored":  "PASS" if pre_snapshot_exists(proposal) else "FAIL",
    }
    failed    = [k for k, v in checks.items() if v == "FAIL"]
    escalation = [k for k, v in checks.items() if v == "ESCALATE"]
    return EligibilityResult(
        eligible=not failed and not escalation,
        checks=checks,
        failed=failed,
        escalation_reasons=escalation,
        details={"proposal_id": proposal.id},
    )
```

**R3-05 rules:**
1. Each check is PASS/FAIL/ESCALATE. `False` ⇒ FAIL; `None`/unverifiable ⇒ ESCALATE. **False and ESCALATE are never conflated.**
2. An **open conflict ⇒ exactly ONE outcome: ESCALATE**. `no_open_conflict` is a single check (PASS if 0 open, ESCALATE if >0) — the redundant `no_open_conflict` + `sg004_reset` pair is removed.
3. **All PASS is required** for `eligible=True`. Any FAIL or ESCALATE ⇒ `eligible=False`.
4. Intent: `target_exists` FAIL (missing target) and `no_open_conflict` ESCALATE (open conflict) are distinct and never mixed.
5. Unknown engine results + engine errors ⇒ ESCALATE, never PASS/FAIL.
6. Persist gate results + reasons in `improvement_proposal.gate_results` (`gate_evaluation` detail).
7. Test specs: all-pass; single FAIL; open-conflict ESCALATE; mixed; engine-error.

### 6.2 Apply — one unified protocol (R3-02/03)

One authoritative protocol. `pending_file_write` represents **filesystem operations only**; SQLite-only modifications never create one.

| Step | What happens | Which transaction |
|---|---|---|
| 0 | Eligibility + gates (`txn-G`) | `improvement_proposal` gated; diagnostics recorded |
| 1 | Pre-change snapshot (`txn-P`) | `content_snapshot` (pre) |
| 2 | Durable intent (`txn-I`) | `improvement_proposal` (+ `pending_file_write` if file op) |
| 3 | Filesystem replacement (`txn-F`) | `os.replace(tmp, target)` if file op |
| 4 | SQLite updates (`txn-S`) | target rows + quality + `applied_at` |
| 5 | Post snapshot + final verification (`txn-POST`) | post snapshot; hash + regression + chain |
| 6 | Commit + completion (`txn-C`) | audit_log(action='verify') + pending_file_write.state='committed' |
| 7 | Post-commit rollback (`txn-R`) | restore from pre; rollback_event + audit |

**Stage separation (R3-03):** `txn-G` records rejection/escalation and is never rolled back by a later failure. `txn-F` and `txn-S` are each atomic but never share a commit boundary. Every named transaction commits exactly once, only on success.

---

## 7. Versioning & rollback (R2-05, R3-01)

- Immutable `content_snapshot` (triggers §4.8); corrections = new snapshots only.
- `version = vM.m.p-<sha8>`; SHA8 from actual stored `content_sha256`. Indefinite retention; unprunable.
- Rollback = new transaction after original commit (Rev 2 retained).

### 7.1 R2-05 safe initial version state

`item.version` defaults to NULL (no fake hash). Existing rows unchanged; first valid version assigned only when a matching post-snapshot exists. Stale pointer = escalate. (Stage C execution of the `version` ADD COLUMN.)

---

## 8. Write coordination & crash recovery (R3-01/02/03/04)

### 8.1 Which operations create `pending_file_write`

Operations whose authoritative storage is a file: Markdown knowledge, generated JSON/projection, generated reports. SQLite-only operations never create a row.

### 8.2 The single Apply Protocol (stages 0–7)

0. Eligibility + gates (`txn-G`) ⇒ `eligible` or blocked with diagnostics.
1. Pre-change snapshot (`txn-P`).
2. Durable intent (`txn-I`).
3. Filesystem replacement (`txn-F`) for file ops; no-op for SQLite-only.
4. SQLite updates (`txn-S`).
5. Post snapshot + final verification (`txn-POST`).
6. Commit + completion (`txn-C`).
7. Post-commit rollback (`txn-R`) if needed.

### 8.3 R3-04 recovery reconstructable

`pending_file_write.staged_content` + `staged_content_sha256` is the durable exact intended content, written before replacement. `expected_sha` removed — cannot recreate content. Recovery is idempotent via durable op id = `proposal_id` (UNIQUE).

| State | Transition | Actor |
|---|---|---|
| `staged` | → `reconstructed` (temp rebuilt from staged_content) | System |
| `staged`/`reconstructed` | → `replaced` (os.replace) | System |
| `replaced` | → `committed` (post + verify + audit) | System |
| `staged`/`replaced` | → `abandoned` (deliberate no-retry) | Human |

Scenario handling: crash before temp ⇒ rebuild from staged_content; missing temp ⇒ rebuild; corrupted temp ⇒ rebuild (sha256 verify) → replace; missing pre-snapshot ⇒ escalate; unexpected external target modification ⇒ stop + escalate; repeated recovery ⇒ idempotent (no duplicate snapshots/audit).

---

## 9. Final target identity model (R3-01)

- Canonical stable identity = `target_registry.id` (`item:123`, `markdown:recon/foo.md`, `skill:42`, `cap:9`).
- Unified FK reference = `target_registry.id` across `improvement_proposal`, `content_snapshot`, `pending_file_write`, `audit_log`.
- Real integer IDs preserved for DB entities (`target_entity_id`); canonical relative paths for markdown / capabilities / skills (`target_path`).
- No ambiguous entity_id + path combinations (composite uniques enforce single meaning).
- Skill/capability: canonical source path (`skills/slug/SKILL.md`, `capabilities/<name>.md`) + real integer DB PK.

---

## 10. Contradiction & escalation contracts

Contradictions live in the existing **`conflict`** table. On detection: insert `conflict(status='open')`, set `sla_deadline = now+72h`.

**On SLA expiry (timeout):**
- `conflict.status` stays `open` (never auto-`resolved`).
- Record `escalated_at`; SLA-expired flag set.
- **Preserve** canonical version: `item.canonical_id` and last `content_snapshot` untouched.
- **Block** autonomous modifications to any target in an open/escalated conflict (SG004 ⇒ ESCALATE).
- Do not choose a claim; do not promote conflicting knowledge.
- Full autonomy continues for conflict-free eligible improvements; humans only for genuinely unresolved material conflicts + security/governance exceptions.

| Trigger | Path | SLA |
|---|---|---|
| Unresolvable contradiction | human review queue | 72h, then block+preserve |
| Security invariant violation | immediate halt + security | immediate |
| Governance invariant violation | governance review | 24h |
| Quality regression (auto) | rollback + log | immediate |
| Evidence rot | revalidation queue | 7 days |

---

## 11. Transaction & failure contracts (R3-03)

- `journal_mode=WAL`; single writer serialized; readers see a stable snapshot.
- Write txns use **`BEGIN IMMEDIATE`**; `busy_timeout=5000`; ≤3 exponential retries on `SQLITE_BUSY`.
- `foreign_keys=ON` per connection.
- **Never** describe a level as `REPEATABLE READ`/`READ COMMITTED`.
- **DB atomicity ≠ filesystem atomicity** (coordinated via §8).

| Failure | Detection | Response |
|---|---|---|
| Constraint violation | exception | rollback, log |
| JSON schema invalid | error | reject, detail |
| Evidence hash mismatch | hash compare | flag, revalidate |
| Open contradiction | `conflict` open | escalate (SG004) |
| Quality regression | A/B dim drop | rollback, log |
| Audit chain broken | verify_chain | halt autonomous, alert |
| `SQLITE_BUSY` | busy handler | ≤3 retries then fail |
| `SQLITE_FULL` | error | halt, alert, no partial write |
| Corruption | `PRAGMA integrity_check` | halt, restore from backup |
| Incomplete file write | `pending_file_write` | recover (§8.3) |
| Target externally modified | staged_content sha256 mismatch | stop + escalate |

---

## 12. Testing contracts (Stage C/D)

**Module (Stage C)** — fixtures temp only.

| Module | Fixture | Required assertions |
|---|---|---|
| `config` | temp V3 root | roots resolve; V2 path rejected |
| `md_parser` | sample MD + frontmatter | parse; frontmatter extract; structure valid |
| `yaml_utils` | valid/invalid YAML | safe_load; round-trip |
| `json_schema` | schema + instances | additionalProperties:false everywhere; FormatChecker behavior on/off |
| `sqlite_store` | temp DB | `BEGIN IMMEDIATE`; rollback; WAL; `foreign_keys`; busy retry |
| `registry` | temp registry DB | CRUD; reconcile; category enum; target identity uniques |
| `knowledge` | temp DB | CRUD; promotion_requirement gate |
| `evidence` | temp files+DB | hash verify; source independence (syndication collapse) |
| `quality` | quality fixtures | assess; SG001–SG010 decisions |
| `versioning` | temp DB | pre/post snapshot; restore post-commit; hash-exact |
| `audit` | temp DB | append; triggers block UPDATE/DELETE; chain verify |
| `autonomous` | proposal fixtures | eligibility (FAIL/ESCALATE/success); apply; rollback |

**Integration (Stage D)** additions: target-identity unambiguity; file-op-only `pending_file_write`; staged_content reconstructability; idempotency; SG004 single outcome.

---

## 13. Registry reconciliation

`markdown_registry` (SQLite) is the authority for Markdown ownership. Reconciliation detects and reports drift, registers new files as proposals, never auto-deletes, never rewrites content. The known 2-file gap is expected; the next reconciliation adds it. Registry entries point to V2 source paths (read-only); V3 does not modify V2.

---

## 14. JSON Schema validation contract (R3-06)

| Policy | Value |
|---|---|
| `additionalProperties` | **false** at root and every nested object; unknown fields rejected, never discarded |
| Required / nullable | per schema; `version` nullable (database default) |
| Schema versioning | `$id` versioned; generated JSON carries `$schema`; additive → minor; breaking → major |
| Migration validation | re-validate projections against promoted frozen schema before publishing |
| FormatChecker | `uri`/`date-time` checked only when `FormatChecker()` passed; disabled by default; tested both modes |
| Schema matches DB | fields 1:1 to §4 DDL; no invented fields |
| Generated JSON | projection only; regenerated from SQLite+Markdown only |

---

## 15. Cross-document consistency

All three Revision 3 documents agree on: module architecture (15+1 modules); ownership matrix; normalization/identifier semantics; final target identity model; DDL (target_registry, improvement_proposal, content_snapshot, pending_file_write, audit_log, content_snapshot triggers); transaction boundaries; the single Apply Protocol; SG004 single outcome; source-independence contract (R3-09); audit payload; and JSON Schema policy (R3-06).

---

## 16. Verification evidence (read-only, executed 2026-11-30)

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
