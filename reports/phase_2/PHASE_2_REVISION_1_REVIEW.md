# PHASE 2 — REVISION 1 REVIEW (Stage B Corrections)

**Date**: 2026-11-30
**Scope**: Design-only correction of `PHASE_2_RUNTIME_DESIGN.md` and `PHASE_2_CONTRACTS.md`
**Baseline inspected**: `cyber-v3/db/v3_wks.db` (79 tables, Phase 1 snapshot), read-only
**Status**: COMPLETE — 11 issues corrected, 3 documents reconciled

> This is Revision 1. It supersedes the ownership matrix, module list, schema inventory,
> transaction contracts, versioning/rollback model, eligibility logic, quality-gate semantics,
> contradiction escalation, and audit model in the Revision 0 Stage B documents.

---

## 0. What was actually inspected (evidence)

Read-only queries against `cyber-v3/db/v3_wks.db`; no writes performed.

- **Table count**: 79.
- **Relevant existing tables and their real shape** (used to correct the design):
  - `item` — `id INTEGER PK`, `item_key TEXT`, `class_id TEXT`, `claim TEXT`, `kind TEXT`, `surface`, `severity_hint`, `hunting_value INTEGER`, `body`, `disproof`, `status TEXT NOT NULL`, `created_at`, `updated_at`, `dedup_of`, `canonical_id`, `origin`. **No `state`, no `confidence`, no `version` column.**
  - `quality` — `item_id INTEGER PK` (one row per item), 10 fixed real columns `source_credibility, technical_specificity, evidence_strength, reproducibility, corroboration, practical_usefulness, recency, internal_consistency, real_world_demo, limitations_documented`, plus `score`, `validation_state`, `gate_reasons`, `assessed_at`, `dims_state`, `dims_provenance`. **Not a `(item_id, dimension)` row-per-dimension table.**
  - `source` — `id INTEGER PK`, `url`, `host`, `publisher`, `source_type`, `authority INTEGER`, `http_status`, `content_hash`, `access_state TEXT NOT NULL`, `access_checked_at`, `access_detail`, `last_ok_at`. **Accessibility is already a recorded status column, not something to invent as a gate.**
  - `evidence` — `id INTEGER PK`, `finding_id INTEGER`, `kind`, `sha256`, `provenance`, `captured_at`, `class_id`, `item_id INTEGER`. Evidence already carries a content hash and provenance.
  - `conflict` — `id INTEGER PK`, `class_id`, `topic`, `claim_a`, `claim_b`, `item_a INTEGER`, `item_b INTEGER`, `status TEXT`, `resolution TEXT`, `created_at`. **This is the existing contradiction table (199 rows).** A new `contradiction` table would duplicate it.
  - `promotion_request` — `id TEXT PK`, `approval_status`, `version_before`, `version_after_proposed`, `baseline_cap_before`, `baseline_cap_after`, timestamps.
  - `promotion_requirement` — `to_state PK`, `requires_evidence INTEGER`, `requires_reason INTEGER`, `note`. **This is the existing lifecycle gate definition table.**
  - `skill_version_ledger` — `id INTEGER PK`, `skill_ref`, `version_before`, `version_after`, timestamps. Dark (0 rows) but present.
  - `gate_fingerprint` — `file PK`, `sha256`, `recorded_at`, `reason`.
  - `finding.confidence REAL NOT NULL` — **confidence lives on `finding`, not on `item`.**
- Existing tables containing no Phase-2 concepts: there is **no** `quality_gate`, `quality_gate_definition`, `improvement_proposal`, `version_history`, `audit_log`, `content_snapshot`, or `rollback_log` in the snapshot. All Phase-2 tables are **additive new** tables.

Consequence: Revision 0 Stage B invented table shapes that **conflict** with the real schema (`quality` wide vs long; `item` INTEGER PK vs TEXT/UUID; `item.state`/`item.confidence` don't exist; `contradiction` duplicates `conflict`; `quality_gate` vs `quality_gate_definition` ambiguity; `REPEATABLE READ` isn't a selectable SQLite level). These are corrected below.

---

## 1. Format ownership conflicts → one definitive matrix

**Issue (Rev 0):** Both documents listed "Evidence & provenance → SQLite (canonical) + JSON (validated)" and "Validated structured records → JSON (authoritative for interchange)" in ways that read as two authorities for the same evidence. YAML frontmatter also restated `state` and `confidence`, competing with SQLite.

**Correction:** One field-level matrix (identical text in all three documents — see §12). Binding rules:

1. **Markdown** owns *human-authored knowledge content only* (claim prose, explanatory body, procedures).
2. **SQLite** owns *all structured lifecycle, versions, quality assessments, audit, registry state, evidence records, provenance*.
3. **YAML frontmatter** carries *non-authoritative descriptors only* (title, tags, `canonical_source` pointer). It **must not** restate any field SQLite owns (`status`, `version`, `confidence`, `quality.*`, `approval_status`). If a YAML key duplicates a SQLite-owned field, the SQLite value wins and the YAML key is ignored (documented, not an error).
4. **JSON** is *validated interchange/projection* produced from SQLite+Markdown; never independently editable; never a second source of truth.
5. **SQLite copy of Markdown body** (the `item.body` cache) is **explicitly a derived read cache**: derived from Markdown, never independently edited; a divergence is detected by hash and resolved in Markdown's favor. `projection_manifest.content_sha256` and `gate_fingerprint` are the drift detectors.

**Before → After:** Rev 0 implied dual authority in 2 places; Rev 1 states a single authoritative owner per field and classifies the SQLite body copy as a derived cache.

---

## 2. Python module naming → no stdlib/dependency shadowing

**Issue (Rev 0):** `json.py`, `logging.py`, `yaml.py` shadow stdlib/third-party modules and will break imports when the package is on `sys.path`. `markdown.py` shadows the `markdown` PyPI package; `sqlite.py` collides conceptually with stdlib `sqlite3` and confuses readers.

**Correction — final module list (15 modules + `__init__.py`):**

| Rev 0 name | Rev 1 name | Reason |
|---|---|---|
| `json.py` | **`json_schema.py`** | shadows stdlib `json` |
| `logging.py` | **`logging_config.py`** | shadows stdlib `logging` |
| `yaml.py` | **`yaml_utils.py`** | shadows PyYAML |
| `markdown.py` | **`md_parser.py`** | shadows `markdown` PyPI package |
| `sqlite.py` | **`sqlite_store.py`** | avoids `sqlite3` confusion, signals storage layer |

Unchanged (no shadowing): `config.py`, `registry.py`, `knowledge.py`, `evidence.py`, `quality.py`, `versioning.py`, `audit.py`, `autonomous.py`, `orchestration.py`, `utils.py`.

**Count reconciliation:** Rev 0 said "14 modules" but listed 14 names + `__init__.py`. Rev 1 states **15 modules + `__init__.py` = 16 files**.

**Dependency inventory (minimal, justified):**
- Stdlib only: `sqlite3, json, hashlib, dataclasses, datetime, pathlib, tempfile, os, uuid, contextlib, threading, typing`.
- Third-party (2, both pinned): `PyYAML` (safe_load only — needed for frontmatter; stdlib has no YAML) and `jsonschema` (draft 2020-12 validation). If either is unacceptable, Stage C substitutes a restricted subset parser and hand-written validators — documented as a decision point in §13.

---

## 3. Eligibility logic → corrected evaluation

**Issue (Rev 0):** `return all(checks)` is wrong when `checks` holds `(name, bool)` tuples — a non-empty list of tuples is always truthy, so every proposal would pass.

**Correction:** `evaluate_eligibility` returns a structured result, evaluating each boolean explicitly:

```python
from dataclasses import dataclass, field

@dataclass
class EligibilityResult:
    eligible: bool
    checks: dict[str, bool]          # name -> result
    failed: list[str]                # names that were False
    escalation_reasons: list[str]    # names needing human review (blocked/unknown)
    details: dict[str, object]       # machine-readable per-check detail

def evaluate_eligibility(proposal) -> EligibilityResult:
    checks: dict[str, bool] = {
        "target_exists":             target_entity_exists(proposal.target_type, proposal.target_id),
        "evidence_attached":         len(proposal.evidence_ids) >= 1,
        "rationale_provided":        bool(proposal.rationale and proposal.rationale.strip()),
        "no_open_conflict":          open_conflict_count(proposal.target_id) == 0,
        "schema_valid":              json_schema_valid(proposal.proposed_change),
        "evidence_sufficiency":      evidence_sufficiency_ok(proposal.evidence_ids),
        "claim_traceability":        claim_traceability_ok(proposal.proposed_change, proposal.evidence_ids),
        "rollback_snapshot_stored":  pre_snapshot_exists(proposal),
    }
    failed = [k for k, v in checks.items() if v is False]
    # An unknown/unverifiable check is escalated, not silently failed or passed.
    escalation = [k for k in checks if checks[k] is None]
    return EligibilityResult(
        eligible=(len(failed) == 0 and len(escalation) == 0),
        checks={k: bool(v) for k, v in checks.items()},
        failed=failed,
        escalation_reasons=escalation,
        details={"proposal_id": proposal.id},
    )
```

**Tests that must exist (Stage D):**
- `test_eligibility_all_pass` → `eligible is True`, `failed == []`.
- `test_eligibility_single_failure_blocks` → set one check False ⇒ `eligible is False`, that name in `failed`.
- `test_eligibility_unknown_escalates` → one check `None` ⇒ `eligible is False`, name in `escalation_reasons`.
- `test_eligibility_all_tuples_truthy_regression` → prove the old `all(checks)` shape would have wrongly returned True.

---

## 4. Durable versioning & rollback → snapshots, not savepoints

**Issue (Rev 0):** rollback was described as `ROLLBACK TO SAVEPOINT`, which only works *inside* the open transaction. After `COMMIT` a savepoint is gone; the design could not restore an already-committed change.

**Correction — durable, content-addressed snapshots:**

- New additive table **`content_snapshot`** stores immutable pre/post content:
  - `id INTEGER PK`, `entity_type TEXT`, `entity_id INTEGER`, `version TEXT` (`vMAJOR.MINOR.PATCH-<sha8>`), `content_sha256 TEXT NOT NULL`, `content TEXT` (body/MD, compressed), `prev_snapshot_id INTEGER NULL`, `created_at TEXT`, `actor TEXT`, `reason TEXT`.
  - `content_sha256` is the exact hash of the stored `content`; a snapshot is immutable once written (trigger blocks UPDATE/DELETE except retention policy).
- **Every** autonomous modification writes **two** snapshots: `pre` (state before) and `post` (state after). The `pre` snapshot's id is recorded on the `improvement_proposal` row (`pre_snapshot_id`) *before* the change is applied.
- **Rollback = a new transaction after commit** that restores `content` from `pre_snapshot_id` into the target, writes a `post`-of-rollback snapshot, appends `rollback_event` and `audit_log` rows. It never relies on a savepoint.
- **Exact restoration verification:** `sha256(restored_content) == pre_snapshot.content_sha256`.
- **Retention:** snapshots are retained indefinitely by default; a retention policy may prune only snapshots referenced by no `rollback_event`/`improvement_proposal` and older than N days (documented, off by default).
- **Interruption recovery:** a `pre_snapshot` written but no `post_snapshot` and no `applied_at` ⇒ the change never committed; on startup the proposal is marked `interrupted` and the target is re-hashed against `pre` (equal ⇒ no-op cleanup; unequal ⇒ escalate).

**Before → After:** Rev 0 rollback = transient savepoint (impossible post-commit). Rev 1 rollback = durable content snapshot restored in a fresh transaction, hash-verified.

---

## 5. Canonical schema inventory → reconciled against the real DB

**Issue (Rev 0):** ambiguous `quality_gate` vs `quality_gate_definition`; FKs pointing at nonexistent TEXT PKs; `item.state`/`item.confidence`/`item.version` referenced but absent; a new `contradiction` table duplicating the existing `conflict` table; `quality(item_id, dimension, score)` conflicting with the real wide `quality` table.

**Correction — canonical inventory.** Phase-2 adds tables additively; it does not redefine V2 tables.

### 5.1 Reused existing tables (authoritative, unchanged)

| Table | Role in V3 | Note |
|---|---|---|
| `item` | knowledge item content cache + lifecycle `status` | INTEGER PK; `body` is a **derived** cache of Markdown |
| `quality` | 10-dim assessment, one row per item (`item_id INTEGER PK`) | real column names used verbatim |
| `source` | evidence source + `access_state` status | accessibility already modeled |
| `evidence` | evidence record + `sha256` + `provenance` | INTEGER PK, `item_id`/`finding_id` FKs |
| `conflict` | **contradiction store** (replaces Rev 0 `contradiction`) | status/resolution exist; extended additively |
| `promotion_requirement` | **lifecycle gate definition** (which `to_state` needs evidence/reason) | reused, not re-invented |
| `promotion_request` | **skill promotion lifecycle authority** | `version_before/after` reused |
| `skill_version_ledger` | skill version history | reused |
| `gate_fingerprint` | file-hash drift detector | reused |
| `projection_manifest` | generated-artifact manifest | reused |

### 5.2 New additive tables (Phase 2), with correct FK types

- **`quality_gate_definition`** — single canonical gate table (the Rev 0 `quality_gate` is deleted from the design).
  `id TEXT PK` (SG001..), `name TEXT`, `gate_group TEXT CHECK IN ('content','evidence','structural')`, `dimension TEXT NULL` (maps to a real `quality` column when applicable), `pass_condition TEXT`, `fail_condition TEXT`, `escalation_condition TEXT`, `threshold_json TEXT`, `enabled INTEGER DEFAULT 1`.
- **`improvement_proposal`** — staging queue.
  `id TEXT PK`, `target_type TEXT CHECK IN ('item','source','finding','skill','capability')`, `target_id INTEGER NOT NULL`, `proposed_change TEXT` (JSON), `evidence_ids TEXT` (JSON array of `evidence.id`), `rationale TEXT`, `eligibility_status TEXT CHECK IN ('pending','eligible','ineligible','escalated','applied','rolled_back','interrupted')`, `pre_snapshot_id INTEGER REFERENCES content_snapshot(id)`, `gate_results TEXT`, `created_at`, `applied_at`, `rolled_back_at`, `actor TEXT`.
- **`gate_evaluation`** — `id TEXT PK`, `proposal_id TEXT REFERENCES improvement_proposal(id)`, `gate_id TEXT REFERENCES quality_gate_definition(id)`, `result TEXT CHECK IN ('pass','fail','escalated','error')`, `detail TEXT`, `evaluated_at TEXT`.
- **`content_snapshot`** — durable version store (see §4).
- **`rollback_event`** — `id INTEGER PK`, `proposal_id TEXT REFERENCES improvement_proposal(id)`, `restored_snapshot_id INTEGER REFERENCES content_snapshot(id)`, `reason TEXT`, `before_sha TEXT`, `after_sha TEXT`, `at TEXT`, `actor TEXT`.
- **`audit_log`** — append-only, hash-linked (see §10).
- **`pending_file_write`** — Markdown/SQLite coordination intent log (see §7): `id INTEGER PK`, `target_path TEXT`, `tmp_path TEXT`, `expected_sha TEXT`, `db_txn_tag TEXT`, `state TEXT CHECK IN ('staged','replaced','committed','abandoned')`, `created_at`, `resolved_at`.

### 5.3 Additive `ADD COLUMN` migrations (non-destructive, versioned, NOT executed here)

- `conflict` + `escalated_at TEXT` + `sla_deadline TEXT` (for §9).
- `item` + `version TEXT DEFAULT 'v0.0.0-00000000'` (current-version pointer; history lives in `content_snapshot`). No `state`/`confidence` added — `status` and `finding.confidence` already exist; item-level confidence is derived from `quality.score`+`validation_state` and reported as such.

**Guarantees:** no duplicate tables, no conflicting names, no destructive migration, all migrations additive and recorded in a `schema_migration` ledger, Phase-1 rows untouched (defaults backfilled only).

---

## 6. SQLite transaction contracts → real capabilities only

**Issue (Rev 0):** claimed `REPEATABLE READ` / `READ COMMITTED` as selectable isolation levels and used plain `BEGIN` for writers.

**Correction:**

| Property | Real SQLite behavior (Rev 1) |
|---|---|
| Journal | `WAL`: readers see a consistent snapshot and don't block the single writer. |
| Writers | Exactly one writer at a time; writes are serialized by the DB. |
| Write begin | **`BEGIN IMMEDIATE`** for all write transactions — takes the write lock up front, avoiding lock-upgrade `SQLITE_BUSY`. |
| Busy handling | `PRAGMA busy_timeout=5000`; bounded retry (≤3, exponential backoff, jitter) around `BEGIN IMMEDIATE` on `SQLITE_BUSY`. |
| Foreign keys | `PRAGMA foreign_keys=ON` **per connection** (not persistent). |
| Isolation wording | "single-writer serialized; WAL readers see a stable snapshot from their first read." **Never** label a level `REPEATABLE READ`/`READ COMMITTED`. |
| Atomicity | A single-connection transaction is atomic and durable on `COMMIT`; SQLite guarantees DB-level atomicity. |
| Crash recovery | WAL replay on next open; uncommitted txns are discarded. |
| DB vs filesystem | **DB atomicity ≠ filesystem atomicity.** A DB commit and an `os.replace` are two separate atomic operations; §7 coordinates them, not one transaction. |

---

## 7. Markdown + SQLite write coordination → recoverable protocol

**Issue (Rev 0):** implied a Markdown file write and a SQLite write could share one atomic transaction. They cannot.

**Correction — the staged protocol (order matters):**

1. Render new Markdown; compute `new_sha = sha256(content)`.
2. Write to a temp file on the **same volume**: `target.with_suffix('.md.tmp-<uuid>')`; `flush` + `fsync`.
3. `BEGIN IMMEDIATE`. Insert **pre-change** `content_snapshot` (if this is a modification) and the `improvement_proposal`/`gate_evaluation` rows. Insert `pending_file_write(target_path, tmp_path, expected_sha=new_sha, state='staged')`. **COMMIT.** (Intent is now durable.)
4. `os.replace(tmp, target)` — atomic on the same filesystem/volume (NTFS `ReplaceFile`/rename semantics). Set `pending_file_write.state='replaced'` in a new txn.
5. Final txn: verify `sha256(read(target)) == expected_sha`, insert **post-change** `content_snapshot`, append `audit_log`, set proposal `applied_at`. Set `state='committed'`.
6. Hash reconciliation: DB derived-cache body must hash-match the Markdown; mismatch ⇒ treat Markdown as authoritative, re-derive cache, log.

**Interruption recovery (startup):** scan `pending_file_write` where `state != 'committed'`:
- `staged` (crash before replace): remove tmp; target unchanged; mark `abandoned`; no data loss.
- `replaced` (crash after replace, before commit): recompute target hash; if `== expected_sha`, finalize step 5; else the replace didn't fully land ⇒ restore from pre-change snapshot and mark `abandoned`, escalate.
- Never silently delete a target; never leave a tmp file mistaken for content.

**Incomplete-op detection:** any non-`committed` `pending_file_write` older than the retry window is surfaced as an operational alert.

---

## 8. Quality-gate semantics → grouped, de-overlapped, testable

**Issue (Rev 0):** 10 gates with overlapping "Source Reliability" vs "Evidence Sufficiency", and it treated the 10 dimensions as the same list as the real `quality` columns (they are not). Also risked implying a high score proves correctness.

**Correction.** The real `quality` table has 10 dimensions; gates are separate and *use* them. Dimensions are grouped:

- **A. Content quality** (does the writing say a correct, useful thing): `technical_specificity, practical_usefulness, internal_consistency, real_world_demo, limitations_documented`.
- **B. Evidence & provenance quality**: `source_credibility, evidence_strength, reproducibility, corroboration`.
- **C. Structural/operational integrity**: `recency` (freshness) + the non-scored structural checks (schema, version, audit, reference, provenance-validity).

**Gate table (10, testable):**

| Gate | Group | Pass | Fail | Escalate |
|---|---|---|---|---|
| SG001 source_credibility | B | every cited source `authority` ≥ tier-2 OR ≥2 independent owners | any source unknown authority w/ no corroboration | authority unresolvable |
| SG002 evidence_sufficiency | B | ≥2 **independent owners** OR 1 authoritative + 1 independent | <2 independent and no authoritative | corroboration indeterminate |
| SG003 claim_traceability | B | 100% claims map to `evidence.id` with matching `sha256` | any unmapped claim | evidence hash unavailable |
| SG004 conflict_free | B | `open_conflict_count(target)==0` | (n/a — conflicts escalate) | ≥1 open `conflict` |
| SG005 schema_compliance | C | JSON validates (draft 2020-12) | invalid | schema engine error |
| SG006 quality_regression | C,A | post `score` ≥ pre `score` on every A/B dim that changed | any A/B dim drops | dims missing |
| SG007 version_integrity | C | `sha256(content)==snapshot.content_sha256` | mismatch | snapshot missing |
| SG008 audit_completeness | C | hash chain intact for the affected span | broken chain | chain unverifiable |
| SG009 reference_integrity | C | every internal ref resolves | broken ref | ref target offline |
| SG010 provenance_validity | B | evidence `sha256` + provenance present and consistent | forged/absent provenance | provenance contested |

**Overlap resolution:** SG001 judges *each source*; SG002 judges *the set after collapsing independence*. A claim can pass SG001 (each source credible) and fail SG002 (all from one owner).

**Source independence** = distinct **owning organization** derived from (`publisher`, registrable domain, `source_type`), with syndication collapsing: shared byline/wire text, identical `content_hash`, or same publisher collapses to one owner. (Precedent: V2 already collapses `learn.microsoft.com`+`microsoft.com`, and the `*.owasp.org`/`*.mitre.org` hosts, to one org.)

**Accessibility is not validity:** `source.access_state` (`ACTIVE/BLOCKED/RATE_LIMITED/UNVERIFIED`) is a **status**, not a gate. An inaccessible URL does **not** prove evidence invalid — validation uses the stored `content_hash` + any archived snapshot, and accessibility only drives `recency`/revalidation. Freshness affects SG010/SG002 weighting, never retroactively invalidates captured evidence.

**Score ≠ correctness:** `quality.score` is a heuristic ranking for triage and regression comparison. Factual correctness requires claim→evidence entailment + corroboration, never a score threshold.

---

## 9. Contradiction escalation → timeout does not resolve

**Issue (Rev 0):** after the 72h SLA it was unclear whether a claim would be auto-chosen.

**Correction — on SLA expiry:**
- `conflict.status` stays `open` (never auto-`resolved`).
- Record `conflict.escalated_at` and `conflict.sla_deadline`; set an escalation flag.
- **Preserve** the existing canonical version: `item.canonical_id` and the last committed `content_snapshot` are untouched.
- **Block** any autonomous modification whose target is in an open/escalated conflict (SG004 ⇒ escalate ⇒ eligibility false).
- Do **not** choose a claim; do **not** promote conflicting knowledge.
- Full autonomy still applies to eligible, conflict-free improvements; human intervention is reserved for genuinely unresolved material conflicts + governance/security exceptions.

---

## 10. Audit integrity → tamper-evident and enforced

**Issue (Rev 0):** "append-only" was asserted by convention (application only INSERTs).

**Correction:**
- `audit_log` carries `seq INTEGER PK AUTOINCREMENT, prev_hash TEXT, entry_hash TEXT`, plus the event columns.
- `entry_hash = sha256(prev_hash || canonical_json(seq, ts, actor, action, entity_type, entity_id, before_hash, after_hash, evidence_ref))`; `prev_hash` = previous row's `entry_hash` (genesis = 64 zeros).
- **Enforced append-only:** `BEFORE UPDATE` and `BEFORE DELETE` triggers on `audit_log` `RAISE(ABORT, ...)` (retention handled by an explicit, audited archival table, never ordinary DELETE).
- **Verification procedure:** re-walk `seq` ascending, recompute each `entry_hash`, compare; any mismatch or gap ⇒ integrity failure.
- **On integrity failure:** halt all autonomous writes, raise a critical alert, no silent continue; treat as tamper until investigated.
- **Separation:** `logging_config` writes *operational* logs (files/stdout, best-effort); `audit_log` is the *authoritative* history. Operational logs are not evidence; audit_log is.

---

## 11. Additional corrections

- **Semver for knowledge content:** Rev 0 invented `item.version`; the real `item` has none. Rev 1: knowledge version identity lives in `content_snapshot.version` (semver+hash); an additive `item.version` column holds only the *current* pointer. MAJOR = claim/meaning change, MINOR = material enrichment, PATCH = clarity/typo/evidence-only.
- **Accessibility = status, not hard gate:** folded into §8.
- **Registry reconciliation:** registry is the SQLite authority for Markdown ownership; reconciliation **detects and reports** drift and may *register* new files as proposals, but never auto-deletes rows and never rewrites content. The known 2-file gap (Phase 1 reports created after registry population) is expected; the next reconciliation adds them.
- **Operational vs content dimensions:** `recency` (and structural checks) are operational and must not inflate/deflate a *content* quality judgment; scoring must keep group A/B separate from group C in any aggregate.
- **V2/V3 schema compatibility:** V2 and V3 share the Phase-1 79-table shape; Phase-2 migrations are additive and V3-only (V2 is never migrated). A V3 DB opened by V2 code tolerates extra tables/columns; V2 code is not pointed at V3.
- **Module count & dependency inventory:** 15 modules + `__init__.py`; 2 pinned third-party deps (`PyYAML` safe_load, `jsonschema`), rest stdlib. Recorded in §2.

---

## 12. Definitive field-level ownership matrix (single source — reused in all 3 docs)

| Field / data | Authoritative owner | Derived / projection | Write authority | Validation |
|---|---|---|---|---|
| Claim prose / body | **Markdown** | SQLite `item.body` (derived cache) | Human; Autonomous (gated) | Markdown structure + frontmatter schema |
| `item.status` lifecycle | **SQLite** | Markdown report | System; Autonomous (gated) | `promotion_requirement` |
| Knowledge version (current) | **SQLite** `item.version` | `content_snapshot` history | System | semver + content hash |
| Content version history | **SQLite** `content_snapshot` | JSON export | System | immutable, hash-addressed |
| Quality assessment (10 dims + score) | **SQLite** `quality` | JSON/Markdown report | System; Autonomous (gated) | dim ranges; group A/B/C |
| Evidence record + `sha256` | **SQLite** `evidence` | JSON validated | System; Autonomous (gated) | hash + provenance |
| Source + `access_state` | **SQLite** `source` | JSON | System | access_state enum |
| Citation provenance | **SQLite** `evidence`+`audit_log` | JSON/Markdown | System | hash-linked chain |
| Contradictions | **SQLite** `conflict` | JSON/Markdown | System; **not** auto-resolved | escalation rules |
| Promotion approval | **SQLite** `promotion_request`/`promotion_requirement` | JSON | System; Human | state machine |
| Autonomous improvement staging | **SQLite** `improvement_proposal`/`gate_evaluation` | JSON | Autonomous (gated) | eligibility + gates |
| Audit history | **SQLite** `audit_log` (hash-linked) | export | System (append-only) | chain verification |
| Registry ownership | **SQLite** `markdown_registry` | JSON | System; Autonomous (gated) | category + path unique |
| Frontmatter descriptors (title/tags/pointer) | **YAML** | SQLite index | Human; System | must not restate SQLite fields |
| Structured interchange | **JSON** (generated) | — | System (generated only) | draft 2020-12 |

---

## 13. Remaining unresolved decisions (need a human call before Stage C)

1. **Third-party deps:** accept `PyYAML` + `jsonschema`, or mandate a stdlib-only subset parser/hand validator? (Affects `md_parser.py`/`yaml_utils.py`/`json_schema.py`.)
2. **`item.version` column** add vs keep version only in `content_snapshot`: recommend the additive column (cheap current-pointer), needs your OK since it touches `item`.
3. **Snapshot retention default:** indefinite (recommended) vs N-day prune for unreferenced snapshots.
4. **`item.confidence`:** leave derived (recommend) vs add an explicit authoritative column (changes a V2 column set).
5. **Skill targets in `improvement_proposal`:** on apply, create a `promotion_request` (reuse lifecycle) — confirm that supersedes a separate skill-improvement lifecycle.

---

## 14. Consistency verification (this revision)

- Ownership matrix identical across `PHASE_2_RUNTIME_DESIGN.md`, `PHASE_2_CONTRACTS.md`, and this review (§12).
- Module names identical across the three documents (15 modules, corrected names).
- Gate IDs SG001–SG010 and their pass/fail/escalate conditions identical across the three.
- No database writes performed; V3 DB and registry untouched (read-only inspection only).
- No V2 file/database/config modified.
- No Markdown corpus migration, no Stage C work.

*End of Revision 1 Review.*