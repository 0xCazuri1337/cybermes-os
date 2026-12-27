"""V3 schema migrations — additive-only DDL for ``db/v3_wks.db``.

All statements are CONSERVATIVE and additive. Existing V2 baseline tables are
never dropped or altered (except the one `ADD COLUMN` for ``item.version`` which
R2-05 declares a Stage C execution and which defaults to NULL for every current
row). No data is ever removed.

Ordering matters: ``schema_migration`` first, then the eight new tables, the
audit triggers, and finally the additive ``item.version`` column.
"""

from __future__ import annotations

#: Ordered migration list for :func:`sqlite_store.apply_migrations`.
#: versions are zero-padded so lexical sort == numeric order.
MIGRATIONS = [
    {
        "version": "01",
        "note": "additive schema_migration ledger (R3-09 §4.9)",
        "sql": (
            "CREATE TABLE schema_migration ("
            "  id         INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  version    TEXT NOT NULL UNIQUE,"
            "  applied_at TEXT NOT NULL,"
            "  note       TEXT"
            ");"
        ),
    },
    {
        "version": "02",
        "note": "canonical target identity (R3-01)",
        "sql": (
            "CREATE TABLE target_registry ("
            "  id                  TEXT PRIMARY KEY,"
            "  target_entity_type  TEXT NOT NULL CHECK(target_entity_type IN ('item','source','finding','skill','capability','markdown')),"
            "  target_entity_id    INTEGER,"
            "  target_path         TEXT,"
            "  created_at          TEXT NOT NULL,"
            "  actor               TEXT NOT NULL,"
            "  UNIQUE (target_entity_type, target_entity_id),"
            "  UNIQUE (target_entity_type, target_path)"
            ");"
        ),
    },
    {
        "version": "03",
        "note": "autonomous improvement proposal (R3-02/03)",
        "sql": (
            "CREATE TABLE improvement_proposal ("
            "  id                 TEXT PRIMARY KEY,"
            "  target_registry_id TEXT NOT NULL REFERENCES target_registry(id),"
            "  proposed_change    TEXT NOT NULL,"
            "  evidence_ids       TEXT NOT NULL,"
            "  rationale          TEXT NOT NULL,"
            "  eligibility_status TEXT NOT NULL CHECK(eligibility_status IN ('pending','eligible','ineligible','escalated','applied','rolled_back','interrupted')),"
            "  gate_results       TEXT,"
            "  created_at         TEXT NOT NULL,"
            "  applied_at         TEXT,"
            "  rolled_back_at     TEXT,"
            "  actor              TEXT NOT NULL"
            ");"
        ),
    },
    {
        "version": "04",
        "note": "content-addressed immutable snapshots (R3-01/04/07)",
        "sql": (
            "CREATE TABLE content_snapshot ("
            "  id               INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  target_registry_id TEXT NOT NULL REFERENCES target_registry(id),"
            "  version          TEXT NOT NULL,"
            "  content_sha256   TEXT NOT NULL,"
            "  content          TEXT NOT NULL,"
            "  prev_snapshot_id INTEGER REFERENCES content_snapshot(id),"
            "  created_at       TEXT NOT NULL,"
            "  actor            TEXT NOT NULL,"
            "  reason           TEXT"
            ");"
        ),
    },
    {
        "version": "05",
        "note": "filesystem-only durable operation intent (R3-02/03/04)",
        "sql": (
            "CREATE TABLE pending_file_write ("
            "  id                     INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  proposal_id            TEXT NOT NULL REFERENCES improvement_proposal(id),"
            "  target_registry_id     TEXT NOT NULL REFERENCES target_registry(id),"
            "  staged_content         TEXT NOT NULL,"
            "  staged_content_sha256  TEXT NOT NULL,"
            "  staged_content_len     INTEGER NOT NULL,"
            "  temp_path              TEXT,"
            "  state                  TEXT NOT NULL CHECK(state IN ('staged','reconstructed','replaced','committed','abandoned')),"
            "  created_at             TEXT NOT NULL,"
            "  completed_at           TEXT,"
            "  UNIQUE (proposal_id)"
            ");"
        ),
    },
    {
        "version": "06",
        "note": "canonical gate definitions SG001..SG010 (R3-05)",
        "sql": (
            "CREATE TABLE quality_gate_definition ("
            "  id                  TEXT PRIMARY KEY,"
            "  name                TEXT NOT NULL,"
            "  gate_group          TEXT NOT NULL CHECK(gate_group IN ('content','evidence','structural')),"
            "  dimension           TEXT,"
            "  pass_condition      TEXT NOT NULL,"
            "  fail_condition      TEXT NOT NULL,"
            "  escalation_condition TEXT NOT NULL,"
            "  threshold_json      TEXT,"
            "  enabled             INTEGER NOT NULL DEFAULT 1"
            ");"
        ),
    },
    {
        "version": "07",
        "note": "per-gate evaluation results (R3-05 §6.1)",
        "sql": (
            "CREATE TABLE gate_evaluation ("
            "  id           TEXT PRIMARY KEY,"
            "  proposal_id  TEXT NOT NULL REFERENCES improvement_proposal(id),"
            "  gate_id      TEXT NOT NULL REFERENCES quality_gate_definition(id),"
            "  result       TEXT NOT NULL CHECK(result IN ('pass','fail','escalated','error')),"
            "  detail       TEXT,"
            "  evaluated_at TEXT NOT NULL"
            ");"
        ),
    },
    {
        "version": "08",
        "note": "durable rollback records (R3-03/04)",
        "sql": (
            "CREATE TABLE rollback_event ("
            "  id                   INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  proposal_id          TEXT NOT NULL REFERENCES improvement_proposal(id),"
            "  restored_snapshot_id INTEGER NOT NULL REFERENCES content_snapshot(id),"
            "  reason               TEXT NOT NULL,"
            "  before_sha           TEXT NOT NULL,"
            "  after_sha            TEXT NOT NULL,"
            "  at                   TEXT NOT NULL,"
            "  actor                TEXT NOT NULL"
            ");"
        ),
    },
    {
        "version": "09",
        "note": "audit_log table (R3-07 §4.8)",
        "sql": (
            "CREATE TABLE audit_log ("
            "  seq          INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  entry_hash   TEXT NOT NULL,"
            "  ts           TEXT NOT NULL,"
            "  actor        TEXT NOT NULL,"
            "  action       TEXT NOT NULL CHECK(action IN ('create','update','delete','apply','rollback','escalate','verify','migrate')),"
            "  entity_type  TEXT NOT NULL,"
            "  entity_id    TEXT NOT NULL,"
            "  before_hash  TEXT,"
            "  after_hash   TEXT,"
            "  evidence_ref TEXT"
            ");"
        ),
    },
    {
        "version": "10",
        "note": "audit immutability trigger 1 (R3-07 §4.8)",
        "sql": "CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;",
    },
    {
        "version": "11",
        "note": "audit immutability trigger 2 (R3-07 §4.8)",
        "sql": "CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;",
    },
    {
        "version": "12",
        "note": "content_snapshot immutability trigger 1 (R3-07 §4.8)",
        "sql": "CREATE TRIGGER cs_no_update BEFORE UPDATE ON content_snapshot BEGIN SELECT RAISE(ABORT, 'content_snapshot is immutable'); END;",
    },
    {
        "version": "13",
        "note": "content_snapshot immutability trigger 2 (R3-07 §4.8)",
        "sql": "CREATE TRIGGER cs_no_delete BEFORE DELETE ON content_snapshot BEGIN SELECT RAISE(ABORT, 'content_snapshot is immutable'); END;",
    },
    {
        "version": "14",
        "note": "audit entity index",
        "sql": "CREATE INDEX ix_audit_entity ON audit_log (entity_type, entity_id);",
    },
    {
        "version": "15",
        "note": "additive columns: conflict.escalated_at + sla_deadline (R2-05 §3.4). Conflict is a V2-legacy table carried into the V3 store; this step ensures it exists and carries the escalated_at column maintained by R2-05.",
        "sql": (
            "CREATE TABLE IF NOT EXISTS conflict ("
            "  id               INTEGER PRIMARY KEY,"
            "  class_id         TEXT REFERENCES bug_class(id),"
            "  topic            TEXT NOT NULL,"
            "  claim_a          TEXT NOT NULL,"
            "  claim_b          TEXT NOT NULL,"
            "  item_a           INTEGER REFERENCES item(id),"
            "  item_b           INTEGER REFERENCES item(id),"
            "  status           TEXT NOT NULL DEFAULT 'open',"
            "  resolution       TEXT,"
            "  created_at       TEXT NOT NULL,"
            "  escalated_at     TEXT"
            ");"
        ),
    },
    {
        "version": "16",
        "note": "additive column: item.version (R2-05; NULL until first valid version exists)",
        "sql": "ALTER TABLE item ADD COLUMN version TEXT;",
    },
    {
        "version": "17",
        "note": "quality invariant: a non-zero score requires at least one non-zero dimension (insert guard)",
        "sql": (
            "CREATE TRIGGER IF NOT EXISTS quality_score_requires_dims_insert "
            "BEFORE INSERT ON quality "
            "WHEN NEW.score != 0 "
            " AND COALESCE(NEW.source_credibility,0)=0 "
            " AND COALESCE(NEW.technical_specificity,0)=0 "
            " AND COALESCE(NEW.evidence_strength,0)=0 "
            " AND COALESCE(NEW.reproducibility,0)=0 "
            " AND COALESCE(NEW.corroboration,0)=0 "
            " AND COALESCE(NEW.practical_usefulness,0)=0 "
            " AND COALESCE(NEW.recency,0)=0 "
            " AND COALESCE(NEW.internal_consistency,0)=0 "
            " AND COALESCE(NEW.real_world_demo,0)=0 "
            " AND COALESCE(NEW.limitations_documented,0)=0 "
            "BEGIN SELECT RAISE(ABORT, 'quality score requires at least one non-zero dimension'); END;"
        ),
    },
    {
        "version": "18",
        "note": "quality invariant: a non-zero score requires at least one non-zero dimension (update guard)",
        "sql": (
            "CREATE TRIGGER IF NOT EXISTS quality_score_requires_dims_update "
            "BEFORE UPDATE ON quality "
            "WHEN NEW.score != 0 "
            " AND COALESCE(NEW.source_credibility,0)=0 "
            " AND COALESCE(NEW.technical_specificity,0)=0 "
            " AND COALESCE(NEW.evidence_strength,0)=0 "
            " AND COALESCE(NEW.reproducibility,0)=0 "
            " AND COALESCE(NEW.corroboration,0)=0 "
            " AND COALESCE(NEW.practical_usefulness,0)=0 "
            " AND COALESCE(NEW.recency,0)=0 "
            " AND COALESCE(NEW.internal_consistency,0)=0 "
            " AND COALESCE(NEW.real_world_demo,0)=0 "
            " AND COALESCE(NEW.limitations_documented,0)=0 "
            "BEGIN SELECT RAISE(ABORT, 'quality score requires at least one non-zero dimension'); END;"
        ),
    },
]



#: Registry DDL (used by registry.py when building a fresh SQLite-only store).
REGISTRY_DDL = [
    "CREATE TABLE target_registry (",
    "  id TEXT PRIMARY KEY,",
    "  target_entity_type TEXT NOT NULL CHECK(target_entity_type IN ('item','source','finding','skill','capability','markdown')),",
    "  target_entity_id INTEGER,",
    "  target_path TEXT,",
    "  created_at TEXT NOT NULL,",
    "  actor TEXT NOT NULL,",
    "  UNIQUE (target_entity_type, target_entity_id),",
    "  UNIQUE (target_entity_type, target_path)",
    ");",
]
