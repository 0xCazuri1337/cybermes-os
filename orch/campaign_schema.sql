-- campaign.db — orch-owned campaign ledger (W4a / R8, 'Road to 100').
--
-- SEPARATE FILE from db/wks.db. Ownership boundary is documented in
-- orch/schema.sql:5-8: wks/ owns knowledge (I6, "research, not intrusion"),
-- orch/ owns work. This ledger must be removable without touching the gate.
-- wks.db stays canonical for knowledge; this file owns work-in-flight only.
--
-- Column names follow the system picture (§3 LEDGER AND MEMORY):
--   items, coverage, runs, events, meta.
-- `coverage` is keyed by surface: one outcome per surface, not one per item.

PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS items (
  id           INTEGER PRIMARY KEY,
  kind         TEXT NOT NULL,
  class        TEXT,
  target       TEXT NOT NULL,
  surface      TEXT NOT NULL,
  claim        TEXT,
  differential TEXT,
  weight       REAL NOT NULL DEFAULT 1.0,
  cost         REAL NOT NULL DEFAULT 1.0,
  status       TEXT NOT NULL DEFAULT 'queued',
      -- queued|leased|done|blocked|rejected
  owner        TEXT,
  lease_until  TEXT,
  lease_token  TEXT,
  attempts     INTEGER NOT NULL DEFAULT 0,
  evidence_dir TEXT,
  result       TEXT,
  created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_items_queue
  ON items(status, weight DESC, cost ASC, id ASC);
CREATE INDEX IF NOT EXISTS ix_items_surface ON items(surface);

CREATE TABLE IF NOT EXISTS coverage (
  surface    TEXT PRIMARY KEY,
  outcome    TEXT NOT NULL,
      -- reported|ruled_out|no_issue_found|not_applicable|needs_follow_up|blocked|proved
  control    TEXT,               -- the control that decided this row
  evidence   TEXT,
  item_id    INTEGER REFERENCES items(id),
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
  id       INTEGER PRIMARY KEY,
  item_id  INTEGER NOT NULL REFERENCES items(id),
  verdict  TEXT,
  requests INTEGER NOT NULL DEFAULT 0,
  ended    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  id      INTEGER PRIMARY KEY,
  ts      TEXT NOT NULL,
  kind    TEXT NOT NULL,         -- enqueued|claimed|lease_expired|released|completed|mutate|...
  item_id INTEGER,
  detail  TEXT
);

CREATE TABLE IF NOT EXISTS meta (
  id              INTEGER PRIMARY KEY CHECK (id = 1),
  active_hosts    TEXT NOT NULL DEFAULT '[]',   -- JSON array of in-scope targets
  campaign_status TEXT NOT NULL DEFAULT 'running',
  hold_reason     TEXT
);
INSERT OR IGNORE INTO meta (id) VALUES (1);
