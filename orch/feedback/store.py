"""Phase 5 feedback store — singular tables in db/wks.db (ORCH-owned).

Rules:
- Every hunt (completed/failed/interrupted) gets a hunt_feedback row.
- NEVER delete negatives: no DELETE helper exists; unsuccessful != no-vuln.
- Stable IDs: FB-<hunt_id>-<seq> / MAT-<gap> / PROM-<id> deterministic.
- Held-out vs tuning separation: dataset column.
"""
from __future__ import annotations
import hashlib, json, sqlite3
from datetime import datetime, timezone
from pathlib import Path

from wks import config as _wks_config
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS hunt_feedback (
  id TEXT PRIMARY KEY,
  hunt_id TEXT NOT NULL,
  skill_ref TEXT,
  hunt_outcome TEXT NOT NULL,
  dataset TEXT NOT NULL DEFAULT 'tuning',
  plan_source TEXT NOT NULL DEFAULT 'fallback',
  signals_json TEXT NOT NULL DEFAULT '[]',
  findings_json TEXT NOT NULL DEFAULT '[]',
  fps_json TEXT NOT NULL DEFAULT '[]',
  misses_json TEXT NOT NULL DEFAULT '[]',
  unresolved_hypotheses_json TEXT NOT NULL DEFAULT '[]',
  evidence_quality_json TEXT NOT NULL DEFAULT '{}',
  gate_outcomes_json TEXT NOT NULL DEFAULT '{}',
  routing_mistakes_json TEXT NOT NULL DEFAULT '[]',
  missing_deps_json TEXT NOT NULL DEFAULT '[]',
  failures_json TEXT NOT NULL DEFAULT '[]',
  knowledge_gaps_json TEXT NOT NULL DEFAULT '[]',
  ground_truth_json TEXT NOT NULL DEFAULT '{}',
  classification TEXT NOT NULL DEFAULT 'UNCLASSIFIED',
  confidence REAL NOT NULL DEFAULT 0.0,
  status TEXT NOT NULL DEFAULT 'captured',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_hunt_feedback_hunt ON hunt_feedback(hunt_id);
CREATE INDEX IF NOT EXISTS ix_hunt_feedback_dataset ON hunt_feedback(dataset);

CREATE TABLE IF NOT EXISTS omh_plan (
  id TEXT PRIMARY KEY,
  hunt_id TEXT NOT NULL UNIQUE,
  plan_source TEXT NOT NULL,
  fallback_reason TEXT,
  objective TEXT NOT NULL,
  todo_json TEXT NOT NULL,
  active_index INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  loadplan_manifest_json TEXT,
  delegation_json TEXT,
  execution_order_json TEXT,
  artifact_path TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_omh_plan_hunt ON omh_plan(hunt_id);

CREATE TABLE IF NOT EXISTS maturation_record (
  id TEXT PRIMARY KEY,
  gap_key TEXT NOT NULL UNIQUE,
  feedback_id TEXT,
  hunt_id TEXT,
  skill_ref TEXT,
  class_id TEXT,
  stage TEXT NOT NULL DEFAULT 'OBSERVED_GAP',
  title TEXT NOT NULL,
  detail TEXT NOT NULL,
  source_verified INTEGER NOT NULL DEFAULT 0,
  evidence_provenance TEXT,
  classification TEXT NOT NULL DEFAULT 'UNCLASSIFIED',
  confidence REAL NOT NULL DEFAULT 0.0,
  eligibility TEXT NOT NULL DEFAULT 'INVESTIGATION',
  baseline_cap_count INTEGER,
  review_history_json TEXT NOT NULL DEFAULT '[]',
  promotion_history_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'open',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_maturation_stage ON maturation_record(stage);

CREATE TABLE IF NOT EXISTS maturation_ledger (
  id INTEGER PRIMARY KEY,
  maturation_id TEXT NOT NULL,
  from_stage TEXT,
  to_stage TEXT NOT NULL,
  before_json TEXT NOT NULL DEFAULT '{}',
  after_json TEXT NOT NULL DEFAULT '{}',
  actor TEXT,
  reason TEXT,
  at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_maturation_ledger_mat ON maturation_ledger(maturation_id, id);

CREATE TABLE IF NOT EXISTS promotion_request (
  id TEXT PRIMARY KEY,
  maturation_id TEXT NOT NULL,
  skill_ref TEXT,
  stage TEXT NOT NULL DEFAULT 'SKILL_UPDATE_PROPOSAL',
  approval_status TEXT NOT NULL DEFAULT 'PENDING',
  approved_by TEXT,
  decided_at TEXT,
  version_before TEXT,
  version_after_proposed TEXT,
  baseline_cap_before INTEGER,
  baseline_cap_after INTEGER,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS skill_version_ledger (
  id INTEGER PRIMARY KEY,
  skill_ref TEXT NOT NULL,
  version_before TEXT,
  version_after TEXT,
  maturation_id TEXT NOT NULL,
  baseline_cap_before INTEGER,
  baseline_cap_after INTEGER,
  at TEXT NOT NULL,
  note TEXT
);
CREATE INDEX IF NOT EXISTS ix_skill_version_skill ON skill_version_ledger(skill_ref, id);
"""

def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def ensure_schema(con: sqlite3.Connection) -> None:
    con.executescript(SCHEMA)
    con.commit()

def stable_id(prefix: str, *parts: str) -> str:
    h = hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]
    slug = "".join(c if c.isalnum() else "-" for c in (parts[0] if parts else "")).strip("-")[:32]
    return f"{prefix}-{slug or 'x'}-{h}"

def capture_feedback(con, *, hunt_id, skill_ref=None, hunt_outcome="completed",
                     dataset="tuning", plan_source="fallback",
                     signals=None, findings=None, fps=None, misses=None,
                     unresolved_hypotheses=None, evidence_quality=None,
                     gate_outcomes=None, routing_mistakes=None, missing_deps=None,
                     failures=None, knowledge_gaps=None, ground_truth=None,
                     classification="UNCLASSIFIED", confidence=0.0, status="captured") -> dict:
    """Insert one hunt_feedback row. Always inserts, even on failure/interruption.
    Idempotent per (hunt_id, outcome, dataset) via stable id — re-capture updates
    status but never deletes prior negatives (append-only intent: if row exists,
    merge lists rather than overwrite)."""
    ensure_schema(con)
    at = now()
    fid = stable_id("FB", hunt_id, str(hunt_outcome), dataset)
    existing = con.execute("SELECT * FROM hunt_feedback WHERE id=?", (fid,)).fetchone()
    def merge_list(old, new):
        seen = set(); out = []
        for x in list(old or []) + list(new or []):
            k = json.dumps(x, sort_keys=True, default=str)
            if k not in seen:
                seen.add(k); out.append(x)
        return out
    if existing:
        row = dict(existing)
        payload = {
            "signals_json": json.dumps(merge_list(json.loads(row["signals_json"]), signals or [])),
            "findings_json": json.dumps(merge_list(json.loads(row["findings_json"]), findings or [])),
            "fps_json": json.dumps(merge_list(json.loads(row["fps_json"]), fps or [])),
            "misses_json": json.dumps(merge_list(json.loads(row["misses_json"]), misses or [])),
            "unresolved_hypotheses_json": json.dumps(merge_list(json.loads(row["unresolved_hypotheses_json"]), unresolved_hypotheses or [])),
            "routing_mistakes_json": json.dumps(merge_list(json.loads(row["routing_mistakes_json"]), routing_mistakes or [])),
            "missing_deps_json": json.dumps(merge_list(json.loads(row["missing_deps_json"]), missing_deps or [])),
            "failures_json": json.dumps(merge_list(json.loads(row["failures_json"]), failures or [])),
            "knowledge_gaps_json": json.dumps(merge_list(json.loads(row["knowledge_gaps_json"]), knowledge_gaps or [])),
            "status": status,
        }
        for k, v in payload.items():
            con.execute(f"UPDATE hunt_feedback SET {k}=? WHERE id=?", (v, fid))
        con.commit()
        return {"id": fid, "merged": True, "hunt_id": hunt_id}
    con.execute("""INSERT INTO hunt_feedback(id,hunt_id,skill_ref,hunt_outcome,dataset,plan_source,
      signals_json,findings_json,fps_json,misses_json,unresolved_hypotheses_json,
      evidence_quality_json,gate_outcomes_json,routing_mistakes_json,missing_deps_json,
      failures_json,knowledge_gaps_json,ground_truth_json,classification,confidence,status,created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
      (fid, hunt_id, skill_ref, hunt_outcome, dataset, plan_source,
       json.dumps(signals or []), json.dumps(findings or []), json.dumps(fps or []),
       json.dumps(misses or []), json.dumps(unresolved_hypotheses or []),
       json.dumps(evidence_quality or {}), json.dumps(gate_outcomes or {}),
       json.dumps(routing_mistakes or []), json.dumps(missing_deps or []),
       json.dumps(failures or []), json.dumps(knowledge_gaps or []),
       json.dumps(ground_truth or {}), classification, float(confidence or 0.0), status, at))
    con.commit()
    return {"id": fid, "merged": False, "hunt_id": hunt_id}

def get_feedback(con, feedback_id: str):
    ensure_schema(con)
    r = con.execute("SELECT * FROM hunt_feedback WHERE id=?", (feedback_id,)).fetchone()
    return dict(r) if r else None

def list_feedback(con, dataset=None, limit=100):
    ensure_schema(con)
    q = "SELECT * FROM hunt_feedback ORDER BY created_at DESC LIMIT ?"
    args = (limit,)
    if dataset:
        q = "SELECT * FROM hunt_feedback WHERE dataset=? ORDER BY created_at DESC LIMIT ?"
        args = (dataset, limit)
    return [dict(r) for r in con.execute(q, args).fetchall()]

def cap_count(root: Path | None = None) -> int:
    root = root or _wks_config.root()
    d = root / "skills" / "capabilities"
    return len(list(d.rglob("SKILL.md"))) if d.exists() else 0
