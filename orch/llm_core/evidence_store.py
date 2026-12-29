\"\"\"Dedicated SQLite store for hunting evidence, separate from canonical WKS DB.\"\"\"
from __future__ import annotations
import sqlite3, json, time, hashlib, os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Dict, List

DB_PATH = Path.home() / ".hermes" / "hunt_evidence.db"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    scope_text TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'initialized',
    created_at TEXT NOT NULL,
    finished_at TEXT,
    current_phase TEXT,
    allowlist_path TEXT,
    model_name TEXT,
    model_provider TEXT,
    llm_calls INTEGER DEFAULT 0,
    tool_calls INTEGER DEFAULT 0,
    elapsed_seconds REAL DEFAULT 0,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS context_snapshot (
    task_id TEXT NOT NULL,
    snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
    saved_at TEXT NOT NULL,
    context_json TEXT NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id)
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    kind TEXT NOT NULL,  -- 'recon'|'hypothesis'|'finding'|'verification'|'skill'
    source TEXT,
    target TEXT,
    claim TEXT,
    state TEXT NOT NULL DEFAULT 'pending',
    confidence REAL DEFAULT 0.0,
    verified_at TEXT,
    method TEXT,
    details TEXT,  -- JSON for structured data
    provenance TEXT DEFAULT 'hunting_agent',
    FOREIGN KEY (task_id) REFERENCES tasks(task_id)
);

CREATE TABLE IF NOT EXISTS hypotheses (
    hyp_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hypothesis TEXT NOT NULL,
    target TEXT,
    method TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    tested_at TEXT,
    result TEXT,
    confidence REAL DEFAULT 0.0,
    evidence_id TEXT,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id),
    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id)
);

CREATE TABLE IF NOT EXISTS actions (
    action_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    action_type TEXT NOT NULL,  -- 'run_recon'|'search_wks'|'test_hypothesis'|'verify_finding'|'review_evidence'|'write_report'
    params TEXT,  -- JSON
    result JSON,  -- JSON
    success INTEGER DEFAULT 1,
    error_message TEXT,
    duration REAL DEFAULT 0.0
);

CREATE TABLE IF NOT EXISTS skills_attempted (
    skill_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    skill_name TEXT,
    search_query TEXT,
    n_wks_results INTEGER DEFAULT 0,
    selected_at TEXT,
    executed INTEGER DEFAULT 0,
    success INTEGER DEFAULT NULL
);

CREATE INDEX IF NOT EXISTS idx_evidence_task ON evidence(task_id);
CREATE INDEX IF NOT EXISTS idx_evidence_state ON evidence(state);
CREATE INDEX IF NOT EXISTS idx_hypotheses_task ON hypotheses(task_id);
CREATE INDEX IF NOT EXISTS idx_actions_task ON actions(task_id);
CREATE INDEX IF NOT EXISTS idx_skills_task ON skills_attempted(task_id);
"""

def _get_conn() -> sqlite3.Connection:
    \"\"\"Get a connection to the hunting evidence database, initializing schema if needed.\"\"\"\n    DB_PATH.parent.mkdir(parents=True, exist_ok=True)\n    conn = sqlite3.connect(str(DB_PATH))\n    conn.execute("PRAGMA journal_mode=WAL\"\")\n    conn.executescript(SCHEMA_SQL)\n    return conn

class EvidenceStore:
    \"\"\"Persistent evidence and hunting state store.\"\"\"
    def __init__(self, db_path: str | None = None):
        self.db_path = db_path or str(DB_PATH)
        self.conn = _get_conn()
    
    def close(self) -> None:
        if self.conn:
            self.conn.close()
    
    # ---- Task Management ----
    
    def save_task(self, task_id: str, scope: set[str], **kwargs: Any) -> None:
        \"\"\"Create a new hunting task record.\"\"\n        scope_text = json.dumps(sorted(scope)) if scope else \"[]\"\n        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(\n            \"\"\"INSERT OR REPLACE INTO tasks \n               (task_id, scope_text, status, created_at, finished_at,\n                current_phase, allowlist_path, model_name, model_provider,\n                llm_calls, tool_calls, elapsed_seconds, notes)\n               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)\"\"\",\n            [task_id, scope_text, kwargs.get('status', 'initialized'), now,\n             kwargs.get('finished_at'), kwargs.get('current_phase'),\n             kwargs.get('allowlist_path'), kwargs.get('model_name'),\n             kwargs.get('model_provider'), kwargs.get('llm_calls', 0),\n             kwargs.get('tool_calls', 0), kwargs.get('elapsed_seconds', 0),\n             kwargs.get('notes')]\n        )\n        self.conn.commit()
    
    def update_task_status(self, task_id: str, status: str, **kwargs: Any) -> None:
        \"\"\"Update task status and optionally finish time.\"\"\n        now = datetime.now(timezone.utc).isoformat()\n        finished_at = now if status in ('completed', 'stopped') else None\n        self.conn.execute(\n            \"\"\"UPDATE tasks SET status=?, finished_at=?, current_phase=?, elapsed_seconds=?\n               WHERE task_id=?\"\"\",\n            [status, finished_at, kwargs.get('current_phase'), kwargs.get('elapsed_seconds', 0), task_id]\n        )\n        if finished_at:\n            self.conn.execute(\n                \"\"\"UPDATE tasks SET finished_at=? WHERE task_id=?\"\"\",\n                [finished_at, task_id]\n            )\n        self.conn.commit()
    
    def list_tasks(self, status: str | None = None) -> List[dict[str, Any]]:\n    \"\"\"List tasks, optionally filtered by status.\"\"\n    if status:\n        rows = self.conn.execute(\n            \"SELECT task_id, status, created_at, finished_at, current_phase FROM tasks WHERE status=? ORDER BY created_at DESC\",\n            (status,)).fetchall()\n    else:\n        rows = self.conn.execute(\n            \"SELECT task_id, status, created_at, finished_at, current_phase FROM tasks ORDER BY created_at DESC\").fetchall()\n    return [\n        {\"task_id\": r[0], \"status\": r[1], \"created_at\": r[2],\n         \"finished_at\": r[3], \"current_phase\": r[4]}\n        for r in rows\n    ]\n    
    # ---- Context Persistence ----
    
    def save_context(self, ctx: Any, task_id: str) -> None:\n    \"\"\"Persist HuntingContext to disk.\"\"\n    # HuntingContext is passed as dict-like; serialize what we need\n    snapshot = {\n        \"task_id\": task_id,\n        \"scope\": ctx.scope if hasattr(ctx, 'scope') else ctx.get(\"scope\", []),\n        \"iteration\": ctx.iteration if hasattr(ctx, 'iteration') else ctx.get(\"iteration\", 0),\n        \"tool_calls\": ctx.tool_calls if hasattr(ctx, 'tool_calls') else ctx.get(\"tool_calls\", 0),\n        \"findings\": ctx.findings if hasattr(ctx, 'findings') else ctx.get(\"findings\", []),\n        \"evidence\": {k: self._sanitize_evidence(v) for k, v in ctx.evidence.items()}\n        if hasattr(ctx, 'evidence') else ctx.get(\"evidence\", {}),\n        \"skills_tried\": ctx.skills_tried if hasattr(ctx, 'skills_tried') else ctx.get(\"skills_tried\", []),\n        \"failed_tools\": ctx.failed_tools if hasattr(ctx, 'failed_tools') else ctx.get(\"failed_tools\", []),\n        \"saved_at\": datetime.now(timezone.utc).isoformat()\n    }\n    self.conn.execute(\n        \"INSERT INTO context_snapshot (task_id, saved_at, context_json) VALUES (?, ?, ?)\",\n        [task_id, datetime.now(timezone.utc).isoformat(), json.dumps(snapshot, default=str)]\n    )\n    self.conn.commit()\n    
    @staticmethod\n    def _sanitize_evidence(obj: Any) -> Any:\n        \"\"\"Redact sensitive info from evidence before persistence.\"\"\n        if isinstance(obj, dict):\n            return {k: EvidenceStore._sanitize_evidence(v) for k, v in obj.items()}\n        elif isinstance(obj, list):\n            return [EvidenceStore._sanitize_evidence(v) for v in obj]\n        elif isinstance(obj, str) and len(obj) > 500:\n            return obj[:500] + \"...(truncated)\"\n        return obj
    
    def load_context(self, task_id: str) -> Optional[dict[str, Any]]:\n    \"\"\"Load HuntingContext from disk for a task.\"\"\n    row = self.conn.execute(\n        \"SELECT context_json FROM context_snapshot WHERE task_id=? ORDER BY snapshot_id DESC LIMIT 1\",\n        (task_id,)).fetchone()\n    if not row:\n        return None\n    return json.loads(row[0])
    
    # ---- Evidence Persistence ----
    
    def save_evidence(self, eid: str, task_id: str, **kwargs: Any) -> None:\n    \"\"\"Persist an evidence record.\"\"\n        now = datetime.now(timezone.utc).isoformat()\n        self.conn.execute(\n            \"\"\"INSERT OR REPLACE INTO evidence \n               (evidence_id, task_id, created_at, kind, source, target, claim,\n                state, confidence, verified_at, method, details, provenance)\n               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)\"\"\",\n            [eid, task_id, now, kwargs.get('kind'), kwargs.get('source'),\n             kwargs.get('target'), kwargs.get('claim'), kwargs.get('state', 'pending'),\n             kwargs.get('confidence', 0.0), kwargs.get('verified_at'),\n             kwargs.get('method'), kwargs.get('details'), kwargs.get('provenance', 'hunting_agent')]\n        )\n        self.conn.commit()
    
    def load_evidence(self, eid: str) -> Optional[dict[str, Any]]:\n    \"\"\"Load a single evidence record.\"\"\n    row = self.conn.execute(\n        \"SELECT * FROM evidence WHERE evidence_id=?\", (eid,)).fetchone()\n    if not row:\n        return None\n    cols = [d[0] for d in self.conn.execute(\"PRAGMA table_info(evidence)\").fetchall()]\n    return dict(zip(cols, row))
    
    def list_evidence(self, task_id: str, state: str | None = None) -> List[dict[str, Any]]:\n    \"\"\"List evidence for a task, optionally filtered by state.\"\"\n    if state:\n        rows = self.conn.execute(\n            \"SELECT evidence_id, kind, target, claim, state, confidence, verified_at, method FROM evidence WHERE task_id=? AND state=? ORDER BY created_at DESC\",\n            (task_id, state)).fetchall()\n    else:\n        rows = self.conn.execute(\n            \"SELECT evidence_id, kind, target, claim, state, confidence, verified_at, method FROM evidence WHERE task_id=? ORDER BY created_at DESC\").fetchall()\n    cols = [d[0] for d in self.conn.execute(\"PRAGMA table_info(evidence)\").fetchall()]\n    return [dict(zip(cols, r)) for r in rows]
    
    # ---- Hypothesis Management ----
    
    def save_hypothesis(self, hyp_id: str, task_id: str, **kwargs: Any) -> None:\n    \"\"\"Persist a hypothesis record.\"\"\n        now = datetime.now(timezone.utc).isoformat()\n        self.conn.execute(\n            \"\"\"INSERT OR REPLACE INTO hypotheses \n               (hyp_id, task_id, created_at, hypothesis, target, method,\n                status, tested_at, result, confidence, evidence_id)\n               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)\"\"\",\n            [hyp_id, task_id, now, kwargs.get('hypothesis'), kwargs.get('target'),\n             kwargs.get('method'), kwargs.get('status', 'pending'),\n             kwargs.get('tested_at'), kwargs.get('result'), kwargs.get('confidence', 0.0),\n             kwargs.get('evidence_id')]\n        )\n        self.conn.commit()
    
    def load_hypothesis(self, hyp_id: str) -> Optional[dict[str, Any]]:\n    \"\"\"Load a single hypothesis.\"\"\n    row = self.conn.execute(\n        \"SELECT * FROM hypotheses WHERE hyp_id=?\", (hyp_id,)).fetchone()\n    if not row:\n        return None\n    cols = [d[0] for d in self.conn.execute(\"PRAGMA table_info(hypotheses)\").fetchall()]\n    return dict(zip(cols, row))
    
    # ---- Action History ----
    
    def record_action(self, action_id: str, task_id: str, **kwargs: Any) -> None:\n    \"\"\"Record an executed action.\"\"\n        now = datetime.now(timezone.utc).isoformat()\n        self.conn.execute(\n            \"\"\"INSERT OR REPLACE INTO actions \n               (action_id, task_id, timestamp, action_type, params, result,\n                success, error_message, duration)\n               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)\"\"\",\n            [action_id, task_id, now, kwargs.get('action_type'),\n             json.dumps(kwargs.get('params', {})), json.dumps(kwargs.get('result', {})),\n             kwargs.get('success', 1), kwargs.get('error_message'), kwargs.get('duration', 0.0)]\n        )\n        self.conn.commit()
    
    def list_actions(self, task_id: str) -> List[dict[str, Any]]:\n    \"\"\"List all actions for a task.\"\"\n    rows = self.conn.execute(\n        \"SELECT action_id, action_type, timestamp, success, error_message, duration FROM actions WHERE task_id=? ORDER BY timestamp DESC\").fetchall()\n    cols = [d[0] for d in self.conn.execute(\"PRAGMA table_info(actions)\").fetchall()]\n    return [dict(zip(cols, r)) for r in rows]
    
    # ---- Duplicate Prevention ----
    
    def evidence_exists(self, task_id: str, eid: str) -> bool:\n    \"\"\"Check if evidence already persisted.\"\"\n    row = self.conn.execute(\n        \"SELECT 1 FROM evidence WHERE task_id=? AND evidence_id=?\", (task_id, eid)).fetchone()\n    return row is not None\n    
    def hypothesis_exists(self, task_id: str, hyp_id: str) -> bool:\n    \"\"\"Check if hypothesis already persisted.\"\"\n    row = self.conn.execute(\n        \"SELECT 1 FROM hypotheses WHERE task_id=? AND hyp_id=?\", (task_id, hyp_id)).fetchone()\n    return row is not None

# Convenience functions
def init_evidence_db() -> EvidenceStore:\n    \"\"\"Initialize the hunting evidence database.\"\"\n    return EvidenceStore()

def close_evidence_db(store: EvidenceStore) -> None:\n    \"\"\"Close the evidence store.\"\"\n    store.close()
