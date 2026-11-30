"""Campaign controller and ledger (W4a / R8, 'Road to 100').

Owns the durable work queue in a campaign.db that is deliberately a SEPARATE
file from db/wks.db (see orch/schema.sql:5-8). wks/ is the canonical knowledge
store; this module is the work ledger and carries no routing authority.

The core primitive is ``claim_lease``: exactly one work order per tick, under
an owner and a lease deadline. A lease that expires is re-queued rather than
lost, so a crashed hunter cannot strand the queue. ``coverage`` is keyed per
surface: the outcome and the control that decided it live on one row.

P3 attestation is enforced at completion by W4b (orch/brief.py); this ledger
records the completion event but never fabricates an attestation itself.
W5 binds receipts to sha256(lease_token); W7 enqueues mutate follow-ups into
the same durable queue for the next tick.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from wks import config as wks_config

SCHEMA_PATH = Path(__file__).resolve().parent / "campaign_schema.sql"
DB_NAME = "campaign.db"
OUTCOMES = ("reported", "ruled_out", "no_issue_found", "not_applicable",
            "needs_follow_up", "blocked", "proved")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def campaign_db_path(root: Path | str | None = None) -> Path:
    """Resolve the orch-owned ledger, never wks.db.

    WKS_CAMPAIGN_DB relocates ONLY this file (sandbox lever for subprocesses);
    otherwise it sits beside wks.db under <root>/db/ but is a distinct file.
    """
    env = os.environ.get("WKS_CAMPAIGN_DB")
    if env:
        return Path(env)
    base = Path(root) if root is not None else wks_config.root()
    return base / "db" / DB_NAME


class Campaign:
    """A campaign ledger bound to one campaign.db file.

    All calls take an explicit db path in tests; importing this module creates
    nothing on disk. Schema is applied on construction and is idempotent.
    """

    def __init__(self, db_path: Path | str | None = None, *, owner: str = "campaign",
                 now_fn: Callable[[], str] | None = None, ttl_seconds: int = 300):
        self.path = Path(db_path) if db_path is not None else campaign_db_path()
        self.owner = owner
        self.now_fn = now_fn or utcnow
        self.ttl_seconds = ttl_seconds
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.con = sqlite3.connect(self.path, timeout=30)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA foreign_keys=ON")
        self.con.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.con.commit()

    def close(self) -> None:
        self.con.close()

    def now(self) -> str:
        return self.now_fn()

    # ---------------------------------------------------------------- events
    def event(self, kind: str, item_id: int | None = None,
              detail: str | None = None) -> None:
        self.con.execute(
            "INSERT INTO events (ts, kind, item_id, detail) VALUES (?,?,?,?)",
            (self.now(), kind, item_id, detail))
        self.con.commit()

    def events(self, kind: str | None = None) -> list[dict]:
        if kind is None:
            rows = self.con.execute(
                "SELECT * FROM events ORDER BY id").fetchall()
        else:
            rows = self.con.execute(
                "SELECT * FROM events WHERE kind=? ORDER BY id", (kind,)).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ meta
    def get_meta(self) -> dict:
        row = self.con.execute("SELECT * FROM meta WHERE id=1").fetchone()
        out = dict(row) if row else {}
        out.pop("id", None)
        if "active_hosts" in out:
            out["active_hosts"] = json.loads(out["active_hosts"])
        return out

    def set_meta(self, *, active_hosts: list[str] | None = None,
                 campaign_status: str | None = None,
                 hold_reason: str | None = None) -> None:
        cur = self.get_meta()
        hosts = cur.get("active_hosts", []) if active_hosts is None else list(active_hosts)
        status = campaign_status or cur.get("campaign_status", "running")
        reason = hold_reason if hold_reason is not None else cur.get("hold_reason")
        self.con.execute(
            "UPDATE meta SET active_hosts=?, campaign_status=?, hold_reason=? WHERE id=1",
            (json.dumps(sorted(set(hosts))), status, reason))
        self.con.commit()

    # ----------------------------------------------------------------- items
    def enqueue(self, item: dict) -> int:
        """Add one durable work order. Returns its id."""
        for field in ("kind", "target", "surface"):
            if not item.get(field):
                raise ValueError(f"item requires {field}")
        cur = self.con.execute(
            """INSERT INTO items
               (kind, class, target, surface, claim, differential, weight, cost,
                status, evidence_dir, created_at)
               VALUES (?,?,?,?,?,?,?,?,'queued',?,?)""",
            (item["kind"], item.get("class"), item["target"], item["surface"],
             item.get("claim"), item.get("differential"),
             float(item.get("weight", 1.0)), float(item.get("cost", 1.0)),
             item.get("evidence_dir"), item.get("created_at") or self.now()))
        iid = int(cur.lastrowid)
        self.event("enqueued", iid, json.dumps({"surface": item["surface"],
                                                "target": item["target"]}))
        return iid

    def enqueue_followup(self, item: dict) -> int:
        """A proof/mutate step enqueues the next question (W7)."""
        item = dict(item)
        item.setdefault("kind", "follow_up")
        iid = self.enqueue(item)
        self.event("mutate", iid, json.dumps({"surface": item["surface"]}))
        return iid

    def get(self, item_id: int) -> dict:
        row = self.con.execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchone()
        if row is None:
            raise KeyError(item_id)
        return dict(row)

    def pending(self) -> int:
        return self.con.execute(
            "SELECT COUNT(*) FROM items WHERE status='queued'").fetchone()[0]

    def _reap(self, now: str) -> int:
        stale = self.con.execute(
            "SELECT id FROM items WHERE status='leased' AND lease_until <= ?",
            (now,)).fetchall()
        for row in stale:
            self.con.execute(
                """UPDATE items SET status='queued', owner=NULL,
                   lease_until=NULL, lease_token=NULL WHERE id=?""", (row["id"],))
            self.event("lease_expired", row["id"], "lease deadline passed")
        return len(stale)

    def claim_lease(self, *, owner: str | None = None,
                    ttl_seconds: int | None = None) -> dict | None:
        """Claim ONE work order. Returns it with owner/lease_until/lease_token.

        Priority is deterministic: weight DESC, cost ASC, id ASC. Items whose
        target is outside meta.active_hosts are never claimed. Expired leases
        are re-queued first, so the queue survives a crashed worker.
        """
        now = self.now()
        self._reap(now)
        owner = owner or self.owner
        ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        hosts = self.get_meta().get("active_hosts", [])
        sql = "SELECT * FROM items WHERE status='queued'"
        params: list[Any] = []
        if hosts:
            sql += " AND target IN (" + ",".join("?" for _ in hosts) + ")"
            params.extend(hosts)
        sql += " ORDER BY weight DESC, cost ASC, id ASC LIMIT 1"
        row = self.con.execute(sql, params).fetchone()
        if row is None:
            return None
        until = (datetime.fromisoformat(now) + timedelta(seconds=ttl)).isoformat(
            timespec="seconds")
        token = hashlib.sha256(
            f"{row['id']}|{owner}|{until}|{secrets.token_hex(8)}".encode(
                "utf-8")).hexdigest()
        changed = self.con.execute(
            """UPDATE items SET status='leased', owner=?, lease_until=?,
               lease_token=?, attempts=attempts+1
               WHERE id=? AND status='queued'""",
            (owner, until, token, row["id"])).rowcount
        if changed != 1:                    # another worker won the race
            return None
        self.event("claimed", row["id"],
                   json.dumps({"owner": owner, "lease_until": until}))
        out = dict(row)
        out.update(status="leased", owner=owner, lease_until=until, lease_token=token)
        return out

    def release(self, item_id: int) -> None:
        row = self.get(item_id)
        if row["status"] != "leased":
            raise ValueError("only a leased item can be released")
        self.con.execute(
            """UPDATE items SET status='queued', owner=NULL,
               lease_until=NULL, lease_token=NULL WHERE id=?""", (item_id,))
        self.event("released", item_id, "lease returned to queue")
        self.con.commit()

    def complete(self, item_id: int, *, result: str | None = None,
                 outcome: str = "no_issue_found", control: str | None = None,
                 evidence: str | None = None, verdict: str | None = None,
                 requests: int = 0) -> None:
        """Close a leased item: record the run and upsert its coverage row."""
        if outcome not in OUTCOMES:
            raise ValueError(f"unknown outcome: {outcome}")
        row = self.get(item_id)
        if row["status"] != "leased":
            raise ValueError("claim the item before completing it")
        now = self.now()
        self.con.execute(
            "INSERT INTO runs (item_id, verdict, requests, ended) VALUES (?,?,?,?)",
            (item_id, verdict or outcome, requests, now))
        self.con.execute(
            """INSERT INTO coverage
               (surface, outcome, control, evidence, item_id, updated_at)
               VALUES (?,?,?,?,?,?)
               ON CONFLICT(surface) DO UPDATE SET
                 outcome=excluded.outcome, control=excluded.control,
                 evidence=excluded.evidence, item_id=excluded.item_id,
                 updated_at=excluded.updated_at""",
            (row["surface"], outcome, control, evidence, item_id, now))
        self.con.execute(
            """UPDATE items SET status='done', result=?, lease_until=NULL,
               lease_token=NULL WHERE id=?""", (result, item_id))
        self.event("completed", item_id, json.dumps({"outcome": outcome,
                                                     "surface": row["surface"]}))
        self.con.commit()

    # -------------------------------------------------------------- coverage
    def coverage(self, surface: str) -> dict | None:
        row = self.con.execute(
            "SELECT * FROM coverage WHERE surface=?", (surface,)).fetchone()
        return dict(row) if row else None

    def coverage_rows(self) -> list[dict]:
        return [dict(r) for r in self.con.execute(
            "SELECT * FROM coverage ORDER BY surface").fetchall()]

    def publish_gap(self, surface: str, note: str = "") -> None:
        """Publish a needs_follow_up gap in the report (P5 exception path)."""
        self.event("gap_published", None,
                   json.dumps({"surface": surface, "note": note}))

    def report_gate(self) -> dict:
        """P5 gate: refuse the report while any surface needs follow-up.

        Publishing the gap is the only exception, and it is an event, not a
        mutation of the coverage row -- the fact stays visible in the ledger.
        Publication is PER SURFACE: publishing s1 leaves an unpublished s2
        blocked. A missing/unparseable event detail names no surface and
        therefore publishes nothing.
        """
        blocked = sorted(r["surface"] for r in self.coverage_rows()
                         if r["outcome"] == "needs_follow_up")
        published: set[str] = set()
        for event in self.events("gap_published"):
            detail = event.get("detail")
            try:
                payload = json.loads(detail) if detail else {}
            except (TypeError, ValueError):
                payload = {}
            surface = payload.get("surface") if isinstance(payload, dict) else None
            if surface:
                published.add(str(surface))
        outstanding = [s for s in blocked if s not in published]
        return {"allowed": not outstanding,
                "needs_follow_up": blocked,
                "unpublished": outstanding,
                "gap_published": bool(published),
                "published_surfaces": sorted(published)}

    def stats(self) -> dict[str, int]:
        return {t: self.con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                for t in ("items", "coverage", "runs", "events", "meta")}
