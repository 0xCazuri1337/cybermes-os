"""Evidence Bus — Cross-Agent Evidence Synchronization (P0 #5).

This module provides a shared evidence bus for agents to publish and subscribe
to evidence events. It enables agents to observe each other's findings in real-time
without tight coupling.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from uuid import uuid4

from .utils import utcnow_iso, sha256_text


@dataclass
class EvidenceEvent:
    """An evidence event published to the bus."""
    event_id: str
    kind: str                     # e.g., "nuclei_finding", "httpx_probe", "skill_output"
    source_agent: str             # agent that produced this evidence
    hunt_id: str
    target: str                   # target host/asset
    endpoint: str                 # endpoint tested
    class_id: str | None          # vulnerability class if known
    finding_id: int | None        # finding ID if linked
    payload: dict[str, Any]       # structured evidence data
    raw_evidence_id: int | None   # reference to evidence table row
    created_at: str
    tags: list[str] = field(default_factory=list)


@dataclass
class Subscription:
    """A subscription to evidence events."""
    subscriber_id: str
    filter_fn: Callable[[EvidenceEvent], bool]
    callback: Callable[[EvidenceEvent], None]


class EvidenceBus:
    """Central evidence bus for cross-agent synchronization.

    Agents can publish evidence and subscribe to events matching their interests.
    All events are persisted to the database for durability and replay.
    """

    def __init__(self, con: sqlite3.Connection, hunt_id: str):
        self.con = con
        self.hunt_id = hunt_id
        self._subscriptions: list[Subscription] = []
        self._lock = threading.RLock()
        self._ensure_tables()

    def _ensure_tables(self) -> None:
        """Create evidence bus tables."""
        self.con.execute("""
            CREATE TABLE IF NOT EXISTS evidence_event (
                event_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                source_agent TEXT NOT NULL,
                hunt_id TEXT NOT NULL,
                target TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                class_id TEXT,
                finding_id INTEGER,
                payload TEXT NOT NULL,
                raw_evidence_id INTEGER,
                created_at TEXT NOT NULL,
                tags TEXT NOT NULL DEFAULT '[]',
                processed_by TEXT NOT NULL DEFAULT '[]'
            )
        """)
        self.con.execute("CREATE INDEX IF NOT EXISTS idx_evidence_event_hunt ON evidence_event(hunt_id)")
        self.con.execute("CREATE INDEX IF NOT EXISTS idx_evidence_event_kind ON evidence_event(kind)")
        self.con.execute("CREATE INDEX IF NOT EXISTS idx_evidence_event_target ON evidence_event(target)")
        self.con.execute("CREATE INDEX IF NOT EXISTS idx_evidence_event_class ON evidence_event(class_id)")
        self.con.execute("CREATE INDEX IF NOT EXISTS idx_evidence_event_created ON evidence_event(created_at)")
        self.con.commit()

    def publish(
        self,
        kind: str,
        source_agent: str,
        target: str,
        endpoint: str,
        payload: dict[str, Any],
        class_id: str | None = None,
        finding_id: int | None = None,
        raw_evidence_id: int | None = None,
        tags: list[str] | None = None,
    ) -> str:
        """Publish an evidence event to the bus.

        Returns:
            event_id
        """
        event_id = f"evt_{uuid4().hex[:16]}"
        now = utcnow_iso()

        event = EvidenceEvent(
            event_id=event_id,
            kind=kind,
            source_agent=source_agent,
            hunt_id=self.hunt_id,
            target=target,
            endpoint=endpoint,
            class_id=class_id,
            finding_id=finding_id,
            payload=payload,
            raw_evidence_id=raw_evidence_id,
            created_at=now,
            tags=tags or [],
        )

        # Persist to database
        self.con.execute(
            """
            INSERT INTO evidence_event
            (event_id, kind, source_agent, hunt_id, target, endpoint, class_id,
             finding_id, payload, raw_evidence_id, created_at, tags)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                event.kind,
                event.source_agent,
                event.hunt_id,
                event.target,
                event.endpoint,
                event.class_id,
                event.finding_id,
                json.dumps(event.payload),
                event.raw_evidence_id,
                event.created_at,
                json.dumps(event.tags),
            ),
        )
        self.con.commit()

        # Notify subscribers
        self._notify_subscribers(event)

        return event_id

    def subscribe(
        self,
        subscriber_id: str,
        filter_fn: Callable[[EvidenceEvent], bool],
        callback: Callable[[EvidenceEvent], None],
    ) -> None:
        """Subscribe to evidence events.

        Args:
            subscriber_id: Unique identifier for the subscriber
            filter_fn: Function that returns True for events of interest
            callback: Function to call with matching events
        """
        with self._lock:
            self._subscriptions.append(Subscription(subscriber_id, filter_fn, callback))

    def unsubscribe(self, subscriber_id: str) -> None:
        """Unsubscribe a subscriber."""
        with self._lock:
            self._subscriptions = [s for s in self._subscriptions if s.subscriber_id != subscriber_id]

    def _notify_subscribers(self, event: EvidenceEvent) -> None:
        """Notify all matching subscribers."""
        with self._lock:
            for sub in self._subscriptions:
                if sub.filter_fn(event):
                    try:
                        sub.callback(event)
                    except Exception:
                        # Don't let subscriber errors break the bus
                        pass

    def query_events(
        self,
        kind: str | None = None,
        target: str | None = None,
        endpoint: str | None = None,
        class_id: str | None = None,
        source_agent: str | None = None,
        since: str | None = None,
        limit: int = 100,
    ) -> list[EvidenceEvent]:
        """Query evidence events with filters."""
        sql = "SELECT * FROM evidence_event WHERE hunt_id = ?"
        params: list[Any] = [self.hunt_id]

        if kind:
            sql += " AND kind = ?"
            params.append(kind)
        if target:
            sql += " AND target = ?"
            params.append(target)
        if endpoint:
            sql += " AND endpoint = ?"
            params.append(endpoint)
        if class_id:
            sql += " AND class_id = ?"
            params.append(class_id)
        if source_agent:
            sql += " AND source_agent = ?"
            params.append(source_agent)
        if since:
            sql += " AND created_at >= ?"
            params.append(since)

        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        rows = self.con.execute(sql, params).fetchall()
        events = []
        for row in rows:
            payload = json.loads(row["payload"]) if row["payload"] else {}
            tags = json.loads(row["tags"]) if row["tags"] else []
            events.append(EvidenceEvent(
                event_id=row["event_id"],
                kind=row["kind"],
                source_agent=row["source_agent"],
                hunt_id=row["hunt_id"],
                target=row["target"],
                endpoint=row["endpoint"],
                class_id=row["class_id"],
                finding_id=row["finding_id"],
                payload=payload,
                raw_evidence_id=row["raw_evidence_id"],
                created_at=row["created_at"],
                tags=tags,
            ))
        return events

    def get_events_for_class(self, class_id: str, since: str | None = None) -> list[EvidenceEvent]:
        """Get all evidence events for a vulnerability class."""
        return self.query_events(class_id=class_id, since=since)

    def get_events_for_endpoint(self, endpoint: str, since: str | None = None) -> list[EvidenceEvent]:
        """Get all evidence events for an endpoint."""
        return self.query_events(endpoint=endpoint, since=since)

    def get_new_evidence_since(self, subscriber_id: str, since: str) -> list[EvidenceEvent]:
        """Get new evidence since a timestamp for a subscriber.

        This is used by agents that poll rather than subscribe via callback.
        """
        sql = """
            SELECT * FROM evidence_event
            WHERE hunt_id = ? AND created_at > ? AND json_array_length(processed_by) = 0
            ORDER BY created_at
        """
        rows = self.con.execute(sql, (self.hunt_id, since)).fetchall()
        events = []
        for row in rows:
            payload = json.loads(row["payload"]) if row["payload"] else {}
            tags = json.loads(row["tags"]) if row["tags"] else []
            events.append(EvidenceEvent(
                event_id=row["event_id"],
                kind=row["kind"],
                source_agent=row["source_agent"],
                hunt_id=row["hunt_id"],
                target=row["target"],
                endpoint=row["endpoint"],
                class_id=row["class_id"],
                finding_id=row["finding_id"],
                payload=payload,
                raw_evidence_id=row["raw_evidence_id"],
                created_at=row["created_at"],
                tags=tags,
            ))
        return events

    def mark_processed(self, event_id: str, subscriber_id: str) -> None:
        """Mark an event as processed by a subscriber."""
        self.con.execute(
            "UPDATE evidence_event SET processed_by = json_insert(processed_by, '$[#]', ?) WHERE event_id = ?",
            (subscriber_id, event_id),
        )
        self.con.commit()

    def get_summary(self) -> dict[str, Any]:
        """Get a summary of evidence events for this hunt."""
        counts = self.con.execute(
            "SELECT kind, COUNT(*) as c FROM evidence_event WHERE hunt_id = ? GROUP BY kind",
            (self.hunt_id,),
        ).fetchall()
        by_class = self.con.execute(
            "SELECT class_id, COUNT(*) as c FROM evidence_event WHERE hunt_id = ? AND class_id IS NOT NULL GROUP BY class_id",
            (self.hunt_id,),
        ).fetchall()
        by_agent = self.con.execute(
            "SELECT source_agent, COUNT(*) as c FROM evidence_event WHERE hunt_id = ? GROUP BY source_agent",
            (self.hunt_id,),
        ).fetchall()
        total = self.con.execute(
            "SELECT COUNT(*) as c FROM evidence_event WHERE hunt_id = ?",
            (self.hunt_id,),
        ).fetchone()["c"]

        return {
            "total_events": total,
            "by_kind": {row["kind"]: row["c"] for row in counts},
            "by_class": {row["class_id"]: row["c"] for row in by_class},
            "by_agent": {row["source_agent"]: row["c"] for row in by_agent},
        }


def create_evidence_bus(con: sqlite3.Connection, hunt_id: str) -> EvidenceBus:
    """Factory function to create an EvidenceBus."""
    return EvidenceBus(con, hunt_id)