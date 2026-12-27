"""Evidence + provenance + source independence (R3-03/07/09).

Evidence records live in ``evidence`` (SQLite is authoritative for hashes and
provenance; generated JSON is a projection only). Source independence is a
property of the item's evidence set — the V3 module implements it with the
behavior actually present in the V2 baseline and escalates when the semantics
cannot be confirmed read-only (R3-09).
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Optional

from .sqlite_store import connect, transaction
from .utils import sha256_text

#: Evidence kinds in the baseline `evidence` table.
EVIDENCE_KINDS = ("request", "response", "payload", "log", "screenshot", "repro", "note")

#: Syndication signal: same content hash AND same publisher (same wire text).
#: Its semantics are V2 evidence, not V3 invention (R3-09).
_SYNDICATION_COLS = ("content_hash", "publisher")


@dataclass
class SourceIndependence:
    item_id: int
    n_sources: int = 0
    n_publishers: int = 0
    n_superseded: int = 0
    n_identical_hash: int = 0
    n_authoritative: int = 0
    n_unverified: int = 0
    n_blocked: int = 0
    n_rate_limited: int = 0
    groups: list[dict] = None

    def __post_init__(self):
        self.groups = self.groups or []

    @property
    def independent(self) -> bool:
        """A useful summary: at least two distinct publishers OR one authoritative + one independent."""
        return (self.n_publishers >= 2) or (self.n_authoritative >= 1 and self.n_sources - self.n_authoritative >= 1)


@dataclass
class SourceRef:
    """Readable source record with a canonical authority tier label."""
    source_id: int
    authority_tier: str = "unverifiable"
    access_state: str = "UNVERIFIED"
    authoritative: bool = False


def count_sources(con: sqlite3.Connection, item_id: int) -> int:
    row = con.execute(
        "SELECT COUNT(*) AS n FROM item_source WHERE item_id = ?", (item_id,)
    ).fetchone()
    return int(row["n"])


def n_publishers(con: sqlite3.Connection, item_id: int) -> int:
    row = con.execute(
        "SELECT COUNT(DISTINCT s.publisher) AS n FROM item_source isrc JOIN source s ON s.id = isrc.source_id WHERE isrc.item_id = ?",
        (item_id,),
    ).fetchone()
    return int(row["n"])


def identical_hash_groups(con: sqlite3.Connection, item_id: int) -> list[dict]:
    rows = con.execute(
        "SELECT s.content_hash, COUNT(*) AS n "
        "FROM item_source isrc JOIN source s ON s.id = isrc.source_id "
        "WHERE isrc.item_id = ? AND s.content_hash IS NOT NULL "
        "GROUP BY s.content_hash HAVING n > 1",
        (item_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def syndication_groups(con: sqlite3.Connection, item_id: int) -> list[dict]:
    """Groups sharing identical content_hash AND identical publisher."""
    rows = con.execute(
        "SELECT s.content_hash, s.publisher, COUNT(*) AS n "
        "FROM item_source isrc JOIN source s ON s.id = isrc.source_id "
        "WHERE isrc.item_id = ? AND s.content_hash IS NOT NULL AND s.publisher IS NOT NULL "
        "GROUP BY s.content_hash, s.publisher HAVING n > 1",
        (item_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def source_rows_for_item(con: sqlite3.Connection, item_id: int) -> list[dict]:
    rows = con.execute(
        "SELECT s.id, s.url, s.host, s.publisher, s.source_type, s.authority, s.content_hash, s.access_state, s.access_checked_at "
        "FROM item_source isrc JOIN source s ON s.id = isrc.source_id "
        "WHERE isrc.item_id = ? ORDER BY s.id", (item_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def shred_sources(con: sqlite3.Connection, item_id: int) -> list[SourceRef]:
    """Readable source records with a canonical authority tier label."""
    rows = source_rows_for_item(con, item_id)
    refs = []
    for r in rows:
        tier = _authority_tier(r["authority"])
        refs.append(SourceRef(
            source_id=int(r["id"]),
            authority_tier=tier,
            access_state=r["access_state"] or "UNVERIFIED",
            authoritative=tier == "authoritative",
        ))
    return refs


def _authority_tier(authority: Optional[int]) -> str:
    """Label the V2 authority scale; escalate outside the observed band."""
    if authority is None:
        return "unverifiable"
    if authority in (1, 2):
        return "authoritative"
    if authority == 3:
        return "moderate"
    if authority == 4:
        return "weak"
    return "unverifiable"  # e.g. 0, 5+ — outside the V2 DDL band


def assess_source_independence(con: sqlite3.Connection, item_id: int) -> SourceIndependence:
    """Source independence summary for one knowledge item."""
    n_sources = count_sources(con, item_id)
    n_pub = n_publishers(con, item_id)
    identical = identical_hash_groups(con, item_id)
    synd = syndication_groups(con, item_id)
    refs = shred_sources(con, item_id)
    n_authoritative = sum(1 for r in refs if r.authoritative)
    n_unverified = sum(1 for r in refs if r.authority_tier == "unverifiable")
    n_blocked = sum(1 for r in refs if r.access_state == "BLOCKED")
    n_rate_limited = sum(1 for r in refs if r.access_state == "RATE_LIMITED")
    return SourceIndependence(
        item_id=item_id,
        n_sources=n_sources,
        n_publishers=n_pub,
        n_superseded=len(identical) + n_unverified,
        n_identical_hash=len(identical),
        n_authoritative=n_authoritative,
        n_unverified=n_unverified,
        n_blocked=n_blocked,
        n_rate_limited=n_rate_limited,
        groups=[dict(g) for g in identical + synd],
    )


def provenance_hash(provenance: str, content: str) -> str:
    """Stable provenance fingerprint used when no sha256 exists."""
    return sha256_text(f"{provenance}|{content}")
