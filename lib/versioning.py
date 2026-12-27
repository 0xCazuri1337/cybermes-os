"""Content-addressed snapshots & versioning (R3-01/04/05/07).

Immutability is enforced by the DB triggers in ``v3_schema.py``; this module
provides the creation/lookup/restore operations on top of ``content_snapshot``.

Rules:
  * every snapshot stores its exact ``content`` plus the hash of that content;
  * ``version = vM.m.p-<sha8>`` where ``<sha8>`` is derived from the stored
    ``content_sha256`` — never from a guessed hash (R2-05);
  * ``item.version`` is NULL for every existing row and is only assigned when a
    matching post-snapshot exists;
  * correcting a mistake is always a *new* snapshot chain, never an update;
  * rollback happens in a new transaction and is recorded in ``rollback_event``
    (see :mod:`autonomous`).
"""

from __future__ import annotations

import sqlite3
from typing import Optional

from . import utils
from .config import ACTOR_SYSTEM
from .utils import CyberMesError, canonical_json_bytes, parse_version, sha256_text

SNAPSHOT_ROW_FIELDS = (
    "id", "target_registry_id", "version", "content_sha256", "content",
    "prev_snapshot_id", "created_at", "actor", "reason",
)


class VersioningError(CyberMesError):
    """A snapshot/version operation failed."""


def snapshot_rows(con: sqlite3.Connection, limit: int = 50) -> list[dict]:
    """Return the newest snapshots (detached from the registry) ordered by id DESC."""
    rows = con.execute(
        f"SELECT {', '.join(SNAPSHOT_ROW_FIELDS)} FROM content_snapshot "
        "ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def latest_snapshot(con: sqlite3.Connection, target_registry_id: str) -> Optional[dict]:
    row = con.execute(
        f"SELECT {', '.join(SNAPSHOT_ROW_FIELDS)} FROM content_snapshot "
        "WHERE target_registry_id = ? ORDER BY id DESC LIMIT 1",
        (target_registry_id,),
    ).fetchone()
    return dict(row) if row is not None else None


def latest_version(con: sqlite3.Connection, target_registry_id: str) -> Optional[str]:
    snapshot = latest_snapshot(con, target_registry_id)
    return snapshot["version"] if snapshot else None


def create_snapshot(
    con: sqlite3.Connection,
    target_registry_id: str,
    content: str,
    content_sha256: str,
    actor: str = ACTOR_SYSTEM,
    reason: Optional[str] = None,
    prev_snapshot_id: Optional[int] = None,
    version: Optional[str] = None,
) -> dict:
    """Append an immutable snapshot; returns the inserted row as a dict."""
    if not utils.SHA256_RE.match(content_sha256 or ""):
        raise VersioningError("content_sha256 must be a full sha256 hex digest")
    if not content:
        raise VersioningError("content must not be empty")
    if version is None:
        version = make_version_from_hash(content_sha256)
    elif not utils.VERSION_RE.match(version):
        raise VersioningError(f"malformed version: {version!r}")
    con.execute(
        "INSERT INTO content_snapshot (target_registry_id, version, content_sha256, content, prev_snapshot_id, created_at, actor, reason) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (target_registry_id, version, content_sha256, content, prev_snapshot_id, utils.utcnow_iso(), actor, reason or ""),
    )
    con.commit()
    return dict(con.execute(
        f"SELECT {', '.join(SNAPSHOT_ROW_FIELDS)} FROM content_snapshot WHERE id = last_insert_rowid()"
    ).fetchone())


def make_version_from_hash(content_sha256: str, major: int = 0, minor: int = 1, patch: int = 0) -> str:
    """vM.m.p-<sha8> — deterministic from the content digest + bump level."""
    for value in (major, minor, patch):
        if not isinstance(value, int) or value < 0:
            raise VersioningError(f"version part must be a non-negative int, got {value!r}")
    return utils.make_version(major, minor, patch, content_sha256)


def snapshot_content(con: sqlite3.Connection, snapshot_id: int) -> Optional[str]:
    row = con.execute(
        "SELECT content FROM content_snapshot WHERE id = ?", (snapshot_id,)
    ).fetchone()
    return row["content"] if row is not None else None


def snapshot_chain(con: sqlite3.Connection, snapshot_id: int) -> list[dict]:
    """The full ancestry of a snapshot, newest first."""
    out: list[dict] = []
    cur = snapshot_id
    while cur is not None:
        row = con.execute(
            f"SELECT {', '.join(SNAPSHOT_ROW_FIELDS)} FROM content_snapshot WHERE id = ?",
            (cur,),
        ).fetchone()
        if row is None:
            break
        out.append(dict(row))
        cur = row["prev_snapshot_id"] if row["prev_snapshot_id"] is not None else None
    return out


def restore_from_snapshot(
    con: sqlite3.Connection,
    snapshot_id: int,
    actor: str = ACTOR_SYSTEM,
    reason: Optional[str] = None,
) -> dict:
    """Restore a previous content as a *new* snapshot (exact rollback).

    Reads the content of *snapshot_id*, hashes it, creates a new snapshot with
    the same content at a fresh version, and returns that new row. The content is
    immutable and is never overwritten in place.
    """
    chain = snapshot_chain(con, snapshot_id)
    if not chain:
        raise VersioningError(f"snapshot not found: {snapshot_id}")
    target = chain[-1]
    content = target["content"]
    digest = sha256_text(content)
    if digest != target["content_sha256"]:
        raise VersioningError(f"stored hash mismatch for snapshot {snapshot_id}")
    new_snapshot = create_snapshot(con, target["target_registry_id"], content, digest, actor, reason)
    return new_snapshot


def compute_version(content_sha256: str, level: str = "patch") -> str:
    """vM.m.p-<sha8> for a content digest using the R2-05 bump level."""
    if level not in ("major", "minor", "patch"):
        raise VersioningError(f"unknown version level: {level!r}")
    return utils.bump_version(None, content_sha256, level)
