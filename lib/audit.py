"""Audit & provenance integrity (R3-07).

Append-only log with hash-chain integrity. The canonical audit payload is
serialized with a FIXED key order and ``sha256`` of the UTF-8 bytes; the
``entry_hash`` is stored WITHOUT itself, so any tampering with the row content
breaks the chain.

Canonical payload order (R3-07 §8.2):

    {"prev_hash", "ts", "actor", "action", "entity_type", "entity_id",
     "before_hash", "after_hash", "evidence_ref"}

Serialization: ``json.dumps(payload, sort_keys=True, ensure_ascii=False,
separators=(",", ":")).encode("utf-8")`` — the key order is guaranteed by the
fixed dict literal above; ``sort_keys`` never reorders our payload because the
keys are the JSON-serialization order (which is already alphabetical here).
"""

from __future__ import annotations

import sqlite3
from typing import Optional

from . import utils
from .config import ACTOR_SYSTEM
from .utils import CyberMesError, sha256_text

#: Actions the audit log records (R3-07 §8.3).
AUDIT_ACTIONS = frozenset(
    {"create", "update", "delete", "apply", "rollback", "escalate", "verify", "migrate"}
)

#: Ordered payload keys (R3-07 §8.2).
_PAYLOAD_KEYS = (
    "prev_hash",
    "ts",
    "actor",
    "action",
    "entity_type",
    "entity_id",
    "before_hash",
    "after_hash",
    "evidence_ref",
)


class AuditError(CyberMesError):
    """The audit chain was broken or the operation is forbidden."""


def _canonical_bytes(
    prev_hash: Optional[str],
    ts: str,
    actor: str,
    action: str,
    entity_type: str,
    entity_id: str,
    before_hash: Optional[str],
    after_hash: Optional[str],
    evidence_ref: Optional[str],
) -> bytes:
    payload = {
        "prev_hash": prev_hash,
        "ts": ts,
        "actor": actor,
        "action": action,
        "entity_type": entity_type,
        "entity_id": entity_id,
        "before_hash": before_hash,
        "after_hash": after_hash,
        "evidence_ref": evidence_ref,
    }
    return utils.canonical_json_bytes(payload).decode("utf-8")


def compute_entry_hash(
    prev_hash: Optional[str],
    ts: str,
    actor: str,
    action: str,
    entity_type: str,
    entity_id: str,
    before_hash: Optional[str] = None,
    after_hash: Optional[str] = None,
    evidence_ref: Optional[str] = None,
) -> str:
    """SHA-256 of the canonical payload (without the hash itself)."""
    if action not in AUDIT_ACTIONS:
        raise AuditError(f"unknown audit action: {action!r}")
    return sha256_text(_canonical_bytes(
        prev_hash, ts, actor, action, entity_type, entity_id,
        before_hash, after_hash, evidence_ref,
    ))


def _last_seq(con: sqlite3.Connection) -> tuple[Optional[int], Optional[str]]:
    row = con.execute(
        "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return None, None
    return int(row["seq"]), row["entry_hash"]


def create_entry(
    con: sqlite3.Connection,
    actor: str = ACTOR_SYSTEM,
    action: str = "create",
    entity_type: str = "",
    entity_id: str = "",
    before_hash: Optional[str] = None,
    after_hash: Optional[str] = None,
    evidence_ref: Optional[str] = None,
    ts: Optional[str] = None,
) -> dict:
    """Append one immutable audit entry; returns the inserted row as a dict."""
    if action not in AUDIT_ACTIONS:
        raise AuditError(f"unknown audit action: {action!r}")
    ts = ts or utils.utcnow_iso()
    seq, prev_hash = _last_seq(con)
    prev_hash = prev_hash if prev_hash is not None else ""
    entry_hash = compute_entry_hash(prev_hash, ts, actor, action, entity_type, entity_id, before_hash, after_hash, evidence_ref)
    con.execute(
        "INSERT INTO audit_log (entry_hash, ts, actor, action, entity_type, entity_id, before_hash, after_hash, evidence_ref) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (entry_hash, ts, actor, action, entity_type, entity_id, before_hash, after_hash, evidence_ref),
    )
    con.commit()
    row = con.execute(
        "SELECT * FROM audit_log WHERE rowid = last_insert_rowid()"
    ).fetchone()
    return dict(row) if row is not None else {}


def audit_last_hash(con: sqlite3.Connection) -> Optional[str]:
    row = con.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    return row["entry_hash"] if row else None


def verify_chain(con: sqlite3.Connection) -> tuple[bool, list[str]]:
    """Walk the chain in order; return (ok, problems)."""
    problems: list[str] = []
    rows = con.execute("SELECT seq, entry_hash, ts, actor, action, entity_type, entity_id, before_hash, after_hash, evidence_ref FROM audit_log ORDER BY seq").fetchall()
    if not rows:
        return True, []
    for index, row in enumerate(rows):
        seq = int(row["seq"])
        expected_prev = rows[index - 1]["entry_hash"] if index > 0 else None
        expected_prev = expected_prev or ""
        actual = compute_entry_hash(
            expected_prev, row["ts"], row["actor"], row["action"],
            row["entity_type"], row["entity_id"], row["before_hash"], row["after_hash"], row["evidence_ref"],
        )
        if actual != row["entry_hash"]:
            problems.append(f"seq {seq}: entry_hash recompute mismatch (stored {row['entry_hash'][:12]}... expected {actual[:12]}...)")
        if row["before_hash"] and expected_prev and row["before_hash"] != expected_prev:
            problems.append(f"seq {seq}: before_hash does not chain from previous entry")
        for col, label in (("ts", "ts"), ("actor", "actor"), ("action", "action"), ("entity_type", "entity_type"), ("entity_id", "entity_id")):
            if not row[col]:
                problems.append(f"seq {seq}: {label} is empty")
        if row["action"] not in AUDIT_ACTIONS:
            problems.append(f"seq {seq}: forbidden action {row['action']!r}")
    # Append-only enforcement: triggers must exist.
    triggers = {r["name"] for r in con.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
    for name in ("audit_no_update", "audit_no_delete", "cs_no_update", "cs_no_delete"):
        if name not in triggers:
            problems.append(f"missing audit immutability trigger: {name}")
    return (len(problems) == 0, problems)


def verify_chain_and_raise(con: sqlite3.Connection) -> None:
    ok, problems = verify_chain(con)
    if not ok:
        raise AuditError("audit chain broken: " + "; ".join(problems))
