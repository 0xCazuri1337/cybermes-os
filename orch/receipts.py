"""Attempt-bound receipts (W5 / R10, R11, 'Road to 100').

A receipt is the durable record of ONE fixture network call, bound to a
single task attempt. The attempt row is keyed by an insert-only, distinct
``attempt_nonce``; ``claim_hash = sha256(lease_token)`` remains the reference
callers use to find that attempt but is no longer its primary key, so a lease
cannot be rebound to reopen a sealed baseline set. Scope is re-checked before
and after every call; an independent verifier (distinct execution_id AND
performed_by from the claimant) is required for every recorded call. A fence
is final: no new receipt and no rebind is accepted afterwards.

All I/O here is against an injected fixture responder. Nothing in this module
opens a socket. Importing it creates no database.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

MIN_RECEIPTS = 2
MAX_RECEIPTS = 10

_SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS attempts (
  attempt_nonce     TEXT PRIMARY KEY,
  claim_hash        TEXT NOT NULL UNIQUE,
  lease_token       TEXT NOT NULL,
  attempt           INTEGER NOT NULL DEFAULT 1,
  execution_id      TEXT NOT NULL,
  performed_by      TEXT NOT NULL,
  scope_json        TEXT NOT NULL,
  fenced            INTEGER NOT NULL DEFAULT 0,
  created_at        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (
  id                    INTEGER PRIMARY KEY AUTOINCREMENT,
  claim_hash            TEXT NOT NULL,
  seq                   INTEGER NOT NULL,
  scheme                TEXT NOT NULL,
  host                  TEXT NOT NULL,
  effective_port        INTEGER NOT NULL,
  path                  TEXT NOT NULL,
  query                 TEXT NOT NULL,
  request_json          TEXT NOT NULL,
  response_json         TEXT NOT NULL,
  signature             TEXT NOT NULL,
  verifier_execution_id TEXT NOT NULL,
  verifier_performed_by TEXT NOT NULL,
  scope_before_ok       INTEGER NOT NULL,
  scope_after_ok        INTEGER NOT NULL,
  fenced                INTEGER NOT NULL DEFAULT 0,
  captured_at           TEXT NOT NULL,
  UNIQUE(claim_hash, seq)
);
CREATE INDEX IF NOT EXISTS ix_receipts_claim ON receipts(claim_hash);
"""


class ReceiptError(ValueError):
    """A receipt was refused: bad identity, out-of-scope, fenced or over cap."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def claim_hash(lease_token: str) -> str:
    """The attempt key: sha256(lease_token)."""
    return hashlib.sha256(lease_token.encode("utf-8")).hexdigest()


def effective_port(request: dict) -> int:
    """Resolve an explicit port, else the scheme default (http 80/https 443)."""
    port = request.get("port")
    if port is not None:
        return int(port)
    return 443 if str(request.get("scheme", "")).lower() == "https" else 80


def signature(request: dict, response: dict) -> str:
    """A stable fingerprint of the request/response pair."""
    payload = json.dumps(
        {"request": request, "response": response},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _in_scope(host: str, scope: list[str]) -> bool:
    needle = str(host).strip().lower()
    for entry in scope:
        candidate = str(entry).strip().lower()
        if candidate == needle or candidate.split(":", 1)[0] == needle:
            return True
    return False


class ReceiptLedger:
    """Durable receipt store bound to one ``receipts.db`` file (a sandbox)."""

    def __init__(self, db_path: Path | str | None = None):
        if db_path is None:
            raise ReceiptError("an explicit receipts.db path is required")
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.con = sqlite3.connect(str(self.path), timeout=30)
        self.con.row_factory = sqlite3.Row
        self.con.executescript(_SCHEMA)
        self.con.commit()

    def close(self) -> None:
        self.con.close()

    # --------------------------------------------------------------- attempts
    def bind_attempt(self, *, lease_token: str, execution_id: str,
                     performed_by: str, scope: list[str],
                     attempt: int = 1,
                     attempt_nonce: str | None = None) -> dict:
        """Bind ONE attempt. The row key is a fresh nonce, never the lease.

        ``claim_hash`` remains ``sha256(lease_token)`` for callers that key
        receipts by it, but it is no longer the attempt's primary key. Binding
        is insert-only: a lease token cannot be rebound (least of all after a
        fence), so a sealed baseline set can never be reopened or relabelled.
        """
        if not lease_token:
            raise ReceiptError("a lease token is required to bind an attempt")
        ch = claim_hash(lease_token)
        nonce = str(attempt_nonce) if attempt_nonce is not None else secrets.token_hex(16)
        if not nonce:
            raise ReceiptError("an attempt nonce is required")
        existing = self.con.execute(
            "SELECT fenced FROM attempts WHERE claim_hash=?", (ch,)).fetchone()
        if existing is not None:
            if existing["fenced"]:
                raise ReceiptError("a fenced attempt cannot be rebound")
            raise ReceiptError("this lease token is already bound to an attempt")
        try:
            self.con.execute(
                """INSERT INTO attempts
                   (attempt_nonce, claim_hash, lease_token, attempt, execution_id,
                    performed_by, scope_json, fenced, created_at)
                   VALUES (?,?,?,?,?,?,?,0,?)""",
                (nonce, ch, lease_token, int(attempt), execution_id, performed_by,
                 json.dumps(list(scope)), _now()))
            self.con.commit()
        except sqlite3.IntegrityError as exc:
            raise ReceiptError("attempt binding is insert-only") from exc
        return self.attempt(ch)

    def attempt(self, ch: str) -> dict:
        row = self.con.execute(
            "SELECT * FROM attempts WHERE claim_hash=?", (ch,)).fetchone()
        if row is None:
            raise ReceiptError("no such attempt")
        out = dict(row)
        out["scope"] = json.loads(out.pop("scope_json"))
        out["fenced"] = bool(out["fenced"])
        return out

    def set_scope(self, ch: str, scope: list[str]) -> None:
        """Change an attempt's scope (used to model a mid-call revocation)."""
        self.con.execute(
            "UPDATE attempts SET scope_json=? WHERE claim_hash=?",
            (json.dumps(list(scope)), ch))
        self.con.commit()

    # --------------------------------------------------------------- receipts
    def _rows(self, ch: str) -> list[dict]:
        return [dict(r) for r in self.con.execute(
            "SELECT * FROM receipts WHERE claim_hash=? ORDER BY seq", (ch,)
        ).fetchall()]

    def receipts(self, ch: str) -> list[dict]:
        rows = self._rows(ch)
        for r in rows:
            r["request"] = json.loads(r.pop("request_json"))
            r["response"] = json.loads(r.pop("response_json"))
            r["scope_before_ok"] = bool(r["scope_before_ok"])
            r["scope_after_ok"] = bool(r["scope_after_ok"])
            r["fenced"] = bool(r["fenced"])
        return rows

    def execute(self, ch: str, request: dict, responder: Callable[[dict], dict],
                *, verifier: dict) -> dict:
        """Make ONE fixture call and record it, scope-checked on both sides.

        No socket is ever opened: ``responder`` is the sole I/O boundary.
        """
        att = self.attempt(ch)
        if att["fenced"]:
            raise ReceiptError("a fenced attempt cannot accept new receipts")
        if (verifier.get("execution_id") == att["execution_id"]
                or verifier.get("performed_by") == att["performed_by"]):
            raise ReceiptError(
                "verifier shares execution_id/performed_by with the claimant")
        if not _in_scope(request.get("host", ""), att["scope"]):
            raise ReceiptError("target is outside the attempt scope (before call)")

        response = responder(dict(request))

        # Re-check scope AFTER the call, reading it fresh from the ledger.
        scope_after = self.attempt(ch)["scope"]
        if not _in_scope(request.get("host", ""), scope_after):
            raise ReceiptError("target left the attempt scope during the call")

        count = len(self._rows(ch))
        if count >= MAX_RECEIPTS:
            raise ReceiptError(f"an attempt may hold at most {MAX_RECEIPTS} receipts")
        req = dict(request)
        resp = dict(response)
        sig = signature(req, resp)
        self.con.execute(
            """INSERT INTO receipts
               (claim_hash, seq, scheme, host, effective_port, path, query,
                request_json, response_json, signature,
                verifier_execution_id, verifier_performed_by,
                scope_before_ok, scope_after_ok, fenced, captured_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1,1,0,?)""",
            (ch, count + 1, str(req.get("scheme", "")).lower(),
             str(req.get("host", "")), effective_port(req),
             str(req.get("path", "")), str(req.get("query", "")),
             json.dumps(req, sort_keys=True), json.dumps(resp, sort_keys=True),
             sig, verifier.get("execution_id"), verifier.get("performed_by"),
             _now()))
        self.con.commit()
        return self.receipts(ch)[-1]

    # ------------------------------------------------------------------- fence
    def fence(self, ch: str) -> dict:
        """Seal the attempt as a baseline set; enforce the 2-10 bound.

        A fence is final: the attempt cannot be fenced twice and no receipt
        can be added to it afterwards (``execute`` re-checks the flag).
        """
        att = self.attempt(ch)
        if att["fenced"]:
            raise ReceiptError("this attempt is already fenced")
        rows = self._rows(ch)
        if not (MIN_RECEIPTS <= len(rows) <= MAX_RECEIPTS):
            raise ReceiptError(
                f"a fenced baseline needs {MIN_RECEIPTS}-{MAX_RECEIPTS} receipts, "
                f"got {len(rows)}")
        self.con.execute("UPDATE attempts SET fenced=1 WHERE claim_hash=?", (ch,))
        self.con.execute("UPDATE receipts SET fenced=1 WHERE claim_hash=?", (ch,))
        self.con.commit()
        return {"claim_hash": ch, "count": len(rows), "fenced": True}

    # ---------------------------------------------------------------- validate
    def validate(self, ch: str) -> dict:
        """Check the 2-10, same-attempt, scope and independent-verifier rules."""
        try:
            att = self.attempt(ch)
        except ReceiptError:
            return {"ok": False, "count": 0, "reasons": ["no such attempt"]}
        rows = self._rows(ch)
        reasons: list[str] = []
        n = len(rows)
        if not (MIN_RECEIPTS <= n <= MAX_RECEIPTS):
            reasons.append(f"receipt count {n} outside {MIN_RECEIPTS}-{MAX_RECEIPTS}")
        for r in rows:
            if r["claim_hash"] != ch:
                reasons.append("receipt from a different attempt")
            if not (r["scope_before_ok"] and r["scope_after_ok"]):
                reasons.append("scope was not re-checked before and after")
            if (r["verifier_execution_id"] == att["execution_id"]
                    or r["verifier_performed_by"] == att["performed_by"]):
                reasons.append("verifier shares identity with claimant")
        return {"ok": not reasons, "count": n,
                "reasons": sorted(set(reasons))}

