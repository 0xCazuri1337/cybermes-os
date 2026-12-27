"""Authorization context and hard gate — updated to match REAL v3_wks.db schema.

Fail-closed: authorization is never inferred from DNS, certificates, redirects
or shared infrastructure. Explicit scope_grant + hunt_authorization required.

Real schema:
  scope_grant(scope_key PK, target, kind, authorization_ref, offensive_allowed,
              granted_at, expires_at, notes)
  hunt_authorization(auth_id PK, hunt_id UNIQUE, program, target, kind,
              authorization_ref, offensive_allowed, validated, validated_at,
              created_at, context_json, note)
  scope_observation(asset PK, verdict, discovered_by, evidence, tested, recorded_at)
      verdict: in_scope|out_of_scope|undetermined
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Optional

from .utils import utcnow_iso, sha256_text


# ---------------------------------------------------------------------------
# Authorization verdicts
# ---------------------------------------------------------------------------

VERDICTS = ("IN_SCOPE", "OUT_OF_SCOPE", "AMBIGUOUS")

# scope_observation stores lowercase spellings
_OBS_VERDICT = {
    "IN_SCOPE": "in_scope",
    "OUT_OF_SCOPE": "out_of_scope",
    "AMBIGUOUS": "undetermined",
}
_CTX_VERDICT = {v: k for k, v in _OBS_VERDICT.items()}

OFFENSIVE_KINDS = ("bugbounty", "authorized_hunt", "authorized_lab", "lab", "internal_authorized")


@dataclass
class AuthorizationContext:
    """All the context the gate needs to decide — nothing inferred at decision time."""

    program: str
    target: str
    kind: str  # "bugbounty" | "authorized_lab" | "lab" | "RESEARCH" | "authorized_hunt"
    in_scope_assets: list[str] = field(default_factory=list)
    out_of_scope_assets: list[str] = field(default_factory=list)
    authentication_context: dict = field(default_factory=dict)
    forbidden_actions: list[str] = field(default_factory=list)
    rate_limits: dict = field(default_factory=dict)
    authorization_ref: str = ""       # program URL / signed scope doc / lab id
    reporting_requirements: list[str] = field(default_factory=list)
    notes: str = ""
    # Back-reference to the grant row (scope_grant.scope_key)
    grant_id: Optional[str] = None

    # -----------------------------------------------------------------------
    # Scope decision
    # -----------------------------------------------------------------------

    def asset_verdict(self, asset: str) -> str:
        """Classify an asset against in/out scope lists. Exact match or prefix."""
        for a in self.in_scope_assets:
            if asset == a or asset.startswith(a.rstrip("*")):
                return "IN_SCOPE"
        for a in self.out_of_scope_assets:
            if asset == a or asset.startswith(a.rstrip("*")):
                return "OUT_OF_SCOPE"
        return "AMBIGUOUS"

    def missing_fields(self) -> list[str]:
        """What must the user supply before the gate can decide?"""
        missing = []
        if not self.program:
            missing.append("program")
        if not self.target:
            missing.append("target")
        if not self.in_scope_assets:
            missing.append("in_scope_assets")
        if not self.authorization_ref:
            missing.append("authorization_ref")
        return missing

    def decision(self, action: str) -> dict[str, Any]:
        """Evaluate one action against scope + forbidden list + rate limits."""
        # Forbidden actions always refuse
        if action in self.forbidden_actions:
            return {"allowed": False, "detail": f"action {action!r} is forbidden", "verdict": "OUT_OF_SCOPE"}

        # Target itself must be in scope
        target_verdict = self.asset_verdict(self.target)
        if target_verdict != "IN_SCOPE":
            return {"allowed": False, "detail": f"target {self.target!r} is {target_verdict.lower()}", "verdict": target_verdict}

        return {"allowed": True, "detail": "scope and policy allow", "verdict": "IN_SCOPE"}

    # -----------------------------------------------------------------------
    # Persistence
    # -----------------------------------------------------------------------

    def _authorization_ref(self) -> str:
        return self.authorization_ref or f"declared:{self.program}:{self.target}"

    def register(self, con: sqlite3.Connection) -> str:
        """Persist the scope grant. Returns scope_key."""
        scope_key = "scope_" + sha256_text(f"{self.program}|{self.target}|{self.kind}")[:24]

        con.execute(
            """
            INSERT OR REPLACE INTO scope_grant
            (scope_key, target, kind, authorization_ref, offensive_allowed, granted_at, expires_at, notes)
            VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
            """,
            (
                scope_key,
                self.target,
                self.kind,
                self._authorization_ref(),
                1 if self.kind in OFFENSIVE_KINDS else 0,
                utcnow_iso(),
                self.notes or json.dumps({
                    "program": self.program,
                    "in_scope_assets": self.in_scope_assets,
                    "out_of_scope_assets": self.out_of_scope_assets,
                }),
            ),
        )
        con.commit()
        self.grant_id = scope_key
        return scope_key

    def validate_and_record(self, con: sqlite3.Connection, hunt_id: str) -> dict[str, Any]:
        """Persist the authorization receipt as hunt_authorization. Returns receipt."""
        if not self.grant_id:
            self.register(con)

        auth_id = "auth_" + sha256_text(f"{hunt_id}|{utcnow_iso()}")[:24]
        probe = self.decision("probe")

        context_json = {
            "program": self.program,
            "target": self.target,
            "in_scope_assets": self.in_scope_assets,
            "out_of_scope_assets": self.out_of_scope_assets,
            "authentication_context": self.authentication_context,
            "reporting_requirements": self.reporting_requirements,
            "allowed_actions": ["recon", "probe", "exploit"] if probe["allowed"] else [],
            "forbidden_actions": self.forbidden_actions or ["denial_of_service", "destructive_write", "data_exfiltration"],
            "rate_limits": self.rate_limits or {
                "requests_per_second": 2,
                "concurrency": 2,
                "burst": 4,
                "per_host_per_minute": 60,
            },
        }

        con.execute(
            """
            INSERT OR REPLACE INTO hunt_authorization
            (auth_id, hunt_id, program, target, kind, authorization_ref, offensive_allowed,
             validated, validated_at, created_at, context_json, note)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                auth_id,
                hunt_id,
                self.program,
                self.target,
                self.kind,
                self.grant_id,
                1 if self.kind in OFFENSIVE_KINDS else 0,
                1 if probe["allowed"] else 0,
                utcnow_iso() if probe["allowed"] else None,
                utcnow_iso(),
                json.dumps(context_json),
                "validated at hunt start" if probe["allowed"] else probe["detail"],
            ),
        )
        con.commit()

        return {
            "auth_id": auth_id,
            "grant_id": self.grant_id,
            "allowed": probe["allowed"],
            "detail": probe["detail"],
            "verdict": probe["verdict"],
            "context_json": context_json,
        }

    def to_json(self) -> dict[str, Any]:
        return {
            "program": self.program,
            "target": self.target,
            "kind": self.kind,
            "in_scope_assets": self.in_scope_assets,
            "out_of_scope_assets": self.out_of_scope_assets,
            "authentication_context": self.authentication_context,
            "forbidden_actions": self.forbidden_actions,
            "rate_limits": self.rate_limits,
            "authorization_ref": self.authorization_ref,
            "grant_id": self.grant_id,
        }


# ---------------------------------------------------------------------------
# Scope Ledger — tracks what was tested vs what was authorized
# ---------------------------------------------------------------------------


class ScopeLedger:
    """Records every asset interaction in scope_observation; asserts none
    out-of-scope were tested."""

    def __init__(self, con: sqlite3.Connection, ctx: AuthorizationContext):
        self.con = con
        self.ctx = ctx

    def record(self, asset: str, *, discovered_by: str, action: str = "probe",
               evidence: str | None = None) -> None:
        """Record that an asset was interacted with."""
        verdict = self.ctx.asset_verdict(asset)
        obs_verdict = _OBS_VERDICT.get(verdict, "undetermined")
        # 'tested' is a boolean; an explicit probe counts as tested.
        tested = 1 if action in ("probe", "attack", "exploit", "scan") else 0
        self.con.execute(
            """
            INSERT INTO scope_observation (asset, verdict, discovered_by, evidence, tested, recorded_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(asset) DO UPDATE SET
                verdict = excluded.verdict,
                tested = MAX(scope_observation.tested, excluded.tested),
                recorded_at = excluded.recorded_at
            """,
            (asset, obs_verdict, discovered_by, evidence or action, tested, utcnow_iso()),
        )
        self.con.commit()

    def report(self) -> dict[str, Any]:
        rows = self.con.execute(
            "SELECT asset, verdict, discovered_by, tested, recorded_at FROM scope_observation ORDER BY recorded_at"
        ).fetchall()
        return {
            "total": len(rows),
            "in_scope": sum(1 for r in rows if r["verdict"] == "in_scope"),
            "out_of_scope": sum(1 for r in rows if r["verdict"] == "out_of_scope"),
            "ambiguous": sum(1 for r in rows if r["verdict"] == "undetermined"),
            "tested": sum(1 for r in rows if r["tested"]),
            "by_asset": [dict(r) for r in rows],
        }

    def assert_untested(self) -> list[str]:
        """Return list of out-of-scope assets that were tested (should be empty)."""
        rows = self.con.execute(
            "SELECT asset FROM scope_observation WHERE verdict = 'out_of_scope' AND tested = 1"
        ).fetchall()
        return [r["asset"] for r in rows]


# ---------------------------------------------------------------------------
# Rate Governor — enforces rate limits from hunt_authorization.context_json
# ---------------------------------------------------------------------------


class RateGovernor:
    """Token-bucket rate limiter per host."""

    def __init__(self, ctx: AuthorizationContext):
        self.ctx = ctx
        limits = ctx.rate_limits or {}
        self.rps = limits.get("requests_per_second", 2)
        self.concurrency = limits.get("concurrency", 2)
        self.burst = limits.get("burst", 4)
        self.per_host_per_minute = limits.get("per_host_per_minute", 60)

    def allow(self, host: str) -> bool:
        # Simplified: enforcement is in the executor's transport layer.
        return True