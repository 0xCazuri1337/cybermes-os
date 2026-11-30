"""P0 engagement artifacts (spec lines 73-78).

The P0 gate is deliberately a FILE gate as well as a database gate: a scope
grant in `wks.db` says somebody once recorded permission, but the engagement
package is the attestation that THIS engagement was read and agreed. Without it
there is no packet — "no engagement.json, no packet".

The package is three real files in one directory:

  engagement.json    machine-readable program/target/kind/allowed_hosts
  scope.md           human scope statement (must name the same kind)
  authorization.txt  written authorization (must name the same kind)

The sha256 of the sorted allowed hosts and of each artifact is recorded so a
later reviewer can tell whether the package changed. This module is data and
verdicts only: it never opens a socket. The campaign layer owning it is `orch/`,
not `wks/` (which performs research, not active traffic).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ARTIFACTS = ("engagement.json", "scope.md", "authorization.txt")

# Kinds that permit an offensive action. `research_only` and any unknown kind
# permit recognition only, mirroring authz.OFFENSIVE_KINDS.
OFFENSIVE_KINDS = ("bugbounty", "internal_authorized", "lab", "customer")

_ALIASES = {
    "bug_bounty": "bugbounty", "bugbounty": "bugbounty",
    "pen_test": "pentest", "penetration_test": "pentest",
    "penetration_testing": "pentest", "pentest": "pentest",
    "internal_authorized": "internal_authorized", "lab": "lab",
    "customer": "customer", "research_only": "research_only",
}

# Word-boundary matched: "customer" in prose counts but "customer_id" does not.
_KIND_RE = re.compile(
    r"\b(bug[ -]?bounty|pen(?:etration)?[ -]?test(?:ing)?|"
    r"internal[ _-]?authorized|lab|customer|research[ _-]?only)\b",
    re.IGNORECASE)


def normalize_kind(value: str | None) -> str:
    s = re.sub(r"[\s\-]+", "_", (value or "").strip().lower())
    return _ALIASES.get(s, s or "unknown")


def kinds_in(text: str | None) -> list[str]:
    """Distinct engagement kinds named in a document, in order of appearance."""
    found: list[str] = []
    for match in _KIND_RE.findall(text or ""):
        kind = normalize_kind(match)
        if kind not in found:
            found.append(kind)
    return found


def _host(value: str | None) -> str:
    """Normalize a target to the hostname form used in allowed_hosts."""
    s = (value or "").strip().lower()
    s = re.sub(r"^https?://", "", s)
    return s.split("/", 1)[0].split(":", 1)[0].strip(".")


@dataclass
class Engagement:
    root: Path
    kind: str = "unknown"
    program: str = ""
    target: str = ""
    allowed_hosts: list[str] = field(default_factory=list)
    allowed_hosts_hash: str = ""
    artifact_hashes: dict[str, str] = field(default_factory=dict)
    kinds: dict[str, list[str]] = field(default_factory=dict)
    issues: list[str] = field(default_factory=list)

    @property
    def consistent(self) -> bool:
        return not self.issues

    def to_json(self) -> dict[str, Any]:
        return {
            "directory": str(self.root), "kind": self.kind,
            "program": self.program, "target": self.target,
            "allowed_hosts": list(self.allowed_hosts),
            "allowed_hosts_hash": self.allowed_hosts_hash,
            "artifact_hashes": dict(self.artifact_hashes),
            "kinds": {k: list(v) for k, v in self.kinds.items()},
            "consistent": self.consistent, "issues": list(self.issues),
        }


def load(directory: str | Path | None = None) -> Engagement | None:
    """Read a package. `None` means no engagement.json at all."""
    root = Path(directory) if directory is not None else default_directory()
    primary = root / "engagement.json"
    if not primary.is_file():
        return None

    out = Engagement(root=root)
    try:
        data = json.loads(primary.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        out.issues.append(f"engagement.json is unreadable: {exc}")
        return out
    if not isinstance(data, dict):
        out.issues.append("engagement.json must contain an object")
        return out

    out.program = str(data.get("program") or "")
    out.target = str(data.get("target") or "")
    out.kind = normalize_kind(str(data.get("kind") or ""))
    out.kinds["engagement.json"] = [out.kind]
    if out.kind == "unknown":
        out.issues.append("engagement.json names no recognized kind")
    out.artifact_hashes["engagement.json"] = sha256_text(
        json.dumps(data, sort_keys=True, default=str))

    hosts = sorted({str(h).strip().lower()
                    for h in (data.get("allowed_hosts") or []) if str(h).strip()})
    out.allowed_hosts = hosts
    out.allowed_hosts_hash = sha256_text(json.dumps(hosts))

    for name in ("scope.md", "authorization.txt"):
        path = root / name
        if not path.is_file():
            out.issues.append(f"missing engagement artifact: {name}")
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            out.issues.append(f"{name} is unreadable: {exc}")
            continue
        out.artifact_hashes[name] = sha256_text(text)
        found = kinds_in(text)
        out.kinds[name] = found
        if not found:
            out.issues.append(f"{name} names no engagement kind")
        elif len(found) > 1:
            out.issues.append(f"{name} declares conflicting kinds: {found}")
        elif found[0] != out.kind:
            out.issues.append(
                f"{name} kind {found[0]!r} disagrees with "
                f"engagement.json kind {out.kind!r}")
    return out


def default_directory() -> Path:
    """Where the engagement package lives unless a caller overrides it."""
    override = os.environ.get("WKS_ENGAGEMENT_DIR")
    if override:
        return Path(override)
    return Path(os.environ.get("WKS_ROOT", str(Path(__file__).resolve().parent.parent))) / "engagement"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check(con: Any, directory: str | Path | None = None,
          target: str = "") -> dict[str, Any]:
    """The P0 gate. Returns a verdict dict; it never raises for a refusal."""
    eng = load(directory)
    if eng is None:
        return {
            "allowed": False, "engaged": False, "consistent": False,
            "reason": "no engagement artifact: no engagement.json, no packet",
            "directory": str(directory if directory is not None
                             else default_directory()),
        }

    issues = list(eng.issues)
    kinds = {k: list(v) for k, v in eng.kinds.items()}

    # The database is the second witness. `grant_scope` records both a `kind`
    # and an `authorization_ref`; either may carry a kind token, and a token
    # that contradicts the package is as serious as a scope.md contradiction.
    if con is not None and target:
        row = con.execute(
            "SELECT kind, authorization_ref FROM scope_grant "
            "WHERE lower(trim(target))=?", (target.strip().lower(),)
        ).fetchone()
        if row:
            for label, value in (("scope_grant.kind", row["kind"]),
                                 ("scope_grant.authorization_ref",
                                  row["authorization_ref"])):
                found = kinds_in(value or "")
                if found:
                    kinds[label] = found
                    if eng.kind not in found:
                        issues.append(
                            f"{label} kind {found} disagrees with "
                            f"engagement.json kind {eng.kind}")

    # A consistent package can still be the WRONG engagement for this action:
    # a research-only kind cannot authorize a packet, and a host absent from
    # allowed_hosts is outside the engagement whatever the database says.
    if eng.kind not in OFFENSIVE_KINDS:
        issues.append(
            f"engagement kind {eng.kind!r} does not permit offensive work")
    if not eng.allowed_hosts:
        issues.append("engagement declares no allowed_hosts; nothing is in scope")
    elif _host(target) not in eng.allowed_hosts:
        issues.append(
            f"target {target!r} is not in the engagement's allowed_hosts")

    consistent = not issues
    allowed = consistent
    return {
        "allowed": allowed,
        "engaged": True,
        "consistent": consistent,
        "kind": eng.kind,
        "kinds": kinds,
        "allowed_hosts": list(eng.allowed_hosts),
        "allowed_hosts_hash": eng.allowed_hosts_hash,
        "artifact_hashes": dict(eng.artifact_hashes),
        "issues": issues,
        "reason": "; ".join(issues) if issues else None,
        "directory": str(eng.root),
    }
