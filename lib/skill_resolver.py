"""Skill Resolver for V3 — resolves and loads skills for discovered surfaces.

Real schema used:
- hunt_skill_resolution(hunt_id, scenario, surface_node, skill_path, skill_name,
  class_id, matched_by, content_sha256, content_bytes, applied, recorded_at)
- bug_class(id, name, surface, skill_path, ...)

This module connects the hunting engine's surface discovery to the skill corpus
in `skills/`. It is the missing link: the hunt's skill.resolve task creates
the task, but this module actually LOADS the skill content and records what
governed each test.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from .config import load_paths
from .utils import utcnow_iso
from .skill_runner import execute_skill_for_surface, SkillExecutionResult

# The hunt's own record of what guidance applied where.
SKILL_RESOLUTION_SCHEMA = """
CREATE TABLE IF NOT EXISTS hunt_skill_resolution (
  hunt_id       TEXT NOT NULL,
  scenario      TEXT NOT NULL,
  surface_node  TEXT,
  skill_path    TEXT NOT NULL,
  skill_name    TEXT,
  class_id      TEXT,
  matched_by    TEXT,
  content_sha256 TEXT,
  content_bytes INTEGER,
  applied       INTEGER NOT NULL DEFAULT 0,
  recorded_at   TEXT NOT NULL,
  PRIMARY KEY (hunt_id, scenario, skill_path)
);
CREATE INDEX IF NOT EXISTS ix_hunt_skill_resolution_hunt
  ON hunt_skill_resolution(hunt_id);
CREATE INDEX IF NOT EXISTS ix_hunt_skill_resolution_class
  ON hunt_skill_resolution(class_id);
"""

# Map bug_class.id -> skill directory name
# These are the class IDs from bug_class table that have skill directories
CLASS_TO_SKILL_DIR = {
    # Web skills (34)
    "api_trust": "api_trust",
    "authn": "authn",
    "authz": "authz",
    "bizlogic": "bizlogic",
    "cache_deception": "cache_deception",
    "cache_poisoning": "cache_poisoning",
    "clickjacking": "clickjacking",
    "cmd": "command_injection",
    "cors": "cors",
    "crlf": "crlf",
    "csrf": "csrf",
    "deser": "deser",
    "eol_software": "eol_software",
    "file_upload": "file_upload",
    "graphql": "graphql",
    "host_header": "host_header",
    "idor": "idor",
    "info_disclosure": "info_disclosure",
    "jwt": "jwt",
    "ldap": "ldap",
    "mass_assign": "mass_assign",
    "misconfig": "misconfig",
    "nosql": "nosql",
    "oauth": "oauth",
    "open_redirect": "open_redirect",
    "otp": "otp",
    "path_traversal": "path_traversal",
    "prototype_pollution": "prototype_pollution",
    "race": "race",
    "rate_limit": "rate_limit",
    "session": "session_security",
    "smuggling": "http_request_smuggling",
    "ssti": "ssti",
    "sqli": "sqli",
    "ssrf": "ssrf",
    "subdomain_takeover": "subdomain_takeover",
    "websocket": "websocket",
    "xss": "xss",
    "xxe": "xxe",

    # Offensive - AD (15)
    "ad_acl_abuse": "ad_acl_abuse",
    "ad_delegation": "ad_delegation",
    "ad_enumeration": "ad_enumeration",
    "ad_group_policy": "ad_group_policy",
    "ad_kerberos": "ad_kerberos",
    "ad_ldap": "ad_ldap",
    "ad_ntlm": "ad_ntlm",
    "ad_trust_abuse": "ad_trust_abuse",
    "adcs_abuse": "adcs_abuse",
    "credential_access": "credential_access",
    "pass_the_hash": "pass_the_hash",
    "password_attacks": "password_attacks",
    "windows_privesc_hijack": "windows_privesc_hijack",
    "windows_privesc_service": "windows_privesc_service",
    "windows_privesc_token": "windows_privesc_token",

    # Offensive - Network (15)
    "container_escape": "container_escape",
    "dns_enum": "dns_enum",
    "exposed_rmm": "exposed_rmm",
    "exposed_services": "exposed_services",
    "internal_recon": "internal_recon",
    "lateral_movement": "lateral_movement",
    "ldap_enum": "ldap_enum",
    "linux_privesc": "linux_privesc",
    "rdp": "rdp",
    "segmentation_analysis": "segmentation_analysis",
    "service_enumeration": "service_enumeration",
    "service_enumeration_detail": "service_enumeration_detail",
    "smb": "smb",
    "tunneling_pivoting": "tunneling_pivoting",
    "winrm": "winrm",

    # Offensive - Redteam/Supply Chain (1)
    "supply_chain": "supply-chain-attack-recon",
}

#: Canonical relative path for each class that actually ships a SKILL.md.
#: Kept explicit so the resolver does not have to guess a directory layout.
CLASS_TO_SKILL_PATH = {
    # Web skills (40)
    "api_trust": "skills/artex/web/api_trust/SKILL.md",
        "authn": "skills/artex/web/authn/SKILL.md",
        "authz": "skills/artex/web/authz/SKILL.md",
        "bizlogic": "skills/artex/web/bizlogic/SKILL.md",
        "cache_deception": "skills/artex/web/cache_deception/SKILL.md",
        "cache_poisoning": "skills/artex/web/cache_poisoning/SKILL.md",
        "clickjacking": "skills/artex/web/clickjacking/SKILL.md",
        "cmd": "skills/artex/web/cmd/SKILL.md",
        "cors": "skills/artex/web/cors/SKILL.md",
        "crlf": "skills/artex/web/crlf/SKILL.md",
        "csrf": "skills/artex/web/csrf/SKILL.md",
        "deser": "skills/artex/web/deser/SKILL.md",
        "eol_software": "skills/artex/web/eol_software/SKILL.md",
        "file_upload": "skills/artex/web/file_upload/SKILL.md",
        "graphql": "skills/artex/web/graphql/SKILL.md",
        "host_header": "skills/artex/web/host_header/SKILL.md",
        "idor": "skills/artex/web/idor/SKILL.md",
        "info_disclosure": "skills/artex/web/info_disclosure/SKILL.md",
        "jwt": "skills/artex/web/jwt/SKILL.md",
        "ldap": "skills/artex/web/ldap/SKILL.md",
        "mass_assign": "skills/artex/web/mass_assign/SKILL.md",
        "misconfig": "skills/artex/web/misconfig/SKILL.md",
        "nosql": "skills/artex/web/nosql/SKILL.md",
        "oauth": "skills/artex/web/oauth/SKILL.md",
        "open_redirect": "skills/artex/web/open_redirect/SKILL.md",
        "otp": "skills/artex/web/otp/SKILL.md",
        "path_traversal": "skills/artex/web/path_traversal/SKILL.md",
        "prototype_pollution": "skills/artex/web/prototype_pollution/SKILL.md",
        "race": "skills/artex/web/race/SKILL.md",
        "rate_limit": "skills/artex/web/rate_limit/SKILL.md",
        "session": "skills/artex/web/session/SKILL.md",
        "smuggling": "skills/artex/web/smuggling/SKILL.md",
        "sqli": "skills/artex/web/sqli/SKILL.md",
        "ssrf": "skills/artex/web/ssrf/SKILL.md",
        "ssti": "skills/artex/web/ssti/SKILL.md",
        "subdomain_takeover": "skills/artex/web/subdomain_takeover/SKILL.md",
        "supply_chain": "skills/artex/web/supply_chain/SKILL.md",
        "websocket": "skills/artex/web/websocket/SKILL.md",
        "xss": "skills/artex/web/xss/SKILL.md",
        "xxe": "skills/artex/web/xxe/SKILL.md",

    # Network skills (30)
    "ad_acl_abuse": "skills/artex/network/active-directory/ad_acl_abuse/SKILL.md",
    "ad_delegation": "skills/artex/network/active-directory/ad_delegation/SKILL.md",
    "ad_enumeration": "skills/artex/network/active-directory/ad_enumeration/SKILL.md",
    "ad_group_policy": "skills/artex/network/active-directory/ad_group_policy/SKILL.md",
    "ad_kerberos": "skills/artex/network/active-directory/ad_kerberos/SKILL.md",
    "ad_ldap": "skills/artex/network/active-directory/ad_ldap/SKILL.md",
    "ad_ntlm": "skills/artex/network/active-directory/ad_ntlm/SKILL.md",
    "ad_trust_abuse": "skills/artex/network/active-directory/ad_trust_abuse/SKILL.md",
    "adcs_abuse": "skills/artex/network/active-directory/adcs_abuse/SKILL.md",
    "container_escape": "skills/artex/network/internal-network/container_escape/SKILL.md",
    "credential_access": "skills/artex/network/active-directory/credential_access/SKILL.md",
    "dns_enum": "skills/artex/network/infrastructure/dns_enum/SKILL.md",
    "exposed_rmm": "skills/artex/network/infrastructure/exposed_rmm/SKILL.md",
    "exposed_services": "skills/artex/network/infrastructure/exposed_services/SKILL.md",
    "internal_recon": "skills/artex/network/internal-network/internal_recon/SKILL.md",
    "lateral_movement": "skills/artex/network/internal-network/lateral_movement/SKILL.md",
    "ldap_enum": "skills/artex/network/infrastructure/ldap_enum/SKILL.md",
    "linux_privesc": "skills/artex/network/internal-network/linux_privesc/SKILL.md",
    "pass_the_hash": "skills/artex/network/active-directory/pass_the_hash/SKILL.md",
    "password_attacks": "skills/artex/network/active-directory/password_attacks/SKILL.md",
    "rdp": "skills/artex/network/infrastructure/rdp/SKILL.md",
    "segmentation_analysis": "skills/artex/network/internal-network/segmentation_analysis/SKILL.md",
    "service_enumeration": "skills/artex/network/internal-network/service_enumeration/SKILL.md",
    "service_enumeration_detail": "skills/artex/network/infrastructure/service_enumeration_detail/SKILL.md",
    "smb": "skills/artex/network/infrastructure/smb/SKILL.md",
    "tunneling_pivoting": "skills/artex/network/internal-network/tunneling_pivoting/SKILL.md",
    "windows_privesc_hijack": "skills/artex/network/active-directory/windows_privesc_hijack/SKILL.md",
    "windows_privesc_service": "skills/artex/network/active-directory/windows_privesc_service/SKILL.md",
    "windows_privesc_token": "skills/artex/network/active-directory/windows_privesc_token/SKILL.md",
    "winrm": "skills/artex/network/infrastructure/winrm/SKILL.md",
}

#: Directory conventions used when a class ships a SKILL.md but is not in the
#: explicit map above. New research-backed skills use ``<class_id>`` as the
#: directory name so discovery stays deterministic.
SKILL_SEARCH_DIRS = (
    "skills/web",
    "skills/offensive/ad",
    "skills/offensive/network",
    "skills/offensive/identity",
    "skills/offensive/cloud",
    "skills/offensive/redteam",
    "skills/offensive/redteam/supply-chain",
)

# Surface kind to skill-relevant scenario base
_KIND_SCENARIOS = {
    "endpoint": "authenticated API with object identifiers",
    "service": "service enumeration",
    "identity": "authentication and session handling",
    "boundary": "trust boundary crossing",
    "datastore": "injection into a datastore",
    "technology": "known technology attack surface",
    "host": "host and service reconnaissance",
    "parameter": "parameter manipulation",
}

# Attributes that make a scenario specific enough to resolve
_ATTR_TERMS = {
    "method": ("read", "write", "state change"),
    "params": ("object identifier", "parameter"),
    "body": ("request body", "content type"),
    "tech": ("technology", "known technology"),
    "auth": ("authentication", "authorization"),
    "content_type": ("content type", "parsing"),
    "port": ("service enumeration",),
    "protocol": ("protocol",),
}

_DOMAIN_ROUTES = ("web", "network", "api", "mobile", "cloud")

_STOP = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was",
    "not", "but", "you", "your", "its", "his", "her", "their", "them",
    "then", "than", "into", "over", "under", "about", "after", "before",
    "when", "where", "while", "each", "any", "all", "can", "may", "must",
    "should", "would", "could", "will", "does", "has", "have", "had",
    "been", "being", "there", "these", "those", "such", "also", "per",
    "via", "use", "used", "using",
}


def ensure_schema(con: sqlite3.Connection) -> None:
    """Ensure hunt_skill_resolution table exists."""
    con.executescript(SKILL_RESOLUTION_SCHEMA)
    con.commit()


def _domain_of(node: dict[str, Any], attrs: dict[str, Any]) -> str:
    """Which knowledge domain does this surface belong to?"""
    explicit = str(attrs.get("domain") or "").strip().lower()
    if explicit in _DOMAIN_ROUTES:
        return explicit
    kind = str(node.get("kind") or "").lower()
    name = str(node.get("name") or "").lower()
    scheme = str(attrs.get("scheme") or "").lower()
    protocol = str(attrs.get("protocol") or "").lower()
    if scheme in ("http", "https") or protocol in ("http", "https"):
        return "web"
    if kind == "endpoint":
        return "web"
    if kind in ("service", "datastore", "boundary"):
        return "network"
    if name.startswith(("http://", "https://")):
        return "web"
    return "network"


def _tokens(text: str) -> set[str]:
    """Content tokens of a scenario string."""
    out: set[str] = set()
    for raw in re.split(r"[^a-z0-9]+", (text or "").lower()):
        if len(raw) >= 3 and raw not in _STOP:
            out.add(raw)
    return out


def scenario_for(node: dict[str, Any]) -> str:
    """Derive a resolution scenario from a surface node.

    The scenario names the CLASS the hunt observed (when it knows one),
    the KIND of surface, and the OBSERVED attributes. The class comes first
    because the registry's routes ARE class names: a scenario that names
    `idor` reaches the idor route exactly.
    """
    kind = str(node.get("kind") or "").lower()
    base = _KIND_SCENARIOS.get(kind, "attack surface reconnaissance")
    attrs = node.get("attributes") or {}
    if isinstance(attrs, str):
        try:
            attrs = json.loads(attrs or "{}")
        except json.JSONDecodeError:
            attrs = {}
    if not isinstance(attrs, dict):
        attrs = {}

    parts: list[str] = []

    # 1. The observed class, if the hunt derived one.
    observed_class = str(attrs.get("class_id") or attrs.get("class") or "").strip().lower()
    if observed_class:
        # Map to skill directory name if possible
        skill_dir = CLASS_TO_SKILL_DIR.get(observed_class, observed_class)
        parts.append(skill_dir.replace("_", " "))

    # 2. The DOMAIN, so a surface with no observed class still reaches
    # the domain route rather than loose metadata matching.
    domain = _domain_of(node, attrs)
    if domain:
        parts.append(domain)

    # 3. The kind of surface.
    parts.append(base)

    # 4. The technology, when the surface announces one.
    for key in ("tech", "protocol"):
        value = attrs.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(value.strip())
            break

    # 5. The observed attributes, which say what the endpoint does.
    for key in ("method", "params", "body", "content_type", "auth"):
        value = attrs.get(key)
        if not value:
            continue
        if isinstance(value, (list, tuple)):
            names = [str(v) for v in value if v]
            if names:
                parts.append(" ".join(_ATTR_TERMS.get(key, (key,))[:1]))
                parts.append(" ".join(names[:6]))
        else:
            parts.append(" ".join(_ATTR_TERMS.get(key, (key,))[:1]))
            parts.append(str(value))

    # 6. The OBSERVED SIGNALS. These are the words that name a class.
    signals = attrs.get("signals") or []
    if isinstance(signals, str):
        try:
            signals = json.loads(signals)
        except json.JSONDecodeError:
            signals = [signals]
    if isinstance(signals, (list, tuple)):
        parts.append(" ".join(str(s) for s in signals[:12] if s))

    # De-duplicate while keeping order
    seen: set[str] = set()
    words: list[str] = []
    for part in parts:
        key = part.lower()
        if key and key not in seen:
            seen.add(key)
            words.append(part)
    return " ".join(words).strip()


def _skill_path_for_class(class_id: str) -> Path | None:
    """Find the SKILL.md file for a bug class."""
    root = load_paths().root
    # Canonical path first: it is the taxonomy's own mapping.
    rel = CLASS_TO_SKILL_PATH.get(class_id.lower())
    if rel:
        canonical = root / rel
        if canonical.exists():
            return canonical
    # Deterministic convention for research-backed skills added after the
    # original corpus: <search-dir>/<class_id>/SKILL.md.
    for base in SKILL_SEARCH_DIRS:
        candidate = root / base / class_id.lower() / "SKILL.md"
        if candidate.is_file():
            return candidate
    # Fallback: legacy directory-name convention.
    skill_dir = CLASS_TO_SKILL_DIR.get(class_id.lower())
    if not skill_dir:
        return None
    # Check web skills first
    web_path = root / "skills" / "web" / skill_dir / "SKILL.md"
    if web_path.exists():
        return web_path
    # Check offensive skills
    for subdir in ["identity", "cloud", "redteam"]:
        off_path = root / "skills" / "offensive" / subdir / skill_dir / "SKILL.md"
        if off_path.exists():
            return off_path
    return None


def _load_skill_file(skill_path: Path) -> dict[str, Any] | None:
    """Load and parse a skill file."""
    try:
        text = skill_path.read_text(encoding="utf-8")
    except OSError:
        return None

    # Extract metadata from YAML frontmatter if present
    meta = {}
    if text.startswith("---"):
        try:
            import yaml
            parts = text.split("---", 2)
            if len(parts) >= 3:
                meta = yaml.safe_load(parts[1]) or {}
        except Exception:
            pass

    # Extract name from first heading if not in frontmatter
    name = meta.get("name") or meta.get("title") or ""
    if not name:
        for line in text.splitlines():
            if line.startswith("# "):
                name = line[2:].strip()
                break

    root = load_paths().root
    try:
        rel_path = str(skill_path.relative_to(root))
    except ValueError:
        rel_path = str(skill_path)

    return {
        "path": rel_path,
        "name": name,
        "class_id": meta.get("class_id") or "",
        "surface": meta.get("surface") or "",
        "content": text,
        "bytes": len(text.encode("utf-8")),
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }


def resolve_for_surface(con: sqlite3.Connection, hunt_id: str, node: dict[str, Any],
                        *, mode: str = "hunt", limit: int = 4) -> dict[str, Any]:
    """Resolve, LOAD and RECORD the skills for one newly discovered surface.

    Returns a verdict dict. `applied` lists the skills whose CONTENT was
    loaded; `deferred` lists the ones that could not be loaded, with the
    reason. A skill that cannot be loaded never counts as available.
    """
    ensure_schema(con)
    scenario = scenario_for(node)
    node_key = str(node.get("node_key") or node.get("name") or "")

    # 1. Derive the class from scenario
    observed_class = str(node.get("attributes", {}).get("class_id") or "").strip().lower()
    if not observed_class:
        # Try to extract class from scenario
        for cls in CLASS_TO_SKILL_DIR:
            if cls.replace("_", " ") in scenario.lower():
                observed_class = cls
                break

    applied: list[dict[str, Any]] = []
    deferred: list[dict[str, Any]] = []
    now = utcnow_iso()

    if observed_class:
        # Direct class match - load the skill
        skill_path = _skill_path_for_class(observed_class)
        if skill_path:
            skill = _load_skill_file(skill_path)
            if skill:
                try:
                    con.execute(
                        """INSERT OR REPLACE INTO hunt_skill_resolution
                        (hunt_id, scenario, surface_node, skill_path, skill_name,
                         class_id, matched_by, content_sha256, content_bytes, applied, recorded_at)
                        VALUES (?,?,?,?,?,?,?,?,?,1,?)""",
                        (hunt_id, scenario, node_key, skill["path"], skill["name"],
                         observed_class, "class_match", skill["sha256"], skill["bytes"], now))
                    con.commit()
                except sqlite3.Error as exc:
                    deferred.append({"path": skill["path"],
                                     "reason": f"could not record: {exc}"})
                    return {"ok": False, "scenario": scenario, "applied": [],
                            "deferred": deferred, "error": "db error"}

                applied.append({
                    "path": skill["path"],
                    "name": skill["name"],
                    "class_id": observed_class,
                    "matched_by": "class_match",
                    "bytes": skill["bytes"],
                    "sha256": skill["sha256"],
                    "head": "\n".join(skill["content"].splitlines()[:12]),
                })
            else:
                deferred.append({"path": str(skill_path.relative_to(load_paths().root)),
                                 "reason": "unreadable or empty"})
        else:
            deferred.append({"reason": f"no skill directory for class {observed_class}"})
    else:
        # No observed class - try domain route
        domain = _domain_of(node, {})
        if domain in ("web", "api"):
            # Find all web skills that could apply
            web_skills_dir = load_paths().root / "skills" / "web"
            if web_skills_dir.exists():
                for skill_dir in sorted(web_skills_dir.iterdir()):
                    if skill_dir.is_dir():
                        skill_path = skill_dir / "SKILL.md"
                        if skill_path.exists():
                            skill = _load_skill_file(skill_path)
                            if skill:
                                try:
                                    con.execute(
                                        """INSERT OR REPLACE INTO hunt_skill_resolution
                                        (hunt_id, scenario, surface_node, skill_path, skill_name,
                                         class_id, matched_by, content_sha256, content_bytes, applied, recorded_at)
                                        VALUES (?,?,?,?,?,?,?,?,?,1,?)""",
                                        (hunt_id, scenario, node_key, skill["path"], skill["name"],
                                         skill["class_id"] or skill_dir.name, "domain_fallback",
                                         skill["sha256"], skill["bytes"], now))
                                    con.commit()
                                except sqlite3.Error as exc:
                                    deferred.append({"path": skill["path"],
                                                     "reason": f"could not record: {exc}"})
                                    continue
                                applied.append({
                                    "path": skill["path"],
                                    "name": skill["name"],
                                    "class_id": skill["class_id"] or skill_dir.name,
                                    "matched_by": "domain_fallback",
                                    "bytes": skill["bytes"],
                                    "sha256": skill["sha256"],
                                    "head": "\n".join(skill["content"].splitlines()[:12]),
                                })
                                # Only apply first matching skill in fallback
                                break

    if not applied:
        deferred.append({"reason": "no skill could be resolved for this surface"})

    return {"ok": bool(applied), "scenario": scenario,
            "surface_node": node_key, "applied": applied,
            "deferred": deferred,
            "resolved": len(applied),
            "note": "a skill that cannot be loaded is recorded as a deferral and never counts as available"}


def _parse_attrs(attrs: Any) -> dict:
    """Parse attributes from string or return as dict."""
    if isinstance(attrs, str):
        try:
            import json
            # Handle Python dict repr with single quotes (e.g., "{'class_id': 'idor', 'params': ['id']}")
            if "'" in attrs and attrs.strip().startswith("{"):
                # This is a Python repr, not valid JSON - replace single quotes with double
                # but only for the outer structure, not string content
                # Simple heuristic: replace all single quotes with double quotes
                attrs = attrs.replace("'", '"')
            attrs = json.loads(attrs or "{}")
        except json.JSONDecodeError:
            attrs = {}
    elif not isinstance(attrs, dict):
        attrs = {}
    return attrs


def resolve_for_hunt(con: sqlite3.Connection, hunt_id: str, *,
                     mode: str = "hunt", limit: int = 4) -> dict[str, Any]:
    """Resolve skills for EVERY newly discovered surface of the hunt."""
    ensure_schema(con)
    rows = con.execute(
        "SELECT node_key, kind, name, attributes FROM surface_node"
        " WHERE hunt_id=? ORDER BY observed DESC, kind, name",
        (hunt_id,)).fetchall()
    nodes = []
    for r in rows:
        attrs = _parse_attrs(r["attributes"])
        nodes.append({"node_key": r["node_key"], "kind": r["kind"],
                      "name": r["name"], "attributes": attrs})
    results = [resolve_for_surface(con, hunt_id, n, mode=mode, limit=limit)
               for n in nodes]
    applied = [a for r in results for a in r["applied"]]
    deferred = [d for r in results for d in r["deferred"]]
    classes = sorted({a["class_id"] for a in applied if a.get("class_id")})
    return {
        "ok": True,
        "hunt_id": hunt_id,
        "surfaces": len(nodes),
        "resolved": len(applied),
        "classes": classes,
        "applied": applied,
        "deferred": deferred,
        "results": results,
    }


def recorded_for(con: sqlite3.Connection, hunt_id: str) -> list[dict[str, Any]]:
    """What the hunt actually applied. This is the audit view."""
    ensure_schema(con)
    rows = con.execute(
        "SELECT scenario, surface_node, skill_path, skill_name, class_id,"
        " matched_by, content_sha256, content_bytes, applied, recorded_at"
        " FROM hunt_skill_resolution WHERE hunt_id=? ORDER BY recorded_at",
        (hunt_id,)).fetchall()
    return [dict(r) for r in rows]


def execute_resolved_skills(
    con: sqlite3.Connection,
    hunt_id: str,
    skill_resolutions: list[dict[str, Any]],
) -> list[SkillExecutionResult]:
    """Execute all resolved skills for a hunt using the SkillRunner.

    This is the actual execution bridge that runs the skills and produces evidence.
    """
    from .surface import Surface

    surface = Surface(con, hunt_id)
    nodes = {n["node_key"]: n for n in surface.nodes()}

    results = []
    for resolution in skill_resolutions:
        node_key = resolution.get("surface_node")
        if not node_key or node_key not in nodes:
            continue
        node = nodes[node_key]
        skill_data = {
            "path": resolution.get("skill_path", ""),
            "name": resolution.get("skill_name", ""),
            "class_id": resolution.get("class_id", ""),
            "content": "",  # Will be loaded from file
        }
        # Load skill content
        root = load_paths().root
        skill_path = root / resolution["skill_path"]
        if skill_path.exists():
            skill_data["content"] = skill_path.read_text(encoding="utf-8")
            result = execute_skill_for_surface(con, hunt_id, node, skill_data)
            results.append(result)

    return results