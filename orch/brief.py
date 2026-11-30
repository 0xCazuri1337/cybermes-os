"""HUNTER BRIEF + SKILL ATTESTATION GATE (Phase A T2 / R2).

This is the P3 dispatch artifact and its completion gate. A dispatch carries a
NAMED SKILL and the sha256 of the guidance that governed it, a COVERAGE ROW,
a CHECKLIST x/y count, HOST and RATE limits, and an explicit READ-ONLY vs
MUTATING-WITH-SNAPSHOT authorization block. A completion is only acceptable
once an ``attestation.txt`` in the work dir attests that same skill sha256.

The public gate is :func:`verify_completion`; later callers invoke it directly.
This module is deliberately standalone -- no DB, no hooks into shared modules,
no live traffic. It preserves WKS's "research, not intrusion" boundary: the
gate can only REFUSE an unattested or hash-mismatched completion, never grant
permission to act on a target.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

ATTESTATION_FILENAME = "attestation.txt"

_MODES = {
    "read_only": "READ-ONLY",
    "mutating_with_snapshot": "MUTATING-WITH-SNAPSHOT",
}

_FIELD_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_-]*)\s*[:=]\s*(.*?)\s*$")
_ALIASES = {
    "skill": "skill_name",
    "skill_name": "skill_name",
    "sha256": "skill_sha256",
    "skill_sha": "skill_sha256",
    "skill_sha256": "skill_sha256",
}


_SAFE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_REGISTRY = _REPO_ROOT / "runtime" / "registry.json"


def sha256_text(text: str) -> str:
    """sha256 of UTF-8 text, the same digest convention as the registry."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _digest_file(path: Path) -> set[str]:
    """Digests for one skill file, in both hash conventions used by callers.

    Some callers hash raw bytes (``sha256(path.read_bytes())``); the registry
    convention is ``sha256_text`` over UTF-8 text with universal newlines. On
    Windows ``write_text`` stores CRLF, so the two differ for identical skill
    content. Accept both -- neither lets a string copied from the brief pass,
    because the bytes still have to reproduce the digest.
    """
    try:
        raw = path.read_bytes()
    except OSError:
        return set()
    out = {hashlib.sha256(raw).hexdigest()}
    try:
        text = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        out.add(hashlib.sha256(text.encode("utf-8")).hexdigest())
    except UnicodeDecodeError:
        pass
    return out


def _skill_digests(workdir: str | Path, skill_name: str, *,
                   registry_path: str | Path | None = None,
                   skill_roots: tuple[str | Path, ...] = ()
                   ) -> dict[str, set[str]]:
    """Independently hash every trusted copy of the named skill.

    The verifier NEVER accepts a digest supplied by the brief or copied into
    the attestation: it reads the bytes itself. A digest that is only a string
    in a document the hunter can read is self-forgable (review F10); a digest
    reproducible from a skill artifact or the generated registry is evidence
    that the named skill actually exists on disk.
    """
    out: dict[str, set[str]] = {}
    name = str(skill_name or "")
    if not _SAFE_NAME_RE.fullmatch(name) or ".." in name:
        return out

    candidates: list[Path] = []
    for root in (Path(workdir), *(Path(r) for r in (skill_roots or ()))):
        candidates.extend((root / "skills" / f"{name}.md",
                           root / f"{name}.md"))
    for i, p in enumerate(candidates):
        d = _digest_file(p)
        if d:
            out[f"artifact:{i}"] = d

    reg = Path(registry_path) if registry_path else _DEFAULT_REGISTRY
    try:
        data = json.loads(reg.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        data = None
    if isinstance(data, dict):
        reg_root = (reg.parent.parent if reg.name == "registry.json"
                    else reg.parent)
        skills = data.get("skills")
        entries: list[tuple[str, dict[str, Any]]] = []
        if isinstance(skills, dict):
            entries = [(str(k), v) for k, v in skills.items()
                       if isinstance(v, dict)]
        elif isinstance(skills, list):
            entries = [(str(v.get("path") or ""), v) for v in skills
                       if isinstance(v, dict)]
        for key, meta in entries:
            key_name = Path(key).stem
            if str(meta.get("name") or "") != name and key_name != name:
                continue
            rel = str(meta.get("path") or key)
            if not rel or Path(rel).is_absolute() or ".." in rel:
                continue
            d = _digest_file(reg_root / rel)
            if d:
                out[f"registry:{rel}"] = d
    return out


def build_brief(*, task_key: str, skill_name: str, skill_sha256: str,
                coverage_row: str, checklist_done: int, checklist_total: int,
                allowed_hosts: list[str], rate_limit_rps: float | int = 1,
                mode: str = "read_only", scope_ref: str | None = None,
                hypothesis_key: str | None = None) -> dict[str, Any]:
    """Build a structured brief. Light well-formedness validation only."""
    if mode not in _MODES:
        raise ValueError(f"unknown brief mode {mode!r}; known: {sorted(_MODES)}")
    if checklist_total < 0 or not 0 <= checklist_done <= checklist_total:
        raise ValueError("CHECKLIST x/y out of range")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", str(skill_sha256)):
        raise ValueError("skill_sha256 must be a 64-char hex digest")
    hosts = [str(h).strip() for h in (allowed_hosts or []) if str(h).strip()]
    if not hosts:
        raise ValueError("a brief must name at least one allowed host")
    if not (0 < float(rate_limit_rps) <= 1):
        raise ValueError("rate_limit_rps must be > 0 and <= 1 (req/s/host)")
    return {
        "task_key": str(task_key),
        "skill_name": str(skill_name),
        "skill_sha256": str(skill_sha256).lower(),
        "coverage_row": str(coverage_row),
        "checklist_done": int(checklist_done),
        "checklist_total": int(checklist_total),
        "allowed_hosts": hosts,
        "rate_limit_rps": rate_limit_rps,
        "mode": mode,
        "scope_ref": scope_ref,
        "hypothesis_key": hypothesis_key,
    }


def render_brief(brief: dict[str, Any]) -> str:
    """Render the brief as the human/agent-readable dispatch template."""
    mode_label = _MODES.get(str(brief.get("mode")), "READ-ONLY")
    hosts = ", ".join(brief.get("allowed_hosts") or []) or "(none)"
    rate = brief.get("rate_limit_rps")
    return "\n".join([
        f"# HUNTER BRIEF — {brief.get('task_key', '(task)')}",
        "",
        "## IDENTITY (named skill)",
        f"- skill_name: {brief.get('skill_name', '')}",
        f"- skill_sha256: {brief.get('skill_sha256', '')}",
        "",
        "## COVERAGE ROW",
        f"{brief.get('coverage_row', '')}",
        "",
        "## CHECKLIST",
        f"CHECKLIST {brief.get('checklist_done', 0)}/{brief.get('checklist_total', 0)}",
        "",
        "## SCOPE AND RATE LIMITS",
        f"- allowed_hosts: {hosts}",
        f"- rate_limit_rps: {rate}",
        f"- rate limit: {rate} req/s/host (maximum)",
        f"- scope_ref: {brief.get('scope_ref') or '(unspecified)'}",
        "",
        "## AUTHORIZATION MODE — READ-ONLY vs MUTATING-WITH-SNAPSHOT",
        "- READ-ONLY: passive observation only; NO state-changing requests. "
        "No snapshot required.",
        "- MUTATING-WITH-SNAPSHOT: state-changing requests ONLY with a "
        "pre-request snapshot and a verified rollback path, under an "
        "explicit scope grant.",
        f"- SELECTED MODE: {mode_label}",
        "",
        "A completion is valid only with an attestation.txt whose skill "
        "sha256 matches skill_sha256 above. Research, not intrusion.",
        "",
    ])


def parse_attestation(text: str) -> dict[str, str]:
    """Parse ``key: value`` / ``key=value`` lines; ignore blanks and comments."""
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        m = _FIELD_RE.match(line)
        if not m:
            continue
        key = _ALIASES.get(m.group(1).strip().lower())
        if not key:
            continue
        value = m.group(2).strip().strip("\"'")
        if value:
            out[key] = value
    return out


def verify_completion(workdir: str | Path, brief: dict[str, Any], *,
                      attestation_name: str = ATTESTATION_FILENAME,
                      registry_path: str | Path | None = None,
                      skill_roots: tuple[str | Path, ...] = ()
                      ) -> dict[str, Any]:
    """The real completion gate: read and check a hunter's attestation.

    Refuses (accepted=False) when the attestation file is absent or
    unreadable, carries no skill sha256, names a different skill, or its
    skill sha256 disagrees with the brief's named skill. It ALSO refuses when
    the brief's digest cannot be reproduced from a trusted provenance read
    (a skill artifact on disk or the canonical registry): copying the hash
    printed in the brief is not proof the skill was used. Returns an auditable
    dict with stable codes.
    """
    root = Path(workdir)
    path = root / attestation_name
    expected_name = str((brief or {}).get("skill_name") or "").strip()
    expected_hash = str((brief or {}).get("skill_sha256") or "").strip().lower()
    result: dict[str, Any] = {
        "accepted": False,
        "code": "",
        "reason": "",
        "attestation_path": str(path),
        "skill_name": expected_name or None,
        "expected_sha256": expected_hash or None,
        "attested_skill_name": None,
        "attested_sha256": None,
        "provenance_sources": [],
    }

    if not path.is_file():
        result["code"] = "attestation_missing"
        result["reason"] = f"{attestation_name} is absent; completion refused"
        return result
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        result["code"] = "attestation_unreadable"
        result["reason"] = f"cannot read {attestation_name}: {exc}"
        return result

    fields = parse_attestation(text)
    claimed_name = fields.get("skill_name")
    claimed_hash = fields.get("skill_sha256")
    result["attested_skill_name"] = claimed_name
    result["attested_sha256"] = claimed_hash

    if not claimed_hash:
        result["code"] = "attestation_malformed"
        result["reason"] = f"{attestation_name} carries no skill_sha256"
        return result
    if expected_name and claimed_name and claimed_name.strip() != expected_name:
        result["code"] = "skill_name_mismatch"
        result["reason"] = ("attested skill name does not match the named skill")
        return result
    if expected_hash and claimed_hash.strip().lower() != expected_hash:
        result["code"] = "skill_sha256_mismatch"
        result["reason"] = ("attested skill sha256 does not match the "
                            "named skill's sha256")
        return result
    if not expected_hash:
        result["code"] = "brief_malformed"
        result["reason"] = "the brief carries no skill_sha256 to verify against"
        return result

    # F10: the hash printed in the brief is public. Equality with it proves
    # nothing unless the verifier can reproduce that digest from a trusted
    # provenance read of the named skill. Never trust the attested string as
    # the source of the digest -- hash the bytes ourselves.
    trusted = _skill_digests(root, expected_name, registry_path=registry_path,
                             skill_roots=skill_roots)
    result["provenance_sources"] = sorted(trusted)
    provenanced = set().union(*trusted.values()) if trusted else set()
    if expected_hash not in provenanced:
        result["code"] = "skill_provenance_unverified"
        result["reason"] = (
            "the brief's skill_sha256 is not reproducible from any readable "
            "skill artifact or registry entry; a hash copied from the brief "
            "cannot prove the named skill was used")
        return result

    result["accepted"] = True
    result["code"] = "ok"
    result["reason"] = ("attestation present and skill sha256 matches the "
                        "named skill")
    return result
