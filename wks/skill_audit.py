"""Skill-unit validation against the twelve established sections.

This is an AUDIT, not a promoter. It maps the project's existing heading
vocabulary onto the twelve canonical sections, decides a status from observed
evidence only, and refuses to call a skill READY unless every check passes.
No file is rewritten here and no skill is promoted to improve a count.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any

from . import config, store

AUDITOR_VERSION = "wks.skill_audit/v1"
SECTIONS = ("Purpose", "When to use", "Prerequisites", "Inputs", "Procedure",
            "Validation", "Evidence", "False positives", "Impact",
            "Remediation", "Gaps", "Provenance")
STATUS_VOCAB = ("READY", "METHODOLOGY_ONLY", "CHECKLIST", "SKELETON")
# Existing generated heading -> canonical section. A synonym is accepted only
# when it says the same thing (e.g. "Validation bar" IS validation), never as a
# way to pretend a missing remediation or gap section exists.
SYNONYMS: dict[str, tuple[str, ...]] = {
    "Purpose": ("purpose", "overview", "objective"),
    "When to use": ("when to use", "use when"),
    "Prerequisites": ("prerequisite",),
    "Inputs": ("inputs", "recon signals", "what to probe"),
    "Procedure": ("procedure", "techniques", "tests", "hunt procedure"),
    "Validation": ("validation", "what counts as proof"),
    "Evidence": ("evidence", "sources"),
    "False positives": ("false-positive", "false positive", "rejected before you report"),
    "Impact": ("impact",),
    "Remediation": ("remediation", "fix guidance"),
    "Gaps": ("gaps", "not yet satisfied", "open questions"),
    "Provenance": ("provenance", "generated from"),
}


def parse_skill(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    heads = [m.group(1).strip() for m in
             re.finditer(r"^#{1,6}\s+(.+?)\s*$", text, re.M)]
    low_heads = [h.lower() for h in heads]
    front = ""
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end > 0:
            front = text[:end]
    covered = {}
    for section in SECTIONS:
        covered[section] = any(
            any(syn in h for h in low_heads)
            for syn in SYNONYMS[section]) or (
                section == "Purpose" and bool(re.search(r"^description:", front, re.M)))
    can_auth = bool(re.search(r"^can_authorize:\s*false\s*$", front, re.M))
    exec_allowed = bool(re.search(r"^execution_allowed:\s*false\s*$", front, re.M))
    gate = all(covered[s] for s in ("Validation", "Evidence", "False positives"))
    n_sections = sum(covered.values())
    if n_sections == 12 and gate and can_auth and exec_allowed:
        status = "READY"
    elif n_sections >= 8 and covered["Procedure"] and covered["Validation"]:
        status = "METHODOLOGY_ONLY"
    elif n_sections >= 4:
        status = "CHECKLIST"
    else:
        status = "SKELETON"
    return {
        "path": path.as_posix(), "bytes": len(text.encode("utf-8")),
        "sections": covered, "covered_sections": n_sections,
        "missing_sections": [s for s in SECTIONS if not covered[s]],
        "gate_integrated": gate, "status": status,
        "can_authorize_false": can_auth,
        "execution_allowed_false": exec_allowed,
        "has_generated_marker": "GENERATED from" in text,
    }


def audit(root: Path | None = None, con: sqlite3.Connection | None = None,
          graph: dict[str, Any] | None = None) -> dict[str, Any]:
    root = root or config.root()
    if graph is None:
        p = root / "reports/unified_hunting_architecture/SKILL_DEPENDENCY_GRAPH.json"
        graph = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    unresolved = graph.get("unresolved_refs_per_skill", {}) or {}
    rows = []
    for path in sorted(root.glob("skills/**/SKILL.md")):
        r = parse_skill(path)
        rel = path.relative_to(root).as_posix()
        r["unresolved_dependencies"] = unresolved.get(rel, [])
        rows.append(r)
    return {
        "auditor_version": AUDITOR_VERSION,
        "status_vocabulary": list(STATUS_VOCAB),
        "section_vocabulary": list(SECTIONS),
        "skills": rows,
        "status_distribution": dict(Counter(r["status"] for r in rows)),
        "missing_gate_count": sum(1 for r in rows if not r["gate_integrated"]),
        "missing_auth_flags": sum(1 for r in rows if not (
            r["can_authorize_false"] and r["execution_allowed_false"])),
        "stub_like_count": sum(1 for r in rows if r["status"] == "SKELETON"),
        "dependency_refs_unresolved": sum(
            len(r["unresolved_dependencies"]) for r in rows),
        "promotion_policy": "status is measured; no skill is promoted by this auditor",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    result = audit()
    summary = {k: v for k, v in result.items() if k != "skills"}
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2, default=str),
                                  encoding="utf-8")
        summary["report_path"] = args.out
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
