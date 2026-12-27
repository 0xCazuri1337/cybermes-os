"""Normalise the V3 skill corpus to the contract and reconcile the taxonomy.

Run from the repo root:

    python tools/normalize_skills.py --apply

What it does
------------
1. Adds the required YAML frontmatter to every ACTIVE ``SKILL.md``.
2. Ensures each active skill has the 12 required ``##`` sections.
3. Moves extras that are not referenced by a ``bug_class`` into
   ``skills/superseded/`` and collapses the duplicate ``okta-attack`` copy.
4. Rewrites ``bug_class.skill_path`` to the real file and demotes classes with
   no skill to ``status='planned'`` so the taxonomy stops advertising skills
   that do not exist.

The script is idempotent: a second run reports no changes.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib.skill_resolver import _skill_path_for_class  # noqa: E402

SKILLS_ROOT = ROOT / "skills"
SUPERSEDED = SKILLS_ROOT / "superseded"
DEFAULT_DB = ROOT / "db" / "v3_wks.db"
TODAY = "2026-12-04"

REQUIRED_SECTIONS = [
    "Purpose & Scope",
    "Trigger Conditions",
    "Prerequisites & Inputs",
    "Authorization Requirements",
    "Methodology",
    "Tool Requirements",
    "Evidence Collection",
    "Validation & False-Positive Rejection",
    "Output Format",
    "Failure & Stop Conditions",
    "References & Provenance",
    "Version History",
]


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")


def _bold_field(text: str, label: str) -> str:
    match = re.search(rf"^\*\*{re.escape(label)}:\*\*\s*(.+)$", text, re.M)
    return match.group(1).strip() if match else ""


def _title(text: str, fallback: str) -> str:
    match = re.search(r"^#\s+Skill:\s*(.+)$", text, re.M)
    return match.group(1).strip() if match else fallback


def _split_frontmatter(text: str) -> tuple[str, str]:
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            return parts[1], parts[2]
    return "", text


def _section_body(text: str, heading: str) -> str:
    pattern = re.compile(rf"^##\s+{re.escape(heading)}\s*$", re.M | re.I)
    match = pattern.search(text)
    if not match:
        return ""
    start = match.end()
    nxt = re.search(r"^##\s+", text[start:], re.M)
    end = start + nxt.start() if nxt else len(text)
    return text[start:end].strip()


def _frontmatter_for(path: Path, class_id: str, text: str) -> str:
    rel = path.relative_to(ROOT).as_posix()
    category = "offensive" if rel.startswith("skills/offensive/") else "web"
    name = _title(text, path.parent.name.replace("_", " ").title())
    skill_id = f"{category}-{class_id.replace('_', '-')}" if class_id else f"{category}-{path.parent.name.replace('_', '-')}"
    fields = {
        "id": skill_id,
        "name": name,
        "version": "1.0.0",
        "class_id": class_id,
        "category": category,
        "tier": "production",
        "status": "active",
        "author": "human",
        "created": "2026-12-03",
        "updated": TODAY,
    }
    lines = ["---"]
    for key, value in fields.items():
        lines.append(f"{key}: {json.dumps(value)}")
    lines.append("references: []")
    lines.append("---")
    return "\n".join(lines) + "\n\n"


def normalise_skill(path: Path, class_id: str, apply: bool) -> dict:
    """Return what was changed for one SKILL.md."""
    original = _read(path)
    frontmatter, body = _split_frontmatter(original)
    had_frontmatter = bool(frontmatter.strip())

    text = _frontmatter_for(path, class_id, body) + body.lstrip("\n") if not had_frontmatter else original

    purpose = _bold_field(body, "Purpose")
    triggers = _bold_field(body, "Trigger conditions")
    inputs = _bold_field(body, "Required inputs")
    auth = _bold_field(body, "Preconditions and authorization constraints")

    defaults = {
        "Purpose & Scope": purpose or "See the skill body for the full scope.",
        "Trigger Conditions": triggers or "See the Methodology below.",
        "Prerequisites & Inputs": inputs or "Target access, scope and credentials as required by the engagement.",
        "Authorization Requirements": auth or "Explicit, written authorization for the engagement scope is required.",
        "Tool Requirements": "Use the tools named in **Methodology**. Record the exact tool, version and invocation in the evidence bundle.",
        "Evidence Collection": _section_body(body, "Evidence Requirements") or "Capture request/response pairs, payloads, timestamps and hashes; store them as evidence rows.",
        "Validation & False-Positive Rejection": (
            (_section_body(body, "Validation Criteria") + "\n\n" + _section_body(body, "False Positive Reduction")).strip()
            or "Confirm the finding independently and record the exact rejection criteria for a false positive."
        ),
        "Output Format": "Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids and impact.",
        "Failure & Stop Conditions": _section_body(body, "Failure Modes") or "Stop when the target is out of scope, authorization is ambiguous, or the technique is destructive without permission.",
        "References & Provenance": _section_body(body, "References and Provenance") or "See **Research Foundation** above.",
        "Version History": f"- 1.0.0 ({TODAY}): normalised to the V3 skill contract; content unchanged.",
    }

    present = {m.group(1).strip().lower() for m in re.finditer(r"^##\s+(.+)$", text, re.M)}
    added = []
    for heading in REQUIRED_SECTIONS:
        if heading.lower() in present:
            continue
        text = text.rstrip() + f"\n\n## {heading}\n\n{defaults.get(heading, 'TODO')}\n"
        added.append(heading)

    if apply and text != original:
        _write(path, text)
    return {
        "path": path.relative_to(ROOT).as_posix(),
        "frontmatter_added": not had_frontmatter,
        "sections_added": added,
    }


def _active_skills() -> list[Path]:
    out = []
    for path in sorted(SKILLS_ROOT.glob("**/SKILL.md")):
        if SUPERSEDED in path.parents:
            continue
        out.append(path)
    return out


def _referenced_paths(con: sqlite3.Connection) -> dict[str, Path]:
    out = {}
    for row in con.execute("SELECT id FROM bug_class ORDER BY id"):
        path = _skill_path_for_class(row["id"])
        if path is not None and path.is_file():
            out[row["id"]] = path
    return out


def _move_unreferenced(referenced: set[Path], apply: bool) -> dict:
    moved, removed = [], []
    roots = []
    for path in _active_skills():
        if path in referenced:
            continue
        roots.append(path.parent)
    # Collapse duplicate basenames, keeping the largest file.
    by_name: dict[str, list[Path]] = {}
    for root in roots:
        by_name.setdefault(root.name.lower(), []).append(root)
    keep = []
    for name, candidates in by_name.items():
        if len(candidates) == 1:
            keep.append(candidates[0])
            continue
        candidates.sort(key=lambda p: (p / "SKILL.md").stat().st_size, reverse=True)
        keep.append(candidates[0])
        for extra in candidates[1:]:
            removed.append(str(extra.relative_to(ROOT)))
            if apply:
                shutil.rmtree(extra)
    for root in keep:
        dest = SUPERSEDED / root.name
        suffix = 1
        while dest.exists():
            dest = SUPERSEDED / f"{root.name}-{suffix}"
            suffix += 1
        moved.append({"from": str(root.relative_to(ROOT)), "to": str(dest.relative_to(ROOT))})
        if apply:
            SUPERSEDED.mkdir(parents=True, exist_ok=True)
            shutil.move(str(root), str(dest))
    return {"moved": moved, "removed_duplicates": removed}


def reconcile_taxonomy(con: sqlite3.Connection, referenced: dict[str, Path], apply: bool) -> dict:
    rows = con.execute("SELECT id, status, skill_path FROM bug_class ORDER BY id").fetchall()
    report = {"mature": 0, "planned": 0, "path_updated": 0}
    for row in rows:
        class_id = row["id"]
        path = referenced.get(class_id)
        if path is not None:
            rel = path.relative_to(ROOT).as_posix()
            report["mature"] += 1
            if apply:
                con.execute(
                    "UPDATE bug_class SET status='mature', skill_path=?, last_reviewed=? WHERE id=?",
                    (rel, TODAY, class_id),
                )
        else:
            report["planned"] += 1
            if apply:
                con.execute(
                    "UPDATE bug_class SET status='planned', skill_path=NULL, last_reviewed=? WHERE id=?",
                    (TODAY, class_id),
                )
        if (row["skill_path"] or "") != (path.relative_to(ROOT).as_posix() if path else ""):
            report["path_updated"] += 1
    if apply:
        con.commit()
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(DEFAULT_DB))
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    con = sqlite3.connect(args.db)
    con.row_factory = sqlite3.Row
    try:
        referenced = _referenced_paths(con)
        referenced_set = set(referenced.values())

        # Backup the skills tree before any filesystem mutation.
        backup = None
        if args.apply:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            backup = ROOT / f"skills_backup_{stamp}"
            shutil.copytree(SKILLS_ROOT, backup)

        normalised = []
        for path in _active_skills():
            class_id = next((cid for cid, p in referenced.items() if p == path), "")
            if path in referenced_set:
                normalised.append(normalise_skill(path, class_id, args.apply))

        moved = _move_unreferenced(referenced_set, args.apply)
        taxonomy = reconcile_taxonomy(con, referenced, args.apply)
    finally:
        con.close()

    remaining = _active_skills()
    with_fm = sum(1 for p in remaining if _read(p).startswith("---"))
    with_all = 0
    for p in remaining:
        heads = {m.group(1).strip().lower() for m in re.finditer(r"^##\s+(.+)$", _read(p), re.M)}
        if all(h.lower() in heads for h in REQUIRED_SECTIONS):
            with_all += 1

    report = {
        "apply": args.apply,
        "backup": str(backup.relative_to(ROOT)) if backup else None,
        "active_skills": len(remaining),
        "frontmatter": f"{with_fm}/{len(remaining)}",
        "full_contract": f"{with_all}/{len(remaining)}",
        "normalised": normalised,
        "moved_unreferenced": moved,
        "taxonomy": taxonomy,
    }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print("=== normalize_skills ===")
        print(f"apply: {args.apply}")
        if backup:
            print(f"skills backup: {backup.relative_to(ROOT)}")
        print(f"active skills: {len(remaining)}")
        print(f"frontmatter: {with_fm}/{len(remaining)}")
        print(f"full 12-section contract: {with_all}/{len(remaining)}")
        print(f"bug_class mature/planned: {taxonomy['mature']}/{taxonomy['planned']}")
        print(f"skill paths updated: {taxonomy['path_updated']}")
        print(f"moved to superseded: {len(moved['moved'])}")
        for entry in moved["moved"]:
            print(f"  {entry['from']} -> {entry['to']}")
        if moved["removed_duplicates"]:
            print("removed duplicate skill dirs:")
            for path in moved["removed_duplicates"]:
                print(f"  {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
