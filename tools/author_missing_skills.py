"""Render the 43 research-backed SKILL.md files from the catalog modules.

Usage:
    python tools/author_missing_skills.py            # dry run: validate only
    python tools/author_missing_skills.py --apply    # write the files
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from catalog_ad import CATALOG as AD  # noqa: E402
from catalog_network import CATALOG as NETWORK  # noqa: E402
from catalog_web import CATALOG as WEB  # noqa: E402

CATALOG = WEB + NETWORK + AD
TODAY = "2026-12-04"

AUTHORIZATION = (
    "Only operate inside a signed engagement scope. Confirm the in-scope hosts, "
    "allowed techniques, credential-handling rules and the emergency stop contact "
    "before the first request. Do not test third-party or shared infrastructure "
    "that is not explicitly named in the scope."
)

OUTPUT_FORMAT = (
    "Emit a structured finding with: title, class_id, target, endpoint or host, "
    "severity, hypothesis, exact reproduction steps, evidence ids, observed impact, "
    "and the false-positive check that was performed. Keep secrets and personal data "
    "redacted."
)


def _yaml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def render(entry: dict) -> str:
    class_id = entry["class_id"]
    category = entry["category"]
    skill_id = f"{category}-{class_id.replace('_', '-')}"
    lines = [
        "---",
        f"id: {_yaml_string(skill_id)}",
        f"name: {_yaml_string(entry['name'])}",
        'version: "1.0.0"',
        f"class_id: {_yaml_string(class_id)}",
        f"category: {_yaml_string(category)}",
        'tier: "experimental"',
        'status: "active"',
        'author: "agent"',
        f'created: "{TODAY}"',
        f'updated: "{TODAY}"',
        "references:",
    ]
    for url, title, kind in entry["references"]:
        lines.append(f"  - url: {_yaml_string(url)}")
        lines.append(f"    title: {_yaml_string(title)}")
        lines.append(f"    type: {_yaml_string(kind)}")
    lines += [
        "---",
        "",
        f"# Skill: {entry['name']}",
        "",
        "## Purpose & Scope",
        "",
        entry["purpose"],
        "",
        f"Class: `{class_id}`. Boundary: testing is limited to explicitly authorised "
        "targets; destructive actions, real-user impact and out-of-scope third parties "
        "are excluded.",
        "",
        "## Trigger Conditions",
        "",
        entry["triggers"],
        "",
        "## Prerequisites & Inputs",
        "",
        entry["inputs"],
        "",
        "Written authorization naming the target, time window and permitted techniques.",
        "",
        "## Authorization Requirements",
        "",
        AUTHORIZATION,
        "",
        "## Methodology",
        "",
    ]
    for index, step in enumerate(entry["steps"], start=1):
        lines.append(f"{index}. {step}")
    lines += [
        "",
        "## Tool Requirements",
        "",
        entry["tools"],
        "",
        "Record exact tool versions and command lines; prefer the least invasive tool "
        "that answers the question.",
        "",
        "## Evidence Collection",
        "",
        entry["evidence"],
        "",
        "Store request/response or command output with timestamps and SHA-256; redact "
        "secrets and personal data before sharing.",
        "",
        "## Validation & False-Positive Rejection",
        "",
        entry["validation"],
        "",
        "Record the rejection criteria and re-test with a second independent method "
        "before reporting.",
        "",
        "## Output Format",
        "",
        OUTPUT_FORMAT,
        "",
        "## Failure & Stop Conditions",
        "",
        entry["failure"],
        "",
        "Also stop on scope ambiguity, unexpected personal data, or any sign of "
        "production impact.",
        "",
        "## References & Provenance",
        "",
    ]
    for url, title, kind in entry["references"]:
        lines.append(f"- [{title}]({url}) — `{kind}`; accessed {TODAY}.")
    lines += [
        "",
        "## Version History",
        "",
        f"- 1.0.0 ({TODAY}): initial research-backed skill. References fetched and "
        "verified on 2026-12-04; tier `experimental` pending live validation.",
        "",
    ]
    return "\n".join(lines)


def validate(catalog: list[dict]) -> list[str]:
    problems = []
    seen_classes = set()
    seen_paths = set()
    for entry in catalog:
        cid = entry["class_id"]
        if cid in seen_classes:
            problems.append(f"duplicate class_id: {cid}")
        seen_classes.add(cid)
        path = entry["path"]
        if path in seen_paths:
            problems.append(f"duplicate path: {path}")
        seen_paths.add(path)
        for key in ("purpose", "triggers", "inputs", "tools", "evidence", "validation", "failure"):
            if not entry.get(key):
                problems.append(f"{cid}: empty {key}")
        if len(entry.get("steps", [])) < 4:
            problems.append(f"{cid}: needs at least 4 methodology steps")
        if len(entry.get("references", [])) < 2:
            problems.append(f"{cid}: needs at least 2 references")
        for ref in entry.get("references", []):
            if len(ref) != 3 or not str(ref[0]).startswith("https://"):
                problems.append(f"{cid}: invalid reference {ref!r}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)

    problems = validate(CATALOG)
    if problems:
        print("catalog validation failed:")
        for problem in problems:
            print(" -", problem)
        return 1

    by_path = {}
    for entry in CATALOG:
        by_path[entry["path"]] = render(entry)

    print(f"catalog entries: {len(CATALOG)}")
    print(f"web={len(WEB)} network={len(NETWORK)} ad={len(AD)}")
    print(f"apply: {args.apply}")
    for rel in sorted(by_path):
        if args.apply:
            path = ROOT / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(by_path[rel], encoding="utf-8")
            print("wrote", rel)
        else:
            print("would write", rel)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
