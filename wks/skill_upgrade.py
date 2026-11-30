"""Additive skill upgrade: add the two authorization invariants, nothing else.

Generated and hand-authored SKILL.md files are methodology, never authority.
This upgrade only inserts the two frontmatter flags when absent; it never
rewrites a section, never changes a skill's measured status, and never
promotes a skill to improve a count. Idempotent by construction.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from . import config

FLAGS = ("can_authorize: false", "execution_allowed: false")


def plan(root: Path | None = None) -> list[dict[str, Any]]:
    root = root or config.root()
    out = []
    for path in sorted(root.glob("skills/**/SKILL.md")):
        text = path.read_text(encoding="utf-8", errors="replace")
        if not text.startswith("---"):
            out.append({"path": path.as_posix(), "reason": "NO_FRONTMATTER",
                        "action": "REVIEW"})
            continue
        end = text.find("\n---", 3)
        if end < 0:
            out.append({"path": path.as_posix(), "reason": "UNCLOSED_FRONTMATTER",
                        "action": "REVIEW"})
            continue
        missing = [f for f in FLAGS if not re.search(
            rf"^{re.escape(f)}\s*$", text[:end], re.M)]
        if missing:
            out.append({"path": path.as_posix(), "reason": "MISSING_FLAGS",
                        "missing": missing, "action": "ADD_FLAGS"})
    return out


def upgrade(root: Path | None = None, *, apply: bool = False) -> dict[str, Any]:
    root = root or config.root()
    planned = plan(root)
    changed = []
    if apply:
        for entry in planned:
            if entry["action"] != "ADD_FLAGS":
                continue
            path = Path(entry["path"])
            if not path.is_absolute():
                path = root / path
            text = path.read_text(encoding="utf-8", errors="replace")
            end = text.find("\n---", 3)
            existing = [line for line in text[:end].splitlines() if line.strip()]
            additions = [f for f in FLAGS if f not in existing]
            if additions:
                new = (text[:end] + "\n" + "\n".join(additions) + text[end:])
                path.write_text(new, encoding="utf-8")
                changed.append(path.relative_to(root).as_posix())
    return {"planned": len(planned), "changed": changed,
            "remaining": len(plan(root)) if apply else len(planned),
            "policy": "flags only; no section or status promotion"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--root", default=None)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    result = upgrade(Path(args.root) if args.root else None, apply=args.apply)
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
        result["report_path"] = args.out
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
