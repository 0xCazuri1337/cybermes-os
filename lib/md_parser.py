"""Markdown parsing: body structure + YAML frontmatter extraction.

Markdown is the authoritative store for knowledge *content* (Contracts §1).
This module only reads and structures it; it never writes.

Frontmatter is a leading ``---`` fenced block. Everything after it is the body.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import yaml_utils

_FENCE = "---"
_ATX_HEADING = re.compile(r"^(#{1,6})\s+(.*)$", re.MULTILINE)
_FENCE_BLOCK = re.compile(r"^(```|~~~)", re.MULTILINE)


class MarkdownError(ValueError):
    """Markdown could not be parsed or failed a structural rule."""


@dataclass
class ParsedMarkdown:
    """A parsed Markdown document."""

    body: str
    frontmatter: dict = field(default_factory=dict)
    raw: str = ""
    path: Optional[str] = None
    frontmatter_warnings: list[str] = field(default_factory=list)

    @property
    def headings(self) -> list[tuple[int, str]]:
        return [(len(m.group(1)), m.group(2).strip()) for m in _ATX_HEADING.finditer(self.body)]

    def heading_texts(self, level: Optional[int] = None) -> list[str]:
        return [text for depth, text in self.headings if level is None or depth == level]

    @property
    def title(self) -> Optional[str]:
        for depth, text in self.headings:
            if depth == 1:
                return text
        return None


def split_frontmatter(text: str) -> tuple[Optional[str], str]:
    """Split ``---`` frontmatter from body; returns ``(frontmatter_text, body)``."""
    if text is None:
        raise MarkdownError("text is required")
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    stripped = normalized.lstrip("\ufeff")

    if not stripped.startswith(_FENCE):
        return None, normalized
    # The opening fence must be a line of its own.
    first_line, _, remainder = stripped.partition("\n")
    if first_line.strip() != _FENCE:
        return None, normalized

    lines = remainder.split("\n")
    for index, line in enumerate(lines):
        if line.strip() == _FENCE:
            frontmatter_text = "\n".join(lines[:index])
            body = "\n".join(lines[index + 1 :])
            return frontmatter_text, body
    raise MarkdownError("unterminated frontmatter block (no closing ---)")


def parse(text: str, path: Optional[str] = None, validate_frontmatter: bool = True) -> ParsedMarkdown:
    """Parse Markdown text into body + validated frontmatter."""
    frontmatter_text, body = split_frontmatter(text)
    warnings: list[str] = []
    frontmatter: dict = {}

    if frontmatter_text is not None and frontmatter_text.strip():
        loaded = yaml_utils.load_safe(frontmatter_text)
        if not isinstance(loaded, dict):
            raise MarkdownError("frontmatter must be a mapping of keys to values")
        if validate_frontmatter:
            frontmatter, warnings = yaml_utils.validate_frontmatter(loaded)
        else:
            frontmatter = dict(loaded)

    return ParsedMarkdown(
        body=body,
        frontmatter=frontmatter,
        raw=text,
        path=path,
        frontmatter_warnings=warnings,
    )


def parse_file(path: str | Path, validate_frontmatter: bool = True) -> ParsedMarkdown:
    file_path = Path(path)
    with open(file_path, "r", encoding="utf-8", newline="") as handle:
        text = handle.read()
    return parse(text, path=str(file_path), validate_frontmatter=validate_frontmatter)


def strip_code_fences(body: str) -> str:
    """Remove fenced code blocks so structure checks ignore code samples."""
    out: list[str] = []
    inside = False
    for line in body.split("\n"):
        if line.lstrip().startswith(("```", "~~~")):
            inside = not inside
            continue
        if not inside:
            out.append(line)
    return "\n".join(out)


def validate_structure(parsed: ParsedMarkdown, require_h1: bool = True) -> list[str]:
    """Return human-readable structural problems (empty list == valid)."""
    problems: list[str] = []
    body = parsed.body or ""
    if not body.strip():
        problems.append("body is empty")

    prose = strip_code_fences(body)
    h1 = [text for depth, text in parsed.headings if depth == 1]
    if require_h1:
        if not h1:
            problems.append("no level-1 heading")
        elif len(h1) > 1:
            problems.append(f"multiple level-1 headings: {h1!r}")
        elif not h1[0].strip():
            problems.append("level-1 heading is blank")

    if prose.strip() and not any(line.strip() for line in prose.split("\n") if not line.startswith("#")):
        problems.append("body contains headings but no prose")

    for depth, text in parsed.headings:
        if depth > 1 and depth - 1 > 1:
            previous_levels = {d for d, _ in parsed.headings}
            if depth - 1 not in previous_levels:
                problems.append(f"heading level jumps to H{depth}: {text!r}")
                break

    return problems


def sections(parsed: ParsedMarkdown) -> dict[str, str]:
    """Map level-1/2 heading text to the text beneath it."""
    result: dict[str, str] = {}
    current: Optional[str] = None
    buffer: list[str] = []
    for line in parsed.body.split("\n"):
        match = _ATX_HEADING.match(line)
        if match and len(match.group(1)) <= 2:
            if current is not None:
                result[current] = "\n".join(buffer).strip()
            current = match.group(2).strip()
            buffer = []
        else:
            buffer.append(line)
    if current is not None:
        result[current] = "\n".join(buffer).strip()
    return result
