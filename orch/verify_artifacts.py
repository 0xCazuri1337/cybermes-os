"""Deterministic artifact verifier for runnable PoCs (Phase A T4 / R4).

Reads a JSON report and exits 0 only when EVERY finding carries both a
reproducible command and an evidence reference. No DB, no network, no clock:
the same report always yields the same errors and exit code.
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any

from wks import config as wks_config

REQUIRED_FIELDS = ("reproducible_command", "evidence_ref")

# Canonical form written by the hunt/eval chain: evidence:<id>@<sha256prefix>.
# Bare evidence:<id> and "evidence:<id> sha256:<prefix>" are accepted for
# older report fixtures; arbitrary prose is not.
_REF_RE = re.compile(
    r"^evidence:(\d+)(?:@([0-9a-fA-F]{4,64})|\s+sha256:([0-9a-fA-F]{4,64}))?$")
_EXE_RE = re.compile(r"^[A-Za-z0-9_./\\-]+$")


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_command(value: Any) -> bool:
    """A runnable command has an executable and at least one argument."""
    if not _text(value):
        return False
    text = value.strip()
    if len(text) < 8 or any(ord(ch) < 32 for ch in text):
        return False
    parts = text.split()
    return len(parts) >= 2 and bool(_EXE_RE.fullmatch(parts[0]))


def _open_db(db_path: Path | str | None) -> sqlite3.Connection | None:
    """Read-only handle on the resolved DB; never creates or writes one."""
    path = Path(db_path) if db_path is not None else wks_config.db_path()
    if not path.is_file():
        return None
    try:
        con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        return con
    except (OSError, sqlite3.Error):
        return None


def _evidence_error(ref: str, con: sqlite3.Connection | None) -> str | None:
    """Resolve a ref against a stored evidence row; return an error or None."""
    match = _REF_RE.fullmatch(ref.strip())
    if match is None:
        return "not an evidence reference (expected evidence:<id>[@<sha256>])"
    if con is None:
        return "evidence database unavailable"
    eid = int(match.group(1))
    prefix = match.group(2) or match.group(3)
    try:
        row = con.execute("SELECT id, sha256 FROM evidence WHERE id=?",
                          (eid,)).fetchone()
    except sqlite3.Error as exc:
        return f"cannot read evidence row: {exc}"
    if row is None:
        return f"evidence row {eid} does not exist"
    if prefix and not str(row["sha256"] or "").lower().startswith(prefix.lower()):
        return f"evidence row {eid} sha256 does not match the reference"
    return None


def verify_report(report: Any, *, db_path: Path | str | None = None,
                  con: sqlite3.Connection | None = None) -> dict[str, Any]:
    """Deterministically check a report, resolving every evidence reference.

    ``con``/``db_path`` are sandbox levers; by default the canonical DB path
    is resolved per call through ``wks.config.db_path()`` (WKS_ROOT/WKS_DB).
    The same report and DB state always yield the same verdict.
    """
    findings = report.get("findings") if isinstance(report, dict) else None
    if not isinstance(findings, list):
        return {"ok": False, "errors": ["report must be an object with a findings list"],
                "findings_checked": 0}
    if not findings:
        return {"ok": False, "errors": ["report has no findings"], "findings_checked": 0}
    errors: list[str] = []
    owned = False
    if con is None:
        con = _open_db(db_path)
        owned = con is not None
    try:
        for i, finding in enumerate(findings):
            if not isinstance(finding, dict):
                errors.append(f"findings[{i}]: finding must be an object")
                continue
            label = finding.get("finding_key") or finding.get("id") or f"findings[{i}]"
            for field in REQUIRED_FIELDS:
                if not _text(finding.get(field)):
                    errors.append(f"{label}: missing {field}")
            command = finding.get("reproducible_command")
            if _text(command) and not _is_command(command):
                errors.append(f"{label}: reproducible_command is not runnable")
            ref = finding.get("evidence_ref")
            if _text(ref):
                problem = _evidence_error(str(ref), con)
                if problem:
                    errors.append(f"{label}: evidence_ref {problem}")
    finally:
        if owned and con is not None:
            con.close()
    return {"ok": not errors, "errors": errors, "findings_checked": len(findings)}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: python3 -m orch.verify_artifacts <report.json>", file=sys.stderr)
        return 2
    try:
        with open(args[0], encoding="utf-8") as handle:
            report = json.load(handle)
    except (OSError, ValueError) as exc:
        print(f"cannot read report: {exc}", file=sys.stderr)
        return 2
    result = verify_report(report)
    for error in result["errors"]:
        print(error)
    print(f"verified {result['findings_checked']} finding(s): "
          f"{'OK' if result['ok'] else 'FAILED'}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
