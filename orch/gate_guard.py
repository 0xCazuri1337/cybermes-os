"""Gate integrity guard (spec §1.5, invariant I6/I1).

Why this exists
---------------
The quality gate is the one component that decides what counts as knowledge.
It is also plain text in a working tree, and during the 2026-10-02 build two of
its files (`config.py`, `quality.py`) were modified by a process outside the
session that authored them. The change happened to be a STRENGTHENING (builder
pages excluded from the publisher count), so nothing failed — but it succeeded
by luck, not by design. If that same edit had set
`MIN_PUBLISHER_HOSTS = 1`, the gate would have accepted two pages from one
author and reported health throughout.

So the gate files are fingerprinted. The fingerprint lives OUTSIDE the tree it
protects, in the database, so editing a gate file cannot edit its own
exemption. `verify()` reports a mismatch as a hard failure with the exact
thresholds before and after, because "the gate changed" without saying how is
the same as no information at all.

Re-baselining is deliberate and loud: it requires an explicit reason, is
recorded as an event, and the previous fingerprint is archived. Silently
accepting the new hash would make the guard decorative.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from wks import config as wks_config

from . import store

# The files that define what the gate accepts. Fingerprinted individually so a
# report names WHICH file moved, not merely "something changed".
GATE_FILES = (
    "wks/config.py",      # thresholds, SOURCE_AUTHORITY
    "wks/quality.py",     # the hard gates themselves
    "wks/schema.sql",     # what a row may claim
    "wks/taxonomy.py",    # the normative seed list
    "wks/store.py",       # provenance monotonicity
    # Added after `skillgen` crashed the whole knowledge-gate self-test because
    # `class_dir` raised on an un-mapped class. Anything whose failure takes
    # the GATE down with it belongs here, not just the gate itself.
    "wks/domains.py",     # domain routing; a None here crashed skillgen
)

# Values that must not silently change. A hash alone tells you the file moved;
# this tells you the SAFETY moved, which is the difference between a comment
# edit and someone switching off the 2-host rule.
CRITICAL_SETTINGS = {
    "wks/config.py": (
        ("MIN_PUBLISHER_HOSTS", "int"),
        ("MIN_SOURCES", "int"),
        ("MIN_CLAIM_CHARS", "int"),
        ("MIN_BODY_CHARS_SUPPORTED", "int"),
        ("MATURITY_MIN_ITEMS", "int"),
        ("MATURITY_MIN_HIGH_CONF", "int"),
        ("MATURITY_MIN_FP_RULES", "int"),
        ("MATURITY_MIN_CHAINS", "int"),
    ),
}

FP_TABLE = "gate_fingerprint"

# Re-baselining is the only legitimate way to move a fingerprint, so the
# reason has to be a REVIEW RECORD, not a word. A single-character reason is
# indistinguishable from a caller re-authorizing a tampered gate (review F9).
_APPROVAL_RE = re.compile(
    r"(?:review(?:ed)?|approv(?:e|ed|al)|ticket|change|diff)[:#= ]\s*"
    r"[A-Za-z0-9][A-Za-z0-9._:/-]{3,}", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(
    r"^(?:x+|y+|test|tests|baseline|re-?baseline|tmp|temp|wip|fix|ok|yes|gate)"
    r"[ .:_-]*$", re.IGNORECASE)


def _validate_baseline_reason(reason: Any) -> str:
    """Return a reviewed reason, or refuse the re-baseline with a clear hint."""
    text = (str(reason) if reason is not None else "").strip()
    if not text:
        raise ValueError("re-baselining the gate requires an explicit reason; "
                         "an unexplained hash change is indistinguishable from "
                         "tampering")
    if len(text) < 10 or _PLACEHOLDER_RE.match(text) or not _APPROVAL_RE.search(text):
        raise ValueError(
            "re-baselining requires a non-trivial, reviewed reason carrying an "
            "approval token (e.g. 'review:GATE-20261127-01 reviewed by owner', "
            "'approved:<ticket>', 'diff:<sha>'); a bare word cannot authorize "
            "a fingerprint change")
    return text


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _settings() -> dict[str, Any]:
    """Read the critical settings without importing the module under test.

    Parsed textually on purpose: importing `wks.config` would run whatever the
    (possibly tampered) file contains, and a guard that executes the thing it
    is guarding cannot guard it.
    """
    import re
    out: dict[str, Any] = {}
    path = wks_config.root() / "wks" / "config.py"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return out
    for name, kind in CRITICAL_SETTINGS.get("wks/config.py", ()):
        m = re.search(rf"^{name}\s*=\s*(.+)$", text, re.M)
        if not m:
            continue
        raw = m.group(1).strip()
        try:
            out[name] = int(raw) if kind == "int" else raw
        except ValueError:
            out[name] = raw
    return out


def _ensure_table(con: sqlite3.Connection) -> None:
    con.execute(f"""
        CREATE TABLE IF NOT EXISTS {FP_TABLE} (
          file        TEXT PRIMARY KEY,
          sha256      TEXT NOT NULL,
          recorded_at TEXT NOT NULL,
          reason      TEXT
        )""")
    con.commit()


def baseline(con: sqlite3.Connection, *, reason: str) -> dict[str, Any]:
    """Record the CURRENT state of the gate files.

    Refuses without a reason, archives the previous fingerprint, and emits an
    event. A guard that can be re-baselined silently is not a guard.
    """
    from . import store
    reason = _validate_baseline_reason(reason)
    _ensure_table(con)
    root = wks_config.root()
    archived = []
    for f in GATE_FILES:
        p = root / f
        if not p.exists():
            continue
        old = con.execute(f"SELECT sha256 FROM {FP_TABLE} WHERE file=?",
                          (f,)).fetchone()
        if old and old["sha256"] != _sha(p):
            archived.append({"file": f, "previous_sha256": old["sha256"]})
        con.execute("INSERT OR REPLACE INTO " + FP_TABLE
                    + " (file, sha256, recorded_at, reason) VALUES (?,?,?,?)",
                    (f, _sha(p), _now(), reason))
    con.commit()
    store.emit_event(
        con, f"gate_baseline:{_now()}", "architecture",
        source="orch.gate_guard", severity="warn",
        payload={"reason": reason, "archived": archived,
                 "files": list(GATE_FILES)},
        relevance=0.6)
    return {"baselined": list(GATE_FILES), "archived": archived,
            "reason": reason, "settings": _settings()}


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def verify(con: sqlite3.Connection) -> dict[str, Any]:
    """Check every gate file against its recorded fingerprint.

    Reports file-level changes AND setting-level changes separately: a
    comment-only edit changes the hash but not a single threshold, and only
    the second kind is a safety incident.
    """
    _ensure_table(con)
    root = wks_config.root()
    # A row with no reason is not evidence of anything: it could have been
    # written straight into the table by whoever edited the gate file.
    rows = list(con.execute(
        f"SELECT file, sha256, reason FROM {FP_TABLE}"))
    recorded = {r["file"]: r["sha256"] for r in rows
                if (r["reason"] or "").strip()}
    reasonless = {r["file"] for r in rows if not (r["reason"] or "").strip()}

    changed: list[dict[str, Any]] = []
    missing: list[str] = []
    unrecorded: list[str] = []

    for f in GATE_FILES:
        p = root / f
        if not p.exists():
            missing.append(f)
            continue
        digest = _sha(p)
        if f not in recorded:
            unrecorded.append(f)
            # Also surface as a change: selfaudit (an independent consumer)
            # reads changed_files, not ok. An unrecorded gate file must make
            # that consumer fail too, not just the guard's own return value.
            changed.append({"file": f, "recorded": "(none)",
                            "current": digest[:16], "unrecorded": True,
                            "reasonless": f in reasonless})
            continue
        if recorded[f] != digest:
            changed.append({"file": f, "recorded": recorded[f][:16],
                            "current": digest[:16]})

    current_settings = _settings()
    settings_changed = []
    prev = con.execute(
        "SELECT state_json FROM checkpoint WHERE scope='gate' AND label='settings'"
    ).fetchone()
    if prev:
        old_settings = json.loads(prev["state_json"])
        for k, v in old_settings.items():
            if k in current_settings and current_settings[k] != v:
                settings_changed.append({"setting": k, "was": v,
                                         "now": current_settings[k]})

    # Fail closed: an absent fingerprint is as broken a chain of trust as a
    # mismatched hash. Every gate file must be recorded and match.
    ok = not changed and not missing and not unrecorded
    return {
        "ok": ok,
        "changed_files": changed,
        "missing_files": missing,
        "unrecorded_files": unrecorded,
        "settings_changed": settings_changed,
        "settings": current_settings,
        "recorded": len(recorded),
    }


def remember_settings(con: sqlite3.Connection) -> dict[str, Any]:
    """Store the current settings so a later change can be diffed by NAME."""
    s = _settings()
    store.save_checkpoint(con, "gate", "settings", s)
    return s


def render(result: dict[str, Any]) -> str:
    lines = ["# GATE INTEGRITY", "",
             f"status: **{'OK' if result['ok'] else 'MODIFIED'}**  "
             f"({result['recorded']} file(s) fingerprinted)", ""]
    if result["settings"]:
        lines += ["## Critical settings (read textually, never imported)"]
        for k, v in result["settings"].items():
            lines.append(f"- {k:28} {v}")
        lines.append("")
    if result["settings_changed"]:
        lines.append("## SETTINGS CHANGED — treat as a safety incident")
        for c in result["settings_changed"]:
            lines.append(f"- **{c['setting']}**: {c['was']} -> {c['now']}")
        lines.append("")
    # Unrecorded files are reported in their own section below; don't print
    # them twice as "modified since baseline".
    modified = [c for c in result["changed_files"] if not c.get("unrecorded")]
    if modified:
        lines.append("## Files modified since baseline")
        for c in modified:
            lines.append(f"- `{c['file']}` {c['recorded']} -> {c['current']}")
        lines.append("")
    if result["missing_files"]:
        lines.append("## MISSING")
        for f in result["missing_files"]:
            lines.append(f"- `{f}`")
        lines.append("")
    if result["unrecorded_files"]:
        lines.append("## UNRECORDED — FAILS VERIFICATION (reviewed gate:baseline required)")
        for f in result["unrecorded_files"]:
            lines.append(f"- `{f}`")
    return "\n".join(lines)
