"""Skill governance gates: measured status, additive flags, safe generator fallback."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from wks import config, skill_audit, skill_upgrade, skillgen, store  # noqa: E402


SAMPLE = """---
name: xss-hunting
description: Use when hunting cross-site scripting.
---

# XSS

## Prerequisites (do not start without these)
- know the sink

## Validation bar (how to prove it)
- unique probe executes

## False-positive rules
- no execution

## Evidence requirements
- cite the response

Body that must survive the upgrade verbatim.
"""


def test_status_is_measured_and_never_promoted(tmp_path):
    d = tmp_path / "skills" / "web" / "xss"
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text(SAMPLE, encoding="utf-8")
    r = skill_audit.audit(root=tmp_path, graph={})
    s = r["skills"][0]
    assert s["status"] != "READY"
    assert s["can_authorize_false"] is False
    assert s["execution_allowed_false"] is False
    assert "Remediation" in s["missing_sections"]
    assert r["promotion_policy"].startswith("status is measured")


def test_upgrade_is_additive_and_idempotent(tmp_path):
    d = tmp_path / "skills" / "web" / "xss"
    d.mkdir(parents=True)
    p = d / "SKILL.md"
    p.write_text(SAMPLE, encoding="utf-8")
    first = skill_upgrade.upgrade(root=tmp_path, apply=True)
    assert first["changed"] == ["skills/web/xss/SKILL.md"]
    text = p.read_text(encoding="utf-8")
    assert "can_authorize: false" in text and "execution_allowed: false" in text
    assert "Body that must survive the upgrade verbatim." in text
    after = skill_audit.audit(root=tmp_path, graph={})["skills"][0]
    assert after["status"] == skill_audit.audit(root=tmp_path, graph={})["skills"][0]["status"]
    second = skill_upgrade.upgrade(root=tmp_path, apply=True)
    assert second["changed"] == [] and second["remaining"] == 0


def test_generator_header_carries_authorization_invariants():
    assert "can_authorize: false" in skillgen._HEADER
    assert "execution_allowed: false" in skillgen._HEADER


def test_unmapped_class_renders_gracefully():
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript(config.SCHEMA_PATH.read_text(encoding="utf-8"))
    store.upsert_class(con, "mystery", "Mystery", "web")
    con.commit()
    text = skillgen.render(con, "mystery")  # no class_domain mapping
    assert "Full class document:" in text
    assert "can_authorize: false" in text
