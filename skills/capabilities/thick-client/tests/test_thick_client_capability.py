"""Capability checks for thick-client (distributed 2026-11-05)."""
import json
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
SKILL = BASE / "SKILL.md"
REFS = BASE / "references"

def test_skill_exists():
    assert SKILL.is_file()

def test_frontmatter():
    text = SKILL.read_text(encoding="utf-8")
    assert text.startswith("---")
    assert f"name: thick-client" in text
    assert "description:" in text

def test_references_exist():
    refs = list(REFS.glob("*.md"))
    assert len(refs) >= 1, "no references"

def test_references_nonempty():
    for r in REFS.glob("*.md"):
        assert r.stat().st_size > 100, f"stub reference: {r.name}"

def test_router_targets_exist():
    # distributed homes must resolve
    assert (BASE.parent / "mobile" / "SKILL.md").is_file() or name == "mobile"
    assert (BASE.parent / "supply-chain" / "SKILL.md").is_file() or name == "supply-chain"

if __name__ == "__main__":
    for t in [test_skill_exists, test_frontmatter, test_references_exist, test_references_nonempty, test_router_targets_exist]:
        try:
            t(); print("PASS", t.__name__)
        except AssertionError as e:
            print("FAIL", t.__name__, e)
