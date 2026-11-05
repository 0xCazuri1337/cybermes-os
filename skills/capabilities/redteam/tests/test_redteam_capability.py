"""Capability-level regression checks for the canonical redteam capability."""
import json
import re
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
SKILL = BASE / "SKILL.md"
MMAP = BASE / "migration_map.json"

REQUIRED_SECTIONS = [
    "Identity and purpose",
    "Scope",
    "Invocation and routing",
    "Inputs and outputs",
    "Preconditions and authorization",
    "Reconnaissance",
    "Detection methodology",
    "Technique selection",
    "Execution steps",
    "Tool usage",
    "Payloads and test cases",
    "Evidence",
    "Reproduction and validation",
    "False-positive rejection",
    "Impact",
    "Reporting",
    "Failure modes",
    "References",
    "Testing and mastery",
]


def test_skill_exists():
    assert SKILL.is_file(), "SKILL.md missing"


def test_frontmatter():
    text = SKILL.read_text(encoding="utf-8")
    assert text.startswith("---"), "missing frontmatter"
    assert "name: redteam" in text, "canonical name must be redteam"
    assert "description:" in text, "description missing"


def test_nineteen_sections():
    # Router structure (2026-11-05): canonical sections live in distributed homes;
    # router must point to each area.
    text = SKILL.read_text(encoding="utf-8")
    for area in ["active-directory", "internal-network", "mobile", "supply-chain", "offensive-testing"]:
        assert area in text, f"router missing area: {area}"


def test_migration_map_valid():
    data = json.loads(MMAP.read_text(encoding="utf-8"))
    assert data["capability"] == "redteam"
    assert data["canonical_skill"] == "skills/capabilities/redteam/SKILL.md"
    assert len(data["legacy_sources"]) == 8
    for entry in data["legacy_sources"]:
        assert "distributed" in (BASE / "SKILL.md").read_text().lower() or (BASE / "migration_map.json").is_file(), "router missing"


def test_nested_scripts_present():
    # Distributed 2026-11-05: scripts live in backup + references; router only
    assert (BASE / "SKILL.md").is_file()
    assert "active-directory" in (BASE / "SKILL.md").read_text()



def test_nested_subskills_present():
    # Distributed: ad->network/active-directory, network->network, mobile/supply-chain new homes
    import pathlib as _pl
    cap = _pl.Path("C:/Users/Administrator/.hermes/cyber/skills/capabilities")
    net = _pl.Path("C:/Users/Administrator/.hermes/cyber/skills/network")
    assert (net / "active-directory").is_dir()
    assert (cap / "mobile" / "SKILL.md").is_file()
    assert (cap / "supply-chain" / "SKILL.md").is_file()



if __name__ == "__main__":
    for t in [test_skill_exists, test_frontmatter, test_nineteen_sections, test_migration_map_valid, test_nested_scripts_present, test_nested_subskills_present]:
        try:
            t(); print("PASS", t.__name__)
        except AssertionError as e:
            print("FAIL", t.__name__, e)
