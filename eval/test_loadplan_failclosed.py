"""A dependency to an un-inventoried path must degrade, never pass as ok."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from orch.loadplan.planner import LoadPlanner  # noqa: E402


def _synthetic_root(tmp_path: Path) -> Path:
    reports = tmp_path / "reports" / "unified_hunting_architecture"
    reports.mkdir(parents=True)
    (reports / "SKILL_INVENTORY.json").write_text(json.dumps({
        "count": 2,
        "items": [
            {"id": "A", "canonical_path": "skills/A.md", "title": "A",
             "classes": ["a"], "dependencies": ["skills/GHOST.md"]},
            {"id": "B", "canonical_path": "skills/B.md", "title": "B",
             "classes": [], "dependencies": []},
        ]}), encoding="utf-8")
    (reports / "SKILL_ROUTING_MATRIX.json").write_text(json.dumps({
        "mapping": [{"class_id": "a", "canonical_skill": "skills/A.md",
                     "capability_skills": []}]}), encoding="utf-8")
    (reports / "SKILL_DEPENDENCY_GRAPH.json").write_text(json.dumps({
        "edges": [{"from": "skills/A.md", "to": "skills/GHOST.md"}],
        "unresolved_refs_per_skill": {}}), encoding="utf-8")
    for name in ("A", "B"):
        d = tmp_path / "skills"
        d.mkdir(exist_ok=True)
        (d / f"{name}.md").write_text(
            f"---\nname: {name}\n---\n# {name}\n", encoding="utf-8")
    return tmp_path


def test_dangling_dependency_edge_degrades_manifest(tmp_path):
    root = _synthetic_root(tmp_path)
    planner = LoadPlanner(root)
    manifest = planner.plan("t-dangling", "task about a", ["a"], {"a"},
                            relevance_threshold=0)
    assert any(s.get("status") == "unresolvable" for s in manifest["skipped"])
    assert manifest["status"] == "degraded", manifest["status"]
    # check() stays scoped to selected files; the MANIFEST status is the
    # honesty surface for dependencies that never became selected entries.
    assert planner.check(manifest)["verdict"] in ("PASS", "FAIL")


def test_clean_manifest_still_ok(tmp_path):
    root = _synthetic_root(tmp_path)
    p = root / "reports/unified_hunting_architecture/SKILL_DEPENDENCY_GRAPH.json"
    p.write_text(json.dumps({"edges": [], "unresolved_refs_per_skill": {}}),
                 encoding="utf-8")
    planner = LoadPlanner(root)
    manifest = planner.plan("t-clean", "task about a", ["a"], {"a"})
    assert all(s.get("status") != "unresolvable" for s in manifest["skipped"])
    assert manifest["status"] == "ok"
    assert planner.check(manifest)["verdict"] == "PASS"
