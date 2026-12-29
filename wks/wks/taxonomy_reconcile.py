"""Reconcile class / competency / skill counts and compute evidence-backed maturity.

Every number here has a definition and a source. Stale artifact counts are
reported as STALE_ARTIFACT, never merged into the live inventory. Maturity is
computed from verifiable evidence (files on disk, gated items with stored
dimension vectors, FP rules, chains, sections, dependency resolution) — a
SKILL.md path in a column is not by itself proof of maturity.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any

from . import config, store

REPORT_VERSION = "wks.taxonomy_reconcile/v1"
SECTIONS = ("Purpose", "When to use", "Prerequisites", "Inputs", "Procedure",
            "Validation", "Evidence", "False positives", "Impact",
            "Remediation", "Gaps", "Provenance")


def definitions(root: Path | None = None) -> dict[str, Any]:
    root = root or config.root()
    return {
        "bug_class_rows": {
            "definition": "One row per registered vulnerability class in the canonical bug_class table.",
            "source": "db/wks.db bug_class",
        },
        "competency_md": {
            "definition": " assessment/COMPETENCY.md files currently on disk under skills/; one per class.",
            "source": "skills/**/assessment/COMPETENCY.md",
        },
        "competency_planning_corpus": {
            "definition": "38 existing + 16 proposed competencies in a PLANNING corpus; the historic '54 competencies' figure.",
            "source": "knowledge/materials/recon/competencies.json",
        },
        "skill_units_485": {
            "definition": "STALE_ARTIFACT: 2026-11-05 inventory document listing 485 units (415 capability / 30 network / 40 web). Not a current file count.",
            "source": "reports/unified_hunting_architecture/SKILL_INVENTORY.json",
        },
        "skill_md_files": {
            "definition": "Strict filesystem count of files named SKILL.md under skills/ (40 web, 30 network, 35 capabilities).",
            "source": "skills/**/SKILL.md",
        },
        "generated_skills": {
            "definition": "SKILL.md files carrying a GENERATED from provenance header.",
            "source": "skills/**/SKILL.md",
        },
        "hunting_skills_54": {
            "definition": "REFUTED for the current tree: no hunt-named SKILL.md exists under skills/. The figure belongs to a previous-system report.",
            "source": "reports/master_audit_baseline_20261128.md §2.2",
        },
        "stale_dependency_refs_35": {
            "definition": "STALE_ARTIFACT: unresolved skill references in the 2026-11-05 dependency graph, not orphan knowledge-index entries.",
            "source": "reports/unified_hunting_architecture/SKILL_DEPENDENCY_GRAPH.json",
        },
    }


def _sections(path: Path) -> dict[str, bool]:
    if not path.exists():
        return {s: False for s in SECTIONS}
    text = path.read_text(encoding="utf-8", errors="replace").lower()
    headlines = [m.group(1) for m in re.finditer(r"^#{1,6}\s+(.+?)\s*$", text, re.M)]
    found: dict[str, bool] = {}
    for s in SECTIONS:
        key = s.lower()
        found[s] = any(key in h for h in headlines)
    return found


def _load_artifacts(root: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    inv_path = root / "reports/unified_hunting_architecture/SKILL_INVENTORY.json"
    graph_path = root / "reports/unified_hunting_architecture/SKILL_DEPENDENCY_GRAPH.json"
    comp_path = root / "knowledge/materials/recon/competencies.json"
    inventory = json.loads(inv_path.read_text(encoding="utf-8")) if inv_path.exists() else {}
    graph = json.loads(graph_path.read_text(encoding="utf-8")) if graph_path.exists() else {}
    comp = json.loads(comp_path.read_text(encoding="utf-8")) if comp_path.exists() else {}
    return inventory, graph, comp


def counts(con: sqlite3.Connection, root: Path | None = None) -> dict[str, Any]:
    root = root or config.root()
    inventory, graph, comp = _load_artifacts(root)
    return {
        "bug_class_rows": con.execute("SELECT count(*) FROM bug_class").fetchone()[0],
        "competency_md_files": len(list(root.glob("skills/**/assessment/COMPETENCY.md"))),
        "competency_planning_existing": len(comp.get("competencies", [])),
        "competency_planning_proposed": len(comp.get("proposed_new_classes", [])),
        "skill_inventory_stale_count": inventory.get("count", 0),
        "skill_md_files": len(list(root.glob("skills/**/SKILL.md"))),
        "generated_skill_files": sum(
            1 for p in root.glob("skills/**/SKILL.md")
            if "GENERATED from" in p.read_text(encoding="utf-8", errors="replace")),
        "hunt_named_skill_files": sum(
            1 for p in root.glob("skills/**/SKILL.md")
            if re.search(r"hunt[-_]", p.name, re.I)),
        "stale_dependency_unresolved_refs": graph.get("unresolved_ref_count", 0),
        "domain_map_rows": con.execute("SELECT count(*) FROM class_domain").fetchone()[0],
    }


def crossref(con: sqlite3.Connection, root: Path | None = None) -> list[dict[str, Any]]:
    root = root or config.root()
    inventory, graph, comp = _load_artifacts(root)
    by_path = {str(i.get("canonical_path")): i for i in inventory.get("items", [])}
    unresolved = graph.get("unresolved_refs_per_skill", {}) or {}
    domains = {r["class_id"]: r["domain"] for r in con.execute(
        "SELECT class_id, domain FROM class_domain")}
    out = []
    for cls in con.execute("SELECT * FROM bug_class ORDER BY id"):
        cid = cls["id"]
        method = Path(root / str(cls["methodology"])) if cls["methodology"] else root
        skill = Path(root / str(cls["skill_path"])) if cls["skill_path"] else root
        sections = _sections(skill)
        n_active = con.execute(
            "SELECT count(*) FROM item WHERE class_id=? AND status='active'",
            (cid,)).fetchone()[0]
        n_gated = con.execute(
            """SELECT count(*) FROM item i JOIN quality q ON q.item_id=i.id
               WHERE i.class_id=? AND i.status='active' AND q.dims_state='COMPUTED'
                 AND q.validation_state IN ('supported','high_confidence')""",
            (cid,)).fetchone()[0]
        n_fp = con.execute("SELECT count(*) FROM fp_case WHERE class_id=?",
                           (cid,)).fetchone()[0]
        n_fp += con.execute(
            """SELECT count(*) FROM item i JOIN quality q ON q.item_id=i.id
               WHERE i.class_id=? AND i.status='active' AND i.kind='fp_rule'
                 AND q.validation_state IN ('supported','high_confidence')""",
            (cid,)).fetchone()[0]
        n_chain = con.execute(
            """SELECT count(DISTINCT chain_id) FROM (
                   SELECT chain_id FROM chain_step WHERE class_id=?
                   UNION
                   SELECT chain_id FROM chain_class WHERE class_id=?
               )""",
            (cid, cid)).fetchone()[0]
        inv = by_path.get(str(cls["skill_path"]))
        deps = unresolved.get(str(cls["skill_path"]), [])
        checks = {
            "taxonomy_placed": True,
            "methodology_file": bool(cls["methodology"]) and method.exists()
                                and method.stat().st_size > 0,
            "skill_file": bool(cls["skill_path"]) and skill.exists()
                          and skill.stat().st_size > 0,
            "knowledge_coverage": n_active >= config.MATURITY_MIN_ITEMS,
            "gated_evidence": n_gated >= config.MATURITY_MIN_HIGH_CONF,
            "false_positive_handling": n_fp >= config.MATURITY_MIN_FP_RULES,
            "validation_chain": n_chain >= config.MATURITY_MIN_CHAINS,
            "twelve_sections": all(sections.values()),
            "dependencies_resolvable": not deps,
        }
        state = ("mature" if all(checks.values())
                 else "researching" if n_active else "planned")
        out.append({
            "class_id": cid, "name": cls["name"],
            "domain": domains.get(cid),
            "competency_path": cls["methodology"],
            "competency_file_exists": checks["methodology_file"],
            "canonical_skill_path": cls["skill_path"],
            "skill_file_exists": checks["skill_file"],
            "stale_inventory_match": bool(inv),
            "stale_inventory_id": inv.get("id") if inv else None,
            "stored_maturity": cls["status"],
            "objective_maturity": state,
            "missing_checks": [k for k, v in checks.items() if not v],
            "checks": checks,
            "sections": sections,
            "n_active_items": n_active, "n_gated_items": n_gated,
            "n_fp_rules": n_fp, "n_chains": n_chain,
            "unresolved_dependencies": deps,
            "stored_authorization_flags": {
                "can_authorize": False, "execution_allowed": False,
            },
        })
    return out


def report(con: sqlite3.Connection, root: Path | None = None) -> dict[str, Any]:
    rows = crossref(con, root)
    return {
        "report_version": REPORT_VERSION,
        "definitions": definitions(root),
        "counts": counts(con, root),
        "cross_reference": rows,
        "objective_maturity_distribution": dict(Counter(
            r["objective_maturity"] for r in rows)),
        "stored_maturity_distribution": dict(Counter(
            r["stored_maturity"] for r in rows)),
        "authorization_invariant": "all skills are methodology: can_authorize=false, execution_allowed=false",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", default=None)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    con = store.connect(args.db) if args.db else store.open_db(create=False)
    result = report(con)
    summary = {k: result[k] for k in ("report_version", "counts",
                                      "objective_maturity_distribution",
                                      "stored_maturity_distribution")}
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2, default=str),
                                  encoding="utf-8")
        summary["report_path"] = args.out
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
