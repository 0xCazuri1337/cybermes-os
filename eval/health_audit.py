"""Unified health audit — one collector, explicit formulas, no adjectives.

Run: python3 -B eval/health_audit.py [--out reports/health_audit_20261128]

Every statistic records `value`, `formula`, `measured` and `source`.
Unmeasured statistics are null with measured=False; they are never guessed.
The overall rating is the WEAKEST dimension (the project's existing rule),
not an average that can hide a zero.
"""
from __future__ import annotations

import ast
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from orch.process import run_bounded  # noqa: E402

DB = ROOT / "db" / "wks.db"
SCRATCH = Path("C:/Users/Administrator/AppData/Local/hermes/profiles/coder/cache/scratch")
PY = sys.executable


def stat(value, formula: str, source: str, measured: bool = True,
          scored: bool = True):
    return {"value": value, "formula": formula, "source": source,
            "measured": measured, "scored": scored}


def table_counts() -> dict[str, int]:
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    try:
        names = [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        return {n: con.execute(f'SELECT COUNT(*) FROM "{n}"').fetchone()[0]
                for n in names}
    finally:
        con.close()


def py_modules() -> list[Path]:
    return sorted(p for d in ("wks", "orch") for p in (ROOT / d).rglob("*.py")
                  if "__pycache__" not in p.parts)


def hardcoded_root_modules() -> list[str]:
    needle = "C:/Users/Administrator/.hermes/cyber"
    return sorted(str(p.relative_to(ROOT)) for p in py_modules()
                  if needle in p.read_text(encoding="utf-8", errors="ignore"))


def collect() -> dict:
    counts = table_counts()
    mods = py_modules()
    import_errors = []
    local_roots = {"wks", "orch", "tools", "eval", "learning_engine"}
    for p in mods:
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError as exc:
            import_errors.append(f"{p.name}: {exc}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name.split(".")[0] not in sys.stdlib_module_names | local_roots:
                        import_errors.append(f"{p.name}: external import {a.name}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                if node.module.split(".")[0] not in sys.stdlib_module_names | local_roots:
                    import_errors.append(f"{p.name}: external import {node.module}")

    skills = sorted(ROOT.rglob("SKILL.md"))
    registry = ROOT / "runtime" / "registry.json"
    registry_ids = set()
    if registry.is_file():
        try:
            data = json.loads(registry.read_text(encoding="utf-8"))
            # runtime/registry.json stores path -> descriptor maps under
            # "capabilities" (and optionally "skills"/"resources").
            for section in ("capabilities", "skills", "resources"):
                block = data.get(section) if isinstance(data, dict) else None
                if isinstance(block, dict):
                    registry_ids.update(str(k) for k in block)
                elif isinstance(block, list):
                    registry_ids.update(str(e.get("path") or e.get("id") or "")
                                        for e in block if isinstance(e, dict))
        except (ValueError, OSError):
            pass

    tests = sorted((ROOT / "eval").glob("test_*.py"))
    final = SCRATCH / "final_results2.json"
    suite_stats = {}
    if final.is_file():
        try:
            d = json.loads(final.read_text(encoding="utf-8"))
            results = d.get("results", [])
            suite_stats = {
                "suites": len(results),
                "passing": sum(1 for r in results if r["direct"]["rc"] == 0),
                "failing": sum(1 for r in results if r["direct"]["rc"] != 0),
                "db_changed": d.get("db_changed"),
            }
        except (ValueError, KeyError):
            pass

    git = run_bounded(["git", "-C", str(ROOT), "status", "--porcelain"],
                      timeout=30, label="health git status")
    git_lines = [l for l in git["stdout"].splitlines() if l.strip()]
    dirty = sum(1 for l in git_lines if l[:2].strip() != "??")
    untracked = sum(1 for l in git_lines if l[:2] == "??")

    findings = []
    if (ROOT / "db" / "wks.db").is_file():
        con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        findings = [dict(r) for r in con.execute("SELECT * FROM finding")]
        con.close()
    approved = [r for r in findings
                if ("approved" in r and r["approved"] in (True, "true", "approved"))
                or ("approved" not in r
                    and str(r.get("status", "")).lower() == "approved")]
    prod_validated = [r for r in findings
                      if r.get("provenance") == "PRODUCTION_HUNT"
                      and r.get("status") in ("validated", "approved")]

    classes = counts.get("bug_class", 0)
    mature = 0
    if classes:
        con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
        try:
            mature = con.execute(
                "SELECT COUNT(*) FROM bug_class WHERE lower(status)='mature'").fetchone()[0]
        except sqlite3.Error:
            mature = 0
        finally:
            con.close()

    ev_sha = counts.get("evidence", 0)
    if ev_sha:
        con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
        try:
            ev_sha = con.execute(
                "SELECT COUNT(*) FROM evidence WHERE sha256 IS NOT NULL AND length(sha256)>=32"
            ).fetchone()[0]
        except sqlite3.Error:
            ev_sha = 0
        finally:
            con.close()

    dims = {
        "architecture": {
            "python_modules": stat(len(mods), "count(.py in wks/ + orch/)", "filesystem", scored=False),
            "external_import_violations": stat(len(import_errors),
                "count(imports whose top-level module is neither stdlib nor a project root)",
                "AST scan of every module"),
            "hardcoded_root_modules": stat(len(hardcoded_root_modules()),
                "count(active .py containing the literal host root path)", "filesystem scan"),
            "gate_fingerprint_baseline_present": stat(bool(counts.get("gate_fingerprint", 0)),
                "gate_fingerprint table has at least one recorded baseline", "canonical DB"),
        },
        "knowledge": {
            "items": stat(counts.get("item"), "SELECT COUNT(*) FROM item", "canonical DB", scored=False),
            "classes": stat(classes, "SELECT COUNT(*) FROM bug_class", "canonical DB", scored=False),
            "mature_class_ratio": stat(round(mature / classes, 4) if classes else None,
                "mature_classes / all_classes", "canonical DB", classes > 0),
            "sources": stat(counts.get("source"), "SELECT COUNT(*) FROM source", "canonical DB", scored=False),
            "disproof_coverage": stat(
                round(counts.get("hypothesis", 0) / counts.get("item", 1), 4)
                if counts.get("item") else None,
                "hypothesis_rows / item_rows (proxy: disproof-bearing rows are a subset)",
                "canonical DB", bool(counts.get("item"))),
        },
        "skills": {
            "skill_files": stat(len(skills), "count(SKILL.md anywhere in repo)", "filesystem", scored=False),
            "registry_entries": stat(len(registry_ids),
                "count(unique path/id in runtime/registry.json)", "registry.json", registry.is_file(), scored=False),
            "registry_paths_existing_ratio": stat(
                round(sum(1 for p in registry_ids if (ROOT / p).is_file()) / len(registry_ids), 4)
                if registry_ids else None,
                "registry entries whose declared path exists on disk / all registry entries",
                "filesystem + registry", bool(registry_ids)),
        },
        "testing": {
            "suite_files": stat(len(tests), "count(eval/test_*.py)", "filesystem", scored=False),
            "suites_run": stat(suite_stats.get("suites"), "count(results in final_results.json)",
                               "final_results2.json", bool(suite_stats)),
            "suites_passing": stat(suite_stats.get("passing"),
                                   "count(direct rc == 0)", "final_results.json", bool(suite_stats)),
            "suites_failing": stat(suite_stats.get("failing"),
                                   "count(direct rc != 0)", "final_results.json", bool(suite_stats)),
            "canonical_db_changed_by_suite": stat(suite_stats.get("db_changed"),
                "before/after row-count census inequality", "final_results.json", bool(suite_stats)),
        },
        "operations": {
            "dirty_tracked_files": stat(dirty, "count(git status lines where code != '??')", "git status"),
            "untracked_files": stat(untracked, "count(git status lines where code == '??')", "git status"),
            "git_command_ok": stat(git["ok"], "git bounded-run ok (returncode 0, no timeout)", "bounded subprocess"),
        },
        "security": {
            "findings_total": stat(len(findings), "count(all finding rows)", "canonical DB", scored=False),
            "approved_for_report": stat(len(approved),
                "count(reportgen.is_approved(row))", "reportgen rule applied to DB rows"),
            "production_validated_candidates": stat(len(prod_validated),
                "count(provenance=PRODUCTION_HUNT AND status in validated/approved)", "canonical DB", scored=False),
            "evidence_with_sha256": stat(ev_sha,
                "count(evidence where sha256 length >= 32)", "canonical DB", scored=False),
            "evidence_integrity_ratio": stat(
                round(ev_sha / counts.get("evidence", 1), 4) if counts.get("evidence") else None,
                "evidence_with_sha256 / evidence_total", "canonical DB", bool(counts.get("evidence"))),
        },
    }

    # Dimension score = fraction of its statistics that are measured AND
    # non-negative (violation counts are inverted). Overall = min(dimensions),
    # never an average: a zero in one dimension cannot be averaged away.
    inverted = {"external_import_violations", "hardcoded_root_modules",
                "dirty_tracked_files", "untracked_files", "suites_failing",
                "canonical_db_changed_by_suite"}
    scores = {}
    for dim, metrics in dims.items():
        parts = []
        for name, m in metrics.items():
            if not m["measured"] or not m["scored"] or m["value"] is None:
                continue
            v = m["value"]
            if isinstance(v, bool):
                good = (not v) if name in inverted else v
                parts.append(1.0 if good else 0.0)
            elif isinstance(v, (int, float)):
                parts.append((1.0 if v == 0 else 0.0) if name in inverted
                             else min(1.0, max(0.0, float(v))))
        scores[dim] = round(sum(parts) / len(parts), 4) if parts else None
    overall = min((v for v in scores.values() if v is not None), default=None)
    return {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "authoritative_source": "eval/health_audit.py::collect() + canonical DB",
            "dimensions": dims, "scores": scores, "overall_weakest_dimension": overall}


def render(data: dict) -> str:
    lines = ["# Unified health audit", "",
             f"Generated: {data['generated_at']}  ",
             f"Authoritative source: `{data['authoritative_source']}`", "",
             "Every statistic carries its own formula and measured flag. "
             "Unmeasured statistics are null, not zero. The overall score is the "
             "weakest dimension, not an average.", ""]
    for dim, metrics in data["dimensions"].items():
        lines += [f"## {dim} — score {data['scores'][dim]}", "",
                  "| Statistic | Value | Formula | Source | Measured | Scored |",
                  "|---|---:|---|---|---|"]
        for name, m in metrics.items():
            val = "null" if m["value"] is None else str(m["value"])
            lines.append(f"| {name} | {val} | {m['formula']} | {m['source']} | {m['measured']} | {m['scored']} |")
        lines.append("")
    lines += ["## Scoring note", "",
              "Each dimension is the mean of its measured, scored statistics. "
              "Boolean flags score 1/0; ratios score clamped to [0,1]; violation "
              "counts score 1 only when zero; raw counts are informational and "
              "do not enter the mean. A dimension with no measured statistic is "
              "null, never 1.0. registry_paths_existing_ratio resolves declared "
              "paths relative to the WKS root; confirm the registry install root "
              "before treating a low value as phantom entries.", "",
              "## Verdict", "",
              f"Weakest-dimension health: **{data['overall_weakest_dimension']}**. "
              "This number is computed from the measured statistics above; "
              "it is not a subjective grade.", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "reports" / "health_audit_20261128"))
    args = ap.parse_args(argv)
    data = collect()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    (out.with_suffix(".json")).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n",
                                          encoding="utf-8")
    (out.with_suffix(".md")).write_text(render(data), encoding="utf-8")
    print(f"HEALTH AUDIT weakest={data['overall_weakest_dimension']}")
    print("SCORES", json.dumps(data["scores"], sort_keys=True))
    print(f"WROTE {out.with_suffix('.md')} and {out.with_suffix('.json')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
