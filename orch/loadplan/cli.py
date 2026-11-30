"""CLI for the Phase 3 dynamic capability loading adapter.

  python -m orch.loadplan.cli plan   --task-id T --task "..." --class sqli \
      --keywords sql,injection --budget 80000 --out MANIFEST.json
  python -m orch.loadplan.cli check  --manifest MANIFEST.json
  python -m orch.loadplan.cli sample --out-dir DIR

All writes go to files the caller names (or the sample dir); nothing
in Hermes Core, skill content, or control law is touched. Telemetry
is appended as JSONL to the path given by --telemetry (default:
reports/unified_hunting_architecture/telemetry/load_telemetry.jsonl).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .planner import LoadPlanner, telemetry_records
from wks import config as _wks_config

SAMPLES = [
    ("sample_web_sqli", "Test a web login form for SQL injection: "
     "parameter fuzzing, sqlmap, second-order/stored injection",
     ["sqli"], ["sql", "injection", "sqlmap", "login", "second-order"]),
    ("sample_ad_network", "Enumerate Active Directory on an internal "
     "network: LDAP, Kerberos, SMB, trusts, credential access",
     ["ad_enumeration", "ad_ldap", "ad_kerberos"],
     ["active", "directory", "ldap", "kerberos", "smb", "enumeration"]),
    ("sample_cross_domain_api", "Test a REST/GraphQL API across "
     "domains: IDOR/BOLA, broken object/function authorization, "
     "mass assignment, API trust",
     ["api_trust", "authz", "idor"],
     ["api", "graphql", "idor", "bola", "mass", "assignment", "authz"]),
]


def _emit_telemetry(planner, manifest, check_result, path):
    recs = telemetry_records(manifest, check_result)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        for r in recs:
            fh.write(json.dumps(r) + "\n")
    return len(recs)


def _plan(args):
    planner = LoadPlanner()
    manifest = planner.plan(
        task_id=args.task_id, task_text=args.task, class_ids=args.classes,
        keywords=set(args.keywords or []), max_skills=args.max_skills,
        max_depth=args.max_depth, budget_tokens=args.budget,
        relevance_threshold=args.threshold)
    check = planner.check(manifest)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(manifest, indent=2),
                                  encoding="utf-8")
    n = _emit_telemetry(planner, manifest, check, args.telemetry)
    print(json.dumps({"task_id": manifest["task_id"],
                      "status": manifest["status"],
                      "selected": manifest["counts"]["selected"],
                      "skipped": manifest["counts"]["skipped"],
                      "missing_dependencies": manifest["counts"]["missing_dependencies"],
                      "cycles": manifest["counts"]["cycles"],
                      "estimated_tokens_total": manifest["budget"]["estimated_tokens_total"],
                      "over_budget": manifest["budget"]["over_budget"],
                      "check": check["verdict"],
                      "check_passed": check["passed"],
                      "check_failed": check["failed"],
                      "telemetry_records_written": n,
                      "out": args.out}, indent=2))
    return 0 if check["verdict"] == "PASS" else 1


def _check(args):
    planner = LoadPlanner()
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    result = planner.check(manifest)
    print(json.dumps(result, indent=2))
    return 0 if result["verdict"] == "PASS" else 1


def _sample(args):
    planner = LoadPlanner()
    outdir = Path(args.out_dir)
    outdir.mkdir(parents=True, exist_ok=True)
    summary = []
    for name, task, classes, kws in SAMPLES:
        manifest = planner.plan(task_id=name, task_text=task,
                                class_ids=classes, keywords=set(kws),
                                max_skills=args.max_skills,
                                budget_tokens=args.budget)
        check = planner.check(manifest)
        p = outdir / f"{name}.json"
        p.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        n = _emit_telemetry(planner, manifest, check, args.telemetry)
        summary.append({"file": str(p), "task_id": name,
                        "status": manifest["status"],
                        "selected": manifest["counts"]["selected"],
                        "skipped": manifest["counts"]["skipped"],
                        "missing": manifest["counts"]["missing_dependencies"],
                        "cycles": manifest["counts"]["cycles"],
                        "tokens": manifest["budget"]["estimated_tokens_total"],
                        "check": check["verdict"]})
    print(json.dumps(summary, indent=2))
    ok = all(s["check"] == "PASS" for s in summary)
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="orch.loadplan.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    tel = {"default": str(_wks_config.root() /
                          "reports/unified_hunting_architecture/telemetry/"
                          "load_telemetry.jsonl")}
    p = sub.add_parser("plan")
    p.add_argument("--task-id", required=True)
    p.add_argument("--task", required=True)
    p.add_argument("--class", dest="classes", action="append", required=True)
    p.add_argument("--keywords", nargs="*", default=[])
    p.add_argument("--max-skills", type=int, default=12)
    p.add_argument("--max-depth", type=int, default=2)
    p.add_argument("--budget", type=int, default=80000)
    p.add_argument("--threshold", type=float, default=2.0)
    p.add_argument("--out", default=None)
    p.add_argument("--telemetry", default=tel["default"])
    p.set_defaults(fn=_plan)

    c = sub.add_parser("check")
    c.add_argument("--manifest", required=True)
    c.set_defaults(fn=_check)

    s = sub.add_parser("sample")
    s.add_argument("--out-dir", default=str(_wks_config.root() /
                                            "reports/unified_hunting_architecture/manifests"))
    s.add_argument("--max-skills", type=int, default=12)
    s.add_argument("--budget", type=int, default=80000)
    s.add_argument("--telemetry", default=tel["default"])
    s.set_defaults(fn=_sample)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
