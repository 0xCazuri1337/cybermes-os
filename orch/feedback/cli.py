"""CLI: python -m orch.feedback.cli {plan,capture,mature,metrics,verify-synthetic,report}"""
from __future__ import annotations
import argparse, json
from . import store as fb_store
from .lifecycle import build_plan, advance_todo, detect_blocked, replan, aggregate_and_verify, probe_omh
from .maturation import create_gap, advance, create_promotion_request, ledger_for, get_record
from .metrics import compute_metrics

def _con():
    from orch import store
    con = store.open_db(create=True)
    fb_store.ensure_schema(con)
    return con

def _out(o): print(json.dumps(o, indent=2, default=str))

def cmd_plan(a):
    con = _con()
    _out(build_plan(con, hunt_id=a.hunt_id, objective=a.objective, class_ids=a.classes, keywords=a.keywords, target=a.target))
    con.close(); return 0

def cmd_capture(a):
    con = _con()
    payload = json.loads(a.json_text) if a.json_text else {}
    _out(fb_store.capture_feedback(con, **payload))
    con.close(); return 0

def cmd_mature(a):
    con = _con()
    if a.action == "gap":
        _out(create_gap(con, feedback_id=a.feedback_id, hunt_id=a.hunt_id, skill_ref=a.skill_ref, class_id=a.class_id, title=a.title, detail=a.detail, classification=a.classification, confidence=a.confidence))
    elif a.action == "advance":
        _out(advance(con, a.mat_id, a.to_stage, evidence=json.loads(a.evidence or "{}"), actor=a.actor, reason=a.reason))
    elif a.action == "promote-request":
        _out(create_promotion_request(con, a.mat_id, skill_ref=a.skill_ref, version_after_proposed=a.version))
    elif a.action == "ledger":
        _out(ledger_for(con, a.mat_id))
    con.close(); return 0

def cmd_metrics(a):
    con = _con(); _out(compute_metrics(con, dataset=a.dataset)); con.close(); return 0

def cmd_probe(a):
    _out(probe_omh()); return 0

def cmd_verify_synthetic(a):
    from .synthetic import run_synthetic
    con = _con(); _out(run_synthetic(con)); con.close(); return 0

def cmd_report(a):
    con = _con()
    _out({"probe": probe_omh(), "metrics_all": compute_metrics(con), "metrics_tuning": compute_metrics(con, dataset="tuning"), "metrics_held_out": compute_metrics(con, dataset="held_out")})
    con.close(); return 0

def build_parser():
    p = argparse.ArgumentParser(prog="orch.feedback.cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("probe"); s.set_defaults(fn=cmd_probe)
    s = sub.add_parser("plan"); s.add_argument("--hunt-id", required=True); s.add_argument("--objective", required=True); s.add_argument("--class", dest="classes", action="append"); s.add_argument("--keywords", nargs="*"); s.add_argument("--target", default=""); s.set_defaults(fn=cmd_plan)
    s = sub.add_parser("capture"); s.add_argument("--json", dest="json_text", default=""); s.set_defaults(fn=cmd_capture)
    s = sub.add_parser("mature"); s.add_argument("action", choices=["gap","advance","promote-request","ledger"]); s.add_argument("--mat-id", default=""); s.add_argument("--to-stage", default=""); s.add_argument("--feedback-id", default=None); s.add_argument("--hunt-id", default=None); s.add_argument("--skill-ref", default=None); s.add_argument("--class-id", default=None); s.add_argument("--title", default=""); s.add_argument("--detail", default=""); s.add_argument("--classification", default="UNCLASSIFIED"); s.add_argument("--confidence", type=float, default=0.0); s.add_argument("--evidence", default="{}"); s.add_argument("--actor", default="operator"); s.add_argument("--reason", default=""); s.add_argument("--version", default=None); s.set_defaults(fn=cmd_mature)
    s = sub.add_parser("metrics"); s.add_argument("--dataset", default=None); s.set_defaults(fn=cmd_metrics)
    s = sub.add_parser("verify-synthetic"); s.set_defaults(fn=cmd_verify_synthetic)
    s = sub.add_parser("report"); s.set_defaults(fn=cmd_report)
    return p

def main(argv=None):
    a = build_parser().parse_args(argv); return a.fn(a)
if __name__ == "__main__": raise SystemExit(main())
