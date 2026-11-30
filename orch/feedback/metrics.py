"""Public metrics — ONLY actually measured. Unmeasured -> null + measured=False.
Held-out (dataset='held_out') reported separately from tuning."""
from __future__ import annotations
import json, sqlite3
from pathlib import Path
from .store import ensure_schema
from wks import config as _wks_config

def _safe(fn, default=None):
    try: return fn()
    except Exception as e: return {"error": f"{type(e).__name__}: {e}"}

def compute_metrics(con, dataset: str | None = None) -> dict:
    ensure_schema(con)
    def fb_rows():
        if dataset:
            return [dict(r) for r in con.execute("SELECT * FROM hunt_feedback WHERE dataset=? ORDER BY created_at", (dataset,)).fetchall()]
        return [dict(r) for r in con.execute("SELECT * FROM hunt_feedback ORDER BY created_at").fetchall()]
    fbs = fb_rows()
    def jload(s, d):
        try: return json.loads(s) if s else d
        except Exception: return d
    # detection precision/recall/FP only if ground truth present
    tp = fp = fn = tn = 0; gt_present = 0
    for fb in fbs:
        gt = jload(fb.get("ground_truth_json"), {})
        if not gt: continue
        gt_present += 1
        findings = jload(fb.get("findings_json"), [])
        fps = jload(fb.get("fps_json"), [])
        misses = jload(fb.get("misses_json"), [])
        tp += len(findings); fp += len(fps); fn += len(misses)
    # routing accuracy / selection precision from hunt_skill_resolution
    routing = _safe(lambda: {
        "total": con.execute("SELECT COUNT(*) c FROM hunt_skill_resolution").fetchone()["c"],
        "applied": con.execute("SELECT COUNT(*) c FROM hunt_skill_resolution WHERE applied=1").fetchone()["c"],
    })
    # loadplan telemetry
    tel_path = _wks_config.root() / "reports/unified_hunting_architecture/telemetry/load_telemetry.jsonl"
    load_stats = {"measured": False, "records": 0}
    if tel_path.exists():
        recs = [json.loads(l) for l in tel_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        load_stats = {"measured": True, "records": len(recs),
                      "selected_total": sum(r.get("selected", 0) for r in recs if isinstance(r, dict)),
                      "missing_deps_total": sum(r.get("missing_dependencies", 0) for r in recs if isinstance(r, dict))}
    # delegation efficiency from agent_run
    delegation = _safe(lambda: {
        "total": con.execute("SELECT COUNT(*) c FROM agent_run").fetchone()["c"],
        "completed": con.execute("SELECT COUNT(*) c FROM agent_run WHERE status='completed'").fetchone()["c"],
        "failed": con.execute("SELECT COUNT(*) c FROM agent_run WHERE status IN ('failed','timeout')").fetchone()["c"],
    })
    # evidence completeness: findings with evidence rows
    evidence = _safe(lambda: {
        "findings": con.execute("SELECT COUNT(*) c FROM finding").fetchone()["c"],
        "findings_with_evidence": con.execute("SELECT COUNT(DISTINCT finding_id) c FROM evidence WHERE finding_id IS NOT NULL").fetchone()["c"],
        "evidence_rows": con.execute("SELECT COUNT(*) c FROM evidence").fetchone()["c"],
    })
    # report readiness: report_ready via reportgate answers? use finding status
    report = _safe(lambda: {
        "by_status": {r["status"]: r["c"] for r in con.execute("SELECT status, COUNT(*) c FROM finding GROUP BY status").fetchall()},
    })
    # gap closure
    gaps = _safe(lambda: {
        "by_status": {r["status"]: r["c"] for r in con.execute("SELECT status, COUNT(*) c FROM learning_gap GROUP BY status").fetchall()},
        "maturation_by_stage": {r["stage"]: r["c"] for r in con.execute("SELECT stage, COUNT(*) c FROM maturation_record GROUP BY stage").fetchall()},
    })
    # regression rate: maturation regression stage passes / attempted
    regression = _safe(lambda: {
        "regression_passed": con.execute("SELECT COUNT(*) c FROM maturation_ledger WHERE to_stage='REGRESSION_TESTING'").fetchone()["c"],
        "adversarial_passed": con.execute("SELECT COUNT(*) c FROM maturation_ledger WHERE to_stage='ADVERSARIAL_VALIDATION'").fetchone()["c"],
        "promotions_versioned": con.execute("SELECT COUNT(*) c FROM skill_version_ledger").fetchone()["c"],
        "promotion_requests_pending": con.execute("SELECT COUNT(*) c FROM promotion_request WHERE approval_status='PENDING'").fetchone()["c"],
    })
    def ratio(num, den):
        return (num / den) if den else None
    metrics = {
        "dataset": dataset or "all",
        "n_feedback": len(fbs),
        "n_feedback_by_outcome": {},
        "routing_accuracy": {"measured": isinstance(routing, dict) and "total" in routing and (routing.get("total", 0) or 0) > 0,
                             "value": ratio(routing.get("applied", 0), routing.get("total", 0)) if isinstance(routing, dict) else None, "detail": routing},
        "selection_precision": {"measured": False, "value": None, "note": "no labelled selection ground truth in DB; not measured"},
        "load_accuracy_utilization": load_stats,
        "dep_resolution": {"measured": load_stats.get("measured", False),
                           "value": None if not load_stats.get("measured") else load_stats.get("missing_deps_total"), "detail": load_stats},
        "delegation_efficiency": {"measured": isinstance(delegation, dict) and (delegation.get("total", 0) or 0) > 0,
                                  "value": ratio(delegation.get("completed", 0), delegation.get("total", 0)) if isinstance(delegation, dict) else None, "detail": delegation},
        "detection_precision": {"measured": gt_present > 0, "value": ratio(tp, tp + fp) if gt_present else None, "tp": tp, "fp": fp, "fn": fn, "n_with_ground_truth": gt_present},
        "detection_recall": {"measured": gt_present > 0, "value": ratio(tp, tp + fn) if gt_present else None, "tp": tp, "fn": fn},
        "fp_rate": {"measured": gt_present > 0, "value": ratio(fp, tp + fp) if gt_present else None, "fp": fp},
        "evidence_completeness": {"measured": isinstance(evidence, dict) and (evidence.get("findings", 0) or 0) > 0,
                                  "value": ratio(evidence.get("findings_with_evidence", 0), evidence.get("findings", 0)) if isinstance(evidence, dict) else None, "detail": evidence},
        "report_readiness": {"measured": isinstance(report, dict) and "by_status" in report, "detail": report},
        "gap_closure": gaps,
        "regression_rate": regression,
        "maturity_changes": {"measured": True, "detail": regression},
    }
    for fb in fbs:
        metrics["n_feedback_by_outcome"][fb["hunt_outcome"]] = metrics["n_feedback_by_outcome"].get(fb["hunt_outcome"], 0) + 1
    return metrics
