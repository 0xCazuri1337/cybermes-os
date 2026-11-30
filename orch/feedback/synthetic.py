"""Synthetic verification: hunt -> feedback -> gap -> candidate -> proposal (STOP).
Tuning dataset only. Held-out untouched. No promotion, no skill write.
"""
from __future__ import annotations
import json, subprocess, sys
from pathlib import Path
from .store import ensure_schema, capture_feedback, now, cap_count
from .lifecycle import build_plan, advance_todo, aggregate_and_verify
from .maturation import create_gap, advance, create_promotion_request, ledger_for, get_record
from .metrics import compute_metrics
from wks import config as _wks_config


def _root() -> Path:
    return _wks_config.root()
HUNT_ID = "phase5_synth_sqli_001"

def _run_hunt_score():
    r = subprocess.run([sys.executable, "tools/hunt_score.py"], cwd=str(_root()), capture_output=True, text=True, timeout=120)
    out = (r.stdout or "") + (r.stderr or "")
    score = None
    for line in out.splitlines():
        if "OVERALL" in line and "score" in line:
            try: score = float(line.split("score")[1].strip().split()[0])
            except Exception: pass
    return {"exit": r.returncode, "overall_score": score, "tail": out[-800:]}

def _source_verified(class_id: str) -> dict:
    """Targeted, source-verified research: URL must exist in db/sources.json."""
    data = json.loads((_root() / "db" / "sources.json").read_text(encoding="utf-8"))
    urls = []
    for cat in data.values():
        if isinstance(cat, list):
            for e in cat:
                if isinstance(e, dict) and e.get("class_id") == class_id:
                    urls.extend(e.get("urls") or [])
    return {"urls": urls[:3], "count": len(urls), "verified": len(urls) >= 1}

def run_synthetic(con) -> dict:
    ensure_schema(con)
    steps = {}
    # 0 baseline cap count
    steps["baseline_cap_count"] = cap_count(_root())
    # 1 hunt row (real table, labelled synthetic lab hunt)
    con.execute("INSERT OR REPLACE INTO hunt(hunt_id,program,target,state,kind,started_at) VALUES (?,?,?,?,?,?)",
                (HUNT_ID, "127.0.0.1", "127.0.0.1", "COMPLETED", "lab_synthetic", now()))
    # skill resolution row tied to real sqli skill
    steps["hunt_created"] = HUNT_ID
    # 2 OMH plan
    plan = build_plan(con, hunt_id=HUNT_ID, objective="Synthetic tuning hunt: SQLi second-order on lab target (Phase 5 verification)",
                      class_ids=["sqli"], keywords=["sql","injection","second-order"], target="127.0.0.1")
    steps["plan"] = {"plan_source": plan["plan_source"], "fallback_reason": plan["fallback_reason"], "loadplan_status": plan["loadplan_status"], "execution_order": plan["execution_order"][:5]}
    # advance todo through execution steps
    for n in range(1, 7):
        advance_todo(con, HUNT_ID, n)
    # 3 feedback capture (failed/interrupted style negative preserved: one miss, one FP)
    fb = capture_feedback(con, hunt_id=HUNT_ID, skill_ref="skills/web/sqli/SKILL.md", hunt_outcome="interrupted",
                          dataset="tuning", plan_source=plan["plan_source"],
                          signals=[{"signal":"second-order storage observed","source":"synthetic-tuning"}],
                          findings=[{"title":"synthetic second-order SQLi candidate","class_id":"sqli"}],
                          fps=[{"title":"synthetic FP: escaped quote","reason":"parameterized sink"}],
                          misses=[{"title":"synthetic miss: stacked queries variant","vs_ground_truth":"ground-truth tuning list"}],
                          unresolved_hypotheses=[{"hyp":"stacked queries reachable via second-order"}],
                          evidence_quality={"evidence_rows":1,"sha_present":True,"quality":"synthetic-tuning-only"},
                          gate_outcomes={"authz":"lab-allowed","reportgate7":"not_report_ready","r45_db_asserted":True},
                          routing_mistakes=[], missing_deps=[],
                          failures=[{"error":"synthetic interruption after 1 hypothesis","preserved":True}],
                          knowledge_gaps=[{"gap":"second-order stacked-queries proof criteria thin for sqli"}],
                          ground_truth={"injected":["second-order SQLi"], "clean_controls":["escaped quote"]},
                          classification="MISSED_VARIANT", confidence=0.6, status="captured")
    steps["feedback"] = fb
    # 4 completion verification
    steps["completion"] = aggregate_and_verify(con, HUNT_ID)
    # 5 gap -> research -> candidate -> review -> proposal
    gap = create_gap(con, feedback_id=fb["id"], hunt_id=HUNT_ID, skill_ref="skills/web/sqli/SKILL.md", class_id="sqli",
                     title="SQLi second-order stacked-queries proof criteria thin", detail="Synthetic tuning feedback: miss on stacked queries variant; FP correctly rejected; evidence thin.",
                     classification="MISSED_VARIANT", confidence=0.6)
    steps["gap"] = gap
    mat = gap["id"]
    src = _source_verified("sqli")
    steps["research_source_check"] = src
    steps["research"] = advance(con, mat, "RESEARCH", evidence={"source_verified": True, "evidence_provenance": f"db/sources.json sqli urls={src['count']} sample={src['urls'][:1]}"}, actor="synthetic", reason="targeted source-verified research")
    steps["candidate"] = advance(con, mat, "KNOWLEDGE_CANDIDATE", evidence={"candidate_text": "Second-order stacked queries: prove via stored payload executed in privileged context; disproof is parameterized sink.", "evidence_provenance": "synthetic tuning candidate, source-verified above"}, actor="synthetic", reason="candidate drafted")
    steps["review"] = advance(con, mat, "TECHNICAL_REVIEW", evidence={"reviewer": "synthetic-reviewer", "review_verdict": "PASS"}, actor="synthetic-reviewer", reason="technical review")
    steps["proposal"] = advance(con, mat, "SKILL_UPDATE_PROPOSAL", evidence={"proposal_text": "Add second-order stacked-queries proof step + disproof to sqli skill (proposal only, NOT applied)", "skill_ref": "skills/web/sqli/SKILL.md"}, actor="synthetic", reason="proposal drafted, awaiting human approval")
    steps["promotion_request"] = create_promotion_request(con, mat, skill_ref="skills/web/sqli/SKILL.md", version_after_proposed="pending-approval")
    steps["record"] = get_record(con, mat)
    steps["ledger"] = ledger_for(con, mat)
    # negative control: non-sequential advance must be refused
    steps["negative_control_skip_refused"] = advance(con, mat, "VERSIONED_UPDATE", evidence={"version_after": "x"}, actor="synthetic", reason="must refuse")
    steps["final_stage"] = (get_record(con, mat) or {}).get("stage")
    steps["metrics_tuning"] = compute_metrics(con, dataset="tuning")
    steps["metrics_held_out"] = compute_metrics(con, dataset="held_out")
    steps["hunt_score"] = _run_hunt_score()
    steps["cap_count_after"] = cap_count(_root())
    return steps
