"""Controlled maturation lifecycle. NEVER auto-promotes.

OBSERVED_GAP -> RESEARCH -> KNOWLEDGE_CANDIDATE -> TECHNICAL_REVIEW ->
SKILL_UPDATE_PROPOSAL -> REGRESSION_TESTING -> ADVERSARIAL_VALIDATION ->
ELIGIBILITY_CHECK -> APPROVED_PROMOTION -> VERSIONED_UPDATE

Every advance: sequential only, per-stage evidence required, appended to
maturation_ledger with before/after. APPROVED_PROMOTION requires a recorded
human approver. VERSIONED_UPDATE writes skill_version_ledger and guards the
415-capability baseline (no silent drift).
"""
from __future__ import annotations
import hashlib, json, sqlite3
from pathlib import Path

from wks import config as _wks_config
from typing import Any, Callable
from .store import ensure_schema, now, stable_id, cap_count

STAGES = ("OBSERVED_GAP","RESEARCH","KNOWLEDGE_CANDIDATE","TECHNICAL_REVIEW",
          "SKILL_UPDATE_PROPOSAL","REGRESSION_TESTING","ADVERSARIAL_VALIDATION",
          "ELIGIBILITY_CHECK","APPROVED_PROMOTION","VERSIONED_UPDATE")

# evidence required to ENTER each stage (checked on advance)
REQUIRED = {
    "RESEARCH": ("source_verified", "evidence_provenance"),
    "KNOWLEDGE_CANDIDATE": ("candidate_text", "evidence_provenance"),
    "TECHNICAL_REVIEW": ("reviewer", "review_verdict"),
    "SKILL_UPDATE_PROPOSAL": ("proposal_text", "skill_ref"),
    "REGRESSION_TESTING": ("regression_result",),
    "ADVERSARIAL_VALIDATION": ("adversarial_result",),
    "ELIGIBILITY_CHECK": ("eligibility_verdict",),
    "APPROVED_PROMOTION": ("approved_by",),
    "VERSIONED_UPDATE": ("version_after",),
}

def _ledger(con, mat_id, frm, to, before, after, actor, reason):
    con.execute("INSERT INTO maturation_ledger(maturation_id,from_stage,to_stage,before_json,after_json,actor,reason,at) VALUES (?,?,?,?,?,?,?,?)",
                (mat_id, frm, to, json.dumps(before, default=str), json.dumps(after, default=str), actor, reason, now()))
    con.commit()

def create_gap(con, *, feedback_id=None, hunt_id=None, skill_ref=None, class_id=None,
               title, detail, classification="UNCLASSIFIED", confidence=0.0,
               eligibility="INVESTIGATION") -> dict:
    ensure_schema(con)
    gap_key = stable_id("GAP", hunt_id or "unknown", title)
    mat_id = stable_id("MAT", gap_key)
    base = cap_count()
    con.execute("""INSERT OR REPLACE INTO maturation_record(id,gap_key,feedback_id,hunt_id,skill_ref,class_id,stage,title,detail,classification,confidence,eligibility,baseline_cap_count,status,created_at,updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
      (mat_id, gap_key, feedback_id, hunt_id, skill_ref, class_id, "OBSERVED_GAP",
       title, detail, classification, float(confidence or 0.0), eligibility, base, "open", now(), now()))
    _ledger(con, mat_id, None, "OBSERVED_GAP", {}, {"stage":"OBSERVED_GAP","baseline_cap_count":base}, "system", "gap observed from feedback")
    con.commit()
    return {"id": mat_id, "gap_key": gap_key, "stage": "OBSERVED_GAP", "baseline_cap_count": base}

def get_record(con, mat_id: str) -> dict | None:
    ensure_schema(con)
    r = con.execute("SELECT * FROM maturation_record WHERE id=?", (mat_id,)).fetchone()
    return dict(r) if r else None

def advance(con, mat_id: str, to_stage: str, *, evidence: dict | None = None,
            actor: str = "operator", reason: str = "") -> dict:
    ensure_schema(con)
    rec = get_record(con, mat_id)
    if not rec:
        return {"ok": False, "error": "no such maturation record"}
    cur = rec["stage"]
    if to_stage not in STAGES:
        return {"ok": False, "error": f"unknown stage {to_stage}"}
    if STAGES.index(to_stage) != STAGES.index(cur) + 1:
        return {"ok": False, "error": f"non-sequential advance refused: {cur} -> {to_stage} (must be {STAGES[STAGES.index(cur)+1] if STAGES.index(cur)+1 < len(STAGES) else 'terminal'})"}
    ev = evidence or {}
    # merge stored evidence from review/promotion history payloads
    for k in REQUIRED.get(to_stage, ()):
        if k not in ev or ev[k] in (None, "", {}, []):
            return {"ok": False, "error": f"stage {to_stage} requires evidence field '{k}'"}
    # stage-specific gates
    if to_stage == "RESEARCH" and not ev.get("source_verified"):
        return {"ok": False, "error": "RESEARCH requires source_verified truthy"}
    if to_stage == "ELIGIBILITY_CHECK":
        # respect AUTHORITATIVE/INVESTIGATION/HISTORICAL: only AUTHORITATIVE eligible for promotion
        elig = ev.get("eligibility_verdict", {})
        mode = elig.get("mode") if isinstance(elig, dict) else None
        if mode not in ("AUTHORITATIVE", "INVESTIGATION", "HISTORICAL"):
            return {"ok": False, "error": "ELIGIBILITY_CHECK requires eligibility_verdict.mode in AUTHORITATIVE/INVESTIGATION/HISTORICAL"}
        if mode != "AUTHORITATIVE":
            return {"ok": False, "error": f"eligibility {mode} is not AUTHORITATIVE; promotion refused (recorded, not bypassed)"}
    if to_stage == "APPROVED_PROMOTION":
        if not ev.get("approved_by"):
            return {"ok": False, "error": "APPROVED_PROMOTION requires recorded human approved_by"}
    if to_stage == "VERSIONED_UPDATE":
        cur_cap = cap_count()
        if rec.get("baseline_cap_count") is not None and cur_cap != rec["baseline_cap_count"]:
            # drift allowed ONLY if every delta is ledgered — here we refuse silent drift
            return {"ok": False, "error": f"capability baseline drift: baseline {rec['baseline_cap_count']} != current {cur_cap}; promotion refused until drift is ledgered"}
    before = {"stage": cur, "eligibility": rec.get("eligibility")}
    after = {"stage": to_stage, "evidence_keys": sorted(ev.keys())}
    # persist stage-specific fields
    upd = {"stage": to_stage, "updated_at": now()}
    if "source_verified" in ev: upd["source_verified"] = 1 if ev["source_verified"] else 0
    if "evidence_provenance" in ev: upd["evidence_provenance"] = str(ev["evidence_provenance"])[:2000]
    if "eligibility_verdict" in ev and isinstance(ev["eligibility_verdict"], dict):
        upd["eligibility"] = ev["eligibility_verdict"].get("mode", rec.get("eligibility"))
    if to_stage in ("TECHNICAL_REVIEW", "SKILL_UPDATE_PROPOSAL", "APPROVED_PROMOTION"):
        hist = json.loads(rec.get("review_history_json") or "[]")
        hist.append({"stage": to_stage, "evidence": ev, "actor": actor, "at": now()})
        upd["review_history_json"] = json.dumps(hist)
    if to_stage == "APPROVED_PROMOTION":
        hist = json.loads(rec.get("promotion_history_json") or "[]")
        hist.append({"approved_by": ev["approved_by"], "at": now(), "reason": reason})
        upd["promotion_history_json"] = json.dumps(hist)
    sets = ", ".join(f"{k}=?" for k in upd)
    con.execute(f"UPDATE maturation_record SET {sets} WHERE id=?", (*upd.values(), mat_id))
    _ledger(con, mat_id, cur, to_stage, before, {**after, "evidence": {k: str(v)[:500] for k, v in ev.items()}}, actor, reason or f"advance to {to_stage}")
    if to_stage == "VERSIONED_UPDATE":
        skill_ref = ev.get("skill_ref") or rec.get("skill_ref") or ""
        # version before = sha of skill file if exists
        before_hash = None
        p = Path(skill_ref) if skill_ref and not str(skill_ref).startswith(("http",)) else None
        root = _wks_config.root()
        cand = p if (p and p.is_absolute()) else (root / str(skill_ref) if skill_ref else None)
        if cand and cand.exists():
            before_hash = hashlib.sha256(cand.read_bytes()).hexdigest()[:16]
        con.execute("INSERT INTO skill_version_ledger(skill_ref,version_before,version_after,maturation_id,baseline_cap_before,baseline_cap_after,at,note) VALUES (?,?,?,?,?,?,?,?)",
                    (str(skill_ref), before_hash, str(ev.get("version_after")), mat_id, rec.get("baseline_cap_count"), cap_count(), now(), reason))
        con.execute("UPDATE maturation_record SET status='promoted' WHERE id=?", (mat_id,))
        con.commit()
    return {"ok": True, "id": mat_id, "from": cur, "to": to_stage}

def create_promotion_request(con, mat_id: str, *, skill_ref=None, version_after_proposed=None) -> dict:
    ensure_schema(con)
    rec = get_record(con, mat_id)
    if not rec:
        return {"ok": False, "error": "no such record"}
    if rec["stage"] != "SKILL_UPDATE_PROPOSAL":
        return {"ok": False, "error": f"promotion request requires SKILL_UPDATE_PROPOSAL, currently {rec['stage']}"}
    pid = stable_id("PROM", mat_id)
    # A decided request is an audit record: INSERT OR REPLACE used to reset an
    # APPROVED request to PENDING and wipe approved_by/decided_at on a repeat
    # run. Refuse to touch a decided request, and update only the proposal
    # fields while it is still pending.
    existing = con.execute(
        "SELECT approval_status, created_at FROM promotion_request WHERE id=?",
        (pid,)).fetchone()
    if existing is not None and existing["approval_status"] != "PENDING":
        return {"ok": False, "id": pid,
                "error": f"promotion request already {existing['approval_status']}; "
                         "a decided request is immutable",
                "approval_status": existing["approval_status"]}
    con.execute(
        """INSERT INTO promotion_request(id,maturation_id,skill_ref,stage,
              approval_status,version_after_proposed,baseline_cap_before,created_at)
           VALUES (?,?,?,?,'PENDING',?,?,?)
           ON CONFLICT(id) DO UPDATE SET
              skill_ref=excluded.skill_ref, stage=excluded.stage,
              version_after_proposed=excluded.version_after_proposed,
              baseline_cap_before=excluded.baseline_cap_before""",
        (pid, mat_id, skill_ref or rec.get("skill_ref"), "SKILL_UPDATE_PROPOSAL",
         version_after_proposed, rec.get("baseline_cap_count"),
         (existing["created_at"] if existing is not None else now())))
    con.commit()
    return {"ok": True, "id": pid, "approval_status": "PENDING",
            "maturation_id": mat_id}

def ledger_for(con, mat_id: str):
    ensure_schema(con)
    return [dict(r) for r in con.execute("SELECT * FROM maturation_ledger WHERE maturation_id=? ORDER BY id", (mat_id,)).fetchall()]
