"""Re-gate affected knowledge and report what actually changed.

A re-gate is a READ of the current evidence followed by a WRITE of the gate's
verdict. It never merges, deletes or rewrites canonical claims. The caller
decides whether to apply; a dry run produces the same classification without
touching the store.

Categories (mutually exclusive, one per item):
  reassessed - verdict produced, no rejection and no downgrade
  rejected   - the gate found fabricated refs or an unfalsifiable claim
  downgraded - promoted item fell to a weaker state
  pending    - evidence unavailable/insufficient, so it cannot be decided now
  unable     - the gate itself failed (exception); the previous state is kept
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from . import quality, store

# Reasons that mean "we do not have the evidence", not "the claim is false".
# They are matched on the TAG, never on the full reason string with details.
_PENDING_TAGS = {
    "NO_SOURCES", "INSUFFICIENT_SOURCES", "INSUFFICIENT_PUBLISHER_HOSTS",
    "DISCOVERY_ONLY_SOURCE", "BUILDER_PAGE_NOT_PUBLISHER", "LABEL_ONLY_QUOTE",
    "OFF_CLASS_TOPIC", "MODULE_FILLER", "TEMPLATE_CLAIM", "LEAD_ONLY",
    "CONTEXT_DEPENDENT_CLAIM", "COURSE_PROSE", "QUESTION_CLAIM",
    "BOILERPLATE_DISPROOF", "CIRCULAR_DISPROOF", "CROSS_CLASS_BOILERPLATE",
}
_RANK = {"rejected": 0, "discovered": 1, "under_review": 2,
         "supported": 3, "high_confidence": 4}
_COUNTS = ("reassessed", "rejected", "downgraded", "pending", "unable")


def _tag(reason: str) -> str:
    return reason.split("(")[0].strip()


def classify(before: str, verdict: dict[str, Any]) -> str:
    after = verdict["state"]
    tags = {_tag(r) for r in verdict.get("reasons", [])}
    if "rejected" in tags or after == "rejected":
        return "rejected"
    if after in ("discovered", "under_review") and (tags & _PENDING_TAGS):
        return "pending"
    if _RANK.get(after, 0) < _RANK.get(before, 0):
        return "downgraded"
    return "reassessed"


def regate_all(con: sqlite3.Connection, *, apply: bool = False,
               today: datetime | None = None) -> dict[str, Any]:
    """Re-gate every active item; returns counts and a per-item trail."""
    counts = {k: 0 for k in _COUNTS}
    before_states: dict[int, str] = {
        int(r["item_id"]): r["validation_state"]
        for r in con.execute(
            """SELECT q.item_id, q.validation_state FROM quality q
               JOIN item i ON i.id=q.item_id WHERE i.status='active'""")}
    details: list[dict[str, Any]] = []
    for item_id in con.execute(
            "SELECT id FROM item WHERE status='active' ORDER BY id"):
        iid = int(item_id["id"])
        try:
            verdict = quality.assess(con, iid, today=today)
        except Exception as exc:  # a broken gate must be reported, not hidden
            counts["unable"] += 1
            details.append({"item_id": iid, "category": "unable",
                            "error": f"{type(exc).__name__}: {exc}"})
            continue
        before = before_states.get(iid, "UNKNOWN")
        category = classify(before, verdict)
        counts[category] += 1
        detail = {"item_id": iid, "category": category, "before": before,
                  "after": verdict["state"], "score": verdict["score"],
                  "reasons": verdict["reasons"]}
        details.append(detail)
        if apply:
            quality.persist(con, verdict)
    state_counts: dict[str, int] = {}
    if apply:
        quality.sync_all_class_status(con)
        con.commit()
        state_counts = {
            r[0]: r[1] for r in con.execute(
                """SELECT q.validation_state, count(*) FROM quality q
                   JOIN item i ON i.id=q.item_id WHERE i.status='active'
                   GROUP BY 1""")}
    return {"applied": apply, "counts": counts, "total": sum(counts.values()),
            "states_after": state_counts, "details": details,
            "engine_version": quality.QUALITY_ENGINE_VERSION,
            "assessed_at": (today or datetime.now(timezone.utc)).isoformat(
                timespec="seconds")}


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--out", default=None,
                    help="write the full JSON report to this path")
    ap.add_argument("--db", default=None)
    args = ap.parse_args()
    con = store.connect(args.db) if args.db else store.open_db(create=False)
    result = regate_all(con, apply=args.apply)
    summary = {k: result[k] for k in ("applied", "counts", "total",
                                      "states_after", "engine_version",
                                      "assessed_at")}
    if args.out:
        from pathlib import Path
        Path(args.out).write_text(json.dumps(result, indent=2, default=str),
                                  encoding="utf-8")
        summary["report_path"] = args.out
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
