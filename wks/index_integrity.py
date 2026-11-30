"""Derived-index integrity: audit and idempotent repair, never canonical deletes.

The baseline did NOT reproduce "35 orphan knowledge-index entries" as stated.
What is actually in the canonical store is five dangling `item_source` links
(items 1959-1963 were removed by an old sandbox before foreign keys were
enforced). Those links are the only surviving evidence that the citations
existed, so they are MOVED to `quarantine` with their full payload and source
URL before the live index is cleaned. Canonical `item`, `quality`, `source`,
`conflict`, `fp_case` and `chain_step` rows are never deleted or rewritten.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config, store

AUDITOR_VERSION = "wks.index_integrity/v1"
CITATION_VERDICT = ("orphaned citation: referenced item no longer exists; "
                    "retained verbatim, never merged")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def audit(con: sqlite3.Connection) -> dict[str, Any]:
    """Read-only inventory of every derived-index inconsistency we can name."""
    orphan_citations = [dict(r) for r in con.execute(
        """SELECT x.item_id, x.source_id, x.quote, x.locator, s.url
           FROM item_source x LEFT JOIN item i ON i.id=x.item_id
           LEFT JOIN source s ON s.id=x.source_id
           WHERE i.id IS NULL OR s.id IS NULL
           ORDER BY x.item_id, x.source_id""")]
    out: dict[str, Any] = {
        "auditor_version": AUDITOR_VERSION,
        "orphan_citations": orphan_citations,
        "orphan_citation_count": len(orphan_citations),
        "fts_rows": con.execute("SELECT count(*) FROM item_fts").fetchone()[0],
        "item_rows": con.execute("SELECT count(*) FROM item").fetchone()[0],
        "fts_orphans": con.execute(
            "SELECT count(*) FROM item_fts f LEFT JOIN item i ON i.id=f.rowid "
            "WHERE i.id IS NULL").fetchone()[0],
        "fts_missing": con.execute(
            "SELECT count(*) FROM item i LEFT JOIN item_fts f ON f.rowid=i.id "
            "WHERE f.rowid IS NULL").fetchone()[0],
        "quality_orphans": con.execute(
            "SELECT count(*) FROM quality q LEFT JOIN item i ON i.id=q.item_id "
            "WHERE i.id IS NULL").fetchone()[0],
        "invalid_class_domain": con.execute(
            "SELECT count(*) FROM class_domain c LEFT JOIN bug_class b "
            "ON b.id=c.class_id WHERE b.id IS NULL").fetchone()[0],
        "dangling_conflict_refs": con.execute(
            """SELECT count(*) FROM conflict c
               LEFT JOIN item a ON a.id=c.item_a
               LEFT JOIN item b ON b.id=c.item_b
               WHERE (c.item_a IS NOT NULL AND a.id IS NULL)
                  OR (c.item_b IS NOT NULL AND b.id IS NULL)""").fetchone()[0],
        "dangling_chain_steps": con.execute(
            """SELECT count(*) FROM chain_step s
               LEFT JOIN item i ON i.id=s.item_id
               WHERE s.item_id IS NOT NULL AND i.id IS NULL""").fetchone()[0],
    }
    out["consistent"] = all((
        out["orphan_citation_count"] == 0, out["fts_orphans"] == 0,
        out["fts_missing"] == 0, out["quality_orphans"] == 0,
        out["invalid_class_domain"] == 0, out["dangling_conflict_refs"] == 0,
        out["dangling_chain_steps"] == 0))
    return out


def repair(con: sqlite3.Connection, *, apply: bool = False) -> dict[str, Any]:
    """Quarantine orphan citations and rebuild FTS. Idempotent."""
    before = audit(con)
    plan = []
    for r in before["orphan_citations"]:
        key = f"citation:{r['item_id']}:{r['source_id']}"
        plan.append({
            "quarantine_key": key,
            "table_name": "item_source",
            "row_key": f"{r['item_id']}:{r['source_id']}",
            "verdict": CITATION_VERDICT,
            "payload": json.dumps(r, default=str),
            "quarantined_at": _now(),
        })
    quarantined = 0
    removed = 0
    if apply:
        for row in plan:
            cur = con.execute(
                """INSERT OR IGNORE INTO quarantine
                   (quarantine_key,table_name,row_key,verdict,payload,quarantined_at)
                   VALUES (:quarantine_key,:table_name,:row_key,:verdict,
                           :payload,:quarantined_at)""", row)
            quarantined += int(cur.rowcount or 0)
        for r in before["orphan_citations"]:
            # Re-check inside the write: an item that appeared meanwhile is
            # canonical and must never lose its citation.
            still = con.execute(
                """SELECT 1 FROM item_source x
                   LEFT JOIN item i ON i.id=x.item_id
                   LEFT JOIN source s ON s.id=x.source_id
                   WHERE x.item_id=? AND x.source_id=?
                     AND (i.id IS NULL OR s.id IS NULL)""",
                (r["item_id"], r["source_id"])).fetchone()
            if still is not None:
                removed += con.execute(
                    "DELETE FROM item_source WHERE item_id=? AND source_id=?",
                    (r["item_id"], r["source_id"])).rowcount
        # FTS is a derived index: rebuilding it never touches a canonical row.
        from . import retrieval
        retrieval.rebuild_index(con)
        con.commit()
    after = audit(con)
    return {"applied": apply, "before": before, "after": after,
            "planned_quarantine": len(plan), "quarantined": quarantined,
            "removed_dangling_links": removed,
            "idempotent": bool(apply) and quarantined == 0 and removed == 0}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--db", default=None)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    con = store.connect(args.db) if args.db else store.open_db(create=False)
    result = repair(con, apply=args.apply)
    summary = {k: v for k, v in result.items() if k not in ("before", "after")}
    summary["before_counts"] = {
        k: v for k, v in result["before"].items()
        if k.endswith("_count") or k in ("fts_rows", "item_rows", "fts_orphans",
                                         "fts_missing", "quality_orphans",
                                         "invalid_class_domain",
                                         "dangling_conflict_refs",
                                         "dangling_chain_steps", "consistent")}
    summary["after_counts"] = {
        k: v for k, v in result["after"].items()
        if k.endswith("_count") or k in ("fts_rows", "item_rows", "fts_orphans",
                                         "fts_missing", "quality_orphans",
                                         "invalid_class_domain",
                                         "dangling_conflict_refs",
                                         "dangling_chain_steps", "consistent")}
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2, default=str),
                                  encoding="utf-8")
        summary["report_path"] = args.out
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
