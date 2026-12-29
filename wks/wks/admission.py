"""Admission analysis: measurable defects, candidates, and review quarantine.

This module is a DETECTOR, never a promoter. It reads a bounded population of
knowledge records (canonical items or an imported corpus snapshot), computes
the admission metrics from one frozen input, and emits candidates for a human
review queue. It does not merge records, does not rewrite claims, does not
delete canonical rows, and does not change a gate verdict.

Two distinctions matter and were previously collapsed:
  * MISSING_FIELD (the records do not carry source_refs at all) is not the
    same as EMPTY_FIELD (the field exists but has no usable reference).
  * A semantic candidate is a hypothesis for review, not proof of duplicate;
    the only automatic action it can trigger is a quarantine entry.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import store

ANALYZER_VERSION = "wks.admission/v1"
_TRUNCATION_TAIL = re.compile(r"[,\s:;(/-]$")
_WORD = re.compile(r"[a-z0-9]+")
_NEGATIONS = ("not ", "never ", "cannot ", "does not ", "is not ", "fails to ",
              "no ", "without ")
_CONTRADICTION_CUES = ("is ", "are ", "can ", "does ", "succeeds", "prevents",
                       "allows", "blocks", "enabled", "disabled")
_MAX_PAIR_WORK = 250_000  # bounded O(n^2): block candidates before comparing


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _words(text: str) -> set[str]:
    return {w for w in _WORD.findall((text or "").lower()) if len(w) > 2}


def _hash(text: str) -> str:
    return hashlib.sha256(" ".join((text or "").lower().split()).encode()).hexdigest()[:16]


def _is_truncated(text: str) -> bool:
    """A claim that stops mid-sentence or ends on a dangling separator."""
    s = (text or "").strip()
    if not s:
        return False
    if _TRUNCATION_TAIL.search(s):
        return True
    if len(s) < 80 and not s.endswith((".", "?", "!", ")", '"')):
        return True
    # An ellipsis is a deliberate cut when it ends the record; it is never a
    # complete falsifiable claim.
    return s.endswith("...")


def _source_state(record: dict[str, Any]) -> str:
    if "source_refs" not in record:
        return "MISSING_FIELD"
    refs = record.get("source_refs")
    if refs is None or refs == "" or refs == []:
        return "EMPTY_FIELD"
    if isinstance(refs, str) and not refs.strip():
        return "EMPTY_FIELD"
    if isinstance(refs, (list, tuple)) and not any(str(r).strip() for r in refs):
        return "EMPTY_FIELD"
    return "PRESENT"


def _resolve_domain(record: dict[str, Any], con: sqlite3.Connection | None,
                    known: set[str]) -> tuple[str, list[dict[str, Any]]]:
    """Return (resolve_state, candidates). Never assigns a domain silently."""
    raw = record.get("domain")
    text = str(raw or "").strip().lower()
    if text in ("web", "network"):
        return "RESOLVED", []
    words = _words(" ".join(str(record.get(k) or "") for k in
                            ("path", "file", "claim", "labels")))
    candidates: list[dict[str, Any]] = []
    if con is not None:
        net = {r[0] for r in con.execute("SELECT id FROM bug_class WHERE surface='network'")}
        web = {r[0] for r in con.execute("SELECT id FROM bug_class WHERE surface='web'")}
        for class_id in str(record.get("classes") or "").split(","):
            cid = class_id.strip()
            if cid in net or cid in web:
                candidates.append({"domain": "network" if cid in net else "web",
                                   "basis": f"class:{cid}", "score": 1.0})
    for domain in ("web", "network"):
        hits = words & _words(" ".join(sorted(c for c in known if c.startswith(domain[:3]))))
        if hits:
            candidates.append({"domain": domain, "basis": "vocabulary:" + ",".join(sorted(hits)[:4]),
                               "score": round(len(hits) / max(len(words), 1), 3)})
    # Deterministic de-dup by domain, strongest basis first.
    best: dict[str, dict[str, Any]] = {}
    for c in sorted(candidates, key=lambda c: -float(c["score"])):
        best.setdefault(c["domain"], c)
    out = list(best.values())[:3]
    return ("CANDIDATES" if out else "UNRESOLVED"), out


def _contradiction(texts: list[tuple[str, str]], con: sqlite3.Connection | None
                   ) -> list[dict[str, Any]]:
    """Pairs in one class whose claims oppose each other. REVIEW ONLY."""
    pairs: list[dict[str, Any]] = []
    by_class: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for key, text in texts:
        class_id = str(key).split(".")[0] if "." in str(key) else "unknown"
        by_class[class_id].append((str(key), text or ""))
    for class_id, items in by_class.items():
        pos = [(k, t) for k, t in items if not any(n in t.lower() for n in _NEGATIONS)]
        neg = [(k, t) for k, t in items if any(n in t.lower() for n in _NEGATIONS)]
        for ka, ta in pos:
            for kb, tb in neg:
                if ka == kb:
                    continue
                shared = _words(ta) & _words(tb)
                if len(shared) >= 4:
                    pairs.append({"class_id": class_id, "item_a": ka, "item_b": kb,
                                  "shared_terms": sorted(shared)[:8],
                                  "basis": "negation polarity + shared vocabulary"})
                    if len(pairs) >= 200:
                        return pairs
    return pairs


def analyze(records: Iterable[dict[str, Any]], *, con: sqlite3.Connection | None = None,
            semantic_threshold: float = 0.82) -> dict[str, Any]:
    """Compute one frozen admission report from one population."""
    rows = list(records)
    n = len(rows)
    source_states = Counter(_source_state(r) for r in rows)
    lengths = [len(str(r.get("claim") or r.get("body") or "")) for r in rows]
    confidences = [float(r.get("confidence") or 0) for r in rows]
    truncated = [str(r.get("key") or r.get("file") or i)
                 for i, r in enumerate(rows)
                 if _is_truncated(str(r.get("claim") or r.get("body") or ""))]

    exact: dict[str, list[str]] = defaultdict(list)
    for i, r in enumerate(rows):
        text = str(r.get("claim") or r.get("body") or "")
        if text.strip():
            exact[_hash(text)].append(str(r.get("key") or r.get("file") or i))
    exact_groups = {h: keys for h, keys in exact.items() if len(keys) > 1}

    # Semantic candidates: block by token count so the comparison work is
    # bounded, then Jaccard over normalised token sets.
    token_sets = [(str(r.get("key") or r.get("file") or i), _words(
        str(r.get("claim") or r.get("body") or ""))) for i, r in enumerate(rows)]
    token_sets = [(k, w) for k, w in token_sets if w]
    semantic: list[dict[str, Any]] = []
    work = 0
    token_sets.sort(key=lambda pair: len(pair[1]))
    for a in range(len(token_sets)):
        ka, wa = token_sets[a]
        for b in range(a + 1, len(token_sets)):
            kb, wb = token_sets[b]
            size_a, size_b = len(wa), len(wb)
            if size_b > size_a * 1.45:
                break  # sorted: no later pair can have a Jaccard >= threshold
            work += 1
            if work > _MAX_PAIR_WORK:
                break
            if wa == wb:  # already an exact duplicate, reported above
                continue
            score = len(wa & wb) / len(wa | wb)
            if score >= semantic_threshold:
                semantic.append({"item_a": ka, "item_b": kb,
                                 "jaccard": round(score, 3),
                                 "verdict": "CANDIDATE_REVIEW_ONLY"})
    known_classes: set[str] = set()
    if con is not None:
        try:
            known_classes = {r[0] for r in con.execute("SELECT id FROM bug_class")}
        except sqlite3.Error:
            known_classes = set()
    domain_candidates: dict[str, list[dict[str, Any]]] = {}
    unresolved = []
    for i, r in enumerate(rows):
        key = str(r.get("key") or r.get("file") or i)
        state, candidates = _resolve_domain(r, con, known_classes)
        if state != "RESOLVED":
            unresolved.append(key)
            if candidates:
                domain_candidates[key] = candidates
    contradictions = _contradiction(
        [(str(r.get("key") or r.get("file") or i),
          str(r.get("claim") or r.get("body") or "")) for i, r in enumerate(rows)], con)
    review: list[dict[str, Any]] = []
    for key in truncated:
        review.append({"key": key, "reason": "TRUNCATED_CLAIM", "action": "REVIEW"})
    for h, keys in exact_groups.items():
        review.append({"key": ",".join(keys), "reason": f"EXACT_DUPLICATE:{h}",
                       "action": "REVIEW"})
    for c in semantic:
        review.append({"key": f"{c['item_a']},{c['item_b']}",
                       "reason": f"SEMANTIC_CANDIDATE:{c['jaccard']}",
                       "action": "REVIEW"})
    for key in unresolved:
        review.append({"key": key, "reason": "DOMAIN_UNRESOLVED", "action": "REVIEW"})
    for c in contradictions:
        review.append({"key": f"{c['item_a']},{c['item_b']}",
                       "reason": "CONTRADICTION_CANDIDATE", "action": "REVIEW"})
    for r in rows:
        if _source_state(r) != "PRESENT":
            review.append({"key": str(r.get("key") or r.get("file")),
                           "reason": "SOURCE_REF_" + _source_state(r), "action": "REVIEW"})
    return {
        "analyzer_version": ANALYZER_VERSION,
        "population": n,
        "source_refs": dict(source_states),
        "truncated_count": len(truncated),
        "truncated_keys": truncated[:50],
        "unique_text_hashes": len(exact),
        "exact_duplicate_groups": len(exact_groups),
        "exact_duplicate_largest": max((len(v) for v in exact_groups.values()), default=0),
        "exact_duplicate_keys": {h: v[:20] for h, v in exact_groups.items()},
        "semantic_candidate_count": len(semantic),
        "semantic_candidates": semantic[:50],
        "domain_unresolved": len(unresolved),
        "domain_candidates": domain_candidates,
        "contradiction_candidates": contradictions[:50],
        "confidence_mean": round(statistics.mean(confidences), 3) if confidences else None,
        "confidence_median": statistics.median(confidences) if confidences else None,
        "length_median": statistics.median(lengths) if lengths else None,
        "review_queue_candidates": review,
        "pair_comparisons": work,
    }


def items_as_records(con: sqlite3.Connection) -> list[dict[str, Any]]:
    """Canonical items as admission records, using the store as the source."""
    out = []
    domains = {r["class_id"]: r["domain"] for r in con.execute(
        "SELECT class_id, domain FROM class_domain")}
    for r in con.execute(
            """SELECT i.id, i.item_key, i.class_id, i.claim, i.body,
                      coalesce(q.score, 0) confidence
               FROM item i LEFT JOIN quality q ON q.item_id=i.id
               WHERE i.status='active'"""):
        refs = [x[0] for x in con.execute(
            "SELECT s.url FROM item_source x JOIN source s ON s.id=x.source_id "
            "WHERE x.item_id=?", (r["id"],))]
        out.append({"key": r["item_key"], "file": r["item_key"],
                    "claim": r["claim"] or "", "body": r["body"] or "",
                    "source_refs": refs, "domain": domains.get(r["class_id"]),
                    "classes": r["class_id"], "confidence": r["confidence"]})
    return out


def quarantine_candidates(con: sqlite3.Connection, report: dict[str, Any], *,
                          apply: bool = False, actor: str = "wks.admission"
                          ) -> dict[str, Any]:
    """Append detected candidates to the QUARANTINE ledger. No canonical writes.

    A deterministic key makes repeat runs idempotent. The payload is the full
    candidate, so a reviewer can see exactly what was flagged and why without
    consulting a stale report file.
    """
    plan = []
    for cand in report.get("review_queue_candidates", []):
        reason = str(cand["reason"])
        key = hashlib.sha256(
            f"{actor}|{cand['key']}|{reason}".encode()).hexdigest()[:20]
        plan.append({
            "quarantine_key": f"admission:{key}",
            "table_name": "admission_candidate",
            "row_key": str(cand["key"]),
            "verdict": reason,
            "payload": json.dumps({**cand, "analyzer_version": ANALYZER_VERSION}),
            "quarantined_at": _now(),
        })
    inserted = 0
    if apply:
        for row in plan:
            cur = con.execute(
                """INSERT OR IGNORE INTO quarantine
                   (quarantine_key, table_name, row_key, verdict, payload, quarantined_at)
                   VALUES (:quarantine_key,:table_name,:row_key,:verdict,:payload,:quarantined_at)""",
                row)
            inserted += int(cur.rowcount or 0)
        con.commit()
    return {"planned": len(plan), "inserted": inserted,
            "idempotent": bool(apply) and inserted == 0}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default=None,
                    help="JSON corpus snapshot; omit to analyse canonical items")
    ap.add_argument("--db", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--apply-quarantine", action="store_true")
    ap.add_argument("--semantic-threshold", type=float, default=0.82)
    args = ap.parse_args()
    con = store.connect(args.db) if args.db else store.open_db(create=False)
    if args.corpus:
        data = json.loads(Path(args.corpus).read_text(encoding="utf-8"))
        records = data if isinstance(data, list) else data.get("records", [])
    else:
        records = items_as_records(con)
    report = analyze(records, con=con, semantic_threshold=args.semantic_threshold)
    summary = {k: v for k, v in report.items()
               if k not in ("exact_duplicate_keys", "semantic_candidates",
                            "domain_candidates", "contradiction_candidates",
                            "review_queue_candidates", "truncated_keys")}
    if args.apply_quarantine:
        summary["quarantine"] = quarantine_candidates(con, report, apply=True)
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2, default=str),
                                  encoding="utf-8")
        summary["report_path"] = args.out
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
