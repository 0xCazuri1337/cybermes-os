"""Admission detector gates: metrics, candidates, and non-destructive quarantine."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from wks import admission, config, store  # noqa: E402


def mkdb():
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript(config.SCHEMA_PATH.read_text(encoding="utf-8"))
    store.upsert_class(con, "sqli", "SQLi", "web")
    store.upsert_class(con, "idor", "IDOR", "web")
    store.upsert_class(con, "privesc_linux", "Linux privesc", "network")
    con.commit()
    return con


CLAIM_A = ("A numeric id parameter returns different bodies for id=1 AND 1=1 "
           "versus id=1 AND 1=2, which indicates boolean based blind SQL "
           "injection in the query predicate that consumes it")
CLAIM_B = ("A numeric id parameter returns a different body for id=1 AND 1=1 "
           "versus id=1 AND 1=2, which indicates boolean based blind SQL "
           "injection in the query predicate consuming it")
CLAIM_NEG = ("A numeric id parameter does not return different bodies for "
             "id=1 AND 1=1 versus id=1 AND 1=2, so boolean based blind SQL "
             "injection is not indicated by this response")


def test_missing_source_field_is_not_empty_field():
    report = admission.analyze([
        {"key": "a", "claim": CLAIM_A},
        {"key": "b", "claim": CLAIM_A, "source_refs": []},
        {"key": "c", "claim": CLAIM_A, "source_refs": ["https://example.org/x"]},
    ])
    assert report["source_refs"] == {"MISSING_FIELD": 1, "EMPTY_FIELD": 1,
                                     "PRESENT": 1}
    assert {"SOURCE_REF_MISSING_FIELD", "SOURCE_REF_EMPTY_FIELD"} <= {
        c["reason"] for c in report["review_queue_candidates"]}


def test_exact_duplicates_and_truncation_are_counted_separately():
    report = admission.analyze([
        {"key": "a", "claim": CLAIM_A, "source_refs": ["https://x.org/1"]},
        {"key": "b", "claim": CLAIM_A, "source_refs": ["https://y.org/2"]},
        {"key": "c", "claim": "The request sends a payload and", "source_refs": []},
    ])
    assert report["exact_duplicate_groups"] == 1
    assert report["exact_duplicate_largest"] == 2
    assert report["truncated_count"] == 1
    assert report["unique_text_hashes"] == 2
    assert any(c["reason"].startswith("EXACT_DUPLICATE")
               for c in report["review_queue_candidates"])


def test_semantic_candidate_is_review_only():
    records = [
        {"key": "sqli.a", "claim": CLAIM_A, "source_refs": ["https://x.org/1"],
         "domain": "web"},
        {"key": "sqli.b", "claim": CLAIM_B, "source_refs": ["https://y.org/2"],
         "domain": "web"},
    ]
    before = [dict(r) for r in records]
    report = admission.analyze(records, semantic_threshold=0.75)
    assert report["semantic_candidate_count"] == 1
    assert report["exact_duplicate_groups"] == 0
    cand = report["semantic_candidates"][0]
    assert cand["verdict"] == "CANDIDATE_REVIEW_ONLY"
    assert records == before, "detector must not mutate the population"
    assert all(c["action"] == "REVIEW" for c in report["review_queue_candidates"]
               if c["reason"].startswith("SEMANTIC_CANDIDATE"))


def test_domain_candidates_and_contradictions():
    con = mkdb()
    report = admission.analyze([
        {"key": "sqli.a", "claim": CLAIM_A, "domain": "unknown",
         "classes": "sqli", "source_refs": ["https://x.org/1"]},
        {"key": "sqli.b", "claim": CLAIM_NEG, "domain": "web",
         "classes": "sqli", "source_refs": ["https://y.org/2"]},
    ], con=con)
    assert report["domain_unresolved"] == 1
    assert "sqli.a" in report["domain_candidates"]
    assert report["domain_candidates"]["sqli.a"][0]["domain"] == "web"
    assert report["contradiction_candidates"], report["contradiction_candidates"]


def test_quarantine_is_append_only_idempotent_without_canonical_writes():
    con = mkdb()
    iid = store.add_item(con, "sqli.keep", "sqli", CLAIM_A, "technique")
    con.commit()
    report = admission.analyze([{"key": "sqli.keep", "claim": CLAIM_A,
                                 "source_refs": []}])
    first = admission.quarantine_candidates(con, report, apply=True)
    second = admission.quarantine_candidates(con, report, apply=True)
    assert first["inserted"] >= 1
    assert second["planned"] == first["planned"]
    assert second["inserted"] == 0 and second["idempotent"]
    assert con.execute("SELECT count(*) FROM item").fetchone()[0] == 1
    assert con.execute("SELECT claim FROM item WHERE id=?", (iid,)).fetchone()[0] == CLAIM_A
    verdicts = {r[0] for r in con.execute("SELECT verdict FROM quarantine")}
    assert "SOURCE_REF_EMPTY_FIELD" in verdicts


def test_canonical_records_use_store_as_source():
    con = mkdb()
    iid = store.add_item(con, "idor.live", "idor", CLAIM_A, "technique")
    sid = store.upsert_source(con, "https://example.org/doc", "example.org")
    store.link_source(con, iid, sid, quote="quote")
    con.commit()
    records = admission.items_as_records(con)
    assert len(records) == 1
    assert records[0]["source_refs"] == ["https://example.org/doc"]
    report = admission.analyze(records, con=con)
    assert report["population"] == 1
    assert report["source_refs"]["PRESENT"] == 1
