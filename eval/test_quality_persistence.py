"""Persistence, migration and re-gating gates for the ten quality dimensions.

Every test uses an in-memory database built from the canonical schema; none
touches db/wks.db, production skills or the worktree.
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from wks import config, quality, quality_migration, regate, store  # noqa: E402

DIMS = list(config.QUALITY_WEIGHTS)


def mkdb(*, legacy: bool = False) -> sqlite3.Connection:
    text = config.SCHEMA_PATH.read_text(encoding="utf-8")
    if legacy:
        lines = []
        for line in text.splitlines(keepends=True):
            if ("dims_state" in line or "dims_provenance" in line
                    or "ix_quality_dims_state" in line):
                continue
            if line.strip().startswith("assessed_at") and line.rstrip().endswith(","):
                line = line.rstrip().rstrip(",") + "\n"
            lines.append(line)
        text = "".join(lines)
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript(text)
    con.commit()
    return con


def seed(con: sqlite3.Connection, key: str = "sqli.witness") -> int:
    store.upsert_class(con, "sqli", "SQLi", "web")
    iid = store.add_item(
        con, key, "sqli",
        "A numeric id parameter returning HTTP 200 with different bodies for "
        "id=1 AND 1=1 versus id=1 AND 1=2 indicates boolean-based blind "
        "SQL injection in the clause that consumes it",
        "signal", hunting_value=5,
        disproof="If both responses are byte-identical the input is parameterised")
    for url, host in (("https://owasp.org/sqli-x", "owasp.org"),
                      ("https://portswigger.net/sqli-x", "portswigger.net")):
        store.link_source(con, iid,
                          store.upsert_source(con, url, host, source_type="cheatsheet"),
                          quote="Boolean-based tests compare true and false conditions")
    return iid


def test_all_ten_dimensions_roundtrip():
    con = mkdb()
    iid = seed(con)
    verdict = quality.assess(con, iid)
    quality.persist(con, verdict)
    row = con.execute("SELECT * FROM quality WHERE item_id=?", (iid,)).fetchone()
    assert len(DIMS) == 10
    assert {k: row[k] for k in DIMS} == verdict["dims"]
    assert all(row[k] > 0 for k in DIMS)
    assert row["dims_state"] == "COMPUTED"
    assert row["dims_provenance"] == quality.QUALITY_ENGINE_VERSION
    assert row["assessed_at"] == verdict["assessed_at"]
    assert row["score"] == round(verdict["score"], 4)


def test_missing_is_not_a_real_zero():
    con = mkdb()
    iid = seed(con)
    # Legacy five-argument caller: no vector was computed.
    store.set_state(con, iid, "under_review", 0.8, ["legacy"])
    row = con.execute("SELECT * FROM quality WHERE item_id=?", (iid,)).fetchone()
    assert row["dims_state"] == "UNCOMPUTED"
    assert row["dims_provenance"] is None
    assert all(row[k] == 0.0 for k in DIMS)
    # A supplied vector containing a real zero must stay COMPUTED.
    verdict = quality.assess(con, iid)
    v = dict(verdict)
    v["dims"] = dict(verdict["dims"])
    v["dims"]["real_world_demo"] = 0.0
    v["score"] = sum(v["dims"][k] * w for k, w in config.QUALITY_WEIGHTS.items())
    quality.persist(con, v)
    row = con.execute("SELECT * FROM quality WHERE item_id=?", (iid,)).fetchone()
    assert row["dims_state"] == "COMPUTED"
    assert row["real_world_demo"] == 0.0
    # A later legacy write must not downgrade the flag on a computed row.
    store.set_state(con, iid, "under_review", 0.8, ["legacy again"])
    assert con.execute("SELECT dims_state FROM quality WHERE item_id=?",
                       (iid,)).fetchone()[0] == "COMPUTED"


def test_migration_is_additive_idempotent_and_reversible():
    con = mkdb(legacy=True)
    assert "dims_state" not in {r[1] for r in con.execute("PRAGMA table_info(quality)")}
    iid = seed(con)
    stamp = "2026-01-02T03:04:05+00:00"
    con.execute("UPDATE quality SET score=0.4321, recency=0.77, "
                "assessed_at=?, gate_reasons=? WHERE item_id=?",
                (stamp, json.dumps(["historic"]), iid))
    con.commit()
    first = quality_migration.up(con, reason="review:QDIMS-20261128 owner reviewed")
    assert set(first["changed"]) == {"quality.dims_state", "quality.dims_provenance",
                                     "ix_quality_dims_state"}
    row = con.execute("SELECT * FROM quality WHERE item_id=?", (iid,)).fetchone()
    assert row["dims_state"] == "UNCOMPUTED"
    assert row["dims_provenance"] is None
    assert row["assessed_at"] == stamp
    assert row["recency"] == 0.77 and row["score"] == 0.4321
    assert json.loads(row["gate_reasons"]) == ["historic"]
    second = quality_migration.up(con, reason="review:QDIMS-20261128 owner reviewed")
    assert second["changed"] == []
    assert quality_migration.verify(con)["ok"]
    # Top-quality rows block a flag-destroying rollback by default.
    quality.persist(con, quality.assess(con, iid))
    with pytest.raises(ValueError, match="COMPUTED"):
        quality_migration.down(con, reason="review:QDIMS-rollback owner reviewed")
    down = quality_migration.down(con, reason="review:QDIMS-rollback owner reviewed",
                                  allow_computed=True)
    cols = {r[1] for r in con.execute("PRAGMA table_info(quality)")}
    assert "dims_state" not in cols and "dims_provenance" not in cols
    assert set(down["changed"]) >= {"quality.dims_state", "quality.dims_provenance"}


def test_readback_verification_detects_tampering():
    con = mkdb()
    iid = seed(con)
    quality.persist(con, quality.assess(con, iid))
    ok = quality.verify_persistence(con, iid)
    assert ok["ok"], ok["mismatches"]
    con.execute("UPDATE quality SET corroboration=0.0 WHERE item_id=?", (iid,))
    bad = quality.verify_persistence(con, iid)
    assert not bad["ok"]
    assert any("corroboration" in m for m in bad["mismatches"])


def test_assess_all_persists_every_row():
    con = mkdb()
    iid1 = seed(con, "sqli.a")
    iid2 = seed(con, "sqli.b")
    counts = quality.assess_all(con)
    assert sum(counts.values()) == 2
    for iid in (iid1, iid2):
        row = con.execute("SELECT * FROM quality WHERE item_id=?", (iid,)).fetchone()
        assert row["dims_state"] == "COMPUTED"
        assert all(row[k] is not None for k in DIMS)
        assert quality.verify_persistence(con, iid)["ok"]


def test_invented_score_with_vector_is_refused():
    con = mkdb()
    iid = seed(con)
    v = quality.assess(con, iid)
    with pytest.raises(ValueError, match="disagrees"):
        store.set_state(con, iid, v["state"], 0.99, [], dims=v["dims"])
    with pytest.raises(ValueError, match="ten configured keys"):
        store.set_state(con, iid, v["state"], 0.5, [], dims={"source_credibility": 1.0})


def test_regate_classification_is_mutually_exclusive():
    base = {"reasons": [], "score": 0.9}
    assert regate.classify("supported", {**base, "state": "supported"}) == "reassessed"
    assert regate.classify("high_confidence",
                           {**base, "state": "supported"}) == "downgraded"
    assert regate.classify("discovered", {**base, "state": "rejected",
                                          "reasons": ["FABRICATED_REFS(2)"]}) == "rejected"
    assert regate.classify("discovered",
                           {**base, "state": "under_review",
                            "reasons": ["NO_SOURCES"]}) == "pending"
    # A bare weak state without an evidence reason is not silently 'pending'.
    assert regate.classify("discovered",
                           {**base, "state": "discovered"}) == "reassessed"


def test_legacy_tools_do_not_drop_gate_dimensions():
    """No repair tool may write a verdict through the five-argument path."""
    offenders = []
    for path in (ROOT / "tools").glob("*.py"):
        text = path.read_text(encoding="utf-8", errors="replace")
        if re.search(r"\bstore\.set_state\s*\(", text):
            offenders.append(path.name)
    assert offenders == [], f"tools still dropping dimensions: {offenders}"


def test_regate_dry_run_does_not_write():
    con = mkdb()
    iid = seed(con)
    quality.persist(con, quality.assess(con, iid))
    before = tuple(con.execute("SELECT score, gate_reasons, assessed_at FROM quality "
                               "WHERE item_id=?", (iid,)).fetchone())
    result = regate.regate_all(con, today=datetime(2026, 1, 1, tzinfo=timezone.utc))
    after = tuple(con.execute("SELECT score, gate_reasons, assessed_at FROM quality "
                              "WHERE item_id=?", (iid,)).fetchone())
    assert result["total"] == 1 and not result["applied"]
    assert before == after
