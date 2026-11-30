"""Derived-index repair gates: quarantine orphans, never delete canonical rows."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from wks import config, index_integrity, store  # noqa: E402


def mkdb():
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript(config.SCHEMA_PATH.read_text(encoding="utf-8"))
    return con


def seed(con):
    store.upsert_class(con, "sqli", "SQLi", "web")
    iid = store.add_item(con, "sqli.live", "sqli",
                         "A falsifiable claim about a SQL injection predicate",
                         "signal")
    sid = store.upsert_source(con, "https://example.org/a", "example.org")
    store.link_source(con, iid, sid, quote="quoted span")
    return iid, sid


def test_audit_detects_dangling_citation_only():
    con = mkdb()
    iid, sid = seed(con)
    con.commit()
    con.execute("PRAGMA foreign_keys=OFF")
    con.commit()
    con.execute("INSERT INTO item_source(item_id,source_id,quote) VALUES (?,?,?)",
                (99999, sid, "orphan quote"))
    con.commit()
    r = index_integrity.audit(con)
    assert r["orphan_citation_count"] == 1
    assert r["orphan_citations"][0]["item_id"] == 99999
    assert r["consistent"] is False
    assert con.execute("SELECT count(*) FROM item WHERE id=?", (iid,)).fetchone()[0] == 1


def test_repair_quarantines_without_canonical_delete_and_is_idempotent():
    con = mkdb()
    iid, sid = seed(con)
    con.commit()
    con.execute("PRAGMA foreign_keys=OFF")
    con.commit()
    con.execute("INSERT INTO item_source(item_id,source_id,quote) VALUES (?,?,?)",
                (99999, sid, "orphan quote"))
    con.commit()
    first = index_integrity.repair(con, apply=True)
    assert first["quarantined"] == 1 and first["removed_dangling_links"] == 1
    assert first["after"]["consistent"] is True
    assert con.execute("SELECT count(*) FROM item").fetchone()[0] == 1
    assert con.execute("SELECT count(*) FROM source").fetchone()[0] == 1
    row = con.execute(
        "SELECT payload FROM quarantine WHERE quarantine_key=?",
        ("citation:99999:1",)).fetchone()
    assert row is not None and '"orphan quote"' in row["payload"]
    assert con.execute("SELECT count(*) FROM item_source WHERE item_id=?",
                       (iid,)).fetchone()[0] == 1, "valid citation must survive"
    second = index_integrity.repair(con, apply=True)
    assert second["quarantined"] == 0 and second["removed_dangling_links"] == 0
    assert second["idempotent"] is True


def test_fts_is_rebuilt_from_canonical_items():
    con = mkdb()
    iid, sid = seed(con)
    con.commit()
    con.execute("PRAGMA foreign_keys=OFF")
    con.commit()
    con.execute("INSERT INTO item_source(item_id,source_id,quote) VALUES (?,?,?)",
                (99999, sid, "orphan quote"))
    con.commit()
    index_integrity.repair(con, apply=True)
    r = index_integrity.audit(con)
    assert r["fts_rows"] == r["item_rows"]
    assert r["fts_orphans"] == 0 and r["fts_missing"] == 0
