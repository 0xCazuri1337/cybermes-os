"""Regression: a recycled connection id must not restore a stale authorizer."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from wks import ownership  # noqa: E402


def test_stale_connection_id_is_ignored():
    con = sqlite3.connect(":memory:")
    # Simulate the stale entry a freed connection left under a recycled id.
    ownership._INSTALLED[id(con)] = (object(), ownership.ORCH)
    assert ownership._installed_owner(con) is None
    assert ownership.ownership_status(con)["installed"] is None
    with ownership.owner_write(con, ownership.WKS):
        con.execute("CREATE TABLE outside_inventory(x)")
        con.execute("INSERT INTO outside_inventory VALUES (1)")
    # owner_write must NOT have installed the stale ORCH authorizer on exit.
    con.execute("INSERT INTO outside_inventory VALUES (2)")
    assert con.execute("SELECT count(*) FROM outside_inventory").fetchone()[0] == 2


def test_real_restriction_still_enforced():
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE outside_inventory(x)")
    con.commit()
    ownership.restrict(con, ownership.WKS)
    try:
        con.execute("INSERT INTO outside_inventory VALUES (1)")
        raise AssertionError("unauthorized write was allowed")
    except sqlite3.DatabaseError as exc:
        assert "not authorized" in str(exc)
    finally:
        ownership.remove_authorizer(con)
