"""Agent skill discovery / loading / routing integration gates (isolated DB)."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from orch import skill_resolver, store as orch_store  # noqa: E402
from wks import config  # noqa: E402


def mkdb():
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript(config.SCHEMA_PATH.read_text(encoding="utf-8"))
    con.executescript((ROOT / "orch" / "schema.sql").read_text(encoding="utf-8"))
    con.commit()
    return con


def test_scenario_uses_class_then_domain_then_signals():
    node = {"node_key": "ep", "kind": "endpoint",
            "attributes": {"class_id": "idor", "domain": "web",
                           "signals": ["another user's object"]}}
    scenario = skill_resolver.scenario_for(node)
    assert "idor" in scenario and "web" in scenario
    assert "another user's object" in scenario
    bare = skill_resolver.scenario_for({"node_key": "n", "kind": "endpoint",
                                        "attributes": {"domain": "web"}})
    assert "web" in bare


def test_discovery_actually_loads_content_and_records_it():
    con = mkdb()
    node = {"node_key": "ep1", "kind": "endpoint",
            "attributes": {"class_id": "idor", "domain": "web"}}
    result = skill_resolver.resolve_for_surface(con, "hunt-1", node)
    assert result["ok"] is True, result
    assert result["applied"], result["deferred"]
    for s in result["applied"]:
        assert s["bytes"] > 0 and len(s["sha256"]) == 64
        assert s["head"], "the selected skill's content must enter context"
    rows = con.execute(
        "SELECT * FROM hunt_skill_resolution WHERE hunt_id='hunt-1'").fetchall()
    assert len(rows) == len(result["applied"])
    assert all(r["applied"] == 1 and r["content_sha256"] for r in rows)


def test_unreadable_skill_is_deferred_not_claimed(monkeypatch):
    con = mkdb()
    fake = SimpleNamespace(
        load_registry=lambda: {
            "routes": {"idor": ["skills/web/idor/DOES_NOT_EXIST.md"]},
            "skills": {"skills/web/idor/DOES_NOT_EXIST.md": {
                "name": "missing", "class_id": "idor"}},
        },
        _CLASS_TERMS={},
    )
    monkeypatch.setattr(skill_resolver, "_load_resolver", lambda: fake)
    node = {"node_key": "ep2", "kind": "endpoint",
            "attributes": {"class_id": "idor", "domain": "web"}}
    r = skill_resolver.resolve_for_surface(con, "hunt-2", node)
    assert r["ok"] is False and not r["applied"]
    assert any("unreadable" in str(d.get("reason")) for d in r["deferred"])


def test_registry_failure_fails_closed(monkeypatch):
    con = mkdb()

    def boom():
        raise RuntimeError("registry unavailable")
    monkeypatch.setattr(skill_resolver, "_load_resolver", boom)
    r = skill_resolver.resolve_for_surface(
        con, "hunt-3", {"node_key": "ep3", "kind": "endpoint",
                        "attributes": {"class_id": "idor"}})
    assert r["ok"] is False and not r["applied"]
    assert "unavailable" in r["error"]


def test_loading_is_not_execution_authorization():
    con = mkdb()
    r = orch_store.check_scope(con, "definitely-not-authorized.invalid")
    assert r["authorized"] is False
    node = {"node_key": "ep4", "kind": "endpoint",
            "attributes": {"class_id": "idor", "domain": "web"}}
    loaded = skill_resolver.resolve_for_surface(con, "hunt-4", node)
    assert loaded["ok"] is True
    # Loading a skill neither grants scope nor writes a grant row.
    grants = con.execute("SELECT count(*) FROM scope_grant").fetchone()[0]
    assert grants == 0
