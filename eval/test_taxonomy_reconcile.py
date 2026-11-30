"""Taxonomy/count reconciliation and evidence-backed maturity gates."""
from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from wks import config, quality, taxonomy_reconcile  # noqa: E402


def mkroot(tmp_path: Path) -> Path:
    skill = tmp_path / "skills" / "web" / "sqli"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: sqli-hunting\ncan_authorize: false\nexecution_allowed: false\n---\n"
        "## Purpose\n## When to use\n## Prerequisites\n## Inputs\n## Procedure\n"
        "## Validation\n## Evidence\n## False positives\n## Impact\n"
        "## Remediation\n## Gaps\n## Provenance\n", encoding="utf-8")
    (skill / "assessment").mkdir()
    (skill / "assessment" / "COMPETENCY.md").write_text("competency", encoding="utf-8")
    return tmp_path


def mkdb() -> sqlite3.Connection:
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript(config.SCHEMA_PATH.read_text(encoding="utf-8"))
    return con


def seed(con: sqlite3.Connection) -> None:
    con.execute(
        """INSERT INTO bug_class(id,name,surface,methodology,skill_path,status,
           first_seen) VALUES ('sqli','SQLi','web',?,?,'mature',?)""",
        ("skills/web/sqli/assessment/COMPETENCY.md",
         "skills/web/sqli/SKILL.md", "2026-01-01T00:00:00"))
    con.execute("INSERT INTO class_domain(class_id,domain,registered_at) "
                "VALUES ('sqli','web','2026-01-01T00:00:00')")
    for i in range(config.MATURITY_MIN_ITEMS):
        key = f"sqli.item{i}"
        con.execute(
            """INSERT INTO item(item_key,class_id,claim,kind,status,created_at,updated_at)
               VALUES (?,?,'a falsifiable claim about SQL injection predicates',
                       'test','active',?,?)""",
            (key, "sqli", "2026-01-01T00:00:00", "2026-01-01T00:00:00"))
        iid = con.execute("SELECT id FROM item WHERE item_key=?", (key,)).fetchone()[0]
        con.execute(
            """INSERT INTO quality(item_id,validation_state,score,dims_state,
               dims_provenance,assessed_at)
               VALUES (?,'high_confidence',0.9,'COMPUTED','wks.quality.assess/v2',?)""",
            (iid, "2026-01-01T00:00:00"))
    con.execute("INSERT INTO fp_case(fp_key,class_id,hypothesis,test_performed,"
                "invalidated_by,rejection_rule,created_at) VALUES "
                "('fp1','sqli','h','t','i','r','2026-01-01')")
    con.execute("INSERT INTO fp_case(fp_key,class_id,hypothesis,test_performed,"
                "invalidated_by,rejection_rule,created_at) VALUES "
                "('fp2','sqli','h','t','i','r','2026-01-01')")
    con.execute("INSERT INTO chain(chain_key,name,goal,created_at,updated_at) "
                "VALUES ('c1','c','g','2026-01-01','2026-01-01')")
    con.execute("INSERT INTO chain_step(chain_id,ord,class_id,action,why) "
                "VALUES (1,0,'sqli','a','w')")
    con.commit()


def test_definitions_name_stale_artifacts():
    d = taxonomy_reconcile.definitions(ROOT)
    assert "STALE_ARTIFACT" in d["skill_units_485"]["definition"]
    assert "PLANNING" in d["competency_planning_corpus"]["definition"]
    assert "REFUTED" in d["hunting_skills_54"]["definition"]


def test_objective_maturity_requires_evidence_not_a_path(tmp_path):
    con = mkdb()
    seed(con)
    root = mkroot(tmp_path)
    row = taxonomy_reconcile.crossref(con, root)[0]
    assert row["objective_maturity"] == "mature", row["missing_checks"]
    assert row["stored_maturity"] == "mature"
    # A stored path with no file is not evidence.
    (root / "skills/web/sqli/SKILL.md").unlink()
    row2 = taxonomy_reconcile.crossref(con, root)[0]
    assert row2["objective_maturity"] == "researching"
    assert "skill_file" in row2["missing_checks"]


def test_gated_items_must_have_stored_dimensions(tmp_path):
    con = mkdb()
    seed(con)
    con.execute("UPDATE quality SET dims_state='UNCOMPUTED'")
    con.commit()
    root = mkroot(tmp_path)
    row = taxonomy_reconcile.crossref(con, root)[0]
    assert row["checks"]["gated_evidence"] is False
    assert row["objective_maturity"] != "mature"


def test_count_definitions_are_explicit(tmp_path):
    con = mkdb()
    seed(con)
    root = mkroot(tmp_path)
    c = taxonomy_reconcile.counts(con, root)
    assert c["competency_md_files"] == 1
    assert c["skill_md_files"] == 1
    assert c["bug_class_rows"] == 1
