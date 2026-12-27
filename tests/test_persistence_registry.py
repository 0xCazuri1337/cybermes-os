"""C2 — Persistence & Registry: SQLite repository, additive migrations, target identity.

Run:  python -m unittest discover -s tests -p "test_persistence*"
"""

import json
import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import lib.sqlite_store as sqlite_store
import lib.registry as registry
import lib.utils as utils
import lib.v3_schema as v3s
from conftest import make_isolated_store

V2_DB = r"C:\Users\Administrator\.hermes\cyber\db\wks.db"


class TestSQLiteStoreOps(unittest.TestCase):
    def setUp(self):
        self.db_path, self.con = make_isolated_store()

    def tearDown(self):
        self.con.close()

    def test_backup_db_roundtrip(self):
        from lib.sqlite_store import backup_db
        dst = self.db_path + ".bak"
        backup_db(self.db_path, dst)
        self.assertTrue(Path(dst).is_file())
        self.assertGreater(Path(dst).stat().st_size, 0)

    def test_connect_readonly(self):
        import lib.sqlite_store as ss
        ro = ss.connect(self.db_path, readonly=True)
        self.assertTrue(ro.execute("PRAGMA quick_check").fetchone()[0] == "ok")
        ro.close()

    def test_fields_collected(self):
        cols = sqlite_store.columns_of(self.con, "target_registry")
        self.assertIn("id", cols)
        self.assertIn("target_entity_type", cols)
        self.assertIn("target_entity_id", cols)

    def test_indexes_collected(self):
        idx = sqlite_store.indexes_of(self.con, "audit_log")
        self.assertTrue(any("audit_entity" in name for name, _ in idx))


class TestTargetIdentity(unittest.TestCase):
    def setUp(self):
        self.db_path, self.con = make_isolated_store()

    def tearDown(self):
        self.con.close()

    def test_target_key(self):
        self.assertEqual(registry.target_key("item", 7), "item:7")

    def test_parse_target_id(self):
        # entity_key is returned as a string (canonical JSON text form)
        self.assertEqual(registry.parse_target_id("item:7"), ("item", "7"))
        self.assertEqual(registry.parse_target_id("markdown:recon/foo.md"), ("markdown", "recon/foo.md"))

    def test_format_target_id(self):
        self.assertEqual(registry.format_target_id("markdown", "recon/foo.md", path="recon/foo.md"), "markdown:recon/foo.md")

    def test_target_key_collision(self):
        self.assertNotEqual(registry.target_key("item", 7), registry.target_key("source", 7))

    def test_registry_lookup_existing(self):
        row = registry.get_target(self.con, "item:1")
        self.assertIsNotNone(row)
        self.assertEqual(row["target_entity_type"], "item")
        self.assertEqual(int(row["target_entity_id"]), 1)

    def test_registry_lookup_missing(self):
        self.assertIsNone(registry.get_target(self.con, "item:999999"))

    def test_registry_path_uniqueness(self):
        # inserting a second row with the SAME (target_entity_type, target_entity_id)
        # must raise IntegrityError because that composite is UNIQUE
        with self.assertRaises(sqlite3.IntegrityError):
            self.con.execute(
                "INSERT INTO target_registry (id, target_entity_type, target_entity_id, target_path, created_at, actor) "
                "VALUES ('dup1', 'item', 1, 'x', '2026-01-01T00:00:00+00:00', 'system')",
            )
            self.con.commit()
        self.con.rollback()

    def test_no_ambiguous_combination_markdown(self):
        # markdown targets are identified by path; entity_id is NULL
        rid = "markdown:recon/foo.md"
        self.con.execute(
            "INSERT OR IGNORE INTO target_registry (id, target_entity_type, target_entity_id, target_path, created_at, actor) "
            "VALUES (?, 'markdown', NULL, ?, '2026-01-01T00:00:00+00:00', 'system')",
            (rid, "recon/foo.md"),
        )
        self.con.commit()
        # Count only the specific path we inserted, since base DB may have other markdown targets
        count = self.con.execute(
            "SELECT COUNT(*) FROM target_registry WHERE target_entity_type='markdown' AND target_path='recon/foo.md'"
        ).fetchone()[0]
        self.assertEqual(count, 1)
        rows = self.con.execute(
            "SELECT id FROM target_registry WHERE target_entity_type='markdown' AND target_path='recon/foo.md'"
        ).fetchall()
        self.assertEqual(len(rows), 1, "ambiguous markdown path -> multiple rows")
        self.con.execute("DELETE FROM target_registry WHERE id=?", (rid,))
        self.con.commit()


def sqlite_literal(value):
    # minimal sql-escaping literal used only for the negative lookup test
    if isinstance(value, str):
        return "'" + value.replace("'", "''") + "'"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(value)
    return "NULL"


class TestMigrationAdditivity(unittest.TestCase):
    """Additive, versioned migrations must never drop or destructively rewrite."""

    def setUp(self):
        self.db_path, self.con = make_isolated_store()

    def tearDown(self):
        self.con.close()

    def test_no_drop_statement(self):
        sql = list(__import__("lib.v3_schema", fromlist=["MIGRATIONS"]).MIGRATIONS)
        all_sql = " ".join(m["sql"] for m in sql)
        self.assertFalse("DROP" in all_sql.upper(), "migrations must be additive only")

    def test_nothing_destructively_rewritten(self):
        # re-applying migrations must not delete rows
        before = self.con.execute("SELECT COUNT(*) FROM target_registry").fetchone()[0]
        sqlite_store.apply_migrations(self.con, list(__import__("lib.v3_schema", fromlist=["MIGRATIONS"]).MIGRATIONS))
        after = self.con.execute("SELECT COUNT(*) FROM target_registry").fetchone()[0]
        self.assertEqual(before, after)

    def test_schema_migration_ledger_matches_list(self):
        applied = {r["version"] for r in self.con.execute("SELECT version FROM schema_migration")}
        expected = {str(m["version"]) for m in __import__("lib.v3_schema", fromlist=["MIGRATIONS"]).MIGRATIONS}
        self.assertEqual(applied, expected, "ledger versions must equal migration versions")


class TestRegistrySync(unittest.TestCase):
    def setUp(self):
        self.db_path, self.con = make_isolated_store()

    def tearDown(self):
        self.con.close()

    def test_reconcile_known_targets(self):
        scan = [
            {"type": "item", "id": 1},
            {"type": "markdown", "path": "recon/foo.md"},
        ]
        reconciled = registry.reconcile_in_store(self.con, scan)
        self.assertIn("item:1", reconciled)
        self.assertEqual(reconciled["item:1"]["target_entity_type"], "item")

    def test_reconcile_unknown(self):
        result = registry.reconcile_in_store(self.con, [{"type": "item", "id": 42424242}])
        self.assertEqual(result.get("item:42424242"), None, "unregistered target should not be auto-added")
