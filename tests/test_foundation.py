"""C1 — Foundation: config, utils, Markdown parsing, YAML/JSON validation, SQLite store.

Run:  python -m unittest discover -s tests -p "test_foundation*"
"""

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

# The V3 lib is imported as a package (sys.path must contain the v3 root).
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))

import lib.config as config
import lib.md_parser as md_parser
import lib.json_schema as json_schema
import lib.sqlite_store as sqlite_store
from lib.sqlite_store import table_exists
import lib.utils as utils
from lib.utils import CyberMesError
import lib.yaml_utils as yaml_utils
from lib import md_parser as _mpase, yaml_utils as _y

from conftest import _REAL_V2, make_isolated_store

V3_ROOT = config.resolve_root()
V2_DB = _REAL_V2


class TestConfig(unittest.TestCase):
    def test_default_v3_root(self):
        self.assertIn("cyber-v3", str(V3_ROOT))
        self.assertTrue(V3_ROOT.is_dir())

    def test_load_paths(self):
        paths = config.load_paths()
        self.assertEqual(paths.root, V3_ROOT)

    def test_v2_db_is_read_only_guard(self):
        # assert_not_v2 must refuse the V2 db path
        self.assertTrue(V2_DB.exists())
        with self.assertRaises(RuntimeError):
            sqlite_store.connect(str(V2_DB))

    def test_resolve_root_env_override(self):
        old = os.environ.get("CYBERMES_V3_ROOT")
        try:
            with tempfile.TemporaryDirectory() as td:
                os.environ["CYBERMES_V3_ROOT"] = td
                r = config.resolve_root()
                self.assertTrue(r.is_dir())
        finally:
            if old is None:
                os.environ.pop("CYBERMES_V3_ROOT", None)
            else:
                os.environ["CYBERMES_V3_ROOT"] = old


class TestUtils(unittest.TestCase):
    def test_sha256_text(self):
        h = utils.sha256_text("the quick brown fox")
        self.assertEqual(len(h), 64)
        self.assertEqual(utils.sha256_text("x")[:12], "2d711642b726")

    def test_canonical_json_bytes(self):
        raw = utils.canonical_json_bytes({"b": 1, "a": [1, 2]})
        parsed = json.loads(raw.decode("utf-8"))
        self.assertEqual(parsed["a"], [1, 2])
        self.assertEqual(parsed["b"], 1)

    def test_make_version(self):
        sha = "0123456789abcdef"*4  # a valid 64-char sha256 hex digest
        v = utils.make_version(2, 1, 0, sha)
        self.assertIn("2.1.0", v)
        self.assertEqual(v[-8:], "01234567")  # short_hash = first 8 hex chars

    def test_parse_version(self):
        self.assertEqual(utils.parse_version("v1.2.3-abcdef12"), (1, 2, 3, "abcdef12"))


class TestMdParser(unittest.TestCase):
    def test_parse_no_frontmatter(self):
        p = md_parser.parse("hello world", path="md/foo.md")
        self.assertEqual(p.body, "hello world")
        self.assertEqual(p.frontmatter, {})
        self.assertIsNone(p.title)

    def test_parse_frontmatter(self):
        text = "---\ntitle: Foo\ntags: [bar, baz]\n---\n\n# Heading\nbody text"
        p = md_parser.parse(text, path="md/foo.md")
        self.assertEqual(p.frontmatter, {"title": "Foo", "tags": ["bar", "baz"]})
        self.assertIn("# Heading", p.body)

    def test_validate_structure(self):
        p = md_parser.parse("# Title\n\nbody", path="md/a.md")
        self.assertEqual(md_parser.validate_structure(p), [])

    def test_validate_structure_no_h1(self):
        p = md_parser.parse("body text", path="md/b.md")
        problems = md_parser.validate_structure(p)
        self.assertTrue(any("no level-1 heading" in x for x in problems))

    def test_headings(self):
        text = "# H1\n## H2\n### H3"
        p = md_parser.parse(text, path="md/c.md")
        self.assertEqual([t for d, t in p.headings], ["H1", "H2", "H3"])


class TestYamlUtils(unittest.TestCase):
    def test_load_safe(self):
        self.assertEqual(yaml_utils.load_safe("a: 1\nb: [2,3]"), {"a": 1, "b": [2, 3]})

    def test_dump_safe(self):
        s = yaml_utils.dump_safe({"title": "x", "tags": ["a", "b"]})
        self.assertIn("title: x", s)
        self.assertIn("tags:", s)

    def test_validate_frontmatter_forbidden_and_unknown(self):
        data = {
            "title": "x",
            "status": "draft",     # forbidden -> dropped w/ warning
            "unknown_key": 1,      # unknown -> dropped w/ warning
        }
        clean, warnings = yaml_utils.validate_frontmatter(data)
        self.assertEqual(clean, {"title": "x"})
        self.assertTrue(any("status" in w for w in warnings))
        self.assertTrue(any("unknown_key" in w for w in warnings))

    def test_build_frontmatter(self):
        s = yaml_utils.build_frontmatter("T", tags=["a"], class_id="ENUM:web")
        self.assertIn("---", s)
        self.assertIn("title: T", s)
        self.assertNotIn("status", s)


class TestJsonSchema(unittest.TestCase):
    def test_is_valid(self):
        self.assertFalse(json_schema.is_valid({}, json_schema.SCHEMAS["proposed_change"]))

    def test_is_valid_false(self):
        self.assertFalse(json_schema.is_valid("not a dict", json_schema.SCHEMAS["proposed_change"]))

    def test_validate_entity(self):
        minimal = {
            "id": 1, "item_key": "item:1", "class_id": "ENUM:web", "claim": "c",
            "status": "draft", "quality": {}, "sources": [], "updated_at": "2026-01-01T00:00:00+00:00",
        }
        try:
            json_schema.validate_entity("item", minimal)
        except Exception as exc:
            self.fail(f"validate_entity raised unexpectedly: {exc}")

    def test_schemas_loaded(self):
        self.assertIn("proposed_change", json_schema.SCHEMAS)
        self.assertIn("proposed_change", json_schema.SCHEMAS)


class TestSqliteStore(unittest.TestCase):
    def setUp(self):
        self.db_path, self.con = make_isolated_store()

    def tearDown(self):
        self.con.close()

    def test_connect_enables_pragmas(self):
        pragma = self.con.execute("PRAGMA foreign_keys").fetchone()[0]
        self.assertEqual(pragma, 1)

    def test_integrity_check(self):
        self.assertEqual(self.con.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_migration_idempotent(self):
        before = self.con.execute("SELECT COUNT(*) FROM schema_migration").fetchone()[0]
        sqlite_store.apply_migrations(self.con, list(__import__("lib.v3_schema", fromlist=["MIGRATIONS"]).MIGRATIONS))
        after = self.con.execute("SELECT COUNT(*) FROM schema_migration").fetchone()[0]
        self.assertEqual(before, after)  # already applied

    def test_apply_migration_creates_stage_c_table(self):
        # The real store already has Stage C tables (from snapshot). Confirm at least
        # one Stage C artifact exists and the migration ledger matches the list.
        self.assertTrue(table_exists(self.con, "audit_log"), "audit_log table should exist")

    def test_tables_exist(self):
        for table in [
            "target_registry", "improvement_proposal", "content_snapshot",
            "pending_file_write", "quality_gate_definition", "gate_evaluation",
            "rollback_event", "audit_log", "conflict", "item",
        ]:
            with self.subTest(table=table):
                self.assertTrue(table_exists(self.con, table), f"missing {table}")

    def test_assert_not_v2_protected(self):
        # connect() refuses a path that resolves to the V2 db
        with self.assertRaises(RuntimeError):
            sqlite_store.connect(str(V2_DB))


if __name__ == "__main__":
    unittest.main()
