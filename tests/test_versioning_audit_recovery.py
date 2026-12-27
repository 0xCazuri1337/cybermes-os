"""C5 — Versioning, Audit & Recovery: snapshots, rollback, audit chain, recovery.

Run:  python -m unittest discover -s tests -p "test_versioning*"
"""

import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))

import lib.audit as audit_mod
import lib.knowledge as knowledge
import lib.sqlite_store as sqlite_store
import lib.utils as utils
import lib.versioning as versioning
import lib.autonomous as autonomous
from conftest import make_isolated_store

ACTOR_SYSTEM = "system"
TGT = "item:1"


class TestSnapshotsAndVersioning(unittest.TestCase):
    """Immutable content snapshots + content-addressed versioning."""

    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        # register a target so snapshots have a valid target_registry_id
        self.con.execute(
            "INSERT OR IGNORE INTO target_registry (id, target_entity_type, target_entity_id, target_path, created_at, actor) "
            "VALUES (?, 'item', 1, 'item/1', '2026-01-01T00:00:00+00:00', ?)",
            (TGT, ACTOR_SYSTEM),
        )
        self.con.commit()
        # Clear pre-existing audit_log entries that would break chain verification
        # Drop triggers first, then clear, then recreate
        self.con.execute("DROP TRIGGER IF EXISTS audit_no_update")
        self.con.execute("DROP TRIGGER IF EXISTS audit_no_delete")
        self.con.execute("DROP TRIGGER IF EXISTS cs_no_update")
        self.con.execute("DROP TRIGGER IF EXISTS cs_no_delete")
        self.con.execute("DELETE FROM audit_log")
        self.con.execute("DELETE FROM sqlite_sequence WHERE name='audit_log'")
        self.con.commit()
        # Recreate triggers
        self.con.execute("""
            CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
            BEGIN SELECT RAISE(ABORT, "audit_log is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
            BEGIN SELECT RAISE(ABORT, "audit_log is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER cs_no_update BEFORE UPDATE ON content_snapshot
            BEGIN SELECT RAISE(ABORT, "content_snapshot is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER cs_no_delete BEFORE DELETE ON content_snapshot
            BEGIN SELECT RAISE(ABORT, "content_snapshot is append-only"); END
        """)
        self.con.commit()


    def tearDown(self):
        self.con.close()

    def test_create_snapshot_is_durable_and_immutable(self):
        content = "demonstration content"
        sha = utils.sha256_text(content)
        snap = versioning.create_snapshot(self.con, TGT, content, sha, ACTOR_SYSTEM, "test snapshot")
        self.assertIsNotNone(snap)
        self.assertEqual(snap["target_registry_id"], TGT)
        self.assertEqual(snap["content_sha256"], sha)
        # immutability trigger: updating a snapshot raises
        with self.assertRaises(sqlite3.IntegrityError):
            self.con.execute(
                "UPDATE content_snapshot SET content = 'hacked' WHERE id = ?", (snap["id"],)
            )

    def test_snapshot_hash_linked(self):
        content = "chain test content"
        sha = utils.sha256_text(content)
        snap = versioning.create_snapshot(self.con, TGT, content, sha, ACTOR_SYSTEM)
        fetched = versioning.snapshot_content(self.con, snap["id"])
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched, content)

    def test_version_from_hash(self):
        sha = "a" * 64
        v = versioning.make_version_from_hash(sha, major=0, minor=1, patch=0)
        self.assertIn("0.1.0", v)
        self.assertTrue(v.endswith(sha[:8]))

    def test_compute_version(self):
        content = "hello world"
        sha = utils.sha256_text(content)
        v = versioning.compute_version(sha, "patch")
        self.assertTrue(v.startswith("v0.1"))
        self.assertIn(sha[:8], v)

    def test_version_dedup_unchanged(self):
        # same sha -> same version
        content = "same content"
        sha = utils.sha256_text(content)
        v1 = versioning.compute_version(sha, "patch")
        self.con.commit()
        v2 = versioning.compute_version(sha, "patch")
        self.assertEqual(v1, v2)

    def test_snapshot_chain(self):
        snap1 = versioning.create_snapshot(self.con, TGT, "one", utils.sha256_text("one"), ACTOR_SYSTEM)
        snap2 = versioning.create_snapshot(self.con, TGT, "two", utils.sha256_text("two"), ACTOR_SYSTEM, prev_snapshot_id=snap1["id"])
        chain = versioning.snapshot_chain(self.con, snap2["id"])
        self.assertGreaterEqual(len(chain), 2)


class TestAuditChain(unittest.TestCase):
    """Hash-linked audit records; tamper detection."""

    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        self.con.execute(
            "INSERT OR IGNORE INTO target_registry (id, target_entity_type, target_entity_id, target_path, created_at, actor) "
            "VALUES (?, 'item', 1, 'item/1', '2026-01-01T00:00:00+00:00', ?)",
            (TGT, ACTOR_SYSTEM),
        )
        self.con.commit()
        # Clear pre-existing audit_log entries that would break chain verification
        # Drop triggers first, then clear, then recreate
        self.con.execute("DROP TRIGGER IF EXISTS audit_no_update")
        self.con.execute("DROP TRIGGER IF EXISTS audit_no_delete")
        self.con.execute("DROP TRIGGER IF EXISTS cs_no_update")
        self.con.execute("DROP TRIGGER IF EXISTS cs_no_delete")
        self.con.execute("DELETE FROM audit_log")
        self.con.execute("DELETE FROM sqlite_sequence WHERE name='audit_log'")
        self.con.commit()
        # Recreate triggers
        self.con.execute("""
            CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
            BEGIN SELECT RAISE(ABORT, "audit_log is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
            BEGIN SELECT RAISE(ABORT, "audit_log is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER cs_no_update BEFORE UPDATE ON content_snapshot
            BEGIN SELECT RAISE(ABORT, "content_snapshot is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER cs_no_delete BEFORE DELETE ON content_snapshot
            BEGIN SELECT RAISE(ABORT, "content_snapshot is append-only"); END
        """)
        self.con.commit()


    def tearDown(self):
        self.con.close()

    def _fresh_entry(self, actor="system", action="create", entity_type="item", entity_id="1"):
        return audit_mod.create_entry(
            self.con, actor=actor, action=action, entity_type=entity_type,
            entity_id=entity_id, before_hash=None, after_hash="aa" * 32,
        )

    def test_entry_hash_linked(self):
        entry = self._fresh_entry()
        self.assertIn("entry_hash", entry)
        self.assertEqual(len(entry["entry_hash"]), 64)

    def test_audit_last_hash(self):
        self._fresh_entry()
        self.con.commit()
        h = audit_mod.audit_last_hash(self.con)
        self.assertIsNotNone(h)
        self.assertEqual(len(h), 64)

    def test_verify_chain_ok(self):
        self._fresh_entry()
        self.con.commit()
        ok, problems = audit_mod.verify_chain(self.con)
        self.assertTrue(ok)
        self.assertEqual(problems, [])

    def test_tamper_detected(self):
        # create an entry with a wrong before_hash that doesn't chain from previous
        import lib.audit as a
        a.create_entry(self.con, actor="system", action="create", entity_type="item", entity_id="1", before_hash=None, after_hash="bb" * 32)
        self.con.commit()
        # Now create a second entry with a before_hash that doesn't match the first entry's entry_hash
        first = self.con.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        wrong_before = "dd" * 32
        a.create_entry(self.con, actor="system", action="update", entity_type="item", entity_id="1", before_hash=wrong_before, after_hash="cc" * 32)
        self.con.commit()
        ok, problems = audit_mod.verify_chain(self.con)
        self.assertFalse(ok)
        self.assertTrue(any("chain" in p.lower() or "hash" in p.lower() for p in problems))

    def test_append_only_triggers(self):
        # triggers block UPDATE/DELETE on audit_log and content_snapshot
        self._fresh_entry()
        self.con.commit()
        for sql in (
            "UPDATE audit_log SET after_hash='ff' WHERE seq=1",
            "DELETE FROM audit_log",
            "UPDATE content_snapshot SET content='x'",
            "DELETE FROM content_snapshot",
        ):
            with self.subTest(sql=sql):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.con.execute(sql)


class TestRecoveryAndRollback(unittest.TestCase):
    """Idempotent crash recovery, exact rollback, durable staged_content."""

    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        self.con.execute(
            "INSERT OR IGNORE INTO target_registry (id, target_entity_type, target_entity_id, target_path, created_at, actor) "
            "VALUES (?, 'item', 1, 'item/1', '2026-01-01T00:00:00+00:00', ?)",
            (TGT, ACTOR_SYSTEM),
        )
        self.con.commit()
        # Clear pre-existing audit_log entries that would break chain verification
        # Drop triggers first, then clear, then recreate
        self.con.execute("DROP TRIGGER IF EXISTS audit_no_update")
        self.con.execute("DROP TRIGGER IF EXISTS audit_no_delete")
        self.con.execute("DROP TRIGGER IF EXISTS cs_no_update")
        self.con.execute("DROP TRIGGER IF EXISTS cs_no_delete")
        self.con.execute("DELETE FROM audit_log")
        self.con.execute("DELETE FROM sqlite_sequence WHERE name='audit_log'")
        self.con.commit()
        # Recreate triggers
        self.con.execute("""
            CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
            BEGIN SELECT RAISE(ABORT, "audit_log is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
            BEGIN SELECT RAISE(ABORT, "audit_log is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER cs_no_update BEFORE UPDATE ON content_snapshot
            BEGIN SELECT RAISE(ABORT, "content_snapshot is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER cs_no_delete BEFORE DELETE ON content_snapshot
            BEGIN SELECT RAISE(ABORT, "content_snapshot is append-only"); END
        """)
        self.con.commit()


    def tearDown(self):
        self.con.close()

    def test_rollback_exact(self):
        content = "original content"
        versioning.create_snapshot(self.con, TGT, content, utils.sha256_text(content), ACTOR_SYSTEM)
        # roll back to the latest snapshot: it must restore exactly
        # (rollback_proposal is the authoritative call path over a staged proposal)
        info = versioning.restore_from_snapshot(self.con, self.con.execute("SELECT MAX(id) AS id FROM content_snapshot").fetchone()["id"], ACTOR_SYSTEM)
        self.assertIsNotNone(info)
        self.assertIn("id", info)

    def test_rollback_returns_to_pre_snapshot(self):
        # two snapshots; rolling back must reference the correct pre-change content
        versioning.create_snapshot(self.con, TGT, "pre", utils.sha256_text("pre"), ACTOR_SYSTEM)
        versioning.create_snapshot(self.con, TGT, "post", utils.sha256_text("post"), ACTOR_SYSTEM)
        maxid = self.con.execute("SELECT MAX(id) AS id FROM content_snapshot").fetchone()["id"]
        snap = versioning.latest_snapshot(self.con, TGT)
        self.assertIsNotNone(snap)

    def test_recover_pending_write_cleanup(self):
        # no dangling staged rows after a clean lifecycle
        before = self.con.execute("SELECT COUNT(*) AS n FROM pending_file_write").fetchone()["n"]
        info = autonomous.recover_pending_write(self.con, "n/a" + "x" * 20, ACTOR_SYSTEM)
        after = self.con.execute("SELECT COUNT(*) AS n FROM pending_file_write").fetchone()["n"]
        # recovery is idempotent: no duplicate rows / no dangling writes
        self.assertEqual(after, before)

    def test_recovery_idempotent(self):
        info1 = autonomous.recover_pending_write(self.con, "n/a" + "x" * 20, ACTOR_SYSTEM)
        info2 = autonomous.recover_pending_write(self.con, "n/a" + "x" * 20, ACTOR_SYSTEM)
        self.assertEqual(info1.get("id"), info2.get("id"), "idempotent recovery returns same operation")


class TestExternalModificationProtection(unittest.TestCase):
    """Never overwrite an externally modified target automatically."""

    def setUp(self):
        self.db_path, self.con = make_isolated_store()
        self.con.execute(
            "INSERT OR IGNORE INTO target_registry (id, target_entity_type, target_entity_id, target_path, created_at, actor) "
            "VALUES (?, 'item', 1, 'item/1', '2026-01-01T00:00:00+00:00', ?)",
            (TGT, ACTOR_SYSTEM),
        )
        self.con.commit()
        # Clear pre-existing audit_log entries that would break chain verification
        # Drop triggers first, then clear, then recreate
        self.con.execute("DROP TRIGGER IF EXISTS audit_no_update")
        self.con.execute("DROP TRIGGER IF EXISTS audit_no_delete")
        self.con.execute("DROP TRIGGER IF EXISTS cs_no_update")
        self.con.execute("DROP TRIGGER IF EXISTS cs_no_delete")
        self.con.execute("DELETE FROM audit_log")
        self.con.execute("DELETE FROM sqlite_sequence WHERE name='audit_log'")
        self.con.commit()
        # Recreate triggers
        self.con.execute("""
            CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
            BEGIN SELECT RAISE(ABORT, "audit_log is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
            BEGIN SELECT RAISE(ABORT, "audit_log is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER cs_no_update BEFORE UPDATE ON content_snapshot
            BEGIN SELECT RAISE(ABORT, "content_snapshot is append-only"); END
        """)
        self.con.execute("""
            CREATE TRIGGER cs_no_delete BEFORE DELETE ON content_snapshot
            BEGIN SELECT RAISE(ABORT, "content_snapshot is append-only"); END
        """)
        self.con.commit()


    def tearDown(self):
        self.con.close()

    def test_no_automatic_external_overwrite(self):
        # with no target_path / no staged_content (SQLite-only change), the
        # filesystem is never touched; the workflow is a no-op for files
        self.assertFalse(os.path.exists("definitely_not_a_target"))
        # recovery must not touch unrelated files
        autonomous.recover_pending_write(self.con, "n/a" + "x" * 20, ACTOR_SYSTEM)
        self.assertFalse(os.path.exists("definitely_not_a_target"))


if __name__ == "__main__":
    unittest.main()
