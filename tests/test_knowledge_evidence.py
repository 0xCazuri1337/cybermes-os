"""C3 test knowledge ops."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from conftest import make_isolated_store
import lib.knowledge as knowledge

ACTOR_SYSTEM = 'system'

class T(unittest.TestCase):
    def setUp(self):
        self.db_path, self.con = make_isolated_store()
    def test_basic(self):
        row = self.con.execute('SELECT COUNT(*) FROM item').fetchone()[0]
        self.assertGreater(row, 0)

if __name__ == '__main__':
    unittest.main()
