"""Regression tests for bot.py state handling (H2/H3/H5, L2)."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bot  # noqa: E402


class TestSeenState(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.orig_seen = bot.SEEN_PATH
        self.orig_lock = bot.LOCK_PATH
        bot.SEEN_PATH = os.path.join(self.tmp, "seen.json")
        bot.LOCK_PATH = os.path.join(self.tmp, ".bot.lock")

    def tearDown(self):
        bot.SEEN_PATH = self.orig_seen
        bot.LOCK_PATH = self.orig_lock

    def test_load_seen_missing_file(self):
        self.assertEqual(bot.load_seen(), {"programs": {}})

    def test_save_seen_atomic_roundtrip_no_tmp_left(self):
        data = {"programs": {"acme": {"verdict": "GO"}}}
        bot.save_seen(data)
        with open(bot.SEEN_PATH) as f:
            self.assertEqual(json.load(f), data)
        self.assertFalse(os.path.exists(bot.SEEN_PATH + ".tmp"))

    def test_lock_excludes_second_run(self):
        self.assertTrue(bot.acquire_lock())
        try:
            self.assertFalse(bot.acquire_lock())
        finally:
            bot.release_lock()
        self.assertTrue(bot.acquire_lock())
        bot.release_lock()


if __name__ == "__main__":
    unittest.main()
