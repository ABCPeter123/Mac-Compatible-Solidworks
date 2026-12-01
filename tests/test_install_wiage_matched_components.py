import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.install_wiage_matched_components import install_set


class MatchedInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.engine = self.root / "engine"
        self.engine.mkdir()
        self.a, self.b = self.engine / "a", self.engine / "b"
        self.a.write_bytes(b"old-a")
        self.b.write_bytes(b"old-b")
        self.new_a, self.new_b = self.root / "new-a", self.root / "new-b"
        self.new_a.write_bytes(b"new-a")
        self.new_b.write_bytes(b"new-b")
        self.entries = [(self.new_a, self.a, self.engine, False),
                        (self.new_b, self.b, self.engine, False)]

    def assert_originals(self):
        self.assertEqual(self.a.read_bytes(), b"old-a")
        self.assertEqual(self.b.read_bytes(), b"old-b")
        self.assertEqual(sorted(p.name for p in self.engine.iterdir()), ["a", "b"])

    def test_all_replacements_and_backups(self):
        install_set(self.entries)
        self.assertEqual(self.a.read_bytes(), b"new-a")
        self.assertEqual(self.b.read_bytes(), b"new-b")
        self.assertEqual((self.engine / "a.swcompat-original").read_bytes(), b"old-a")
        self.assertEqual((self.engine / "b.swcompat-original").read_bytes(), b"old-b")

    def test_missing_second_source_preflight(self):
        self.new_b.unlink()
        with self.assertRaises(ValueError):
            install_set(self.entries)
        self.assert_originals()

    def test_failed_second_install_rolls_back(self):
        original = os.replace
        def fail_once(src, dst):
            if Path(src).name.startswith(".swcompat-stage-") and Path(dst) == self.b:
                raise OSError("injected install failure")
            return original(src, dst)
        with patch("scripts.install_wiage_matched_components.os.replace", side_effect=fail_once):
            with self.assertRaises(OSError):
                install_set(self.entries)
        self.assert_originals()

    def test_existing_backup_rejected(self):
        backup = self.engine / "b.swcompat-original"
        backup.write_bytes(b"keep")
        with self.assertRaises(ValueError):
            install_set(self.entries)
        self.assertEqual(backup.read_bytes(), b"keep")
        backup.unlink()
        self.assert_originals()

    def test_outside_destination_rejected(self):
        with self.assertRaises(ValueError):
            install_set([self.entries[0], (self.new_b, self.root / "outside", self.engine, True)])
        self.assert_originals()

    def test_prefix_symlink_replaced_without_following(self):
        link = self.engine / "linked"
        try:
            link.symlink_to(self.a)
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        install_set([(self.new_b, link, self.engine, True)])
        self.assertFalse(link.is_symlink())
        self.assertEqual(link.read_bytes(), b"new-b")
        self.assertEqual(self.a.read_bytes(), b"old-a")
        self.assertTrue((self.engine / "linked.swcompat-original").is_symlink())
