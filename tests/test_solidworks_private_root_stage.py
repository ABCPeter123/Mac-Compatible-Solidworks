import hashlib
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

from scripts.solidworks_private_root_stage import stage_private_root
from scripts.solidworks_bootstrap_trial import SENTINEL

helpers = runpy.run_path("tests/test_solidworks_bootstrap_trial.py")
media_in = helpers["media_in"]
prefix_in = helpers["prefix_in"]


@unittest.skipIf(os.name == "nt", "Disposable Wine staging is POSIX only")
class PrivateRootStageTests(unittest.TestCase):
    def stage(self, prefix, media, digest, **kwargs):
        return stage_private_root(prefix, media, digest,
            agree_disposable_prefix=kwargs.get("disposable", True),
            agree_native_observation=kwargs.get("observation", True))

    def test_exact_copy_and_no_reuse(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            media, digest = media_in(root)
            prefix = prefix_in(root)
            staged = self.stage(prefix, media, digest)
            self.assertEqual(staged, prefix / "drive_c/swcompat-private-launch/SolidworksSetup.exe")
            self.assertEqual(hashlib.sha256(staged.read_bytes()).hexdigest(), digest)
            self.assertEqual(staged.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                self.stage(prefix, media, digest)
            self.assertEqual(staged.read_bytes(), media.read_bytes())

    def test_explicit_agreement_and_digest_required(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            media, digest = media_in(root)
            prefix = prefix_in(root)
            for kwargs in ({"disposable":False}, {"observation":False}):
                with self.assertRaises(ValueError):
                    self.stage(prefix, media, digest, **kwargs)
            with self.assertRaises(ValueError):
                self.stage(prefix, media, "0"*64)
            self.assertFalse((prefix / "drive_c/swcompat-private-launch").exists())

    def test_stale_symlink_directory_not_followed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            media, digest = media_in(root)
            prefix = prefix_in(root)
            outside = root / "outside"
            outside.mkdir()
            (prefix / "drive_c/swcompat-private-launch").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(FileExistsError):
                self.stage(prefix, media, digest)
            self.assertEqual(list(outside.iterdir()), [])

    def test_failed_copy_verification_removes_staged_media(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            media, digest = media_in(root)
            prefix = prefix_in(root)
            with patch("scripts.solidworks_private_root_stage.verify_media",
                       side_effect=[{}, ValueError("checksum mismatch")]):
                with self.assertRaises(ValueError):
                    self.stage(prefix, media, digest)
            self.assertFalse((prefix / "drive_c/swcompat-private-launch").exists())
            self.assertTrue(media.is_file())

    def test_marker_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            media, digest = media_in(root)
            prefix = prefix_in(root)
            (prefix / SENTINEL).unlink()
            (prefix / SENTINEL).symlink_to(media)
            with self.assertRaises(ValueError):
                self.stage(prefix, media, digest)
