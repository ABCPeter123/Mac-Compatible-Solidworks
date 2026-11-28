import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.dxvk_macos_trial import unpack

class MatchedDXVKTests(unittest.TestCase):
    def test_bad_digest_stops_before_decompression(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            p = root/"release.tar.zst"
            p.write_bytes(b"not the pinned release")
            with patch("scripts.dxvk_macos_trial.subprocess.run") as run:
                with self.assertRaises(ValueError):
                    unpack(p, root/"staged", {"dxgi.dll"}, "0"*64)
                run.assert_not_called()
            self.assertFalse((root/"staged").exists())

    def test_existing_staging_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            p = root/"release.tar.zst"
            p.write_bytes(b"release")
            dest = root/"staged"
            dest.mkdir()
            with self.assertRaises(ValueError):
                unpack(p, dest, {"dxgi.dll"}, hashlib.sha256(p.read_bytes()).hexdigest())
