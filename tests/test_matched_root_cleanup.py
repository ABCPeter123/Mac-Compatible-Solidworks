import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.matched_root_identity_control import prepare_control_prefix, SENTINEL


class MatchedRootCleanupTests(unittest.TestCase):
    def test_marker_created_only_after_quiescence(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp)
            wine = prefix / "wine"
            with patch("scripts.matched_root_identity_control.validate_prefix"), \
                 patch("scripts.matched_root_identity_control.quiesce_pinned_clr_prefix", return_value=False) as proof:
                with self.assertRaisesRegex(SystemExit, "quiescence unverified"):
                    prepare_control_prefix(wine, prefix)
                proof.assert_called_once_with(wine, prefix)
                self.assertFalse((prefix / SENTINEL).exists())
            def verify(w, p):
                self.assertFalse((p / SENTINEL).exists())
                return True
            with patch("scripts.matched_root_identity_control.validate_prefix"), \
                 patch("scripts.matched_root_identity_control.quiesce_pinned_clr_prefix", side_effect=verify):
                prepare_control_prefix(wine, prefix)
                self.assertTrue((prefix / SENTINEL).is_file())

    def test_symlink_denied_before_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp)
            (prefix / SENTINEL).symlink_to(prefix / "missing")
            with patch("scripts.matched_root_identity_control.validate_prefix"), \
                 patch("scripts.matched_root_identity_control.quiesce_pinned_clr_prefix") as proof:
                with self.assertRaisesRegex(SystemExit, "Invalid disposable marker"):
                    prepare_control_prefix(prefix / "wine", prefix)
                proof.assert_not_called()


if __name__ == "__main__":
    unittest.main()
