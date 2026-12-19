import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import solidworks_installer_log_diagnostics as d
from scripts.solidworks_manager_extraction import documented_web_assets


class InstallerLogDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.prefix = Path(self.temp.name)
        self.logs = (self.prefix / "drive_c/users/runner/AppData/Roaming"
                     / "SOLIDWORKS/Installation Logs/2024")
        self.logs.mkdir(parents=True)

    def test_only_new_or_changed_summary_logs_are_classified(self):
        old = self.logs / "SummaryIMLog old.txt"
        old.write_text("WebView2 initialization failed 0x80070005")
        baseline = d.snapshot(self.prefix)
        (self.logs / "Other.txt").write_text("0x80040154")
        new = self.logs / "SummaryIMLog new.txt"
        new.write_text("WebView2 navigation failed for private.html 0x80070002\nsecret token")
        result = d.inspect_new(baseline, d.snapshot(self.prefix))
        self.assertEqual(result["status"], "OBSERVED")
        self.assertEqual(result["new_summaries"], 1)
        self.assertEqual(set(result["indicators"]), {
            "ERROR_INDICATOR", "BROWSER_NAVIGATION_INDICATOR",
            "WEB_ASSET_MISSING_INDICATOR", "FILE_OR_PATH_MISSING"})
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn("secret", json.dumps(result))
        self.assertNotIn("ACCESS_DENIED", result["indicators"])
        old.write_text("WebView2 initialization failed 0x80040154\nchanged")
        after = d.snapshot(self.prefix)
        result = d.inspect_new(baseline, after)
        with old.open("rb") as stream:
            handle = d.stamp(os.fstat(stream.fileno()))
        path = d.stamp(os.stat(old, follow_symlinks=False))
        detail = {"status": result["status"], "complete": after.complete,
                  "snapshot_changed": after.files.get(old) != baseline.files.get(old),
                  "snapshot_matches_path": after.files.get(old) == path,
                  "handle_matches_path": handle == path,
                  "different_fields": [i for i, (a, b) in enumerate(zip(handle, path)) if a != b]}
        self.assertEqual(result["new_summaries"], 2, detail)

    def test_unchanged_and_incomplete_baseline(self):
        (self.logs / "SummaryIMLog.txt").write_text("0x80070005")
        baseline = d.snapshot(self.prefix)
        self.assertEqual(d.inspect_new(baseline, d.snapshot(self.prefix))["status"], "NONE_NEW")
        baseline.complete = False
        self.assertEqual(d.inspect_new(baseline, d.snapshot(self.prefix))["status"], "UNAVAILABLE")

    def test_utf16_and_fixed_codes(self):
        data = "WebView2 controller creation failed 0x80040154\n0xDEADBEEF".encode("utf-16")
        result = d.classify(data)
        self.assertIn("BROWSER_INITIALIZATION_INDICATOR", result)
        self.assertIn("CLASS_NOT_REGISTERED", result)
        self.assertNotIn("DEADBEEF", str(result))
        for encoding in ("utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                self.assertIn("CLASS_NOT_REGISTERED", d.classify(
                    "WebView2 controller creation failed 0x80040154".encode(encoding)))

    def test_truncated_big_endian_summary(self):
        before = d.snapshot(self.prefix)
        content = ("ordinary log line\n" * 10000 + "0x8007007e\n").encode("utf-16-be")
        (self.logs / "SummaryIMLog.txt").write_bytes(content)
        result = d.inspect_new(before, d.snapshot(self.prefix))
        self.assertTrue(result["sample_truncated"])
        self.assertIn("MODULE_MISSING", result["indicators"])

    def test_read_limit_and_inaccessible_snapshot(self):
        before = d.snapshot(self.prefix)
        (self.logs / "SummaryIMLog.txt").write_bytes(b"x" * (d.READ_LIMIT + 100) + b"\n0x8007007e")
        result = d.inspect_new(before, d.snapshot(self.prefix))
        self.assertTrue(result["sample_truncated"])
        self.assertIn("MODULE_MISSING", result["indicators"])
        with patch.object(d, "MAX_ENTRIES", 1):
            incomplete = d.snapshot(self.prefix)
        self.assertFalse(incomplete.complete)
        self.assertEqual(d.inspect_new(incomplete, d.snapshot(self.prefix))["status"], "UNAVAILABLE")

    def test_links_and_unrelated_directories_are_not_read(self):
        outside = self.prefix / "outside"
        outside.mkdir()
        (outside / "SummaryIMLog.txt").write_text("0x80070005")
        try:
            (self.logs / "SummaryIMLog link.txt").symlink_to(outside / "SummaryIMLog.txt")
            (self.logs.parent / "linked").symlink_to(outside, target_is_directory=True)
        except (NotImplementedError, OSError):
            self.skipTest("Symlinks unavailable")
        self.assertEqual(d.snapshot(self.prefix).files, {})

    def test_asset_inventory_is_scoped_and_redacted(self):
        entries = [(None, ["SLDIM", "lang", "English", "HTML", "private.html"], False),
                   (None, ["sldim", "lang", "english", "HTML", "nested", "a.js"], False),
                   (None, ["sldim", "lang", "english", "HTML", "b.css"], False),
                   (None, ["other", "private.html"], False),
                   (None, ["sldim", "lang", "french", "HTML", "c.html"], False)]
        result = documented_web_assets(entries)
        self.assertEqual(result, {"status": "OBSERVED", "html": 1, "javascript": 1, "stylesheet": 1})
        self.assertNotIn("private", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
