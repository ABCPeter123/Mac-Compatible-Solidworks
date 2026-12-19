import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import solidworks_web_asset_audit as audit


class WebAssetAuditTests(unittest.TestCase):
    def test_resolves_only_static_relative_resources_without_disclosing_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            page = root / "sldim/locale/index.html"
            page.parent.mkdir(parents=True)
            page.write_text(
                '<script src="../private.js?x=secret"></script>'
                '<link href="style.css"><a href="missing.htm">x</a>'
                '<script src="https://example.invalid/a.js"></script>'
                '<script src="/root.js"></script><a href="{{dynamic}}">x</a>',
                encoding="utf-8")
            names = ["sldim/locale/index.html", "sldim/private.js", "sldim/locale/style.css"]
            entries = [(SimpleNamespace(file_size=page.stat().st_size), n.split("/"), False)
                       for n in names]
            result = audit.audit(root, entries)
            self.assertEqual(result["relative"]["script"], {"resolved": 1, "unresolved": 0})
            self.assertEqual(result["relative"]["style"], {"resolved": 1, "unresolved": 0})
            self.assertEqual(result["relative"]["document"], {"resolved": 0, "unresolved": 1})
            self.assertEqual(result["external"], 1)
            self.assertEqual(result["rooted_or_dynamic"], 2)
            self.assertEqual(result["locations"]["entry_candidate"], 1)
            self.assertNotIn("private", json.dumps(result))
            self.assertNotIn("secret", json.dumps(result))

    def test_base_and_limits_are_not_treated_as_missing_resources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "sldim/page.htm"
            path.parent.mkdir()
            path.write_text('<base href="elsewhere/"><script src="missing.js"></script>')
            entries = [(SimpleNamespace(file_size=path.stat().st_size),
                        ["sldim", "page.htm"], False)]
            result = audit.audit(root, entries)
            self.assertEqual(result["skipped_base"], 1)
            self.assertEqual(result["relative"]["script"]["unresolved"], 0)
            with patch.object(audit, "MAX_DOCUMENT_BYTES", 1):
                result = audit.audit(root, entries)
            self.assertEqual(result["skipped_limit"], 1)

    def test_escape_and_invalid_markup_are_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "sldim/page.html"
            path.parent.mkdir()
            path.write_text('<script src="../../escape.js"></script>')
            entries = [(SimpleNamespace(file_size=path.stat().st_size),
                        ["sldim", "page.html"], False)]
            self.assertEqual(audit.audit(root, entries)["rooted_or_dynamic"], 1)
            path.unlink()
            self.assertEqual(audit.audit(root, entries)["parse_failures"], 1)


if __name__ == "__main__":
    unittest.main()
