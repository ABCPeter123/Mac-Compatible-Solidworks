import os
from pathlib import Path
import unittest

from tools.solidworks_manifest_audit import MAX_MANIFEST, manifest_for, parse_manifest


class ManifestAuditTests(unittest.TestCase):
    def test_fixed_levels_and_no_other_content(self):
        for raw, expected in (("asInvoker", "AS_INVOKER"), ("highestAvailable", "HIGHEST_AVAILABLE"),
                              ("requireAdministrator", "REQUIRE_ADMINISTRATOR")):
            xml = (f'<assembly xmlns="urn:schemas-microsoft-com:asm.v1"><trustInfo>'
                   f'<requestedExecutionLevel level="{raw}" uiAccess="false"/>'
                   f'<other>private</other></trustInfo></assembly>').encode()
            result = parse_manifest(xml)
            self.assertEqual(result, {"status": "OBSERVED", "level": expected, "ui_access": "FALSE"})
            self.assertNotIn("private", str(result))

    def test_missing_invalid_and_duplicate_levels(self):
        self.assertEqual(parse_manifest(b"<assembly/>")["level"], "NOT_DECLARED")
        for xml in (b"not XML", b"x" * (MAX_MANIFEST + 1),
                    b'<a><requestedExecutionLevel level="unknown" uiAccess="false"/></a>',
                    b'<a><requestedExecutionLevel/><requestedExecutionLevel/></a>'):
            self.assertEqual(parse_manifest(xml)["status"], "UNAVAILABLE")

    @unittest.skipIf(os.name == "nt", "Only tests the non-Windows fallback")
    def test_non_windows_is_unavailable(self):
        self.assertEqual(manifest_for(Path("missing.exe"))["status"], "UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
