import unittest

from scripts.netfx481_webview2_render import local_origin_evidence


class LocalOriginTests(unittest.TestCase):
    def test_exact_single_requested_marker(self):
        self.assertEqual(local_origin_evidence("SWCOMPAT_WV2_LOCAL_ORIGIN=FILE\n", "file"), "FILE")
        self.assertEqual(local_origin_evidence("SWCOMPAT_WV2_LOCAL_ORIGIN=MAPPED\n", "file"), "NOT_VERIFIED")
        self.assertEqual(local_origin_evidence("SWCOMPAT_WV2_LOCAL_ORIGIN=FILE\nSWCOMPAT_WV2_LOCAL_ORIGIN=INLINE", "file"), "NOT_VERIFIED")
        self.assertEqual(local_origin_evidence("", "other"), "NOT_VERIFIED")


if __name__ == "__main__":
    unittest.main()
