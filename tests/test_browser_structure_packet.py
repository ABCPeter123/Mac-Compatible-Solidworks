import unittest

from scripts.private_root_native_relay import parse_browser_structure


class BrowserStructureTests(unittest.TestCase):
    def test_observed_bounds(self):
        packet = b"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=OBSERVED,COUNT=3,SAME=1,MIN=1,MAX=4,STYLE=3,WIDGETS=1,ARCH=X86,WIDGET_LAYOUT=PARTIAL,WIDGET_OCCLUSION=CLEAR,WIDGET_OCCLUDER=NONE"
        result = parse_browser_structure(packet)
        self.assertEqual(result["architecture"], "X86")
        self.assertEqual(result["same_owner"], 1)
        self.assertEqual(result["widget_layout"], "PARTIAL")
        self.assertEqual(result["widget_occlusion"], "CLEAR")
        self.assertEqual(result["widget_occluder"], "NONE")
        for before, after in ((b"COUNT=3", b"COUNT=17"), (b"SAME=1", b"SAME=4"),
                              (b"MIN=1", b"MIN=0"), (b"MAX=4", b"MAX=33"),
                              (b"STYLE=3", b"STYLE=32"), (b"WIDGETS=1", b"WIDGETS=4"),
                              (b"ARCH=X86", b"ARCH=PRIVATE"), (b"COUNT=3", b"COUNT=03"),
                              (b"WIDGET_OCCLUSION=CLEAR", b"WIDGET_OCCLUSION=COVERED"),
                              (b"WIDGET_OCCLUDER=NONE", b"WIDGET_OCCLUDER=OUTSIDE_BOUND"),
                              (b"WIDGET_OCCLUSION=CLEAR", b"WIDGET_OCCLUSION=PRIVATE")):
            with self.subTest(after=after), self.assertRaises(ValueError):
                parse_browser_structure(packet.replace(before, after))

    def test_occlusion_scopes(self):
        base = ("SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=OBSERVED,COUNT=3,SAME=1,MIN=1,MAX=4,"
                "STYLE=3,WIDGETS=1,ARCH=X86,WIDGET_LAYOUT=LARGE,")
        for visibility, scope in (("CLEAR", "NONE"), ("PARTIAL", "BOUND_CHILD"),
                                  ("COVERED", "OUTSIDE_BOUND"), ("PARTIAL", "MIXED"),
                                  ("UNAVAILABLE", "UNAVAILABLE")):
            packet = (base + f"WIDGET_OCCLUSION={visibility},WIDGET_OCCLUDER={scope}").encode()
            with self.subTest(visibility=visibility, scope=scope):
                self.assertEqual(parse_browser_structure(packet)["widget_occlusion"], visibility)

    def test_missing_and_unavailable(self):
        self.assertEqual(parse_browser_structure(b"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=UNAVAILABLE"),
                         {"status": "UNAVAILABLE"})
        self.assertEqual(parse_browser_structure(b"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=NOT_OBSERVED,ARCH=X64"),
                         {"status": "NOT_OBSERVED", "architecture": "X64"})
        with self.assertRaises(ValueError):
            parse_browser_structure(b"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=NOT_OBSERVED")


if __name__ == "__main__":
    unittest.main()
