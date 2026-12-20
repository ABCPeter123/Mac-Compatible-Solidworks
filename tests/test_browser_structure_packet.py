import unittest

from scripts.private_root_native_relay import parse_browser_structure


class BrowserStructureTests(unittest.TestCase):
    def test_observed_bounds(self):
        packet = b"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=OBSERVED,COUNT=3,SAME=1,MIN=1,MAX=4,STYLE=3,WIDGETS=1,ARCH=X86,WIDGET_LAYOUT=PARTIAL"
        result = parse_browser_structure(packet)
        self.assertEqual(result["architecture"], "X86")
        self.assertEqual(result["same_owner"], 1)
        self.assertEqual(result["widget_layout"], "PARTIAL")
        for before, after in ((b"COUNT=3", b"COUNT=17"), (b"SAME=1", b"SAME=4"),
                              (b"MIN=1", b"MIN=0"), (b"MAX=4", b"MAX=33"),
                              (b"STYLE=3", b"STYLE=32"), (b"WIDGETS=1", b"WIDGETS=4"),
                              (b"ARCH=X86", b"ARCH=PRIVATE"), (b"COUNT=3", b"COUNT=03"),
                              (b"WIDGET_LAYOUT=PARTIAL", b"WIDGET_LAYOUT=NO_VISIBLE"),
                              (b"WIDGETS=1", b"WIDGETS=0"), (b"LAYOUT=PARTIAL", b"LAYOUT=PRIVATE")):
            with self.subTest(after=after), self.assertRaises(ValueError):
                parse_browser_structure(packet.replace(before, after))

    def test_missing_and_unavailable(self):
        self.assertEqual(parse_browser_structure(b"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=UNAVAILABLE"),
                         {"status": "UNAVAILABLE"})
        self.assertEqual(parse_browser_structure(b"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=NOT_OBSERVED,ARCH=X64"),
                         {"status": "NOT_OBSERVED", "architecture": "X64"})
        with self.assertRaises(ValueError):
            parse_browser_structure(b"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=NOT_OBSERVED")


if __name__ == "__main__":
    unittest.main()
