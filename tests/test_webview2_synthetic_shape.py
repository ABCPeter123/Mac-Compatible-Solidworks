import unittest
from scripts.webview2_synthetic_shape import parse_synthetic_shape


class ShapeTests(unittest.TestCase):
    def test_bounded_marker(self):
        marker = ("SWCOMPAT_WV2_SYNTHETIC_SHAPE=COUNT=3,SAME=1,MIN=3,MAX=5,"
                  "BOUND=3,TARGET=16,PARENT=1,WIDGET=0,WIDGETS=1")
        self.assertEqual(parse_synthetic_shape(marker)["max_depth"], 5)
        for invalid in (marker + "\n" + marker, marker.replace("MAX=5", "MAX=33"),
                        marker.replace("SAME=1", "SAME=4"), marker.replace("TARGET=16", "TARGET=32")):
            self.assertEqual(parse_synthetic_shape(invalid)["status"], "UNAVAILABLE")
        self.assertIsNone(parse_synthetic_shape("no marker"))


if __name__ == "__main__":
    unittest.main()
