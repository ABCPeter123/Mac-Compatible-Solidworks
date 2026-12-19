"""Check the native producer against the relay parser using self-authored packets."""
import os
import subprocess
import unittest

from scripts.private_root_native_relay import parse_virtual_census, VIRTUAL_LIMITS


@unittest.skipUnless(os.environ.get("SWCOMPAT_NATIVE_CENSUS_FIXTURE"), "native fixture unavailable")
class NativeVirtualCensusProtocolTests(unittest.TestCase):
    def test_native_packets_match_relay(self):
        result = subprocess.run(
            [os.environ["SWCOMPAT_NATIVE_CENSUS_FIXTURE"], "--virtual-census-packet-fixture"],
            check=True, capture_output=True, text=True, encoding="ascii",
        )
        packets = result.stdout.splitlines()
        self.assertEqual(len(packets), 2 + len(VIRTUAL_LIMITS) + 1)
        parsed = [parse_virtual_census(packet.encode("ascii")) for packet in packets]
        self.assertIsNone(parsed[0])
        counts = {"examined": 1, "pushbuttons": 1, "enabled": 1}
        self.assertEqual(parsed[1], {"status": "OBSERVED", "limits": [], **counts})
        for bit, item in enumerate(parsed[2:-1]):
            self.assertEqual(item, {"status": "BOUNDED", "limits": [VIRTUAL_LIMITS[bit]], **counts})
        self.assertEqual(parsed[-1], {"status": "BOUNDED", "limits": list(VIRTUAL_LIMITS), **counts})
