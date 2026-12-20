import unittest

from scripts.browser_arguments_control import MARKERS, control_passed
from scripts.private_root_native_relay import parse_browser_arguments
from scripts.solidworks_matched_root_trial import browser_arguments_enabled


class BrowserArgumentEvidenceTests(unittest.TestCase):
    def test_only_fixed_categories_are_accepted(self):
        for value in ("ALL_PRESENT", "NONE_PRESENT", "PARTIAL", "MIXED",
                      "NOT_OBSERVED", "OTHER_FILE", "UNAVAILABLE"):
            self.assertEqual(parse_browser_arguments(b"SWCOMPAT_PRIVATE_BROWSER_ARGUMENTS=" + value.encode()), value)
        for packet in (b"", b"SWCOMPAT_PRIVATE_BROWSER_ARGUMENTS=private",
                       b"SWCOMPAT_PRIVATE_BROWSER_ARGUMENTS=ALL_PRESENT\n"):
            with self.assertRaises(ValueError):
                parse_browser_arguments(packet)

    def test_fixture_control_requires_all_exact_results(self):
        output = b"\n".join(MARKERS)
        self.assertTrue(control_passed(0, output))
        self.assertFalse(control_passed(1, output))
        self.assertFalse(control_passed(0, b"\n".join(MARKERS[:-1])))
        self.assertFalse(control_passed(0, output + b"\n" + MARKERS[0]))
        self.assertFalse(control_passed(0, output + b"\nSWCOMPAT_BROWSER_ARGUMENT_CONTROL_OTHER=PASS"))
        self.assertFalse(control_passed(0, output + b"x" * 65537))

    def test_observation_requires_the_runtime_and_control(self):
        self.assertFalse(browser_arguments_enabled({}, True))
        self.assertFalse(browser_arguments_enabled({"SWCOMPAT_BROWSER_ARGUMENT_CONTROL": "PASS"}, False))
        self.assertTrue(browser_arguments_enabled({"SWCOMPAT_BROWSER_ARGUMENT_CONTROL": "PASS"}, True))


if __name__ == "__main__":
    unittest.main()
