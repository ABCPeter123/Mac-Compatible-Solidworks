import unittest
from scripts.webview2_policy_control_standalone import classify


class PolicyClassificationTests(unittest.TestCase):
    def test_startup_and_token_failures(self):
        self.assertEqual(classify(1, [], b"ABSENT"), "TOKEN_UNAVAILABLE")
        self.assertEqual(classify(1, [b"SWCOMPAT_WV2_POLICY_TOKEN=NOT_ELEVATED"], b"ABSENT"), "TOKEN_NOT_ELEVATED")

    def test_only_known_stages_are_reported(self):
        lines = [b"SWCOMPAT_WV2_POLICY_TOKEN=ELEVATED", b"SWCOMPAT_WV2_RENDER_STAGE=ENVIRONMENT_TIMEOUT"]
        self.assertEqual(classify(1, lines, b"ABSENT"), "PROBE_ENVIRONMENT_TIMEOUT")
        lines[-1] = b"SWCOMPAT_WV2_RENDER_STAGE=PRIVATE_DATA"
        self.assertEqual(classify(1, lines, b"ABSENT"), "PROBE_FAILED")

    def test_expected_argument_is_required(self):
        lines = [b"SWCOMPAT_WV2_POLICY_TOKEN=ELEVATED", b"SWCOMPAT_WV2_POLICY_ARGUMENT=ABSENT"]
        self.assertEqual(classify(0, lines, b"ABSENT"), "PASS")
        self.assertEqual(classify(0, lines, b"PRESENT"), "ARGUMENT_UNVERIFIED")
        self.assertEqual(classify(1, lines, b"ABSENT"), "PROBE_FAILED")

    def test_cdp_unavailable(self):
        lines = [b"SWCOMPAT_WV2_POLICY_TOKEN=ELEVATED", b"SWCOMPAT_WV2_POLICY_ARGUMENT=UNAVAILABLE"]
        self.assertEqual(classify(1, lines, b"ABSENT"), "CDP_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
