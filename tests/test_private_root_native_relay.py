import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from scripts.private_root_native_relay import observe_and_finish


class PrivateRelayTests(unittest.TestCase):
    def trial(self, *, packet=b"SWCOMPAT_CHAIN_NATIVE_PID=321",
              identity=b"SWCOMPAT_PRIVATE_IDENTITY=PASS",
              root_exit=b"SWCOMPAT_PRIVATE_ROOT_EXIT=TIMEOUT",
              trailing=b"", code=0, clean=True, oracle=None,
              capture=b"SWCOMPAT_OWNER_CAPTURE=INTERIOR_VARIATION\n",
              calls=1, census=None, require_census=False):
        source = (
            "import sys\nout=sys.stdout.buffer\n"
            "out.write(b'SWCOMPAT_PRIVATE_ROOT=STARTED\\n'+" + repr(packet) + "+b'\\n');out.flush()\n"
            "if sys.stdin.buffer.read(1)!=b'A':sys.exit(3)\n"
            "out.write(" + repr((census+b"\n" if census is not None else b"")+identity+b"\n"+root_exit+b"\n"+trailing) + ");out.flush()\n"
            "sys.exit("+str(code)+")\n"
        )
        with subprocess.Popen([sys.executable, "-c", source], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
            with patch("scripts.private_root_native_relay.subprocess.run",
                       return_value=subprocess.CompletedProcess([], 0, stdout=capture)) as run, \
                 patch("scripts.private_root_native_relay.finish_disposable_trial", return_value=clean) as finish:
                result = observe_and_finish(p, Path("observer"), Path("wine"), Path("prefix"), {},
                                            timeout=3, synthetic_oracle=oracle, require_census=require_census)
                finish.assert_called_once()
                self.assertEqual(run.call_count, calls)
                if calls:
                    self.assertEqual(run.call_args.kwargs["input"], b"321\n")
            return result

    def test_timeout_root_distinct_from_observation(self):
        self.assertEqual(self.trial(), {"root_started":True, "identity":"PASS",
            "observation":"INTERIOR_VARIATION", "root_exit":"TIMEOUT", "cleanup":"PREFIX_REAPED"})

    def test_zero_exit(self):
        self.assertEqual(self.trial(root_exit=b"SWCOMPAT_PRIVATE_ROOT_EXIT=ZERO")["root_exit"], "ZERO")

    def test_cleanup_failure_discards_evidence(self):
        result = self.trial(clean=False)
        self.assertEqual(result["identity"], "NOT_VERIFIED")
        self.assertEqual(result["observation"], "CLEANUP_FAILED")

    def test_wrong_identity_and_exit(self):
        for args in ({"identity":b"SWCOMPAT_PRIVATE_IDENTITY=FAIL"}, {"code":1},
                     {"root_exit":b"SWCOMPAT_PRIVATE_ROOT_EXIT=OTHER"}, {"trailing":b"extra\n"}):
            with self.subTest(args=args):
                self.assertEqual(self.trial(**args)["identity"], "NOT_VERIFIED")

    def test_malformed_and_oracle_mismatch_never_capture(self):
        for args in ({"packet":b"SWCOMPAT_CHAIN_NATIVE_PID=0"}, {"oracle":lambda: 322}):
            with self.subTest(args=args):
                self.assertEqual(self.trial(calls=0, **args)["identity"], "NOT_VERIFIED")

    def test_post_capture_oracle_mismatch_no_ack(self):
        values = iter((321, 322))
        self.assertEqual(self.trial(oracle=lambda:next(values))["observation"], "ORACLE_MISMATCH")

    def test_no_variation_not_promoted(self):
        result = self.trial(capture=b"SWCOMPAT_OWNER_CAPTURE=NO_INTERIOR_VARIATION\n")
        self.assertEqual(result["observation"], "NO_INTERIOR_VARIATION")

    def test_census_bound_to_identity_and_cleanup(self):
        packet = b"SWCOMPAT_PRIVATE_CENSUS=2,2,1,1"
        result = self.trial(census=packet, require_census=True)
        self.assertEqual(result["census"], {"examined":2, "mapped":2, "pushbuttons":1, "enabled":1})
        for args in ({"clean":False}, {"identity":b"SWCOMPAT_PRIVATE_IDENTITY=FAIL"},
                     {"trailing":b"extra"}, {"code":1}):
            self.assertNotIn("census", self.trial(census=packet, require_census=True, **args))

    def test_census_rejects_unrequested_missing_and_invalid_packets(self):
        for packet, requested in ((None, True), (b"SWCOMPAT_PRIVATE_CENSUS=2,2,1,1", False),
                                  (b"SWCOMPAT_PRIVATE_CENSUS=65,2,1,1", True),
                                  (b"SWCOMPAT_PRIVATE_CENSUS=2,3,1,1", True),
                                  (b"SWCOMPAT_PRIVATE_CENSUS=2,2,0,1", True),
                                  (b"SWCOMPAT_PRIVATE_CENSUS=02,2,1,1", True),
                                  (b"SWCOMPAT_PRIVATE_CENSUS=PRIVATE_NAME", True)):
            with self.subTest(packet=packet, requested=requested):
                result = self.trial(census=packet, require_census=requested)
                self.assertEqual(result["identity"], "NOT_VERIFIED")
                self.assertNotIn("census", result)

    def test_census_unavailable_distinct_from_no_buttons(self):
        self.assertIsNone(self.trial(census=b"SWCOMPAT_PRIVATE_CENSUS=UNAVAILABLE",
                                    require_census=True)["census"])
        self.assertEqual(self.trial(census=b"SWCOMPAT_PRIVATE_CENSUS=1,0,0,0",
                                    require_census=True)["census"]["pushbuttons"], 0)
