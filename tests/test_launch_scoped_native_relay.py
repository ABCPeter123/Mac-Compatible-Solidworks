import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from scripts.launch_scoped_native_relay import observe, parse_owner, parse_observation


class RelayTests(unittest.TestCase):
    def run_fixture(self, *, owner=b"SWCOMPAT_CHAIN_NATIVE_PID=321",
                    terminal=b"SWCOMPAT_CHAIN_WIN32_LIFETIME=PASS",
                    trailing=b"", exit_code=0, capture=b"SWCOMPAT_OWNER_CAPTURE=INTERIOR_VARIATION\n",
                    expected_calls=1):
        code = (
            "import sys\n"
            "out=sys.stdout.buffer\n"
            "out.write(b'SWCOMPAT_OWNER_FIXTURE=READY\\n'+" + repr(owner) + "+b'\\n');out.flush()\n"
            "if sys.stdin.buffer.read(1)!=b'A':sys.exit(3)\n"
            "out.write(" + repr(terminal + b"\n" + trailing) + ");out.flush()\n"
            "sys.exit(" + str(exit_code) + ")\n"
        )
        with subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            with patch("scripts.launch_scoped_native_relay.subprocess.run",
                       return_value=subprocess.CompletedProcess([], 0, stdout=capture)) as call:
                result = observe(proc, Path("/synthetic-observer"), {}, timeout=3)
                self.assertEqual(call.call_count, expected_calls)
                if expected_calls:
                    self.assertEqual(call.call_args.kwargs["input"], b"321\n")
                self.assertTrue(proc.stdin.closed)
            if proc.poll() is None:
                proc.wait(timeout=3)
            return result

    def test_exact_identity_and_lifetime_success(self):
        self.assertEqual(self.run_fixture(), "INTERIOR_VARIATION")

    def test_no_variation_is_not_promoted_to_success(self):
        self.assertEqual(self.run_fixture(capture=b"SWCOMPAT_OWNER_CAPTURE=NO_INTERIOR_VARIATION\n"),
                         "NO_INTERIOR_VARIATION")

    def test_rejected_identity_never_captures(self):
        for value in (b"SWCOMPAT_CHAIN_NATIVE_PID=1", b"SWCOMPAT_CHAIN_NATIVE_PID=0",
                      b"SWCOMPAT_CHAIN_NATIVE_PID=2147483648", b"SWCOMPAT_CHAIN_NATIVE_PID=0321",
                      b"SWCOMPAT_CHAIN_NATIVE_PID=321 extra", b"x"*128):
            with self.subTest(value=value):
                self.assertEqual(self.run_fixture(owner=value, expected_calls=0), "UNEXPECTED_OUTPUT")

    def test_no_success_if_recheck_fails(self):
        self.assertEqual(self.run_fixture(terminal=b"SWCOMPAT_CHAIN_WIN32_LIFETIME=FAIL"),
                         "IDENTITY_RECHECK_FAILED")
        self.assertEqual(self.run_fixture(exit_code=1), "IDENTITY_RECHECK_FAILED")

    def test_no_success_for_extra_packets(self):
        self.assertEqual(self.run_fixture(trailing=b"SWCOMPAT_CHAIN_WIN32_LIFETIME=PASS\n"),
                         "UNEXPECTED_OUTPUT")
        self.assertEqual(self.run_fixture(capture=b"SWCOMPAT_OWNER_CAPTURE=INTERIOR_VARIATION\nprivate data\n"),
                         "UNEXPECTED_OUTPUT")

    def test_strict_parsers(self):
        self.assertEqual(parse_owner(b"SWCOMPAT_CHAIN_NATIVE_PID=2147483647"), 2147483647)
        with self.assertRaises(ValueError):
            parse_owner(b"SWCOMPAT_CHAIN_NATIVE_PID=-2")
        with self.assertRaises(ValueError):
            parse_observation(b"SWCOMPAT_OWNER_CAPTURE=NOT_A_REAL_STATE\n")

    def test_capture_timeout_does_not_acknowledge(self):
        code = ("import sys\nprint('SWCOMPAT_OWNER_FIXTURE=READY',flush=True)\n"
                "print('SWCOMPAT_CHAIN_NATIVE_PID=321',flush=True)\n"
                "sys.exit(9 if sys.stdin.buffer.read(1) else 0)\n")
        with subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            with patch("scripts.launch_scoped_native_relay.subprocess.run",
                       side_effect=subprocess.TimeoutExpired("observer", 8)):
                self.assertEqual(observe(proc, Path("/synthetic-observer"), {}, timeout=3),
                                 "OBSERVER_TIMEOUT")
            self.assertEqual(proc.wait(timeout=3), 0)


if __name__ == "__main__":
    unittest.main()
