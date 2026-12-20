import unittest
from scripts.wine_browser_launch_trace import Trace


class TraceTests(unittest.TestCase):
    def test_requires_matching_parent_thread_and_success(self):
        trace = Trace()
        trace.feed(b'0024:0028:trace:process:CreateProcessInternalW app L"msedgewebview2.exe" cmdline L"--disable-accelerated-2d-canvas"\n')
        trace.feed(b"0024:0029:trace:process:CreateProcessInternalW started process pid 0030 tid 0031\n")
        self.assertEqual(trace.result(0x24), "NO_MATCHING_SPAWN")
        trace.feed(b"0024:0028:trace:process:CreateProcessInternalW started process pid 0030 tid 0031\n")
        self.assertEqual(trace.result(0x24), "FLAG_AT_PROCESS_CREATION")
        self.assertEqual(trace.result(0x25), "NO_MATCHING_SPAWN")

    def test_clipped_flags_are_never_reported_as_absent(self):
        trace = Trace()
        trace.feed(b'0024:0028:trace:process:CreateProcessInternalW app L"msedgewebview2.exe" cmdline L"clipped"\n')
        trace.feed(b"0024:0028:trace:process:CreateProcessInternalW started process pid 0030 tid 0031\n")
        self.assertEqual(trace.result(0x24), "FLAG_NOT_VISIBLE")

    def test_subprocesses_and_failed_creates_do_not_count(self):
        trace = Trace()
        trace.feed(b'0024:0028:trace:process:CreateProcessInternalW app L"msedgewebview2.exe" cmdline L"--type=renderer --disable-accelerated-2d-canvas"\n')
        trace.feed(b"0024:0028:trace:process:CreateProcessInternalW started process pid 0030 tid 0031\n")
        self.assertEqual(trace.result(0x24), "NO_MATCHING_SPAWN")
        trace.feed(b'0024:0028:trace:process:CreateProcessInternalW app L"msedgewebview2.exe" cmdline L"--disable-accelerated-2d-canvas"\n')
        self.assertEqual(trace.result(0x24), "NO_MATCHING_SPAWN")

    def test_overflow_fails_closed(self):
        trace = Trace()
        trace.overflow = True
        self.assertEqual(trace.result(0x24), "UNVERIFIED")


if __name__ == "__main__":
    unittest.main()
