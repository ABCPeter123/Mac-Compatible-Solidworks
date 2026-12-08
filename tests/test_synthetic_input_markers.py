from pathlib import Path
import os
import tempfile
import time
import unittest

from scripts.synthetic_input_markers import NAME, Reader, snapshot

READY = b"SWCOMPAT_INPUT_FIXTURE=READY"
CLICK = b"SWCOMPAT_INPUT_BUTTON=CLICKED"
SUMMARY = b"SWCOMPAT_INPUT_MESSAGES=B11_P00_N00_F1"
PASS = b"SWCOMPAT_INPUT_FIXTURE=PASS"


@unittest.skipIf(os.name == "nt", "POSIX synthetic marker transport")
class MarkerTests(unittest.TestCase):
    def test_incremental_records_and_exact_finish(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / NAME
            reader = Reader(path)
            self.assertEqual(snapshot(path), ((), False))
            path.write_bytes(READY + b"\n" + CLICK[:8])
            self.assertEqual(reader.read(time.monotonic() + 1), READY)
            with self.assertRaises(TimeoutError):
                reader.read(time.monotonic() + 0.02)
            with path.open("ab") as f:
                f.write(CLICK[8:] + b"\n" + SUMMARY + b"\n" + PASS + b"\n")
            for expected in (CLICK, SUMMARY, PASS):
                self.assertEqual(reader.read(time.monotonic() + 1), expected)
            reader.finish()
            with path.open("ab") as f:
                f.write(b"unexpected")
            with self.assertRaises(ValueError):
                reader.finish()

    def test_reject_unknown_oversized_and_rewritten_markers(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / NAME
            for bad in (b"runtime chatter\n", b"x"*257, b"x"*96, READY+b"\n"*5):
                path.write_bytes(bad)
                with self.assertRaises(ValueError):
                    snapshot(path)
            path.write_bytes(READY+b"\n")
            reader = Reader(path)
            reader.read(time.monotonic()+1)
            path.write_bytes(CLICK+b"\n")
            with self.assertRaises(ValueError):
                reader.read(time.monotonic()+1)

    def test_reject_symlinks_and_hardlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / NAME
            target = Path(temp) / "other"
            target.write_bytes(READY+b"\n")
            path.symlink_to(target)
            with self.assertRaises(OSError):
                snapshot(path)
            path.unlink()
            os.link(target, path)
            with self.assertRaises(ValueError):
                snapshot(path)
