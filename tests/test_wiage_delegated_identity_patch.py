import tempfile
import unittest
from pathlib import Path

from scripts import patch_wiage_synthetic_child_identity as base
from scripts import patch_wiage_delegated_identity as delegated


class DelegatedPatchTests(unittest.TestCase):
    def test_ordered_patch_and_reapply_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "dlls/ntdll/unix/system.c"
            path.parent.mkdir(parents=True)
            entry = '    TRACE( "(0x%08x,%p,0x%08x,%p)\\n", class, info, size, ret_size );\n\n    switch (class)'
            original = base.ANCHOR + "\n" + entry
            path.write_text(original)
            base.patch(root)
            delegated.patch(root)
            text = path.read_text()
            self.assertEqual(text.count("return swcompat_job_chain_native_pid(info, size, ret_size);"), 1)
            self.assertIn("req->process = wine_server_obj_handle(process);", text)
            self.assertIn("req->job = wine_server_obj_handle(job);", text)
            self.assertIn("STATUS_PROCESS_IN_JOB", text)
            self.assertIn('getenv("SWCOMPAT_DELEGATED_PID_MAP")', text)
            self.assertIn("0x53574302u", text)
            with self.assertRaises(ValueError):
                delegated.patch(root)
            self.assertEqual(text, path.read_text())

    def test_rejects_unexpected_source_without_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "dlls/ntdll/unix/system.c"
            path.parent.mkdir(parents=True)
            path.write_text("unexpected")
            with self.assertRaises(ValueError):
                delegated.patch(root)
            self.assertEqual(path.read_text(), "unexpected")


if __name__ == "__main__":
    unittest.main()
