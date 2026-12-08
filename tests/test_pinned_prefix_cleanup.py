import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.pinned_prefix_cleanup import _verify_lock, quiesce_pinned_prefix, quiesce_pinned_clr_prefix


@unittest.skipIf(os.name == "nt", "POSIX Wine server lock")
class PinnedCleanupTests(unittest.TestCase):
    def fixture(self, root):
        prefix = root / "netfx40-msxml3-prefix"
        (prefix / "drive_c").mkdir(parents=True)
        for name in ("system.reg", ".swcompat-netfx481-disposable",
                     ".swcompat-solidworks-installer-disposable"):
            (prefix / name).touch()
        wine = root / "msxml3-wine-build/wiage/bin/wine"
        wine.parent.mkdir(parents=True)
        for path in (wine, wine.with_name("wineserver")):
            path.touch(mode=0o700)
        base = root / "locks"
        base.mkdir(mode=0o700)
        st = prefix.stat()
        server = base / f"server-{st.st_dev:x}-{st.st_ino:x}"
        server.mkdir(mode=0o700)
        lock = server / "lock"
        lock.touch(mode=0o600)
        return prefix, wine, base, server, lock

    def test_real_lock_and_socket_absence(self):
        with tempfile.TemporaryDirectory() as temp:
            prefix, _, base, server, lock = self.fixture(Path(temp))
            self.assertTrue(_verify_lock(prefix, base))
            (server / "socket").touch()
            self.assertFalse(_verify_lock(prefix, base))
            (server / "socket").unlink()
            # A distinct process must hold the POSIX lock; same-process locks
            # are intentionally not an independent contention test.
            code = "import fcntl,sys; f=open(sys.argv[1],'r+'); fcntl.lockf(f,fcntl.LOCK_EX,1); print('READY',flush=True); sys.stdin.read()"
            with subprocess.Popen([sys.executable,"-c",code,str(lock)],
                                  stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
                self.assertEqual(p.stdout.readline(), b"READY\n")
                self.assertFalse(_verify_lock(prefix, base))
                p.stdin.close()
                p.wait(timeout=5)
            self.assertTrue(_verify_lock(prefix, base))

    def test_reject_linked_missing_and_shared_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            prefix, _, base, server, lock = self.fixture(Path(temp))
            lock.unlink()
            self.assertFalse(_verify_lock(prefix, base))
            other = base / "other"
            other.touch(mode=0o600)
            lock.symlink_to(other)
            self.assertFalse(_verify_lock(prefix, base))
            lock.unlink()
            os.link(other, lock)
            self.assertFalse(_verify_lock(prefix, base))
            lock.unlink()
            lock.touch(mode=0o600)
            server.chmod(0o755)
            self.assertFalse(_verify_lock(prefix, base))

    def test_kill_one_requires_wait_and_independent_proof(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            prefix, wine, base, _, _ = self.fixture(root)
            with patch.dict(os.environ, {"RUNNER_TEMP":str(root)}):
                for kill, wait, verified, expected in (
                    (0,0,True,True),(1,0,True,True),(1,0,False,False),
                    (1,1,True,False),(0,1,True,False),(2,0,True,False)):
                    with self.subTest(kill=kill,wait=wait,verified=verified), \
                         patch("scripts.pinned_prefix_cleanup.subprocess.run",side_effect=[
                             subprocess.CompletedProcess([],kill),subprocess.CompletedProcess([],wait)]) as run, \
                         patch("scripts.pinned_prefix_cleanup._verify_lock",return_value=verified) as proof:
                        self.assertEqual(quiesce_pinned_prefix(wine,prefix),expected)
                        self.assertEqual(run.call_count,1 if kill==2 else 2)
                        self.assertEqual(proof.call_count,int(kill in (0,1) and wait==0))
                with patch("scripts.pinned_prefix_cleanup.subprocess.run") as run:
                    self.assertFalse(quiesce_pinned_prefix(wine,root/"wrong"))
                    (prefix/".swcompat-solidworks-installer-disposable").unlink()
                    self.assertFalse(quiesce_pinned_prefix(wine,prefix))
                    run.assert_not_called()

    def test_early_clr_proof_keeps_later_marker_requirement(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            prefix, wine, _, _, _ = self.fixture(root)
            (prefix / ".swcompat-solidworks-installer-disposable").unlink()
            with patch.dict(os.environ, {"RUNNER_TEMP": str(root)}), \
                 patch("scripts.pinned_prefix_cleanup.subprocess.run",
                       side_effect=[subprocess.CompletedProcess([], 1),
                                    subprocess.CompletedProcess([], 0)]) as run, \
                 patch("scripts.pinned_prefix_cleanup._verify_lock", return_value=True) as proof:
                self.assertFalse(quiesce_pinned_prefix(wine, prefix))
                self.assertTrue(quiesce_pinned_clr_prefix(wine, prefix))
                self.assertEqual(run.call_count, 2)
                proof.assert_called_once()
                (prefix / ".swcompat-netfx481-disposable").unlink()
                self.assertFalse(quiesce_pinned_clr_prefix(wine, prefix))
                self.assertEqual(run.call_count, 2)
