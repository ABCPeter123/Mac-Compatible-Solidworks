"""No proprietary data or license keys in installer bootstrap tests."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.solidworks_bootstrap_trial import (
    SENTINEL, attempt_launch, launch_environment, sample_native_owner, validate_prefix, verify_media,
)

synthetic_pe = runpy.run_path("tests/test_installer_media_preflight.py")["synthetic_pe"]


def media_in(folder: Path) -> tuple[Path, str]:
    exe = folder / "SolidworksSetup.exe"
    synthetic_pe(exe)
    with exe.open("ab") as out:
        out.write(b"\x00" * (65536 - exe.stat().st_size))
    return exe, hashlib.sha256(exe.read_bytes()).hexdigest()


def prefix_in(folder: Path) -> Path:
    p = folder / "wine-prefix"
    (p / "drive_c").mkdir(parents=True)
    (p / "system.reg").write_text("Wine registry")
    (p / SENTINEL).touch()
    return p


class LaunchEnvironmentTests(unittest.TestCase):
    def test_matched_profile_is_process_local_and_drops_diagnostics(self):
        prefix = Path("/fixture-prefix")
        base = {
            "PATH": "/fixture-bin", "WINEDLLOVERRIDES": "d3d11=n",
            "WINEPREFIX": "/wrong-prefix", "WINE_D3D_CONFIG": "renderer=vulkan",
            "SWCOMPAT_SYNTHETIC_CPU_CANVAS": "1", "SWCOMPAT_SYNTHETIC_DCOMP_EVIDENCE": "1",
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS": "--disable-gpu",
            "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER": "/wrong-browser",
            "WEBVIEW2_USER_DATA_FOLDER": "/wrong-data",
            "SWCOMPAT_INSTALLER_URL": "private-test-url",
            "SWCOMPAT_INSTALLER_SHA256": "private-test-digest",
            "DXMT_LOG_LEVEL": "info", "DXVK_LOG_PATH": "/wrong-log",
        }
        original = dict(base)
        env = launch_environment(base, prefix, "matched-native-dxmt")
        self.assertEqual(base, original)
        self.assertEqual(env, {
            "PATH": "/fixture-bin", "WINEDLLOVERRIDES":
                "mscoree=n;clr=n;d3d11,dxgi,d3d10core,winemetal=b",
            "WINEPREFIX": str(prefix), "WINEARCH": "win64", "WINEDEBUG": "-all",
        })

    def test_existing_profile_keeps_original_overrides_but_not_media_secrets(self):
        env = launch_environment({
            "WINEDLLOVERRIDES": "mscoree=n;clr=n",
            "SWCOMPAT_INSTALLER_URL": "private-test-url",
            "SWCOMPAT_INSTALLER_SHA256": "private-test-digest",
        }, Path("/fixture-prefix"))
        self.assertEqual(env["WINEDLLOVERRIDES"], "mscoree=n;clr=n")
        self.assertNotIn("SWCOMPAT_INSTALLER_URL", env)
        self.assertNotIn("SWCOMPAT_INSTALLER_SHA256", env)

    def test_unknown_profile_rejected(self):
        with self.assertRaises(ValueError):
            launch_environment({}, Path("/fixture-prefix"), "arbitrary")


class NativeOwnerObservationTests(unittest.TestCase):
    def test_fixed_status_and_private_pid_pipe(self):
        from unittest.mock import Mock
        process = Mock(pid=42)
        process.poll.return_value = None
        with patch("scripts.solidworks_bootstrap_trial.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, b"SWCOMPAT_OWNER_CAPTURE=INTERIOR_VARIATION\n")
            self.assertEqual(sample_native_owner(Path("observer"), process, {}), "INTERIOR_VARIATION")
            self.assertEqual(run.call_args.kwargs["input"], b"42\n")
            self.assertEqual(run.call_args.args[0], ["observer"])

    def test_reject_unexpected_or_duplicate_output(self):
        from unittest.mock import Mock
        process = Mock(pid=42)
        process.poll.return_value = None
        with patch("scripts.solidworks_bootstrap_trial.subprocess.run") as run:
            for output in (b"private raw data", b"SWCOMPAT_OWNER_CAPTURE=INTERIOR_VARIATION\nSWCOMPAT_OWNER_CAPTURE=INTERIOR_VARIATION"):
                run.return_value = subprocess.CompletedProcess([], 0, output)
                self.assertEqual(sample_native_owner(Path("observer"), process, {}), "UNEXPECTED_OUTPUT")

    def test_exited_process_never_yields_evidence(self):
        from unittest.mock import Mock
        process = Mock(pid=42)
        process.poll.side_effect = [None, 0]
        with patch("scripts.solidworks_bootstrap_trial.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, b"SWCOMPAT_OWNER_CAPTURE=INTERIOR_VARIATION")
            self.assertEqual(sample_native_owner(Path("observer"), process, {}), "PROCESS_EXITED")

    def test_capture_requires_explicit_agreement(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            exe, _ = media_in(root)
            prefix = prefix_in(root)
            with patch("scripts.solidworks_bootstrap_trial.subprocess.Popen") as popen:
                with self.assertRaises(ValueError):
                    attempt_launch(Path(sys.executable), prefix, exe, timeout=12,
                                   native_observer=Path(sys.executable))
                popen.assert_not_called()


class MediaTests(unittest.TestCase):
    def test_valid_synthetic_bootstrap_pe(self):
        with tempfile.TemporaryDirectory() as t:
            exe, sha = media_in(Path(t))
            result = verify_media(exe, sha)
            self.assertEqual(result["media_verification"], "SHA256_VERIFIED")
            self.assertEqual(result["pe_architecture"], "x64")
            self.assertEqual(result["solidworks_compatibility"], "NOT_DEMONSTRATED")

    def test_reject_checksum_mismatch(self):
        with tempfile.TemporaryDirectory() as t:
            exe, _ = media_in(Path(t))
            with self.assertRaises(ValueError):
                verify_media(exe, "1" * 64)

    def test_reject_invalid_digest(self):
        with tempfile.TemporaryDirectory() as t:
            exe, _ = media_in(Path(t))
            for digest in ("", "x" * 64, "1234", "../bad"):
                with self.subTest(digest=digest), self.assertRaises(ValueError):
                    verify_media(exe, digest)

    def test_reject_non_pe_despite_matching_sha(self):
        with tempfile.TemporaryDirectory() as t:
            exe = Path(t) / "SolidworksSetup.exe"
            exe.write_bytes(b"X" * 65536)
            sha = hashlib.sha256(exe.read_bytes()).hexdigest()
            with self.assertRaises(ValueError):
                verify_media(exe, sha)

    def test_reject_tiny_executable(self):
        with tempfile.TemporaryDirectory() as t:
            exe = Path(t) / "SolidworksSetup.exe"
            exe.write_bytes(b"MZ")
            with self.assertRaises(ValueError):
                verify_media(exe, hashlib.sha256(b"MZ").hexdigest())

    def test_reject_non_exe(self):
        with tempfile.TemporaryDirectory() as t:
            exe, sha = media_in(Path(t))
            exe.rename(Path(t) / "archive.zip")
            with self.assertRaises(ValueError):
                verify_media(Path(t) / "archive.zip", sha)

    def test_reject_symlink_media(self):
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t)
            exe, sha = media_in(folder)
            linked = folder / "linked.exe"
            try:
                linked.symlink_to(exe)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink privileges unavailable on Windows runner")
            with self.assertRaises(ValueError):
                verify_media(linked, sha)

    def test_reject_unmarked_or_uninitialized_prefix(self):
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t)
            p = prefix_in(folder)
            validate_prefix(p)
            (p / SENTINEL).unlink()
            with self.assertRaises(ValueError):
                validate_prefix(p)
            (p / SENTINEL).touch()
            (p / "system.reg").unlink()
            with self.assertRaises(ValueError):
                validate_prefix(p)

    def test_never_execute_on_native_windows(self):
        if os.name == "nt":
            with tempfile.TemporaryDirectory() as t:
                with self.assertRaises(ValueError):
                    attempt_launch(Path(sys.executable), prefix_in(Path(t)), Path("fake.exe"), timeout=30)
        else:
            self.assertTrue(True)

    def test_launch_exit_zero_is_not_install_success(self):
        if os.name == "nt":
            self.skipTest("Native Windows execution forbidden")
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t)
            p = prefix_in(folder)
            exe, _ = media_in(folder)
            with patch.dict(os.environ, {"SWCOMPAT_INSTALLER_URL": "private-test-url",
                                         "SWCOMPAT_INSTALLER_SHA256": "private-test-digest"}), \
                 patch("scripts.solidworks_bootstrap_trial.subprocess.Popen") as popen:
                popen.return_value.wait.return_value = 0
                result = attempt_launch(Path(sys.executable), p, exe, timeout=12)
            self.assertNotIn("SWCOMPAT_INSTALLER_URL", popen.call_args.kwargs["env"])
            self.assertNotIn("SWCOMPAT_INSTALLER_SHA256", popen.call_args.kwargs["env"])
            self.assertTrue(result["wine_process_created"])
            self.assertEqual(result["bootstrapper_process"], "EXIT_ZERO")
            self.assertEqual(result["installation_manager_ui"], "NOT_VERIFIED")
            self.assertEqual(result["full_installation"], "NOT_VERIFIED")
            self.assertEqual(result["activation"], "NOT_ATTEMPTED")
            self.assertEqual(popen.call_args.kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(popen.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_matched_launch_uses_both_overrides_and_never_claims_visible_ui(self):
        if os.name == "nt":
            self.skipTest("Native Windows execution forbidden")
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t)
            p = prefix_in(folder)
            exe, _ = media_in(folder)
            with patch("scripts.solidworks_bootstrap_trial.sys.platform", "darwin"), \
                 patch("scripts.solidworks_bootstrap_trial.subprocess.Popen") as popen:
                popen.return_value.wait.return_value = 0
                result = attempt_launch(Path(sys.executable), p, exe, timeout=12,
                                        launch_profile="matched-native-dxmt")
            self.assertEqual(popen.call_args.kwargs["env"]["WINEDLLOVERRIDES"],
                             "mscoree=n;clr=n;d3d11,dxgi,d3d10core,winemetal=b")
            self.assertEqual(result["launch_profile_requested"], "matched-native-dxmt")
            self.assertEqual(result["installation_manager_ui"], "NOT_VERIFIED")

    def test_nonzero_is_not_success(self):
        if os.name == "nt":
            self.skipTest("Native Windows execution forbidden")
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t)
            p = prefix_in(folder)
            exe, _ = media_in(folder)
            with patch("scripts.solidworks_bootstrap_trial.subprocess.Popen") as popen:
                popen.return_value.wait.return_value = 5
                result = attempt_launch(Path(sys.executable), p, exe, timeout=12)
            self.assertEqual(result["bootstrapper_process"], "EXIT_NONZERO")

    def test_timeout_is_recorded_without_fake_success(self):
        if os.name == "nt":
            self.skipTest("Native Windows execution forbidden")
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t)
            p = prefix_in(folder)
            exe, _ = media_in(folder)
            with patch("scripts.solidworks_bootstrap_trial.subprocess.Popen") as popen, \
                 patch("scripts.solidworks_bootstrap_trial.os.killpg"):
                popen.return_value.pid = 42
                popen.return_value.wait.side_effect = [
                    subprocess.TimeoutExpired(["wine"], 10), 0
                ]
                result = attempt_launch(Path(sys.executable), p, exe, timeout=12)
            self.assertEqual(result["bootstrapper_process"], "TIMEOUT")
            self.assertEqual(result["installation_manager_ui"], "NOT_VERIFIED")

    def test_cli_read_only(self):
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t)
            exe, sha = media_in(folder)
            out = folder / "safe.json"
            result = subprocess.run(
                [sys.executable, "-m", "scripts.solidworks_bootstrap_trial",
                 "--installer", str(exe), "--sha256", sha, "--output", str(out)],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(out.read_text())
            self.assertEqual(report["bootstrapper_process"], "NOT_EXECUTED")
            self.assertNotIn(str(exe), json.dumps(report))
            self.assertNotIn(sha, json.dumps(report))

    def test_cli_needs_explicit_opt_in_for_wine(self):
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t)
            exe, sha = media_in(folder)
            result = subprocess.run(
                [sys.executable, "-m", "scripts.solidworks_bootstrap_trial",
                 "--installer", str(exe), "--sha256", sha, "--output", str(folder / "out.json"),
                 "--wine", str(Path(sys.executable)), "--prefix", str(prefix_in(folder))],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((folder / "out.json").exists())

    def test_failed_cli_message_does_not_leak_paths(self):
        with tempfile.TemporaryDirectory() as t:
            folder = Path(t)
            exe, sha = media_in(folder)
            result = subprocess.run(
                [sys.executable, "-m", "scripts.solidworks_bootstrap_trial",
                 "--installer", str(exe), "--sha256", "0" * 64, "--output", str(folder / "out.json")],
                capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(str(exe), result.stderr)
            self.assertNotIn(sha, result.stderr)


if __name__ == "__main__":
    unittest.main()
