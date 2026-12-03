import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest import mock
import unittest

from scripts import webview2_runtime_trial as trial


def sample(*, runtime="NOT_DISCOVERED", environment="REQUEST_FAILED",
           controller="NOT_REACHED", complete=True):
    return {
        "probe_result": "COMPLETE" if complete else "FAILED_OR_INCOMPLETE",
        "runtime_discovery": runtime,
        "environment_creation": environment,
        "controller_creation": controller,
        "controller_created": controller == "READY" and complete,
    }


class TrialTests(unittest.TestCase):
    def test_must_mark_disposable_prefix_and_initialize_wine(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t)
            with self.assertRaisesRegex(ValueError, "disposable"):
                trial.validate_prefix(path)
            (path / trial.SENTINEL).write_text("")
            with self.assertRaisesRegex(ValueError, "not initialized"):
                trial.validate_prefix(path)
            (path / "drive_c").mkdir()
            (path / "system.reg").write_text("")
            trial.validate_prefix(path)

    def test_installer_sha256_must_match(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            installer, digest = root / "setup.exe", root / "sha.txt"
            installer.write_bytes(b"x" * (8 * 1024 * 1024 + 10))
            sha = hashlib.sha256(installer.read_bytes()).hexdigest()
            digest.write_text(sha)
            self.assertEqual(trial.verify_installer(installer, digest), sha)
            installer.write_bytes(b"z" * (8 * 1024 * 1024 + 10))
            with self.assertRaisesRegex(ValueError, "mismatch"):
                trial.verify_installer(installer, digest)

    def test_sha256_manifest_disallows_arbitrary_content(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            installer, digest = root / "setup.exe", root / "sha.txt"
            installer.write_bytes(b"x" * (8 * 1024 * 1024 + 10))
            digest.write_text("abc /private/home/secret")
            with self.assertRaisesRegex(ValueError, "single SHA"):
                trial.verify_installer(installer, digest)

    def test_installer_size_bounds(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            installer, digest = root / "setup.exe", root / "sha.txt"
            installer.write_bytes(b"small")
            digest.write_text("0" * 64)
            with self.assertRaisesRegex(ValueError, "size bounds"):
                trial.verify_installer(installer, digest)

    def test_ready_after_install(self):
        before = sample()
        after = sample(runtime="VERSION_FOUND", environment="READY", controller="READY")
        x = trial.combine(before, after, "EXIT_ZERO", 0)
        self.assertTrue(x["runtime_installation_confirmed"])
        self.assertTrue(x["browser_controller_confirmed"])
        self.assertEqual(x["controller_transition"], "BECAME_READY")
        self.assertEqual(x["solidworks_compatibility"], "NOT_DEMONSTRATED")

    def test_installer_zero_exit_without_runtime_is_not_success(self):
        x = trial.combine(sample(), sample(), "EXIT_ZERO", 0)
        self.assertFalse(x["runtime_installation_confirmed"])
        self.assertFalse(x["browser_controller_confirmed"])
        self.assertEqual(x["controller_transition"], "REMAINED_UNAVAILABLE")

    def test_installer_nonzero_exit_with_runtime_not_attributed_to_success(self):
        before = sample()
        after = sample(runtime="VERSION_FOUND", environment="READY", controller="READY")
        x = trial.combine(before, after, "EXIT_NONZERO", 1603)
        self.assertFalse(x["runtime_installation_confirmed"])
        self.assertEqual(x["installer_exit_code"], 1603)

    def test_preexisting_runtime_not_attributed_to_install(self):
        ready = sample(runtime="VERSION_FOUND", environment="READY", controller="READY")
        result = trial.combine(ready, ready, "EXIT_ZERO", 0)
        self.assertFalse(result["runtime_installation_confirmed"])
        self.assertEqual(result["controller_transition"], "REMAINED_READY")

    def test_timeout_and_process_errors_are_explicit(self):
        x = trial.combine(sample(), sample(), "TIMEOUT", None)
        self.assertEqual(x["installer_execution"], "TIMEOUT")
        self.assertIsNone(x["installer_exit_code"])
        with self.assertRaises(ValueError):
            trial.combine(sample(), sample(), "SILENT_SUCCESS", 0)

    def test_unfinished_probe_cannot_count_as_evidence(self):
        x = trial.combine(sample(complete=False), sample(), "EXIT_ZERO", 0)
        self.assertEqual(x["controller_transition"], "UNKNOWN")
        self.assertFalse(x["runtime_installation_confirmed"])

    def test_summary_never_includes_private_paths_or_raw_logs(self):
        before = sample()
        after = sample()
        before["private_path"] = "/Users/PRIVATE/wineprefix"
        before["license_token"] = "SECRET-LICENSE"
        report = json.dumps(trial.combine(before, after, "EXIT_NONZERO", 5))
        self.assertNotIn("PRIVATE", report)
        self.assertNotIn("SECRET-LICENSE", report)
        self.assertNotIn("private_path", report)

    def test_snapshot_keeps_only_valid_public_hresult_codes(self):
        before = sample()
        before["environment_hresult"] = "0x80070002"
        before["controller_hresult"] = "private path"
        report = trial.combine(before, sample(), "EXIT_NONZERO", 1)
        self.assertEqual(report["before"]["environment_hresult"], "0X80070002")
        self.assertIsNone(report["before"]["controller_hresult"])
        self.assertNotIn("private path", json.dumps(report))

    def test_run_installer_process_error(self):
        with mock.patch.object(trial.subprocess, "Popen", side_effect=OSError("private path")):
            result = trial.run_installer(Path("wine"), Path("installer.exe"), {}, 30)
        self.assertEqual(result, ("PROCESS_ERROR", None))

    @unittest.skipIf(sys.platform == "win32", "Disposable Wine setup refuses native Windows")
    def test_win32_host_timeout_never_promoted_to_native_timeout(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            prefix = root / "netfx40-msxml3-prefix"
            prefix.mkdir()
            (prefix / ".swcompat-netfx481-disposable").touch()
            launcher = root / "webview2_win32_launch.exe"
            launcher.touch()
            with mock.patch.dict(trial.os.environ, {"RUNNER_TEMP": str(root)}), \
                 mock.patch("swcompat.wine_paths.windows_media_path", return_value=r"Z:\setup.exe"), \
                 mock.patch.object(trial.subprocess, "run", side_effect=subprocess.TimeoutExpired("wine", 300)) as run:
                self.assertEqual(trial.run_installer_win32(root / "wine", prefix, root / "setup.exe",
                                                          launcher, {}, 240), ("PROCESS_ERROR", None))
                self.assertEqual(run.call_args.kwargs["timeout"], 300)
                self.assertEqual(trial.run_installer_win32(root / "wine", prefix, root / "setup.exe",
                                                          launcher, {}, 360), ("PROCESS_ERROR", None))
                self.assertEqual(run.call_args.kwargs["timeout"], 420)
                self.assertEqual(run.call_args.args[0][-1], "--extended-wait-360")
                with self.assertRaises(ValueError):
                    trial.run_installer_win32(root / "wine", prefix, root / "setup.exe", launcher, {}, 359)

    def test_probe_incomplete_on_unexpected_process_error(self):
        with mock.patch.object(trial.subprocess, "run", side_effect=OSError("Private")):
            x = trial.probe(Path("wine"), Path("example.exe"), {}, 1)
        self.assertEqual(x["probe_result"], "FAILED_OR_INCOMPLETE")
        self.assertNotIn("Private", json.dumps(x))


    def test_probe_transport_distinguishes_host_timeout_and_start_failure(self):
        for error, expected in (
                (subprocess.TimeoutExpired("private-command", 1), "HOST_TIMEOUT"),
                (OSError("private-command"), "HOST_START_FAILED")):
            with self.subTest(expected=expected):
                with mock.patch.object(trial.subprocess, "run", side_effect=error):
                    result = trial.probe(Path("wine"), Path("probe.exe"), {}, 1)
                self.assertEqual(result["probe_transport"], expected)
                self.assertEqual(result["probe_result"], "FAILED_OR_INCOMPLETE")
                self.assertNotIn("private-command", json.dumps(result))

    def test_probe_transport_rejects_incomplete_nonzero_and_oversized_output(self):
        cases = [
            (0, b"private output", "MARKERS_INCOMPLETE"),
            (5, b"private output", "PROCESS_NONZERO"),
            (-9, b"private output", "PROCESS_SIGNAL"),
            (0, b"x" * (trial.MAX_BYTES + 1), "OUTPUT_LIMIT"),
        ]
        for code, output, expected in cases:
            with self.subTest(expected=expected):
                def fake_run(*args, **kwargs):
                    kwargs["stdout"].write(output)
                    return subprocess.CompletedProcess(args, code)
                with mock.patch.object(trial.subprocess, "run", side_effect=fake_run):
                    result = trial.probe(Path("wine"), Path("probe.exe"), {}, 1)
                self.assertEqual(result["probe_transport"], expected)
                self.assertEqual(result["probe_result"], "FAILED_OR_INCOMPLETE")
                self.assertNotIn("private output", json.dumps(result))

    def test_probe_transport_complete_requires_coherent_markers(self):
        output = (
            b"SWCOMPAT_WV2_SCHEMA=1\nSWCOMPAT_WV2_WINDOW=PASS\n"
            b"SWCOMPAT_WV2_RUNTIME=NOT_DISCOVERED\nSWCOMPAT_WV2_RUNTIME_HRESULT=0x80070002\n"
            b"SWCOMPAT_WV2_ENVIRONMENT=REQUEST_FAILED\nSWCOMPAT_WV2_ENVIRONMENT_HRESULT=0x80070002\n"
            b"SWCOMPAT_WV2_CONTROLLER=NOT_REACHED\nSWCOMPAT_WV2_PROBE=COMPLETE\n"
        )
        def fake_run(*args, **kwargs):
            kwargs["stdout"].write(output)
            return subprocess.CompletedProcess(args, 0)
        with mock.patch.object(trial.subprocess, "run", side_effect=fake_run):
            result = trial.probe(Path("wine"), Path("probe.exe"), {}, 1)
        self.assertEqual(result["probe_transport"], "COMPLETE")
        self.assertEqual(result["probe_result"], "COMPLETE")
        self.assertFalse(result["controller_created"])

    def test_probe_transport_allowlist_and_acceptance_are_independent(self):
        from scripts.solidworks_runtime_gate import evaluate
        before = sample(complete=False)
        before["probe_transport"] = "HOST_TIMEOUT"
        after = sample(runtime="VERSION_FOUND", environment="READY", controller="READY")
        after["probe_transport"] = "PRIVATE/PATH"
        result = trial.combine(before, after, "EXIT_ZERO", 0)
        self.assertEqual(result["before"]["probe_transport"], "HOST_TIMEOUT")
        self.assertEqual(result["after"]["probe_transport"], "NOT_RECORDED")
        self.assertFalse(evaluate(result)["ready"])
        self.assertNotIn("PRIVATE/PATH", json.dumps(result))

    def test_cli_requires_explicit_disposable_opt_in(self):
        proc = subprocess.run(
            [sys.executable, "-m", "scripts.webview2_runtime_trial",
             "--wine", "/fake", "--prefix", "/fake", "--installer", "/fake",
             "--probe", "/fake", "--sha256-file", "/fake", "--output", "/fake"],
            text=True, capture_output=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("agree-disposable-prefix", proc.stderr)


if __name__ == "__main__":
    unittest.main()
