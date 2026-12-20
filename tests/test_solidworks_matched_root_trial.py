import hashlib
import os
from contextlib import chdir
import runpy
from pathlib import Path
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from scripts.solidworks_matched_root_trial import REPO, REF, COMPONENTS, TrialFailure, preflight, require_scope, require_component, run


def allowed():
    env = {"GITHUB_ACTIONS":"true", "GITHUB_REPOSITORY":REPO, "GITHUB_REF":REF,
           "GITHUB_EVENT_NAME":"push", "SWCOMPAT_NATIVE_OBSERVATION":"true",
           "SWCOMPAT_MATCHED_GRAPHICS":"true", "SWCOMPAT_ROOT_IDENTITY":"true",
           "WINEMSYNC":"0", "SWCOMPAT_ROOT_MSAA_CENSUS":"1", "SWCOMPAT_ROOT_MANAGER":"1"}
    env.update({"SWCOMPAT_"+key+"_OUTCOME":"success" for key in
                ("GRAPHICS", "MANAGED", "ACCELERATED", "CPU", "ROOT", "FINAL")})
    return env


class MatchedRootTrialTests(unittest.TestCase):
    def test_scope_is_fail_closed(self):
        env = allowed()
        require_scope(env, "darwin")
        for key in env:
            with self.subTest(key=key), self.assertRaises(ValueError):
                require_scope({**env, key:"denied"}, "darwin")
        for platform in ("linux", "win32"):
            with self.assertRaises(ValueError):
                require_scope(env, platform)
        require_scope({**env, "GITHUB_EVENT_NAME":"workflow_dispatch"}, "darwin")

    def test_cpu_canvas_requires_bound_and_live_x86_gate(self):
        from scripts.solidworks_matched_root_trial import root_launch_environment
        env={**allowed(),"SWCOMPAT_ROOT_RENDER_PROFILE":"dxmt_cpu_canvas",
             "SWCOMPAT_ROOT_BOUND_WINDOW":"1","SWCOMPAT_X86_CPU_OUTCOME":"success",
             "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS":"untrusted inherited value",
             "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER":"untrusted folder",
             "SWCOMPAT_SYNTHETIC_CPU_CANVAS":"1"}
        require_scope(env,"darwin")
        launch=root_launch_environment(env,Path("/test/prefix"))
        self.assertEqual(launch["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"],
                         "--disable-accelerated-2d-canvas")
        self.assertNotIn("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",launch)
        self.assertNotIn("SWCOMPAT_SYNTHETIC_CPU_CANVAS",launch)
        self.assertNotIn("SWCOMPAT_ROOT_RENDER_PROFILE",launch)
        for change in ({"SWCOMPAT_ROOT_BOUND_WINDOW":"0"},
                       {"SWCOMPAT_X86_CPU_OUTCOME":"failure"},
                       {"SWCOMPAT_ROOT_RENDER_PROFILE":"arbitrary"}):
            with self.assertRaises(ValueError):
                require_scope({**env,**change},"darwin")
        base=root_launch_environment({**env,"SWCOMPAT_ROOT_RENDER_PROFILE":"dxmt"},Path("/test/prefix"))
        self.assertNotIn("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",base)

    def test_no_dcomp_requires_both_live_x86_render_gates(self):
        from scripts.solidworks_matched_root_trial import root_launch_environment
        env={**allowed(),"SWCOMPAT_ROOT_RENDER_PROFILE":"dxmt_cpu_canvas_no_dcomp",
             "SWCOMPAT_ROOT_BOUND_WINDOW":"1","SWCOMPAT_X86_CPU_OUTCOME":"success",
             "SWCOMPAT_X86_NO_DCOMP_OUTCOME":"success",
             "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS":"inherited",
             "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER":"inherited"}
        require_scope(env,"darwin")
        launch=root_launch_environment(env,Path("/test/prefix"))
        self.assertEqual(launch["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"],
                         "--disable-accelerated-2d-canvas --disable-direct-composition")
        self.assertNotIn("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",launch)
        self.assertNotIn("SWCOMPAT_X86_NO_DCOMP_OUTCOME",launch)
        for key in ("SWCOMPAT_ROOT_BOUND_WINDOW","SWCOMPAT_X86_CPU_OUTCOME",
                    "SWCOMPAT_X86_NO_DCOMP_OUTCOME"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                require_scope({k:v for k,v in env.items() if k!=key},"darwin")
        # The profile is never permission to use original media on an experimental ref.
        with self.assertRaises(ValueError):
            require_scope({**env,"GITHUB_REF":"refs/heads/experiment/stage10-genuine-no-dcomp"},"darwin")

    def test_software_browser_requires_all_live_render_gates(self):
        from scripts.solidworks_matched_root_trial import root_launch_environment
        env={**allowed(), "SWCOMPAT_ROOT_RENDER_PROFILE":"dxmt_software",
             "SWCOMPAT_ROOT_BOUND_WINDOW":"1", "SWCOMPAT_X86_CPU_OUTCOME":"success",
             "SWCOMPAT_X86_NO_DCOMP_OUTCOME":"success", "SWCOMPAT_X86_SOFTWARE_OUTCOME":"success",
             "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS":"inherited"}
        require_scope(env,"darwin")
        launch=root_launch_environment(env,Path("/test/prefix"))
        self.assertEqual(launch["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"],
                         "--disable-gpu --disable-gpu-compositing --disable-accelerated-2d-canvas")
        self.assertNotIn("SWCOMPAT_X86_SOFTWARE_OUTCOME",launch)
        for key in ("SWCOMPAT_ROOT_BOUND_WINDOW","SWCOMPAT_X86_CPU_OUTCOME",
                    "SWCOMPAT_X86_NO_DCOMP_OUTCOME","SWCOMPAT_X86_SOFTWARE_OUTCOME"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                require_scope({k:v for k,v in env.items() if k!=key},"darwin")
        with self.assertRaises(ValueError):
            require_scope({**env,"GITHUB_REF":"refs/heads/experiment/other"},"darwin")

    def test_foreground_scheduling_requires_matched_live_control(self):
        from scripts.solidworks_matched_root_trial import root_launch_environment
        env={**allowed(), "SWCOMPAT_ROOT_RENDER_PROFILE":"dxmt_cpu_canvas_foreground",
             "SWCOMPAT_ROOT_BOUND_WINDOW":"1", "SWCOMPAT_X86_CPU_OUTCOME":"success",
             "SWCOMPAT_X86_FOREGROUND_OUTCOME":"success",
             "SWCOMPAT_WINE_WEBVIEW2_POLICY_CONTROL":"PASS",
             "SWCOMPAT_WEBVIEW2_POLICY_HELPER_SHA256":"a"*64,
             "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS":"inherited"}
        require_scope(env,"darwin")
        launch=root_launch_environment(env,Path("/test/prefix"))
        self.assertNotIn("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",launch)
        self.assertNotIn("SWCOMPAT_X86_FOREGROUND_OUTCOME",launch)
        for key in ("SWCOMPAT_ROOT_BOUND_WINDOW","SWCOMPAT_X86_CPU_OUTCOME",
                    "SWCOMPAT_X86_FOREGROUND_OUTCOME", "SWCOMPAT_WINE_WEBVIEW2_POLICY_CONTROL",
                    "SWCOMPAT_WEBVIEW2_POLICY_HELPER_SHA256"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                require_scope({k:v for k,v in env.items() if k!=key},"darwin")

    def test_browser_runtime_file_requires_virtual_and_wine_control(self):
        from scripts.solidworks_matched_root_trial import browser_runtime_file_enabled
        self.assertTrue(browser_runtime_file_enabled({"SWCOMPAT_BROWSER_RUNTIME_CONTROL":"PASS"},True))
        self.assertFalse(browser_runtime_file_enabled({"SWCOMPAT_BROWSER_RUNTIME_CONTROL":"PASS"},False))
        self.assertFalse(browser_runtime_file_enabled({"SWCOMPAT_BROWSER_RUNTIME_CONTROL":"UNAVAILABLE"},True))

    def test_virtual_census_requires_bound_successful_control(self):
        from scripts.solidworks_matched_root_trial import virtual_census_enabled
        self.assertTrue(virtual_census_enabled({"SWCOMPAT_VIRTUAL_CONTROL":"PASS"}, True))
        self.assertFalse(virtual_census_enabled({"SWCOMPAT_VIRTUAL_CONTROL":"PASS"}, False))
        for state in ("", "UNAVAILABLE", "FAIL", "PASS "):
            self.assertFalse(virtual_census_enabled({"SWCOMPAT_VIRTUAL_CONTROL":state}, True))

    def test_component_digest_required(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)/"fixture.exe"
            p.write_bytes(b"synthetic fixture")
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            require_component(p, digest)
            for bad in ("", "0"*64):
                with self.assertRaises(ValueError):
                    require_component(p, bad)
            link = p.with_name("linked.exe")
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                require_component(link, digest)

    def test_gate_denial_precedes_any_file_or_process_operation(self):
        with patch("scripts.solidworks_matched_root_trial.subprocess.Popen") as popen, \
             patch("scripts.solidworks_matched_root_trial.extract") as stage:
            with self.assertRaises(ValueError):
                run({})
            popen.assert_not_called()
            stage.assert_not_called()

    def test_private_scope_and_gate_order_in_workflow(self):
        root = Path(__file__).resolve().parents[1]
        body = (root/".github/workflows/netfx40-legacy-ci.yml").read_text()
        caller = (root/".github/workflows/netfx481-ipd-apply-candidate-ci.yml").read_text()
        private = caller.split("  stage10-authentic-integrated:", 1)[1]
        self.assertIn("try_matched_root_identity: "+chr(36)+"{{ github.event_name == 'push' || inputs.observe_installer_native_pixels }}", private)
        public = (root/".github/workflows/stage10-matched-root-integration.yml").read_text()
        self.assertIn("try_solidworks_after_ipd: false", public)
        self.assertNotIn("secrets:", public)
        launch = body.split("      - name: Launch verified original SOLIDWORKS bootstrapper",1)[1].split("      - uses: actions/upload-artifact",1)[0]
        for gate in ("GRAPHICS","MANAGED","ACCELERATED","CPU","ROOT","FINAL"):
            self.assertLess(launch.index('test "$SWCOMPAT_'+gate+'_OUTCOME" = success'),
                            launch.index("scripts.solidworks_private_media_fetch"))
        self.assertLess(launch.index("scripts.solidworks_matched_root_trial --preflight-only"),
                        launch.index("scripts.solidworks_private_media_fetch"))
        self.assertLess(launch.index("scripts.solidworks_private_media_fetch"),
                        launch.rindex("scripts.solidworks_matched_root_trial"))
        self.assertIn('test "$SWCOMPAT_NATIVE_OBSERVATION" = true', launch)
        self.assertIn("Get-AuthenticodeSignature", body)
        self.assertLess(launch.index('test "$SWCOMPAT_X86_CPU_OUTCOME" = success'),
                        launch.index("scripts.solidworks_private_media_fetch"))
        self.assertIn("&& 'dxmt_cpu_canvas_foreground' || 'dxmt'", launch)
        self.assertIn('test "$SWCOMPAT_ROOT_RENDER_PROFILE" = dxmt_cpu_canvas_foreground', launch)
        self.assertNotIn('test "$SWCOMPAT_ROOT_RENDER_PROFILE" = dxmt_cpu_canvas_no_dcomp', launch)
        self.assertIn("steps.integrated_x86_cpu.outcome",launch)
        self.assertIn("steps.integrated_x86_no_dcomp.outcome",launch)
        self.assertIn("steps.integrated_x86_software.outcome",launch)
        self.assertIn("steps.integrated_x86_foreground.outcome",launch)
        self.assertIn("steps.integrated_webview_policy.outcome",launch)
        self.assertLess(body.index("python3 -m scripts.webview2_policy_trial"),
                        body.index("      - name: Verify staged synthetic root relay in matched prefix"))
        self.assertLess(launch.index('test "$SWCOMPAT_WINE_WEBVIEW2_POLICY_CONTROL" = PASS'),
                        launch.index("scripts.solidworks_private_media_fetch"))
        self.assertLess(launch.index('test "$SWCOMPAT_X86_FOREGROUND_OUTCOME" = success'),
                        launch.index("scripts.solidworks_private_media_fetch"))
        self.assertLess(body.index("python3 -m scripts.webview2_x86_control --foreground-cpu-canvas"),
                        body.index("      - name: Verify staged synthetic root relay in matched prefix"))
        self.assertLess(launch.index('test "$SWCOMPAT_X86_SOFTWARE_OUTCOME" = success'),
                        launch.index("scripts.solidworks_private_media_fetch"))
        self.assertLess(body.index("python3 -m scripts.webview2_x86_control --software-gpu"),
                        body.index("      - name: Verify staged synthetic root relay in matched prefix"))
        self.assertLess(launch.index('test "$SWCOMPAT_X86_NO_DCOMP_OUTCOME" = success'),
                        launch.index("scripts.solidworks_private_media_fetch"))
        self.assertLess(body.index("python3 -m scripts.webview2_x86_control --cpu-canvas-no-dcomp"),
                        body.index("      - name: Verify staged synthetic root relay in matched prefix"))
        self.assertLess(body.index("python3 -m scripts.webview2_x86_control --cpu-canvas"),
                        body.index("      - name: Verify staged synthetic root relay in matched prefix"))
        auth = body.split("      - name: Authenticate extracted official Installation Manager root",1)[1].split("      - uses: actions/upload-artifact",1)[0]
        self.assertLess(auth.index("Get-AuthenticodeSignature"), auth.index("manager_sha256=$digest"))
        self.assertIn("--require-root", auth)
        self.assertIn("needs.authentic-netfx40-windows.outputs.manager_sha256", launch)
        self.assertIn("needs.authentic-netfx40-windows.outputs.sldim_sha256", launch)
        self.assertIn("SWCOMPAT_SLDIM_PUBLISHER=VERIFIED", auth)
        self.assertIn("--require-manager-engine", auth)


    def test_bound_public_branch_never_authorizes_original_media(self):
        root=Path(__file__).resolve().parents[1]
        public=(root/".github/workflows/stage10-bound-matched-integration.yml").read_text()
        self.assertIn("try_solidworks_after_ipd: false",public)
        self.assertIn("observe_installer_native_pixels: false",public)
        self.assertNotIn("secrets:",public)
        env=allowed()
        env["GITHUB_REF"]="refs/heads/experiment/stage10-bound-matched-integration"
        env["SWCOMPAT_ROOT_BOUND_WINDOW"]="1"
        with self.assertRaises(ValueError):
            require_scope(env,"darwin")
        body=(root/".github/workflows/netfx40-legacy-ci.yml").read_text()
        original=body.split("      - name: Launch verified original SOLIDWORKS bootstrapper",1)[1].split("      - uses: actions/upload-artifact",1)[0]
        self.assertNotIn("refs/heads/experiment/stage10-bound-matched-integration",original)
        self.assertLess(original.index('test "$SWCOMPAT_ROOT_BOUND_WINDOW" = 1'),
                        original.index("scripts.solidworks_private_media_fetch"))
        bridge=(root/"scripts/build_wiage_dxmt_bridge.sh").read_text()
        self.assertIn("scripts/patch_wiage_synthetic_hwnd_binding.py",bridge)
        self.assertIn("SWCOMPAT_BUILD_BOUND_WINDOW",bridge)

    def fixture(self, root):
        runner = root / "runner"
        prefix = runner / "netfx40-msxml3-prefix"
        (prefix / "drive_c/windows/system32").mkdir(parents=True)
        for name in ("system.reg", ".swcompat-netfx481-disposable",
                     ".swcompat-solidworks-installer-disposable"):
            (prefix / name).touch()
        engine = runner / "msxml3-wine-build/wiage"
        native = runner / "wiage-dxmt-build"
        for label, source, dest in COMPONENTS:
            for path in (native / source, engine / dest):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(label.encode())
        (prefix / "drive_c/windows/system32/dcomp.dll").write_bytes(b"DCOMP")
        (prefix / "drive_c/windows/system32/oleacc.dll").write_bytes(b"OLEACC")
        (prefix / "drive_c/windows/system32/oleacc.dll.swcompat-original").write_bytes(b"original")
        (engine / "lib/wine/x86_64-windows/oleacc.dll.swcompat-original").write_bytes(b"original")
        wine = engine / "bin/wine"
        wine.touch()
        build = root / "build"
        build.mkdir()
        launcher = build / "solidworks_installer_ui_probe.exe"
        observer = build / "installer_owner_capture"
        launcher.write_bytes(b"launcher")
        observer.write_bytes(b"observer")
        env = {**allowed(), "RUNNER_TEMP":str(runner), "SWCOMPAT_WINE":str(wine),
               "SWCOMPAT_ROOT_LAUNCHER_SHA256":hashlib.sha256(b"launcher").hexdigest(),
               "SWCOMPAT_ROOT_OBSERVER_SHA256":hashlib.sha256(b"observer").hexdigest(),
               "SWCOMPAT_INSTALLER_SHA256":"0"*64, "SWCOMPAT_MANAGER_SHA256":"1"*64, "SWCOMPAT_SLDIM_SHA256":"2"*64}
        return env, prefix, engine, native

    def test_preflight_without_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            env, prefix, _, _ = self.fixture(root)
            with chdir(root), patch("scripts.solidworks_matched_root_trial.sys.platform", "darwin"), \
                 patch("scripts.solidworks_matched_root_trial.subprocess.Popen") as popen, \
                 patch("scripts.solidworks_matched_root_trial._terminate_private_setup_wineserver") as cleanup:
                self.assertEqual(preflight(env)[0], prefix)
                popen.assert_not_called()
                cleanup.assert_not_called()
                self.assertFalse(Path("build/SolidworksSetup.exe").exists())

    def test_exact_failure_categories_and_no_raw_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            env, prefix, engine, native = self.fixture(root)
            with chdir(root), patch("scripts.solidworks_matched_root_trial.sys.platform", "darwin"):
                for key, category in (("GITHUB_REPOSITORY","SCOPE"),
                                      ("SWCOMPAT_ROOT_LAUNCHER_SHA256","LAUNCHER_DIGEST"),
                                      ("SWCOMPAT_ROOT_OBSERVER_SHA256","OBSERVER_DIGEST"),
                                      ("SWCOMPAT_INSTALLER_SHA256","MEDIA_DIGEST_CONFIG"),
                                      ("SWCOMPAT_MANAGER_SHA256","MEDIA_DIGEST_CONFIG"),
                                      ("SWCOMPAT_SLDIM_SHA256","MEDIA_DIGEST_CONFIG")):
                    with self.subTest(key=key), self.assertRaises(TrialFailure) as failure:
                        preflight({**env,key:"private-test-value"})
                    self.assertEqual(str(failure.exception),category)
                (engine / "lib/wine/x86_64-unix/ntdll.so").write_bytes(b"changed")
                with self.assertRaisesRegex(TrialFailure,"^MATCHED_NTDLL$"):
                    preflight(env)
                (engine / "lib/wine/x86_64-unix/ntdll.so").write_bytes(b"NTDLL")
                oleacc = prefix / "drive_c/windows/system32/oleacc.dll"
                oleacc.write_bytes(b"changed")
                with self.assertRaisesRegex(TrialFailure,"^PREFIX_OLEACC$"):
                    preflight(env)
                oleacc.write_bytes(b"OLEACC")
                backup = oleacc.with_name("oleacc.dll.swcompat-original")
                backup.unlink()
                with self.assertRaisesRegex(TrialFailure,"^PREFIX_OLEACC$"):
                    preflight(env)
                backup.write_bytes(b"original")
                (prefix / "drive_c/swcompat-private-launch").mkdir()
                with self.assertRaisesRegex(TrialFailure,"^STAGE_AVAILABLE$"):
                    preflight(env)

    def test_verified_media_then_staging_and_launch(self):
        helpers = runpy.run_path(str(Path(__file__).resolve().with_name("test_solidworks_bootstrap_trial.py")))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            env, prefix, _, _ = self.fixture(root)
            media, expected = helpers["media_in"](root / "build")
            target = root / "build/SolidworksSetup.exe"
            if media != target:
                media.rename(target)
            setup = target.read_bytes()
            with zipfile.ZipFile(target, "a") as archive:
                archive.writestr("setup.exe", setup)
                archive.writestr("sldim/sldim.exe", setup)
            env["SWCOMPAT_INSTALLER_SHA256"] = hashlib.sha256(target.read_bytes()).hexdigest()
            env["SWCOMPAT_MANAGER_SHA256"] = hashlib.sha256(setup).hexdigest()
            env["SWCOMPAT_SLDIM_SHA256"] = hashlib.sha256(setup).hexdigest()
            env["SWCOMPAT_INSTALLER_URL"] = "secret-not-for-child"
            with chdir(root), patch("scripts.solidworks_matched_root_trial.sys.platform","darwin"), \
                 patch("scripts.solidworks_matched_root_trial._terminate_private_setup_wineserver",return_value=True), \
                 patch("scripts.solidworks_matched_root_trial.subprocess.Popen") as popen, \
                 patch("scripts.solidworks_matched_root_trial.observe_and_finish",
                       return_value={"root_started":True,"identity":"PASS","observation":"INTERIOR_VARIATION",
                                     "root_exit":"TIMEOUT","cleanup":"PREFIX_REAPED",
                                     "census":{"examined":2,"mapped":2,"pushbuttons":1,"enabled":1}}) as relay:
                report = run(env)
                self.assertEqual(report["launch_target"],"AUTHENTICATED_DOCUMENTED_SLDIM_ENGINE")
                self.assertEqual(popen.call_args.kwargs["env"]["SWCOMPAT_ROOT_MANAGER"],"1")
                self.assertNotIn("SWCOMPAT_MANAGER_SHA256",popen.call_args.kwargs["env"])
                self.assertNotIn("SWCOMPAT_SLDIM_SHA256",popen.call_args.kwargs["env"])
                self.assertEqual(report["media_verification"],"SHA256_VERIFIED")
                self.assertEqual(report["full_installation"],"NOT_VERIFIED")
                self.assertEqual(report["installer_log_evidence"]["status"],"NONE_NEW")
                self.assertEqual(report["installer_detail_log_evidence"]["status"],"NONE_NEW")
                self.assertEqual(report["extraction"]["english_web_assets"]["status"],"NOT_OBSERVED")
                self.assertEqual(report["msaa_census_status"],"OBSERVED")
                self.assertTrue(relay.call_args.kwargs["require_census"])
                self.assertEqual(popen.call_args.kwargs["env"]["SWCOMPAT_ROOT_MSAA_CENSUS"],"1")
                self.assertIn("oleacc=b",popen.call_args.kwargs["env"]["WINEDLLOVERRIDES"])
                self.assertNotIn("SWCOMPAT_INSTALLER_SHA256",popen.call_args.kwargs["env"])
                self.assertNotIn("SWCOMPAT_INSTALLER_URL",popen.call_args.kwargs["env"])
                self.assertTrue((prefix / "drive_c/swcompat-private-launch/setup.exe").is_file())
                self.assertFalse((prefix / "drive_c/swcompat-private-launch/sldim/sldim.exe").exists())
                self.assertTrue(target.is_file())

    def test_unavailable_census_cannot_pass_cli(self):
        from scripts import solidworks_matched_root_trial as trial
        with tempfile.TemporaryDirectory() as tmp, chdir(tmp):
            Path("build").mkdir()
            with patch.object(trial, "run", return_value={
                "identity":"PASS", "cleanup":"PREFIX_REAPED", "root_exit":"TIMEOUT",
                "observation":"INTERIOR_VARIATION", "msaa_census_status":"NOT_VERIFIED",
                "census":None}):
                self.assertEqual(trial.main([]), 1)
