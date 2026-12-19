import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import webview2_x86_control as control


def pe(path, machine=0x14c, magic=0x10b):
    data=bytearray(256)
    data[:2]=b"MZ"
    struct.pack_into("<I",data,60,64)
    data[64:68]=b"PE\0\0"
    struct.pack_into("<H",data,68,machine)
    struct.pack_into("<H",data,88,magic)
    path.write_bytes(data)


class X86BrowserTests(unittest.TestCase):
    def fixture(self, root):
        build=root/"build"
        folder=build/"webview-x86"
        folder.mkdir(parents=True)
        sdk=build/"ipd-webview-sdk.zip"
        sdk.write_bytes(b"synthetic SDK identity")
        for name in ("WebView2Loader.dll","webview2_controller_probe.exe","webview2_render_probe.exe"):
            pe(folder/name)
        digest=hashlib.sha256((folder/"WebView2Loader.dll").read_bytes()).hexdigest()
        (folder/"loader.sha256").write_text(digest,encoding="ascii")
        return build,folder,hashlib.sha256(sdk.read_bytes()).hexdigest()

    def test_verify_independent_loader_digest_and_architecture(self):
        with tempfile.TemporaryDirectory() as tmp:
            build,folder,sdk_digest=self.fixture(Path(tmp))
            with patch.object(control,"SDK_SHA256",sdk_digest):
                self.assertEqual(control.verify_artifacts(build),folder)
                pe(folder/"webview2_controller_probe.exe",0x8664,0x20b)
                with self.assertRaisesRegex(ValueError,"Expected PE32 I386"):
                    control.verify_artifacts(build)
                pe(folder/"webview2_controller_probe.exe")
                (folder/"WebView2Loader.dll").write_bytes(b"wrong loader")
                with self.assertRaisesRegex(ValueError,"Loader digest mismatch"):
                    control.verify_artifacts(build)
            with self.assertRaisesRegex(ValueError,"SDK digest mismatch"):
                control.verify_artifacts(build)

    def test_scope_denied_before_artifacts_or_execution(self):
        env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":control.REPO,
             "GITHUB_REF":control.REF,"GITHUB_EVENT_NAME":"push"}
        control.require_scope(env,"darwin")
        for key in env:
            with self.subTest(key=key),self.assertRaises(ValueError):
                control.require_scope({**env,key:"wrong"},"darwin")
        with patch.object(control,"verify_artifacts") as verify:
            with self.assertRaises(ValueError):
                control.control({},Path("build"))
            verify.assert_not_called()

    def test_visibility_trial_rejects_active_branch_before_artifacts(self):
        with patch.object(control,"require_scope"), patch.object(control,"verify_artifacts") as verify:
            with self.assertRaisesRegex(ValueError,"restricted"):
                control.control({"GITHUB_REF":control.REF,"GITHUB_EVENT_NAME":"push"},
                                Path("build"),visibility_trial=True)
            verify.assert_not_called()

    def test_real_control_requires_x86_ready_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            build,folder,_=self.fixture(root)
            prefix=root/"netfx40-msxml3-prefix"
            prefix.mkdir()
            (prefix/".swcompat-webview2-disposable").touch()
            env={"RUNNER_TEMP":str(root),"SWCOMPAT_WINE":str(root/"wine")}
            live={"probe_result":"COMPLETE","runtime_discovery":"VERSION_FOUND",
                  "environment_creation":"READY","controller_creation":"READY",
                  "controller_created":True,"environment_hresult":"0X00000000",
                  "controller_hresult":"0X00000000"}
            for ready,clean,profile in ((True,True,"dxmt"),(False,True,"dxmt"),
                                        (True,False,"dxmt"),(True,True,"dxmt_cpu_canvas"),
                                        (True,True,"dxmt_cpu_canvas_no_dcomp"),
                                        (True,True,"dxmt_software"),
                                        (True,True,"dxmt_cpu_canvas_foreground")):
                state=live if ready else {**live,"controller_created":False}
                with self.subTest(ready=ready,clean=clean), \
                     patch.object(control,"require_scope"), \
                     patch.object(control,"verify_artifacts",return_value=folder), \
                     patch.object(control,"validate_prefix"), \
                     patch.object(control,"load_report",return_value={"installer_execution":"EXIT_ZERO"}), \
                     patch.object(control,"eligible",return_value=True), \
                     patch.object(control,"evaluate",return_value={"ready":True}), \
                     patch.object(control,"quiesce_pinned_clr_prefix",side_effect=[True,clean]) as cleanup, \
                     patch.object(control,"wineboot_restart",return_value="COMPLETED"), \
                     patch.object(control,"probe",return_value=state) as probe, \
                     patch.object(control,"render",return_value={"stage9_native_compositor":"PASS","native_window_pixels":"VERIFIED"}) as render:
                    report=control.control(env,build,profile=profile)
                    self.assertEqual(report["controller"],"PASS" if ready else "FAIL")
                    self.assertEqual(report["rendering"],"PASS" if ready else "NOT_RUN")
                    self.assertEqual(report["cleanup"],"PREFIX_REAPED" if clean else "UNVERIFIED")
                    self.assertEqual(probe.call_args.args[1],folder/"webview2_controller_probe.exe")
                    self.assertEqual(render.call_count,int(ready))
                    self.assertEqual(cleanup.call_count,2)
                    self.assertEqual(report["render_profile"],profile)
                    if ready:
                        self.assertEqual(render.call_args.kwargs["profile"],profile)
                    with self.assertRaises(ValueError):
                        control.control(env,build,profile="arbitrary")

if __name__=="__main__":
    unittest.main()
