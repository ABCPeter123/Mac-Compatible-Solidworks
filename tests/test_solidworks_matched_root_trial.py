import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.solidworks_matched_root_trial import REPO, REF, require_scope, require_component, run


def allowed():
    env = {"GITHUB_ACTIONS":"true", "GITHUB_REPOSITORY":REPO, "GITHUB_REF":REF,
           "GITHUB_EVENT_NAME":"push", "SWCOMPAT_NATIVE_OBSERVATION":"true",
           "SWCOMPAT_MATCHED_GRAPHICS":"true", "SWCOMPAT_ROOT_IDENTITY":"true",
           "WINEMSYNC":"0"}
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
             patch("scripts.solidworks_matched_root_trial.stage_private_root") as stage:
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
        self.assertLess(launch.index("scripts.solidworks_private_media_fetch"),
                        launch.index("scripts.solidworks_matched_root_trial"))
        self.assertIn('test "$SWCOMPAT_NATIVE_OBSERVATION" = true', launch)
        self.assertIn("Get-AuthenticodeSignature", body)
