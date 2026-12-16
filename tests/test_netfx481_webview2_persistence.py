import json
from pathlib import Path
import unittest
from unittest.mock import patch

from scripts import netfx481_webview2_persistence as persistence


READY = dict(probe_result="COMPLETE", runtime_discovery="VERSION_FOUND",
             environment_creation="READY", environment_hresult="0X00000000",
             controller_creation="READY", controller_hresult="0X00000000",
             controller_created=True)
TIMEOUT = dict(READY, controller_creation="TIMEOUT",
               controller_hresult="0X800705B4", controller_created=False)


class PersistenceRecoveryTests(unittest.TestCase):
    def measure(self, observations, *, retry=True, eligible=True, quiesced=True,
                restart="COMPLETED"):
        initial = {"original": "unchanged"}
        before = {"restart": "unchanged"}
        with patch.object(persistence, "operational", return_value=eligible), \
             patch.object(persistence, "evaluate", return_value={"ready":True}), \
             patch.object(persistence, "probe", side_effect=observations) as probe, \
             patch.object(persistence, "quiesce_pinned_prefix", return_value=quiesced) as cleanup, \
             patch.object(persistence, "wineboot_restart", return_value=restart) as boot:
            report = persistence.measure(initial, before, Path("/test/wine"),
                                         Path("/test/prefix"), Path("/test/probe"),
                                         retry_timeout=retry)
            self.assertEqual(initial, {"original":"unchanged"})
            self.assertEqual(before, {"restart":"unchanged"})
        return report, probe, cleanup, boot

    def test_initial_ready_does_not_restart(self):
        report, probe, cleanup, boot = self.measure([READY])
        self.assertTrue(report["persistent_controller"])
        self.assertFalse(report["controller_timeout_recovery"]["attempted"])
        probe.assert_called_once()
        cleanup.assert_not_called()
        boot.assert_not_called()

    def test_exact_timeout_recovers_only_with_new_ready_controller(self):
        report, probe, cleanup, boot = self.measure([TIMEOUT, READY])
        self.assertTrue(report["persistent_controller"])
        evidence = report["controller_timeout_recovery"]
        self.assertTrue(evidence["attempted"])
        self.assertEqual(evidence["initial_live"], TIMEOUT)
        self.assertTrue(evidence["session_quiesced"])
        self.assertEqual(evidence["live"], READY)
        self.assertEqual(probe.call_count, 2)
        cleanup.assert_called_once()
        boot.assert_called_once_with(Path("/test/wine"),Path("/test/prefix"),timeout=120)
        self.assertEqual(report["solidworks_compatibility"],"NOT_DEMONSTRATED")

    def test_second_timeout_stays_failure(self):
        report, probe, cleanup, boot = self.measure([TIMEOUT, TIMEOUT])
        self.assertFalse(report["persistent_controller"])
        self.assertEqual(probe.call_count, 2)
        cleanup.assert_called_once()
        boot.assert_called_once()

    def test_cleanup_or_restart_failure_blocks_second_probe(self):
        for clean, restart in ((False,"COMPLETED"),(True,"TIMED_OUT")):
            with self.subTest(clean=clean):
                report, probe, cleanup, boot = self.measure(
                    [TIMEOUT],quiesced=clean,restart=restart)
                self.assertFalse(report["persistent_controller"])
                probe.assert_called_once()
                cleanup.assert_called_once()
                self.assertEqual(boot.call_count,int(clean))

    def test_only_exact_observed_timeout_and_explicit_opt_in(self):
        for key, value in (("probe_result","FAILED_OR_INCOMPLETE"),
                           ("runtime_discovery","NOT_DISCOVERED"),
                           ("environment_creation","REQUEST_FAILED"),
                           ("environment_hresult","0X80004005"),
                           ("controller_hresult","0X80004005"),
                           ("controller_creation","REQUEST_FAILED"),
                           ("controller_created",True)):
            with self.subTest(key=key):
                sample=dict(TIMEOUT,**{key:value})
                report, probe, cleanup, boot=self.measure([sample])
                self.assertFalse(report["persistent_controller"])
                probe.assert_called_once()
                cleanup.assert_not_called()
                boot.assert_not_called()
        report, probe, cleanup, boot=self.measure([TIMEOUT],retry=False)
        self.assertFalse(report["persistent_controller"])
        cleanup.assert_not_called()

    def test_no_recovery_without_prior_authentication(self):
        with self.assertRaisesRegex(ValueError,"not verified"):
            self.measure([],eligible=False)

    def test_sanitized_first_and_second_observations(self):
        report, *_ = self.measure([dict(TIMEOUT,private_path="SECRET"),
                                   dict(READY,private_path="SECRET")])
        self.assertNotIn("SECRET",json.dumps(report))

    def test_pinned_recovery_scope_public_msaa_and_existing_arms(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            prefix = root / "netfx40-msxml3-prefix"
            prefix.mkdir()
            wine = root / "msxml3-wine-build/wiage/bin/wine"
            base = {"GITHUB_ACTIONS":"true", "GITHUB_REPOSITORY":"ABCPeter123/Mac-Compatible-Solidworks",
                    "WINEMSYNC":"0"}
            for event, branch in (
                ("push", "stage10-matched-msaa-integration"),
                ("push", "stage10-bound-matched-integration"),
                ("push", "stage10-matched-root-integration"),
                ("push", "stage10-authentic-integrated"),
                ("workflow_dispatch", "stage10-authentic-integrated"),
            ):
                persistence.require_recovery_scope(dict(base, GITHUB_EVENT_NAME=event,
                    GITHUB_REF="refs/heads/experiment/"+branch), wine, prefix, root)
            valid = dict(base, GITHUB_EVENT_NAME="push",
                         GITHUB_REF="refs/heads/experiment/stage10-matched-msaa-integration")
            for field, value in (("GITHUB_ACTIONS","false"), ("GITHUB_REPOSITORY","other/repo"),
                                 ("GITHUB_EVENT_NAME","pull_request"), ("GITHUB_EVENT_NAME","workflow_dispatch"),
                                 ("GITHUB_REF","refs/heads/experiment/stage10-matched-msaa-integration-copy"),
                                 ("WINEMSYNC","1")):
                with self.subTest(field=field, value=value):
                    with self.assertRaisesRegex(ValueError, "scope"):
                        persistence.require_recovery_scope(dict(valid, **{field:value}), wine, prefix, root)
            with self.assertRaisesRegex(ValueError, "scope"):
                persistence.require_recovery_scope(valid, root/"untrusted/wine", prefix, root)
            target = root/"target"
            target.touch()
            (prefix/".swcompat-webview2-disposable").symlink_to(target)
            with self.assertRaisesRegex(ValueError, "scope"):
                persistence.require_recovery_scope(valid, wine, prefix, root)

    def test_bound_matched_public_recovery_is_push_only(self):
        import tempfile
        from scripts import webview2_x86_control
        from scripts import solidworks_matched_root_trial
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            prefix = root / "netfx40-msxml3-prefix"
            prefix.mkdir()
            wine = root / "msxml3-wine-build/wiage/bin/wine"
            valid = {"GITHUB_ACTIONS":"true",
                     "GITHUB_REPOSITORY":"ABCPeter123/Mac-Compatible-Solidworks",
                     "WINEMSYNC":"0",
                     "GITHUB_EVENT_NAME":"push",
                     "GITHUB_REF":"refs/heads/experiment/stage10-bound-matched-integration"}
            persistence.require_recovery_scope(valid,wine,prefix,root)
            webview2_x86_control.require_scope(valid,"darwin")
            for change in ({"GITHUB_EVENT_NAME":"workflow_dispatch"},
                           {"GITHUB_EVENT_NAME":"pull_request"},
                           {"GITHUB_REF":valid["GITHUB_REF"]+"-copy"},
                           {"GITHUB_REPOSITORY":"other/repo"}):
                invalid={**valid,**change}
                with self.assertRaises(ValueError):
                    persistence.require_recovery_scope(invalid,wine,prefix,root)
                with self.assertRaises(ValueError):
                    webview2_x86_control.require_scope(invalid,"darwin")
            # Populate every other private-trial gate: the branch itself
            # must remain unauthorized for original vendor execution.
            private_like={**valid,"SWCOMPAT_NATIVE_OBSERVATION":"true",
                          "SWCOMPAT_MATCHED_GRAPHICS":"true","SWCOMPAT_ROOT_IDENTITY":"true",
                          "SWCOMPAT_ROOT_MSAA_CENSUS":"1","SWCOMPAT_ROOT_MANAGER":"1",
                          "SWCOMPAT_ROOT_BOUND_WINDOW":"1"}
            private_like.update({"SWCOMPAT_"+key+"_OUTCOME":"success" for key in
                                 ("GRAPHICS","MANAGED","ACCELERATED","CPU","ROOT","FINAL")})
            with self.assertRaises(ValueError):
                solidworks_matched_root_trial.require_scope(private_like,"darwin")
