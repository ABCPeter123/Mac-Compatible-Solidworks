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
