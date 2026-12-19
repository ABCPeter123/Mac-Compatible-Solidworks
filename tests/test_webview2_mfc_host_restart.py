import unittest
from unittest.mock import Mock

from scripts.webview2_mfc_host_restart import SAMPLES, restart_report


class HostRestartTests(unittest.TestCase):
    def execute(self, *, eligible=True, quiesced=True, boot="COMPLETED", live=True):
        stop = Mock(return_value=quiesced)
        restart = Mock(return_value=boot)
        check = Mock(return_value={"ready": live})
        result = restart_report({"installer_execution": "EXIT_ZERO"}, confirmed=True,
            eligible=lambda _: eligible, quiesce=stop, boot=restart, probe=check,
            live_ready=lambda value: value["ready"])
        return result, stop, restart, check

    def test_success_requires_each_gate(self):
        result, stop, restart, check = self.execute()
        self.assertTrue(result["operational_ready"])
        self.assertEqual(result["solidworks_compatibility"], "NOT_DEMONSTRATED")
        stop.assert_called_once()
        restart.assert_called_once()
        check.assert_called_once()

    def test_failed_gates_stop_later_actions(self):
        result, stop, restart, check = self.execute(eligible=False)
        self.assertFalse(result["operational_ready"])
        stop.assert_not_called()
        restart.assert_not_called()
        check.assert_not_called()
        result, _, restart, check = self.execute(quiesced=False)
        self.assertFalse(result["operational_ready"])
        restart.assert_not_called()
        check.assert_not_called()
        result, _, _, check = self.execute(boot="TIMED_OUT")
        self.assertFalse(result["operational_ready"])
        check.assert_not_called()
        self.assertFalse(self.execute(live=False)[0]["operational_ready"])

    def test_sample_names_are_bounded(self):
        self.assertEqual(len(SAMPLES), 3)
        self.assertEqual(len(set(SAMPLES)), 3)


if __name__ == "__main__":
    unittest.main()
