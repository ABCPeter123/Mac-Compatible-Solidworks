import os
import subprocess
import unittest
from unittest.mock import patch, call

from scripts import webview2_policy_trial as policy


class PolicyTrialTests(unittest.TestCase):
    def test_scope_is_checked_before_any_process(self):
        for env, platform in (({}, "darwin"), ({"GITHUB_ACTIONS": "true"}, "win32"),
                              ({"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": policy.REPO,
                                "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "push"}, "darwin")):
            with self.subTest(platform=platform), self.assertRaises(ValueError):
                policy.checked_inputs(env, platform)

    def test_existing_policy_is_never_overwritten(self):
        with patch.object(policy, "registry", side_effect=ValueError("POLICY_REGISTRY_STATUS")) as registry:
            with self.assertRaises(ValueError), policy.installed_policy("wine", "prefix", "helper", {}, "installer", "32"):
                self.fail("Existing policy must be refused")
            self.assertEqual(registry.call_count, 1)
            self.assertEqual(registry.call_args.args[-4:], ("status", "installer", "32", "ABSENT"))

    def test_cleanup_runs_after_failure(self):
        with patch.object(policy, "registry") as registry, \
             patch.object(policy, "quiesce_pinned_prefix", return_value=True) as quiesce:
            with self.assertRaisesRegex(RuntimeError, "launch failed"):
                with policy.installed_policy("wine", "prefix", "helper", {}, "installer", "64"):
                    raise RuntimeError("launch failed")
            self.assertEqual([c.args[-4:] for c in registry.call_args_list], [
                ("status", "installer", "64", "ABSENT"), ("set", "installer", "64", "SET"),
                ("verify", "installer", "64", "MATCH"), ("remove", "installer", "64", "REMOVED")])
            self.assertEqual(quiesce.call_count, 2)

    def test_cleanup_after_failed_verification(self):
        def registry(*args):
            if args[-4] == "verify":
                raise ValueError("POLICY_REGISTRY_VERIFY")
        with patch.object(policy, "registry", side_effect=registry) as mocked, \
             patch.object(policy, "quiesce_pinned_prefix", return_value=True):
            with self.assertRaises(ValueError):
                with policy.installed_policy("wine", "prefix", "helper", {}, "installer", "32"):
                    self.fail("Verification is mandatory")
            self.assertEqual(mocked.call_args.args[-4:], ("remove", "installer", "32", "REMOVED"))

    def test_failed_cleanup_never_passes(self):
        with patch.object(policy, "registry"), patch.object(policy, "quiesce_pinned_prefix", side_effect=[False, True]):
            with self.assertRaisesRegex(ValueError, "POLICY_CLEANUP"):
                with policy.installed_policy("wine", "prefix", "helper", {}, "installer", "32"):
                    pass

    def test_registry_requires_exact_marker_and_success(self):
        for result in ((1, [b"SWCOMPAT_WV2_POLICY_REGISTRY=SET"]),
                       (0, [b"SWCOMPAT_WV2_POLICY_REGISTRY=SET"] * 2),
                       (0, [b"SWCOMPAT_WV2_POLICY_REGISTRY=PRESENT"])):
            with patch.object(policy, "invoke", return_value=result), self.assertRaises(ValueError):
                policy.registry("wine", "helper", {}, "set", "installer", "32", "SET")

    def test_control_requires_elevated_token_and_both_differentials(self):
        cases = ((b"SWCOMPAT_WV2_POLICY_TOKEN=NOT_ELEVATED", b"SWCOMPAT_WV2_POLICY_ARGUMENT=ABSENT"),
                 (b"SWCOMPAT_WV2_POLICY_TOKEN=ELEVATED", b"SWCOMPAT_WV2_POLICY_ARGUMENT=PRESENT"))
        for lines in cases:
            with patch.object(policy, "checked_inputs", return_value=("wine", "prefix", "helper", {})), \
                 patch.object(policy, "policy_probes", return_value=[("32", "probe32"), ("64", "probe64")]), \
                 patch.object(policy, "quiesce_pinned_prefix", return_value=True), \
                 patch.object(policy, "installed_policy"), \
                 patch.object(policy, "invoke", return_value=(0, list(lines))):
                with self.assertRaisesRegex(ValueError, "POLICY_SYNTHETIC_ARGUMENT"):
                    policy.control({})

    def test_control_checks_both_elevated_hosts(self):
        token = b"SWCOMPAT_WV2_POLICY_TOKEN=ELEVATED"
        base = (0, [token, b"SWCOMPAT_WV2_POLICY_ARGUMENT=ABSENT"])
        test = (0, [token, b"SWCOMPAT_WV2_POLICY_ARGUMENT=PRESENT"])
        with patch.object(policy, "checked_inputs", return_value=("wine", "prefix", "helper", {})), \
             patch.object(policy, "policy_probes", return_value=[("32", "probe32"), ("64", "probe64")]), \
             patch.object(policy, "quiesce_pinned_prefix", return_value=True), \
             patch.object(policy, "installed_policy") as installed, \
             patch.object(policy, "invoke", side_effect=[base, test, base, test]) as invoke, \
             patch.object(policy, "helper_digest", return_value="digest"):
            self.assertEqual(policy.control({}), "digest")
            self.assertEqual(invoke.call_count, 4)
            self.assertEqual([c.args[-2:] for c in installed.call_args_list], [
                ("control-base", "32"), ("control-test", "32"),
                ("control-base", "64"), ("control-test", "64")])

    def test_classification_only_emits_fixed_categories(self):
        token = b"SWCOMPAT_WV2_POLICY_TOKEN=ELEVATED"
        self.assertEqual(policy.classify(1, [token, b"SWCOMPAT_WV2_RENDER_STAGE=ENVIRONMENT_TIMEOUT"], b"ABSENT"),
                         "PROBE_ENVIRONMENT_TIMEOUT")
        self.assertEqual(policy.classify(1, [token, b"SWCOMPAT_WV2_RENDER_STAGE=PRIVATE_DATA"], b"ABSENT"),
                         "PROBE_FAILED")
        self.assertEqual(policy.classify(1, [token, b"SWCOMPAT_WV2_POLICY_ARGUMENT=UNAVAILABLE"], b"ABSENT"),
                         "CDP_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
