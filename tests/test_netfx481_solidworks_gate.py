"""Fail closed on false native-runtime evidence before licensed launch."""
import copy
from pathlib import Path
import unittest
from scripts.netfx481_solidworks_gate import ready


def report():
    return {
        "experimental": True, "strict_cbs_equivalence": False,
        "framework481_confirmed": True, "transaction": "COMPLETED",
        "restart": "COMPLETED", "gac_restart": "COMPLETED",
        "deferred_verified": True, "registry": "AT_LEAST_481",
        "runtime_family": "MICROSOFT_CLR_CANDIDATE", "managed": "PASS", "loader": "LOADED",
        "gac_registration": dict(transport="COMPLETED", directives=274,
                                 unique_payloads=274, cached_before=0, cached_after=274,
                                 attempted=274, successful_hresult=274, failed_hresult={}),
        "writes": dict(assemblies=1387, files=1036, deferred=8, values=11125,
                       first_failure_phase="NONE", win32_error="00000000"),
        "original_runtime_payloads": {
            key: {"matches_original": True}
            for key in ("CLR32", "CLR64", "MSCORLIB32", "MSCORLIB64")
        },
    }


class SolidworksGateTests(unittest.TestCase):
    def test_success_and_missing_or_corrupted_evidence(self):
        self.assertTrue(ready(report()))
        for key in report():
            with self.subTest(key=key):
                value = report()
                del value[key]
                self.assertFalse(ready(value))
        for key, bad in (("managed", "NOT_VERIFIED"), ("runtime_family", "MONO"),
                         ("deferred_verified", False), ("transaction", "PARTIAL_OR_FAILED")):
            value = report()
            value[key] = bad
            self.assertFalse(ready(value))
        for section, key, bad in (
            ("gac_registration", "cached_after", 273),
            ("gac_registration", "failed_hresult", {"80004005": 1}),
            ("writes", "files", 1035), ("writes", "values", 11124),
            ("original_runtime_payloads", "CLR64", {"matches_original": False}),
        ):
            value = report()
            value[section][key] = bad
            self.assertFalse(ready(value))

    def test_preexisting_original_cache_and_invalid_file_counts(self):
        for count in (1, 137, 274):
            value = report()
            value["gac_registration"].update(cached_before=count, attempted=274-count,
                                             successful_hresult=274-count)
            self.assertTrue(ready(value))
            value["gac_registration"]["attempted"] += 1
            self.assertFalse(ready(value))
        for files, deferred in ((1045, -1), (-1, 1045), (1043, True)):
            value = report()
            value["writes"].update(files=files, deferred=deferred)
            self.assertFalse(ready(value))

    def test_workflow_private_scoped_and_same_prefix(self):
        root = Path(__file__).resolve().parents[1]
        caller = (root / ".github/workflows/netfx481-ipd-apply-candidate-ci.yml").read_text()
        body = (root / ".github/workflows/netfx40-legacy-ci.yml").read_text()
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.try_solidworks_after_ipd", caller)
        first = body.index("      - name: Require verified native framework and complete original GAC before licensed trial")
        end = body.index("      - name: Remove private IPD staged Microsoft content", first)
        block = body[first:end]
        # Count original gates independently from the optional coexistence
        # arm, which must perform two additional live checks.
        start_integration = block.index("      - uses: actions/download-artifact@v4")
        launch = block.index("      - name: Launch verified original SOLIDWORKS bootstrapper")
        original = block[:start_integration] + block[launch:]
        integrated = block[start_integration:launch]
        self.assertEqual(original.count("scripts.netfx481_solidworks_gate --report"), 3)
        self.assertEqual(integrated.count("scripts.netfx481_solidworks_gate --report"), 2)
        for label in ("Reverify native CLR and all ten managed CAD controls after graphics integration",
                      "Reverify original CLR and component bytes after both browser trials"):
            step = integrated.split("      - name: " + label, 1)[1].split("      - ", 1)[0]
            self.assertIn("inputs.try_matched_graphics_after_ipd", step)
            self.assertIn("scripts.netfx481_solidworks_gate --report", step)
            self.assertIn('--wine "$SWCOMPAT_WINE" --prefix "$PREFIX" --managed', step)
            self.assertIn('PREFIX="$RUNNER_TEMP/netfx40-msxml3-prefix"', step)
        integration_caller = caller.split("  stage9-same-prefix:", 1)[1].split("  reject-conflicting-trial:", 1)[0]
        self.assertIn("github.event_name == 'workflow_dispatch'", integration_caller)
        self.assertIn("!inputs.try_solidworks_after_ipd", integration_caller)
        self.assertIn("try_solidworks_after_ipd: false", integration_caller)
        self.assertNotIn("secrets:", integration_caller)
        self.assertIn("try_matched_graphics_after_ipd: true", integration_caller)
        self.assertIn("github.event_name == 'push'", integration_caller)
        self.assertIn("github.repository == 'ABCPeter123/Mac-Compatible-Solidworks'", integration_caller)
        self.assertIn("github.ref == 'refs/heads/experiment/ipd-stage9-integration'", integration_caller)
        self.assertIn("branches: [experiment/ipd-stage9-integration, experiment/stage10-authentic-integrated]", caller)
        original_caller = caller.split("  original-native-clr4-ipd:", 1)[1].split("  stage9-same-prefix:", 1)[0]
        self.assertIn("if: github.event_name == 'pull_request' || (github.event_name == 'workflow_dispatch' && !inputs.try_matched_graphics_after_ipd && !inputs.observe_installer_native_pixels)", original_caller)
        guard = body.split("      - name: Validate isolated matched graphics integration request", 1)[1].split("      - name:", 1)[0]
        self.assertIn('case "$GITHUB_EVENT_NAME" in', guard)
        self.assertIn("workflow_dispatch) ;;", guard)
        self.assertIn('test "$GITHUB_REPOSITORY" = ABCPeter123/Mac-Compatible-Solidworks', guard)
        self.assertIn('test "$GITHUB_REF" = refs/heads/experiment/ipd-stage9-integration', guard)
        self.assertIn('*) echo "Unsupported integration event"; exit 1 ;;', guard)
        self.assertIn('test "${{ inputs.try_solidworks_after_ipd }}" = false', guard)
        self.assertIn('push) test "${{ inputs.start_without_msync }}" = true; test "${{ inputs.observe_installer_native_pixels }}" = true ;;', guard)
        self.assertIn('test "$GITHUB_REF" = refs/heads/experiment/stage10-authentic-integrated', guard)
        private = caller.split("  stage10-authentic-integrated:", 1)[1]
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.try_matched_graphics_after_ipd && inputs.try_solidworks_after_ipd", private)
        self.assertIn("github.ref == 'refs/heads/experiment/stage10-authentic-integrated'", private)
        self.assertIn("try_solidworks_after_ipd: true", private)
        self.assertIn("try_matched_graphics_after_ipd: true", private)
        self.assertIn("SWCOMPAT_INSTALLER_URL:", private)
        launch_step = block[launch:block.index("      - uses: actions/upload-artifact@v4", launch)]
        for stage in ("GRAPHICS", "MANAGED", "ACCELERATED", "CPU", "FINAL"):
            self.assertIn('test "$SWCOMPAT_' + stage + '_OUTCOME" = success', launch_step)
        self.assertLess(launch_step.index('test "$SWCOMPAT_FINAL_OUTCOME" = success'),
                        launch_step.index("scripts.solidworks_private_media_fetch"))
        self.assertIn('--launch-profile "$profile"', launch_step)
        self.assertIn('cancel-in-progress: ${{ !inputs.try_matched_graphics_after_ipd &&', body)
        posix = body.split("  absolute-path-regressions:", 1)[1].split("    steps:", 1)[0]
        self.assertIn("inputs.try_matched_graphics_after_ipd && 25", posix)
        self.assertIn("inputs.try_481_ipd_apply_candidate && 12 || 5", posix)
        build_step = body.split("      - name: Build matched graphics components in already verified CLR prefix", 1)[1].split("      - name:", 1)[0]
        self.assertIn("SWCOMPAT_PRESERVE_FREETYPE: '1'", build_step)
        bridge = (root / "scripts/build_wiage_dxmt_bridge.sh").read_text()
        self.assertIn('font_option=--with-freetype', bridge)
        self.assertIn('lipo "$font_library" -verify_arch x86_64', bridge)
        self.assertIn('SONAME_LIBFREETYPE', bridge)
        # Both fresh prefixes must use the same bounded original setup mode.
        first_webview = (root / "scripts/netfx481_webview2_first.sh").read_text()
        self.assertEqual(body.count('bash scripts/netfx481_webview2_first.sh build/solidworks-webview2-prerequisite.json '
                                    '"${{ inputs.try_matched_graphics_after_ipd && \'matched\' || \'legacy\' }}"'), 2)
        self.assertIn("legacy) INSTALL_TIMEOUT=240", first_webview)
        self.assertIn("matched) INSTALL_TIMEOUT=360", first_webview)
        self.assertIn('--timeout-seconds "$INSTALL_TIMEOUT"', first_webview)
        self.assertIn('python3 -m scripts.solidworks_runtime_gate --input "$1" --require-ready', first_webview)
        self.assertLess(first_webview.index("scripts.netfx481_webview2_restart_gate"),
                        first_webview.index("scripts.solidworks_runtime_gate"))
        self.assertIn('PREFIX="$RUNNER_TEMP/netfx40-msxml3-prefix"', block)
        self.assertIn("scripts.solidworks_runtime_gate", block)
        self.assertIn("--require-ready", block)
        self.assertIn("scripts.solidworks_bootstrap_trial", block)
        # Only exact, public archive files may enter GitHub's cache.
        import re
        cache_steps = re.findall(r"      - name: (?:Restore pinned|Save authenticated) public .*?\n(?=      - |\Z)", body, re.S)
        self.assertEqual(len(cache_steps), 4)
        for step in cache_steps:
            self.assertNotIn("restore-keys:", step)
            self.assertNotIn("secrets.", step)
            self.assertNotIn("SolidworksSetup", step)
            self.assertNotIn("path: build", step)
            self.assertRegex(step, r"path: \$\{\{ runner.temp \}\}/(?:wiage-11\.13-runtime\.tar\.gz|dxmt-dev\.zip)\n")
            self.assertRegex(step, r"key: public-(?:wiage-arm64-host|dxmt-x64)-v1-[a-f0-9]{64}")
        self.assertIn('printf \'%s  %s\\n\' "$EXPECTED_SHA" "$ARCHIVE" | shasum -a 256 -c -', body)
        self.assertIn('a2414712c02a77b990e1a2fc998d6520e4b35c0015fd8e717c24eeef279bfa1a "$RUNNER_TEMP/dxmt-dev.zip" | shasum -a 256 -c -', body)
        self.assertNotIn("--reuse-existing", body)
        self.assertNotIn("--serial", block)
        self.assertNotIn("AcceptEULA", block)
        self.assertNotIn("path: build/SolidworksSetup.exe", block)
        self.assertIn("&& inputs.try_solidworks_after_ipd && inputs.try_481_ipd_apply_candidate", launch_step)

    def test_native_observation_is_explicit_and_integrated_only(self):
        root = Path(__file__).resolve().parents[1]
        caller = (root / ".github/workflows/netfx481-ipd-apply-candidate-ci.yml").read_text()
        body = (root / ".github/workflows/netfx40-legacy-ci.yml").read_text()
        for workflow in (caller, body):
            # The option's default is independently checked in its indented block.
            option = workflow.split("      observe_installer_native_pixels:", 1)[1].split("\n      try_", 1)[0].split("\n  pull_request:", 1)[0]
            self.assertIn("type: boolean", option)
            self.assertIn("default: false", option)
        original = caller.split("  original-native-clr4-ipd:", 1)[1].split("  stage9-same-prefix:", 1)[0]
        stage9 = caller.split("  stage9-same-prefix:", 1)[1].split("  reject-conflicting-trial:", 1)[0]
        for section in (original, stage9):
            self.assertIn("!inputs.observe_installer_native_pixels", section)
            self.assertNotIn("observe_installer_native_pixels:", section)
        reject = caller.split("  reject-native-observation-request:", 1)[1].split("  stage10-authentic-integrated:", 1)[0]
        self.assertIn("inputs.observe_installer_native_pixels && !(", reject)
        self.assertIn("exit 1", reject)
        self.assertIn("observe_installer_native_pixels: ${{ github.event_name == 'push' || inputs.observe_installer_native_pixels }}", caller)
        guard = body.split("      - name: Validate native observation consent and scope", 1)[1].split("      - name:", 1)[0]
        self.assertIn("if: inputs.observe_installer_native_pixels", guard)
        for flag in ("try_matched_graphics_after_ipd", "try_solidworks_after_ipd",
                     "try_481_ipd_apply_candidate", "try_webview2_after_ipd"):
            self.assertIn('test "${{ inputs.' + flag + ' }}" = true', guard)
        self.assertIn('test "$GITHUB_REF" = refs/heads/experiment/stage10-authentic-integrated', guard)
        launch = body.split("      - name: Launch verified original SOLIDWORKS bootstrapper", 1)[1].split("      - uses: actions/upload-artifact", 1)[0]
        self.assertIn('if [[ "$SWCOMPAT_NATIVE_OBSERVATION" == true ]]; then', launch)
        self.assertIn('test "$profile" = matched-native-dxmt', launch)
        self.assertLess(launch.index('test "$SWCOMPAT_FINAL_OUTCOME" = success'), launch.index("xcrun swiftc"))
        self.assertLess(launch.index("xcrun swiftc"), launch.index("scripts.solidworks_private_media_fetch"))
        self.assertIn('native_args=(--native-observer build/installer_owner_capture --agree-native-observation)', launch)
        self.assertIn('"${native_args[@]}"', launch)
        self.assertEqual(body.count("--agree-native-observation"), 1)

    def test_msync_disabled_profile_scoped_and_fixed_before_boot(self):
        root = Path(__file__).resolve().parents[1]
        body = (root / ".github/workflows/netfx40-legacy-ci.yml").read_text()
        caller = (root / ".github/workflows/netfx481-ipd-apply-candidate-ci.yml").read_text()
        public = (root / ".github/workflows/stage10-msync-disabled-integration.yml").read_text()
        option = body.split("      start_without_msync:", 1)[1].split("      observe_installer_native_pixels:", 1)[0]
        self.assertIn("default: false", option)
        guard = body.split("      - name: Validate isolated MSYNC-disabled startup request", 1)[1].split("      - name:", 1)[0]
        self.assertIn("if: inputs.start_without_msync", guard)
        self.assertIn("push:refs/heads/experiment/stage10-msync-disabled-integration)", guard)
        self.assertIn("workflow_dispatch:refs/heads/experiment/stage10-authentic-integrated)", guard)
        self.assertIn('test "${{ inputs.try_solidworks_after_ipd }}" = false', guard)
        self.assertIn('test "${{ inputs.observe_installer_native_pixels }}" = false', guard)
        self.assertIn("Unsupported MSYNC startup experiment", guard)
        boot = body.split("      - name: Initialize new marked Wine x64 prefix for msxml3 fix", 1)[1].split("      - name:", 1)[0]
        self.assertIn('if [[ "$SWCOMPAT_START_WITHOUT_MSYNC" == true ]]; then', boot)
        self.assertLess(boot.index("export WINEMSYNC=0"), boot.index("python3 -m swcompat"))
        self.assertLess(boot.index('echo "WINEMSYNC=$WINEMSYNC" >> "$GITHUB_ENV"'), boot.index("python3 -m swcompat"))
        retry = body.split("      - name: One genuine CLR4 retry", 1)[1].split("      - name: Extract unchanged signed", 1)[0]
        self.assertLess(retry.index('test "$outcome" = "FRESH_PREFIX_REQUIRED"'), retry.index('test "${WINEMSYNC:-}" = "0"'))
        self.assertIn("MSYNC_DISABLED_RETAINED", retry)
        self.assertIn('test "${WINEMSYNC:-}" = "1"', retry)
        self.assertEqual(caller.count("start_without_msync: true"), 1)
        self.assertIn("start_without_msync: true", caller.split("  stage10-authentic-integrated:", 1)[1])
        self.assertIn("start_without_msync: true", public)
        self.assertIn("try_solidworks_after_ipd: false", public)
        self.assertIn("observe_installer_native_pixels: false", public)
        self.assertNotIn("secrets:", public)
        self.assertNotIn("workflow_dispatch:", public)

    def test_automatic_private_launch_is_exact_branch_and_push_only(self):
        root = Path(__file__).resolve().parents[1]
        caller = (root / ".github/workflows/netfx481-ipd-apply-candidate-ci.yml").read_text()
        body = (root / ".github/workflows/netfx40-legacy-ci.yml").read_text()
        private = caller.split("  stage10-authentic-integrated:", 1)[1]
        scope = ("github.repository == 'ABCPeter123/Mac-Compatible-Solidworks' && "
                 "github.ref == 'refs/heads/experiment/stage10-authentic-integrated'")
        auto = ("github.event_name == 'push' && " + scope +
                " && inputs.start_without_msync && inputs.try_matched_graphics_after_ipd"
                " && inputs.try_webview2_after_ipd && inputs.observe_installer_native_pixels")
        self.assertIn("if: " + scope + " && (github.event_name == 'push' ||", private)
        self.assertIn("try_solidworks_after_ipd: true", private)
        self.assertIn("start_without_msync: true", private)
        self.assertIn("observe_installer_native_pixels: ${{ github.event_name == 'push' || inputs.observe_installer_native_pixels }}", private)
        trigger = caller.split("  push:", 1)[1].split("  workflow_dispatch:", 1)[0]
        self.assertNotIn("docs/", trigger)
        self.assertNotIn("tests/", trigger)
        self.assertNotIn("schedule:", caller)
        self.assertIn("cancel-in-progress: false", caller)
        # Both authentication steps, sanitized report upload and Mac launch
        # must share exactly the same scoped event and prerequisite predicate.
        predicate = ("(github.event_name == 'workflow_dispatch' || (" + auto + "))"
                     " && inputs.try_solidworks_after_ipd && inputs.try_481_ipd_apply_candidate"
                     " && (!inputs.try_matched_graphics_after_ipd || (" + scope + "))")
        self.assertEqual(body.count(predicate), 4)
        for label in ("Fetch private installer and classify",
                      "Verify exact SHA256, original PE and Dassault",
                      "Launch verified original SOLIDWORKS bootstrapper"):
            step = body.split("      - name: " + label, 1)[1].split("      - ", 1)[0]
            self.assertIn("if: " + predicate, step)
        guard = body.split("      - name: Validate isolated MSYNC-disabled startup request", 1)[1].split("      - name:", 1)[0]
        automatic = guard.split("push:refs/heads/experiment/stage10-authentic-integrated)", 1)[1].split(";;", 1)[0]
        self.assertIn('test "${{ inputs.try_solidworks_after_ipd }}" = true', automatic)
        self.assertIn('test "${{ inputs.observe_installer_native_pixels }}" = true', automatic)
        self.assertIn("needs: [authentic-netfx40-windows, absolute-path-regressions]", body)
        self.assertIn("Invalid Authenticode signature", body)
        self.assertIn("Unexpected executable publisher", body)
        self.assertIn("rm -f -- build/SolidworksSetup.exe", body)
        self.assertNotIn("path: build/SolidworksSetup.exe", body)
