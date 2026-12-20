"""Authorized CI-only original bootstrapper launch, with scoped native evidence.

The enclosing workflow independently authenticates the original publisher on
Windows, checks the same private SHA256 on macOS, and requires all live runtime
gates. This script never enters credentials, accepts terms, or saves pixels.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys

from scripts.solidworks_bootstrap_trial import launch_environment, validate_prefix, verify_media
from scripts.solidworks_manager_extraction import extract, verified_root_setup, verified_manager_engine
from scripts.solidworks_installer_log_diagnostics import snapshot as log_snapshot, inspect_new as inspect_new_logs
from scripts.private_root_native_relay import observe_and_finish
from scripts.netfx481_webview2_render import PROFILES
from scripts.pinned_prefix_cleanup import quiesce_pinned_prefix as _terminate_private_setup_wineserver
from scripts.installer_media_preflight import analyze_pe
from scripts import webview2_policy_trial as browser_policy

REPO = "ABCPeter123/Mac-Compatible-Solidworks"
REF = "refs/heads/experiment/stage10-authentic-integrated"


def root_render_profile(env):
    """Select only the fixed, same-job-tested rendering differential."""
    profile = env.get("SWCOMPAT_ROOT_RENDER_PROFILE", "dxmt")
    if profile not in {"dxmt", "dxmt_cpu_canvas", "dxmt_cpu_canvas_no_dcomp", "dxmt_software", "dxmt_cpu_canvas_foreground"}:
        raise ValueError("Unknown genuine rendering profile")
    if profile != "dxmt" and (
            env.get("SWCOMPAT_ROOT_BOUND_WINDOW") != "1" or
            env.get("SWCOMPAT_X86_CPU_OUTCOME") != "success"):
        raise ValueError("Live x86 CPU Canvas gate not satisfied")
    if profile in ("dxmt_cpu_canvas_no_dcomp", "dxmt_software") and env.get("SWCOMPAT_X86_NO_DCOMP_OUTCOME") != "success":
        raise ValueError("Live x86 DirectComposition differential gate not satisfied")
    if profile == "dxmt_cpu_canvas_foreground" and env.get("SWCOMPAT_X86_FOREGROUND_OUTCOME") != "success":
        raise ValueError("Live x86 foreground scheduling gate not satisfied")
    if profile == "dxmt_software" and env.get("SWCOMPAT_X86_SOFTWARE_OUTCOME") != "success":
        raise ValueError("Live x86 software rendering gate not satisfied")
    return profile


def virtual_census_enabled(env, bound):
    """Collect optional virtual evidence only after the same-job Wine control."""
    return bound and env.get("SWCOMPAT_VIRTUAL_CONTROL") == "PASS"


def browser_runtime_file_enabled(env, virtual_enabled):
    """Only request the optional file comparison after its Wine control."""
    return virtual_enabled and env.get("SWCOMPAT_BROWSER_RUNTIME_CONTROL") == "PASS"


def browser_arguments_enabled(env, runtime_enabled):
    return runtime_enabled and env.get("SWCOMPAT_BROWSER_ARGUMENT_CONTROL") == "PASS"


def root_launch_environment(env, prefix):
    profile = root_render_profile(env)
    launch_env = launch_environment(env, prefix, "matched-native-dxmt")
    if profile not in {"dxmt", "dxmt_cpu_canvas_foreground"}:
        # Fixed rendering-only switches, never a security or policy change.
        launch_env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = " ".join(PROFILES[profile])
    launch_env.pop("SWCOMPAT_ROOT_RENDER_PROFILE", None)
    launch_env.pop("SWCOMPAT_X86_CPU_OUTCOME", None)
    launch_env.pop("SWCOMPAT_X86_NO_DCOMP_OUTCOME", None)
    launch_env.pop("SWCOMPAT_X86_SOFTWARE_OUTCOME", None)
    launch_env.pop("SWCOMPAT_X86_FOREGROUND_OUTCOME", None)
    return launch_env


def require_scope(env, platform):
    if (platform != "darwin" or env.get("GITHUB_ACTIONS") != "true"
            or env.get("GITHUB_REPOSITORY") != REPO or env.get("GITHUB_REF") != REF
            or env.get("GITHUB_EVENT_NAME") not in {"push", "workflow_dispatch"}
            or env.get("SWCOMPAT_NATIVE_OBSERVATION") != "true"
            or env.get("SWCOMPAT_MATCHED_GRAPHICS") != "true"
            or env.get("SWCOMPAT_ROOT_IDENTITY") != "true"
            or env.get("SWCOMPAT_ROOT_MSAA_CENSUS") != "1"
            or env.get("SWCOMPAT_ROOT_MANAGER") != "1"
            or env.get("WINEMSYNC") != "0"):
        raise ValueError("Authorized native observation scope required")
    for gate in ("GRAPHICS", "MANAGED", "ACCELERATED", "CPU", "ROOT", "FINAL"):
        if env.get("SWCOMPAT_" + gate + "_OUTCOME") != "success":
            raise ValueError("Live prerequisite gate not satisfied")
    if env.get("SWCOMPAT_ROOT_DELEGATED_BOUND") == "1" and env.get("SWCOMPAT_ROOT_BOUND_WINDOW") != "1":
        raise ValueError("Delegated observation requires bound windows")
    root_render_profile(env)
    if (root_render_profile(env) == "dxmt_cpu_canvas_foreground" and
            (env.get("SWCOMPAT_WINE_WEBVIEW2_POLICY_CONTROL") != "PASS" or
             not re.fullmatch(r"[a-fA-F0-9]{64}", env.get("SWCOMPAT_WEBVIEW2_POLICY_HELPER_SHA256", "")))):
        raise ValueError("Live elevated WebView2 policy control required")


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected regular trusted component")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def require_component(path, expected):
    if not expected or digest(path) != expected.lower():
        raise ValueError("Trusted component checksum mismatch")


class TrialFailure(ValueError):
    """Fixed diagnostic category, never an original exception or path."""
    def __init__(self, stage):
        self.stage = stage
        super().__init__(stage)


@contextmanager
def phase(stage):
    try:
        yield
    except TrialFailure:
        raise
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        raise TrialFailure(stage) from None


COMPONENTS = (
    ("WINESERVER", "server/wineserver", "bin/wineserver"),
    ("NTDLL", "dlls/ntdll/ntdll.so", "lib/wine/x86_64-unix/ntdll.so"),
    ("WIN32U", "dlls/win32u/win32u.so", "lib/wine/x86_64-unix/win32u.so"),
    ("WINEMAC", "dlls/winemac.drv/winemac.so", "lib/wine/x86_64-unix/winemac.so"),
    ("DCOMP", "dlls/dcomp/x86_64-windows/dcomp.dll", "lib/wine/x86_64-windows/dcomp.dll"),
    ("OLEACC", "dlls/oleacc/x86_64-windows/oleacc.dll", "lib/wine/x86_64-windows/oleacc.dll"),
)


def preflight(env):
    """All checks independent of the downloaded media, with fixed categories."""
    with phase("SCOPE"):
        require_scope(env, sys.platform)
    with phase("RUNNER_ROOT"):
        runner = Path(env["RUNNER_TEMP"])
        if runner.is_symlink():
            raise ValueError("Linked runner directory")
        runner = runner.resolve(strict=True)
        if not runner.is_dir():
            raise ValueError("Invalid runner directory")
    with phase("PREFIX"):
        prefix = runner / "netfx40-msxml3-prefix"
        validate_prefix(prefix)
        from scripts.netfx481_trial import validate_prefix as validate_runtime_prefix
        validate_runtime_prefix(prefix)
        for name in (".swcompat-solidworks-installer-disposable",
                     ".swcompat-netfx481-disposable", "drive_c", "system.reg"):
            if (prefix / name).is_symlink():
                raise ValueError("Linked prefix component")
    with phase("STAGE_AVAILABLE"):
        directory = prefix / "drive_c/swcompat-private-launch"
        if directory.exists() or directory.is_symlink():
            raise ValueError("Stale staging directory")
    engine = runner / "msxml3-wine-build/wiage"
    native = runner / "wiage-dxmt-build"
    wine = engine / "bin/wine"
    with phase("WINE_PATH"):
        if Path(env["SWCOMPAT_WINE"]).resolve(strict=True) != wine.resolve(strict=True):
            raise ValueError("Unexpected Wine executable")
    for label, source, dest in COMPONENTS:
        with phase("MATCHED_" + label):
            require_component(engine / dest, digest(native / source))
    with phase("PREFIX_DCOMP"):
        require_component(prefix / "drive_c/windows/system32/dcomp.dll",
                          digest(native / "dlls/dcomp/x86_64-windows/dcomp.dll"))
    with phase("PREFIX_OLEACC"):
        require_component(prefix / "drive_c/windows/system32/oleacc.dll",
                          digest(native / "dlls/oleacc/x86_64-windows/oleacc.dll"))
        for original in (engine / "lib/wine/x86_64-windows/oleacc.dll.swcompat-original",
                         prefix / "drive_c/windows/system32/oleacc.dll.swcompat-original"):
            if original.is_symlink() or not original.is_file():
                raise ValueError("Missing original accessibility component backup")
    launcher = Path("build/solidworks_installer_ui_probe.exe")
    observer = Path("build/installer_owner_capture")
    with phase("LAUNCHER_DIGEST"):
        require_component(launcher, env.get("SWCOMPAT_ROOT_LAUNCHER_SHA256"))
    with phase("OBSERVER_DIGEST"):
        require_component(observer, env.get("SWCOMPAT_ROOT_OBSERVER_SHA256"))
    if root_render_profile(env) == "dxmt_cpu_canvas_foreground":
        with phase("POLICY_HELPER_DIGEST"):
            require_component(Path("build/webview-x86/webview2_render_probe.exe"),
                              env.get("SWCOMPAT_WEBVIEW2_POLICY_HELPER_SHA256"))
    with phase("MEDIA_DIGEST_CONFIG"):
        if not re.fullmatch(r"[a-fA-F0-9]{64}", env.get("SWCOMPAT_INSTALLER_SHA256", "")):
            raise ValueError("Invalid expected digest")
        if not re.fullmatch(r"[a-fA-F0-9]{64}", env.get("SWCOMPAT_MANAGER_SHA256", "")):
            raise ValueError("Invalid authenticated manager digest")
        if not re.fullmatch(r"[a-fA-F0-9]{64}", env.get("SWCOMPAT_SLDIM_SHA256", "")):
            raise ValueError("Invalid authenticated manager engine digest")
    return prefix, wine, launcher, observer


def run(env):
    prefix, wine, launcher, observer = preflight(env)
    render_profile = root_render_profile(env)
    launch_env = root_launch_environment(env, prefix)
    for key in tuple(launch_env):
        if key.startswith("SWCOMPAT_") and (key.endswith("_SHA256") or key.endswith("_URL")
                or key.endswith("_OUTCOME")):
            launch_env.pop(key)
    bound = env.get("SWCOMPAT_ROOT_BOUND_WINDOW") == "1"
    virtual_enabled = virtual_census_enabled(env, bound)
    runtime_file_enabled = browser_runtime_file_enabled(env, virtual_enabled)
    arguments_enabled = browser_arguments_enabled(env, runtime_file_enabled)
    launch_env.pop("SWCOMPAT_BROWSER_ARGUMENT_CONTROL", None)
    launch_env.pop("SWCOMPAT_VIRTUAL_CONTROL", None)
    launch_env.pop("SWCOMPAT_BROWSER_RUNTIME_CONTROL", None)
    launch_env.update(SWCOMPAT_SYNTHETIC_PID_MAP="1", SWCOMPAT_PRIVATE_ROOT_LAUNCH="1",
                      SWCOMPAT_ROOT_MSAA_CENSUS="1", SWCOMPAT_ROOT_MANAGER="1", SWCOMPAT_ROOT_MODULE_CENSUS="1",
                      SWCOMPAT_ROOT_VIRTUAL_CENSUS="1" if virtual_enabled else "0",
                      SWCOMPAT_ROOT_BROWSER_RUNTIME="1" if runtime_file_enabled else "0",
                      SWCOMPAT_ROOT_BROWSER_ARGUMENTS="1" if arguments_enabled else "0",
                      SWCOMPAT_ROOT_HOST_FAMILY="1" if bound else "0")
    delegated = env.get("SWCOMPAT_ROOT_DELEGATED_BOUND") == "1"
    if delegated:
        launch_env.update(SWCOMPAT_DELEGATED_PID_MAP="1", SWCOMPAT_PRIVATE_DELEGATED_BOUND="1")
    launch_env["WINEDLLOVERRIDES"] += ";oleacc=b"
    # Strip inherited diagnostic configuration. Only a new private launch
    # socket may enable the bound driver and observer.
    for key in ("SWCOMPAT_ROOT_BOUND_WINDOW","SWCOMPAT_SYNTHETIC_HWND_BINDING",
                "SWCOMPAT_SYNTHETIC_TITLE_FREE","SWCOMPAT_SYNTHETIC_BINDING_SOCKET",
                "SWCOMPAT_SYNTHETIC_BOUND_CAPTURE","SWCOMPAT_SYNTHETIC_BOUND_REQUIRE_COMPETITOR"):
        launch_env.pop(key,None)
    with phase("MEDIA_VERIFY"):
        verify_media(Path("build/SolidworksSetup.exe"), env["SWCOMPAT_INSTALLER_SHA256"])
    with phase("PRE_LAUNCH_CLEANUP"):
        if not _terminate_private_setup_wineserver(wine, prefix):
            raise ValueError("Pre-launch session cleanup failed")
    with phase("MANAGER_EXTRACTION"):
        directory = prefix / "drive_c/swcompat-private-launch"
        extraction = extract(Path("build/SolidworksSetup.exe"),
                             env["SWCOMPAT_INSTALLER_SHA256"], directory)
    with phase("MANAGER_DIGEST"):
        verified_root_setup(directory, extraction, env["SWCOMPAT_MANAGER_SHA256"])
        staged, _ = verified_manager_engine(directory, extraction, env["SWCOMPAT_SLDIM_SHA256"])
    log_baseline = log_snapshot(prefix)
    detail_baseline = log_snapshot(prefix, details=True)
    report = None
    try:
        from scripts.launch_native_window_binding import binding_session
        session=binding_session(launch_env,observer.resolve()) if bound else nullcontext((launch_env,None))
        policy_session = nullcontext()
        if render_profile == "dxmt_cpu_canvas_foreground":
            with phase("POLICY_PREPARE"):
                policy_wine, policy_prefix, helper, policy_env = browser_policy.checked_inputs(env, sys.platform)
                architecture = analyze_pe(staged).get("architecture")
                if architecture not in {"x86", "x64"}:
                    raise ValueError("Unexpected manager architecture")
                view = "32" if architecture == "x86" else "64"
                policy_session = browser_policy.installed_policy(policy_wine, policy_prefix, helper, policy_env,
                                                                 "installer", view)
        with phase("RELAY"), policy_session, session as (scoped,binding):
            with phase("LAUNCH_START"):
                mode = "--owner-private-staged-delegated" if delegated else "--owner-private-staged-launch"
                p = subprocess.Popen([str(wine), str(launcher.resolve()), mode],
                    cwd=prefix, env=scoped, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, start_new_session=True, bufsize=0)
            report = observe_and_finish(p, observer.resolve(), wine, prefix, scoped, timeout=120,
                                        cleanup_fn=_terminate_private_setup_wineserver, require_census=True,
                                        manager_diagnostics=True, late_capture=True, require_modules=True,
                                        binding=binding, density_diagnostic=bound, require_virtual_census=virtual_enabled,
                                        require_host_family=bound, require_browser_arguments=arguments_enabled)
            report["installer_log_evidence"] = (
                inspect_new_logs(log_baseline, log_snapshot(prefix)) if report.get("cleanup") == "PREFIX_REAPED"
                else {"status": "UNAVAILABLE", "new_summaries": 0, "sample_truncated": False, "indicators": []})
            detail_evidence = (
                inspect_new_logs(detail_baseline, log_snapshot(prefix, details=True))
                if report.get("cleanup") == "PREFIX_REAPED"
                else {"status": "UNAVAILABLE", "new_summaries": 0, "sample_truncated": False, "indicators": []})
            detail_evidence["new_detail_logs"] = detail_evidence.pop("new_summaries")
            report["installer_detail_log_evidence"] = detail_evidence
            if delegated:
                with phase("POST_LAUNCH_DIGEST"):
                    verified_root_setup(directory, extraction, env["SWCOMPAT_MANAGER_SHA256"])
                    verified_manager_engine(directory, extraction, env["SWCOMPAT_SLDIM_SHA256"])
            if bound and (report.get("native_window_binding")!="VERIFIED" or
                          (report.get("identity")=="PASS" and
                           ("native_host_family" not in report or
                            not {"live_root_browser_descendant","browser_host_window","browser_hidden_reason",
                                "initial_browser_host_window","initial_browser_hidden_reason",
                                "initial_browser_ancestor_location","browser_ancestor_location"}.issubset(
                                report.get("owner_module_families",{}))))):
                report["identity"]="NOT_VERIFIED"
    finally:
        if report is None or report.get("cleanup") != "PREFIX_REAPED":
            # Retry only the canonical marked session, never a global kill.
            _terminate_private_setup_wineserver(wine, prefix)
        with phase("STAGED_MEDIA_REMOVAL"):
            staged.unlink(missing_ok=True)
        # The manager may modify or extract files beside itself. Never
        # recursively delete an untrusted tree or upload the disposable prefix.
        try:
            staged.parent.rmdir()
        except OSError:
            pass
    report.update(schema=3, media_verification="SHA256_VERIFIED",
        launch_target=("AUTHENTICATED_DOCUMENTED_SETUP_DELEGATED_SLDIM" if delegated
                       else "AUTHENTICATED_DOCUMENTED_SLDIM_ENGINE"),
        manager_media_verification="WINDOWS_PUBLISHER_AND_CROSS_HOST_SHA256_VERIFIED",
        extraction=extraction,
        msaa_census_status="OBSERVED" if report.get("census") is not None else "NOT_VERIFIED",
        launch_profile_requested={"dxmt": "matched-native-dxmt",
                                  "dxmt_cpu_canvas": "matched-native-dxmt-cpu-canvas",
                                  "dxmt_cpu_canvas_no_dcomp": "matched-native-dxmt-cpu-canvas-no-dcomp",
                                  "dxmt_software": "matched-native-dxmt-browser-software",
                                  "dxmt_cpu_canvas_foreground": "matched-native-dxmt-cpu-canvas-foreground"}[render_profile],
        browser_render_profile_requested=render_profile,
        browser_policy_requested=("HKLM_SLDIM_RENDERING" if render_profile == "dxmt_cpu_canvas_foreground" else "NOT_REQUESTED"),
        browser_policy_adoption=("REQUESTED_FLAGS_OBSERVED" if render_profile == "dxmt_cpu_canvas_foreground" and
                                 report.get("native_browser_arguments") == "ALL_PRESENT" else "NOT_VERIFIED"),
        virtual_accessibility_control=("PASS" if virtual_enabled else "UNAVAILABLE" if bound else "NOT_REQUESTED"),
        browser_runtime_file_control=("PASS" if runtime_file_enabled else "UNAVAILABLE" if bound else "NOT_REQUESTED"),
        macos_onscreen_pixels="NOT_VERIFIED", installation_manager_ui="NOT_VERIFIED",
        full_installation="NOT_VERIFIED", activation="NOT_ATTEMPTED",
        cad_launch="NOT_TESTED", solidworks_compatibility="NOT_DEMONSTRATED")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scoped original installer diagnostic")
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.preflight_only:
            prefix, wine, _, _ = preflight(os.environ)
            with phase("PRE_DOWNLOAD_CLEANUP"):
                if not _terminate_private_setup_wineserver(wine, prefix):
                    raise ValueError("Pinned prefix quiescence unverified")
            print("SWCOMPAT_ORIGINAL_PREFLIGHT=PASS")
            return 0
        report = run(os.environ)
        with phase("REPORT_WRITE"):
            Path("build/solidworks-macos-trial.json").write_text(json.dumps(report, indent=2)+"\n")
        print(json.dumps(report, sort_keys=True))
        return 0 if (report["identity"] == "PASS" and report["cleanup"] == "PREFIX_REAPED"
                     and report["root_exit"] in {"ZERO", "TIMEOUT"}
                     and report["observation"] == "INTERIOR_VARIATION"
                     and report["msaa_census_status"] == "OBSERVED"
                     and (os.environ.get("SWCOMPAT_ROOT_BOUND_WINDOW")!="1" or
                          report.get("native_window_binding")=="VERIFIED")) else 1
    except TrialFailure as exc:
        print("SWCOMPAT_ORIGINAL_FAILURE=" + exc.stage)
        return 1
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        print("SWCOMPAT_ORIGINAL_FAILURE=UNCLASSIFIED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
