"""Authorized CI-only original bootstrapper launch, with scoped native evidence.

The enclosing workflow independently authenticates the original publisher on
Windows, checks the same private SHA256 on macOS, and requires all live runtime
gates. This script never enters credentials, accepts terms, or saves pixels.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from scripts.solidworks_bootstrap_trial import launch_environment, validate_prefix
from scripts.solidworks_private_root_stage import stage_private_root
from scripts.private_root_native_relay import observe_and_finish
from scripts.netfx40_legacy import _terminate_private_setup_wineserver

REPO = "ABCPeter123/Mac-Compatible-Solidworks"
REF = "refs/heads/experiment/stage10-authentic-integrated"


def require_scope(env, platform):
    if (platform != "darwin" or env.get("GITHUB_ACTIONS") != "true"
            or env.get("GITHUB_REPOSITORY") != REPO or env.get("GITHUB_REF") != REF
            or env.get("GITHUB_EVENT_NAME") not in {"push", "workflow_dispatch"}
            or env.get("SWCOMPAT_NATIVE_OBSERVATION") != "true"
            or env.get("SWCOMPAT_MATCHED_GRAPHICS") != "true"
            or env.get("SWCOMPAT_ROOT_IDENTITY") != "true"
            or env.get("WINEMSYNC") != "0"):
        raise ValueError("Authorized native observation scope required")
    for gate in ("GRAPHICS", "MANAGED", "ACCELERATED", "CPU", "ROOT", "FINAL"):
        if env.get("SWCOMPAT_" + gate + "_OUTCOME") != "success":
            raise ValueError("Live prerequisite gate not satisfied")


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected regular trusted component")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def require_component(path, expected):
    if not expected or digest(path) != expected.lower():
        raise ValueError("Trusted component checksum mismatch")


def run(env):
    require_scope(env, sys.platform)
    runner = Path(env["RUNNER_TEMP"])
    if runner.is_symlink():
        raise ValueError("Linked runner directory")
    runner = runner.resolve(strict=True)
    prefix = runner / "netfx40-msxml3-prefix"
    validate_prefix(prefix)
    engine = runner / "msxml3-wine-build/wiage"
    native = runner / "wiage-dxmt-build"
    wine = engine / "bin/wine"
    if Path(env["SWCOMPAT_WINE"]).resolve(strict=True) != wine.resolve(strict=True):
        raise ValueError("Unexpected Wine executable")
    for source, dest in (
        ("server/wineserver", "bin/wineserver"),
        ("dlls/ntdll/ntdll.so", "lib/wine/x86_64-unix/ntdll.so"),
        ("dlls/win32u/win32u.so", "lib/wine/x86_64-unix/win32u.so"),
        ("dlls/winemac.drv/winemac.so", "lib/wine/x86_64-unix/winemac.so"),
        ("dlls/dcomp/x86_64-windows/dcomp.dll", "lib/wine/x86_64-windows/dcomp.dll"),
    ):
        require_component(engine / dest, digest(native / source))
    launcher = Path("build/solidworks_installer_ui_probe.exe")
    observer = Path("build/installer_owner_capture")
    require_component(launcher, env.get("SWCOMPAT_ROOT_LAUNCHER_SHA256"))
    require_component(observer, env.get("SWCOMPAT_ROOT_OBSERVER_SHA256"))
    launch_env = launch_environment(env, prefix, "matched-native-dxmt")
    for key in tuple(launch_env):
        if key.startswith("SWCOMPAT_") and (key.endswith("_SHA256") or key.endswith("_URL")
                or key.endswith("_OUTCOME")):
            launch_env.pop(key)
    launch_env.update(SWCOMPAT_SYNTHETIC_PID_MAP="1", SWCOMPAT_PRIVATE_ROOT_LAUNCH="1")
    if not _terminate_private_setup_wineserver(wine, prefix):
        raise ValueError("Pre-launch session cleanup failed")
    staged = stage_private_root(prefix, Path("build/SolidworksSetup.exe"),
        env["SWCOMPAT_INSTALLER_SHA256"], agree_disposable_prefix=True,
        agree_native_observation=True)
    report = None
    try:
        p = subprocess.Popen([str(wine), str(launcher.resolve()), "--owner-private-staged-launch"],
            cwd=prefix, env=launch_env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, start_new_session=True, bufsize=0)
        report = observe_and_finish(p, observer.resolve(), wine, prefix, launch_env, timeout=100)
    finally:
        if report is None or report.get("cleanup") != "PREFIX_REAPED":
            # Retry only the canonical marked session, never a global kill.
            _terminate_private_setup_wineserver(wine, prefix)
        staged.unlink(missing_ok=True)
        # The original bootstrapper may extract files beside itself. Never
        # recursively delete an untrusted tree or upload the disposable prefix.
        try:
            staged.parent.rmdir()
        except OSError:
            pass
    report.update(schema=1, media_verification="SHA256_VERIFIED",
        launch_profile_requested="matched-native-dxmt",
        macos_onscreen_pixels="NOT_VERIFIED", installation_manager_ui="NOT_VERIFIED",
        full_installation="NOT_VERIFIED", activation="NOT_ATTEMPTED",
        cad_launch="NOT_TESTED", solidworks_compatibility="NOT_DEMONSTRATED")
    return report


def main():
    try:
        report = run(os.environ)
        Path("build/solidworks-macos-trial.json").write_text(json.dumps(report, indent=2)+"\n")
        print(json.dumps(report, sort_keys=True))
        return 0 if (report["identity"] == "PASS" and report["cleanup"] == "PREFIX_REAPED"
                     and report["root_exit"] in {"ZERO", "TIMEOUT"}
                     and report["observation"] == "INTERIOR_VARIATION") else 1
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        print("Scoped original installer trial failed preflight or cleanup")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
