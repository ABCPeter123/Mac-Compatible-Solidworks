"""Scoped WebView2 policy diagnostics in the pinned, disposable Wine prefix.

The helper accepts only fixed values and refuses native Windows. The browser
command line is examined inside the synthetic probe and never emitted.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import subprocess
import sys

from scripts.pinned_prefix_cleanup import quiesce_pinned_prefix
from scripts.solidworks_bootstrap_trial import validate_prefix

REPO = "ABCPeter123/Mac-Compatible-Solidworks"
REF = "refs/heads/experiment/stage10-authentic-integrated"
MARKER = ".swcompat-solidworks-installer-disposable"


def checked_inputs(env, platform):
    if (platform != "darwin" or env.get("GITHUB_ACTIONS") != "true"
            or env.get("GITHUB_REPOSITORY") != REPO or env.get("GITHUB_REF") != REF
            or env.get("GITHUB_EVENT_NAME") not in {"push", "workflow_dispatch"}):
        raise ValueError("POLICY_SCOPE")
    runner = Path(env["RUNNER_TEMP"])
    if runner.is_symlink():
        raise ValueError("POLICY_RUNNER")
    runner = runner.resolve(strict=True)
    prefix = runner / "netfx40-msxml3-prefix"
    wine = runner / "msxml3-wine-build/wiage/bin/wine"
    validate_prefix(prefix)
    if (not (prefix / MARKER).is_file() or (prefix / MARKER).is_symlink()
            or Path(env["SWCOMPAT_WINE"]).resolve(strict=True) != wine.resolve(strict=True)
            or wine.is_symlink() or not wine.is_file() or not os.access(wine, os.X_OK)):
        raise ValueError("POLICY_PREFIX")
    helper = Path("build/webview-x86/webview2_render_probe.exe")
    if helper.is_symlink() or not helper.is_file() or helper.resolve().is_relative_to(prefix):
        raise ValueError("POLICY_HELPER")
    process_env = dict(env)
    for key in tuple(process_env):
        if key.startswith(("WEBVIEW2_", "SWCOMPAT_SYNTHETIC_")) or key in {
                "SWCOMPAT_INSTALLER_URL", "SWCOMPAT_INSTALLER_SHA256", "SWCOMPAT_MANAGER_SHA256",
                "SWCOMPAT_SLDIM_SHA256", "WINEDLLOVERRIDES", "WINEDEBUG"}:
            process_env.pop(key, None)
    process_env.update(WINEPREFIX=str(prefix), WINEARCH="win64", WINEDEBUG="-all",
                       WINEDLLOVERRIDES="d3d11,dxgi,d3d10core,winemetal=b")
    return wine, prefix, helper.resolve(), process_env


def helper_digest(helper):
    if helper.is_symlink() or not helper.is_file():
        raise ValueError("POLICY_HELPER")
    with helper.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def invoke(wine, helper, env, *args):
    try:
        result = subprocess.run([str(wine), str(helper), *args], env=env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=100, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("POLICY_PROCESS") from None
    if len(result.stdout) > 65536:
        raise ValueError("POLICY_OUTPUT")
    return result.returncode, result.stdout.splitlines()


def registry(wine, helper, env, action, target, view, expected):
    code, lines = invoke(wine, helper, env, "--policy-registry", action, target, view)
    marker = b"SWCOMPAT_WV2_POLICY_REGISTRY=" + expected.encode("ascii")
    if code != 0 or lines.count(marker) != 1:
        raise ValueError("POLICY_REGISTRY_" + action.upper())


@contextmanager
def installed_policy(wine, prefix, helper, env, target, view):
    """Refuse existing values and remove only the exact value we installed."""
    registry(wine, helper, env, "status", target, view, "ABSENT")
    registry(wine, helper, env, "set", target, view, "SET")
    try:
        registry(wine, helper, env, "verify", target, view, "MATCH")
        yield
    finally:
        # Stop only this pinned prefix before and after removing its policy.
        stopped = quiesce_pinned_prefix(wine, prefix)
        try:
            registry(wine, helper, env, "remove", target, view, "REMOVED")
        finally:
            stopped_after = quiesce_pinned_prefix(wine, prefix)
        if not stopped or not stopped_after:
            raise ValueError("POLICY_CLEANUP")


def control(env):
    wine, prefix, helper, process_env = checked_inputs(env, sys.platform)
    x64_probe = Path("build/webview2_render_probe.exe")
    if x64_probe.is_symlink() or not x64_probe.is_file() or x64_probe.resolve().is_relative_to(prefix):
        raise ValueError("POLICY_HELPER")
    if not quiesce_pinned_prefix(wine, prefix):
        raise ValueError("POLICY_INITIAL_CLEANUP")
    try:
        for view, probe in (("32", helper), ("64", x64_probe.resolve())):
            for target, expected in (("control-base", b"ABSENT"), ("control-test", b"PRESENT")):
                with installed_policy(wine, prefix, helper, process_env, target, view):
                    code, lines = invoke(wine, probe, process_env, "--policy-self-test")
                    if lines.count(b"SWCOMPAT_WV2_POLICY_TOKEN=ELEVATED") != 1:
                        raise ValueError("POLICY_SYNTHETIC_TOKEN")
                    if code != 0 or lines.count(b"SWCOMPAT_WV2_POLICY_ARGUMENT=" + expected) != 1:
                        raise ValueError("POLICY_SYNTHETIC_ARGUMENT")
            print("SWCOMPAT_WV2_POLICY_CONTROL_" + view + "=PASS")
    finally:
        if not quiesce_pinned_prefix(wine, prefix):
            raise ValueError("POLICY_CLEANUP")
    return helper_digest(helper)


def main():
    try:
        digest = control(os.environ)
        with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as output:
            output.write("SWCOMPAT_WINE_WEBVIEW2_POLICY_CONTROL=PASS\n")
            output.write("SWCOMPAT_WEBVIEW2_POLICY_HELPER_SHA256=" + digest + "\n")
        print("SWCOMPAT_WINE_WEBVIEW2_POLICY_CONTROL=PASS")
        return 0
    except (OSError, ValueError, KeyError) as exc:
        stages = {"POLICY_SCOPE", "POLICY_RUNNER", "POLICY_PREFIX", "POLICY_HELPER",
                  "POLICY_PROCESS", "POLICY_OUTPUT", "POLICY_REGISTRY_STATUS", "POLICY_REGISTRY_SET",
                  "POLICY_REGISTRY_VERIFY", "POLICY_REGISTRY_REMOVE", "POLICY_CLEANUP",
                  "POLICY_INITIAL_CLEANUP", "POLICY_SYNTHETIC_TOKEN", "POLICY_SYNTHETIC_ARGUMENT"}
        stage = str(exc)
        print("SWCOMPAT_WV2_POLICY_CONTROL_STAGE=" + (stage if stage in stages else "INPUT_UNAVAILABLE"))
        print("SWCOMPAT_WINE_WEBVIEW2_POLICY_CONTROL=UNVERIFIED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
