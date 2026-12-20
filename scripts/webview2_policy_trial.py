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


STAGES = {"LOADER", "LOADER_EXPORT", "COM", "WINDOW_CLASS", "WINDOW_CREATE", "TEMP_DIRECTORY",
          "ENVIRONMENT_REQUEST", "ENVIRONMENT_TIMEOUT", "ENVIRONMENT_CALLBACK", "CONTROLLER_REQUEST",
          "CONTROLLER_TIMEOUT", "CONTROLLER_CALLBACK", "WEBVIEW_INTERFACE", "CONTROLLER_BOUNDS",
          "CONTROLLER_VISIBLE", "NAVIGATION_HANDLER", "NAVIGATION_REQUEST", "NAVIGATION_TIMEOUT",
          "NAVIGATION_CALLBACK", "SCRIPT_REQUEST", "SCRIPT_TIMEOUT", "SCRIPT_DOM"}


def classify(code, lines, expected):
    if lines.count(b"SWCOMPAT_WV2_POLICY_TOKEN=ELEVATED") != 1:
        return "TOKEN_NOT_ELEVATED" if b"SWCOMPAT_WV2_POLICY_TOKEN=NOT_ELEVATED" in lines else "TOKEN_UNAVAILABLE"
    stages = [x.removeprefix(b"SWCOMPAT_WV2_RENDER_STAGE=").decode("ascii", "replace")
              for x in lines if x.startswith(b"SWCOMPAT_WV2_RENDER_STAGE=")]
    if len(stages) == 1 and stages[0] in STAGES:
        return "PROBE_" + stages[0]
    if b"SWCOMPAT_WV2_POLICY_ARGUMENT=UNAVAILABLE" in lines:
        return "CDP_UNAVAILABLE"
    if code != 0:
        return "PROBE_FAILED"
    if lines.count(b"SWCOMPAT_WV2_POLICY_ARGUMENT=" + expected) != 1:
        return "ARGUMENT_UNVERIFIED"
    return "PASS"



def policy_probes(prefix):
    probes = []
    for view in ("32", "64"):
        probe = Path("build", "webview-policy-" + view, "webview2_render_probe.exe")
        loader = probe.with_name("WebView2Loader.dll")
        if (probe.is_symlink() or not probe.is_file() or probe.resolve().is_relative_to(prefix)
                or loader.is_symlink() or not loader.is_file()):
            raise ValueError("POLICY_HELPER")
        probes.append((view, probe.resolve()))
    return probes


def control(env):
    wine, prefix, helper, process_env = checked_inputs(env, sys.platform)
    probes = policy_probes(prefix)
    if not quiesce_pinned_prefix(wine, prefix):
        raise ValueError("POLICY_INITIAL_CLEANUP")
    try:
        for view, probe in probes:
            for target, expected in (("control-base", b"ABSENT"), ("control-test", b"PRESENT")):
                with installed_policy(wine, prefix, helper, process_env, target, view):
                    code, lines = invoke(wine, probe, process_env, "--policy-self-test")
                    result = classify(code, lines, expected)
                    print("SWCOMPAT_WV2_POLICY_" + view + "_" + target.replace("-", "_").upper() + "=" + result)
                    if result != "PASS":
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
