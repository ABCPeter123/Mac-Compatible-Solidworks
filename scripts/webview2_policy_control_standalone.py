"""Synthetic-only policy test for the isolated Apple Silicon control workflow."""
import os
from pathlib import Path
import re
import sys

from scripts.webview2_policy_trial import installed_policy, invoke, helper_digest
from scripts.wine_browser_launch_trace import synthetic_probe
from scripts.pinned_prefix_cleanup import quiesce_pinned_prefix
from scripts.solidworks_bootstrap_trial import validate_prefix

REF = "refs/heads/experiment/stage10-elevated-policy-control"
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


def main():
    env = os.environ.copy()
    if (sys.platform != "darwin" or env.get("GITHUB_ACTIONS") != "true"
            or env.get("GITHUB_REPOSITORY") != "ABCPeter123/Mac-Compatible-Solidworks"
            or env.get("GITHUB_REF") != REF or env.get("GITHUB_EVENT_NAME") != "push"):
        raise SystemExit("POLICY_SCOPE")
    root = Path(env["RUNNER_TEMP"]).resolve(strict=True)
    prefix = root / "netfx40-msxml3-prefix"
    wine = root / "msxml3-wine-build/wiage/bin/wine"
    validate_prefix(prefix)
    if (not (prefix / ".swcompat-solidworks-installer-disposable").is_file()
            or Path(env["SWCOMPAT_WINE"]).resolve(strict=True) != wine.resolve(strict=True)
            or wine.is_symlink()):
        raise SystemExit("POLICY_PREFIX")
    helper = Path("build/registry_helper.exe").resolve(strict=True)
    probes = {view: Path("build", "policy-" + view, "webview2_render_probe.exe").resolve(strict=True)
              for view in ("32", "64")}
    for p in (helper, *probes.values()):
        helper_digest(p)
    for k in tuple(env):
        if k.startswith(("WEBVIEW2_", "SWCOMPAT_SYNTHETIC_")) or k in {
                "WINEDLLOVERRIDES", "WINEDEBUG", "SWCOMPAT_INSTALLER_URL", "SWCOMPAT_INSTALLER_SHA256"}:
            env.pop(k, None)
    env.update(WINEPREFIX=str(prefix), WINEARCH="win64", WINEDEBUG="-all",
               WINEDLLOVERRIDES="d3d11,dxgi,d3d10core,winemetal=b")
    if not quiesce_pinned_prefix(wine, prefix):
        raise SystemExit("POLICY_INITIAL_CLEANUP")
    try:
        for view, probe in probes.items():
            for target, expected in (("control-base", b"ABSENT"), ("control-test", b"PRESENT")):
                with installed_policy(wine, prefix, helper, env, target, view):
                    if target == "control-test":
                        code, lines, trace = synthetic_probe(wine, probe, env, lambda: quiesce_pinned_prefix(wine, prefix))
                        print("SWCOMPAT_POLICY_TRACE_" + view + "=" + trace, flush=True)
                        if trace != "FLAG_AT_PROCESS_CREATION":
                            raise SystemExit(1)
                    else:
                        code, lines = invoke(wine, probe, env, "--policy-self-test")
                    result = classify(code, lines, expected)
                    print("SWCOMPAT_POLICY_" + view + "_" + target.replace("-", "_").upper() + "=" + result, flush=True)
                    if result != "PASS":
                        raise SystemExit(1)
    finally:
        if not quiesce_pinned_prefix(wine, prefix):
            raise SystemExit("POLICY_CLEANUP")
    print("SWCOMPAT_ELEVATED_POLICY_CONTROL=PASS")


if __name__ == "__main__":
    main()
