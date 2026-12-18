"""Re-probe a previously authenticated browser after native CLR servicing.

Separate persistence evidence from the original setup transaction. Never
convert a failed installer into a successful one or reinstall the runtime.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
from scripts.netfx481_trial import validate_prefix, wineboot_restart
from scripts.pinned_prefix_cleanup import quiesce_pinned_prefix
from scripts.solidworks_runtime_gate import evaluate
from scripts.netfx481_webview2_restart_gate import operational, live_ready
from scripts.webview2_runtime_trial import probe, snapshot, wine_environment
from scripts.webview2_render_gate import load_report


def classify(initial: dict, restart: dict, live: dict) -> dict:
    before = operational(initial, restart)
    return {"schema": 1, "initial_install_verified": evaluate(initial)["ready"],
            "initial_operational_verified": before,
            "live": snapshot(live),
            "persistent_controller": before and live_ready(live),
            "solidworks_compatibility": "NOT_DEMONSTRATED"}


def controller_timeout(live: dict) -> bool:
    """Retry only the observed completed controller deadline, not setup errors."""
    return (live.get("probe_result") == "COMPLETE"
            and live.get("runtime_discovery") == "VERSION_FOUND"
            and live.get("environment_creation") == "READY"
            and live.get("environment_hresult") == "0X00000000"
            and live.get("controller_creation") == "TIMEOUT"
            and live.get("controller_hresult") == "0X800705B4"
            and live.get("controller_created") is False)


def measure(initial: dict, restart: dict, wine: Path, prefix: Path,
            exe: Path, *, retry_timeout: bool = False) -> dict:
    if not operational(initial, restart):
        raise ValueError("Original browser operational restart was not verified")
    env = wine_environment(prefix)
    env.pop("WINEDLLOVERRIDES", None)
    first = probe(wine, exe, env)
    result = classify(initial, restart, first)
    recovery = {"attempted": False, "initial_live": snapshot(first),
                "session_quiesced": False, "restart": "NOT_RUN",
                "live": None}
    if retry_timeout and controller_timeout(first):
        recovery["attempted"] = True
        recovery["session_quiesced"] = quiesce_pinned_prefix(wine, prefix)
        if recovery["session_quiesced"]:
            recovery["restart"] = wineboot_restart(wine, prefix, timeout=120)
            if recovery["restart"] == "COMPLETED":
                second = probe(wine, exe, env)
                recovery["live"] = snapshot(second)
                result = classify(initial, restart, second)
    result["controller_timeout_recovery"] = recovery
    return result


def require_recovery_scope(env, wine, prefix, runner):
    """Only explicitly approved pinned-runtime experiments may retry."""
    scope = (env.get("GITHUB_EVENT_NAME"), env.get("GITHUB_REF"))
    if (env.get("GITHUB_ACTIONS") != "true"
            or env.get("GITHUB_REPOSITORY") != "ABCPeter123/Mac-Compatible-Solidworks"
            or scope not in {
                ("push", "refs/heads/experiment/stage10-authentic-integrated"),
                ("workflow_dispatch", "refs/heads/experiment/stage10-authentic-integrated"),
                ("push", "refs/heads/experiment/stage10-matched-root-integration"),
                ("push", "refs/heads/experiment/stage10-matched-msaa-integration"),
                ("push", "refs/heads/experiment/stage10-bound-matched-integration"),
                ("push", "refs/heads/experiment/stage10-delegated-window-binding"),
            }
            or env.get("WINEMSYNC") != "0"
            or wine != runner / "msxml3-wine-build/wiage/bin/wine"
            or any((prefix / marker).is_symlink() for marker in (
                ".swcompat-webview2-disposable", ".swcompat-solidworks-installer-disposable",
                ".swcompat-netfx481-disposable"))):
        raise ValueError("Unexpected pinned recovery scope")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("wine", "prefix", "probe", "initial", "restart", "output"):
        p.add_argument("--" + key, required=True, type=Path)
    p.add_argument('--retry-controller-timeout', action='store_true',
                   help='One clean pinned-prefix restart after the exact controller timeout')
    a = p.parse_args()
    validate_prefix(a.prefix)
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if (os.name == "nt" or a.prefix.is_symlink()
            or a.prefix.resolve() != runner / "netfx40-msxml3-prefix"
            or not (a.prefix / ".swcompat-webview2-disposable").is_file()
            or a.probe.is_symlink() or not a.probe.is_file()
            or a.probe.name != "webview2_controller_probe.exe"
            or a.output.exists() or a.output.is_symlink()
            or a.output.resolve().is_relative_to(a.prefix.resolve())):
        raise ValueError("Unexpected isolated browser persistence inputs")
    initial = load_report(a.initial)
    restart = load_report(a.restart)
    if a.retry_controller_timeout:
        require_recovery_scope(os.environ, a.wine, a.prefix, runner)
    result = measure(initial, restart, a.wine.resolve(strict=True),
                     a.prefix.resolve(strict=True), a.probe.resolve(strict=True),
                     retry_timeout=a.retry_controller_timeout)
    a.output.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="ascii")
    print("WebView2 post-CLR persistence " + json.dumps(result, sort_keys=True))
    return 0 if result["persistent_controller"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
