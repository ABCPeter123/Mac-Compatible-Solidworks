"""Restart the marked public MFC control prefix and verify a live WebView2 controller."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

REPO = "ABCPeter123/Mac-Compatible-Solidworks"
REF = "refs/heads/experiment/stage10-mfc-host-control"
SAMPLES = tuple(f"{arch}-{host}" for arch in ("x86", "x64") for host in ("direct", "child", "mfc"))


def restart_report(initial, *, confirmed, eligible, quiesce, boot, probe, live_ready):
    result = {"schema": 1, "setup_termination": initial.get("installer_execution"),
              "installer_transaction_confirmed": confirmed,
              "session_quiesced": False, "restart": "NOT_RUN", "live": None,
              "operational_ready": False, "solidworks_compatibility": "NOT_DEMONSTRATED"}
    if not eligible(initial):
        return result
    result["session_quiesced"] = quiesce()
    if result["session_quiesced"]:
        result["restart"] = boot()
        if result["restart"] == "COMPLETED":
            result["live"] = probe()
            result["operational_ready"] = live_ready(result["live"])
    return result


def main() -> int:
    from scripts.netfx481_trial import validate_prefix, wineboot_restart
    from scripts.netfx481_webview2_restart_gate import eligible, live_ready, operational
    from scripts.pinned_prefix_cleanup import quiesce_pinned_clr_prefix
    from scripts.solidworks_runtime_gate import evaluate
    from scripts.webview2_render_gate import load_report
    from scripts.webview2_runtime_trial import probe, snapshot, wine_environment

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", choices=SAMPLES, required=True)
    args = parser.parse_args()
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_REPOSITORY") != REPO
            or os.environ.get("GITHUB_REF") != REF or os.environ.get("GITHUB_EVENT_NAME") != "push"):
        raise ValueError("Public host control requires the designated CI branch")
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    prefix = runner / "netfx40-msxml3-prefix"
    wine = runner / "msxml3-wine-build/wiage/bin/wine"
    build = workspace / "build"
    controller = build / "webview2_controller_probe.exe"
    initial_path = build / "wiage-webview-runtime.json"
    output = build / f"{args.sample}-restart.json"
    if (Path.cwd().resolve() != workspace or build.is_symlink() or prefix.is_symlink()
            or wine.is_symlink() or not wine.is_file() or controller.is_symlink() or not controller.is_file()
            or initial_path.is_symlink() or not initial_path.is_file()
            or output.exists() or output.is_symlink()
            or not (prefix / ".swcompat-webview2-disposable").is_file()):
        raise ValueError("Invalid public control paths")
    validate_prefix(prefix)
    initial = load_report(initial_path)
    result = restart_report(initial, confirmed=evaluate(initial)["ready"], eligible=eligible,
        quiesce=lambda: quiesce_pinned_clr_prefix(wine, prefix),
        boot=lambda: wineboot_restart(wine, prefix, timeout=120),
        probe=lambda: snapshot(probe(wine, controller, wine_environment(prefix))),
        live_ready=live_ready)
    output.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="ascii")
    print("Public browser restart", args.sample, json.dumps(result, sort_keys=True))
    return 0 if operational(initial, result) else 1


if __name__ == "__main__":
    raise SystemExit(main())
