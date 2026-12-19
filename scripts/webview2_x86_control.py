"""Architecture-matched synthetic browser control for the authorized CI prefix.

This does not run SOLIDWORKS, modify vendor media, or change browser policy.
A passing x86 controller and native pixel test are not proof of SLDIM UI.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys

from scripts.netfx481_trial import validate_prefix, wineboot_restart
from scripts.pinned_prefix_cleanup import quiesce_pinned_clr_prefix
from scripts.netfx481_webview2_restart_gate import eligible, live_ready
from scripts.solidworks_runtime_gate import evaluate
from scripts.webview2_runtime_trial import probe, snapshot, wine_environment
from scripts.webview2_render_gate import load_report
from scripts.netfx481_webview2_render import run as render

SDK_SHA256 = "90778deb1b77e36292828b4b5833c9255c27533f40e0ddd55891ae718944edc4"
REPO = "ABCPeter123/Mac-Compatible-Solidworks"
REF = "refs/heads/experiment/stage10-authentic-integrated"


def sha256(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Regular artifact required")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require_x86(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Regular x86 PE required")
    with path.open("rb") as stream:
        head = stream.read(64)
        if len(head) != 64 or head[:2] != b"MZ":
            raise ValueError("PE header missing")
        offset = struct.unpack_from("<I", head, 60)[0]
        if not 64 <= offset <= 1024 * 1024:
            raise ValueError("Invalid PE offset")
        stream.seek(offset)
        pe = stream.read(26)
    if (len(pe) != 26 or pe[:4] != b"PE\0\0"
            or struct.unpack_from("<H", pe, 4)[0] != 0x14c
            or struct.unpack_from("<H", pe, 24)[0] != 0x10b):
        raise ValueError("Expected PE32 I386")


def require_scope(env, platform):
    if (platform != "darwin" or env.get("GITHUB_ACTIONS") != "true"
            or env.get("GITHUB_REPOSITORY") != REPO
            or (env.get("GITHUB_EVENT_NAME"),env.get("GITHUB_REF")) not in {
                ("push",REF),("workflow_dispatch",REF),("push","refs/heads/experiment/stage10-bound-matched-integration"),
                ("push","refs/heads/experiment/stage10-delegated-window-binding")}):
        raise ValueError("Unexpected x86 control scope")


def verify_artifacts(build):
    folder = build / "webview-x86"
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Missing x86 artifact directory")
    if sha256(build / "ipd-webview-sdk.zip") != SDK_SHA256:
        raise ValueError("SDK digest mismatch")
    digest_path = folder / "loader.sha256"
    if digest_path.is_symlink() or not digest_path.is_file() or digest_path.stat().st_size > 70:
        raise ValueError("Missing independent loader digest")
    expected = digest_path.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise ValueError("Invalid loader digest")
    if sha256(folder / "WebView2Loader.dll") != expected:
        raise ValueError("Loader digest mismatch")
    for name in ("WebView2Loader.dll", "webview2_controller_probe.exe", "webview2_render_probe.exe"):
        require_x86(folder / name)
    return folder


def control(env, build, *, profile="dxmt", visibility_trial=False):
    require_scope(env, sys.platform)
    if profile not in {"dxmt", "dxmt_cpu_canvas", "dxmt_cpu_canvas_no_dcomp", "dxmt_software", "dxmt_cpu_canvas_foreground"}:
        raise ValueError("Unexpected x86 render profile")
    if visibility_trial and (env.get("GITHUB_REF") not in {
                                 "refs/heads/experiment/stage10-bound-matched-integration",
                                 "refs/heads/experiment/stage10-delegated-window-binding"}
                             or env.get("GITHUB_EVENT_NAME")!="push" or profile!="dxmt"):
        raise ValueError("Visibility lifecycle restricted to matched public DXMT control")
    folder = verify_artifacts(build).resolve(strict=True)
    root = Path(env["RUNNER_TEMP"])
    if root.is_symlink():
        raise ValueError("Linked runner")
    prefix = root.resolve(strict=True) / "netfx40-msxml3-prefix"
    wine = Path(env["SWCOMPAT_WINE"])
    validate_prefix(prefix)
    marker = prefix / ".swcompat-webview2-disposable"
    if marker.is_symlink() or not marker.is_file():
        raise ValueError("Expected disposable browser prefix")
    runtime = load_report(build / "solidworks-webview2-prerequisite.json")
    if not eligible(runtime):
        raise ValueError("Expected authenticated runtime evidence")
    if not quiesce_pinned_clr_prefix(wine, prefix):
        raise ValueError("X86 pre-control quiescence unverified")
    report = {"schema": 1, "host_architecture": "x86", "controller": "NOT_RUN",
              "rendering": "NOT_RUN", "cleanup": "UNVERIFIED",
              "render_profile": profile,
              "solidworks_compatibility": "NOT_DEMONSTRATED"}
    try:
        restart = wineboot_restart(wine, prefix, timeout=120)
        report["restart"] = restart
        if restart == "COMPLETED":
            process_env = wine_environment(prefix)
            process_env.pop("WINEDLLOVERRIDES", None)
            live = snapshot(probe(wine, folder / "webview2_controller_probe.exe", process_env))
            report["live"] = live
            report["controller"] = "PASS" if live_ready(live) else "FAIL"
            if live_ready(live):
                evidence = {"schema": 1, "setup_termination": runtime.get("installer_execution"),
                    "installer_transaction_confirmed": evaluate(runtime)["ready"],
                    "session_quiesced": True, "restart": restart, "live": live,
                    "operational_ready": True, "solidworks_compatibility": "NOT_DEMONSTRATED"}
                result = render(wine, prefix, folder / "webview2_render_probe.exe", runtime,
                    evidence, profile=profile, native_capture=build / "metal_window_capture",
                    visibility_trial=visibility_trial)
                report["rendering"] = result.get("stage9_native_compositor", "NOT_VERIFIED")
                report["native_window_pixels"] = result.get("native_window_pixels", "NOT_VERIFIED")
                if visibility_trial:
                    report["visibility_lifecycle"] = result.get("visibility_lifecycle")
                    report["restored_native_window_pixels"] = result.get("restored_native_window_pixels","NOT_VERIFIED")
                    report["late_native_window_pixels"] = result.get("late_native_window_pixels","NOT_VERIFIED")
    finally:
        report["cleanup"] = "PREFIX_REAPED" if quiesce_pinned_clr_prefix(wine, prefix) else "UNVERIFIED"
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-only", action="store_true")
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--cpu-canvas", action="store_true",
                          help="Isolated x86 software Canvas, with GPU composition retained")
    profiles.add_argument("--cpu-canvas-no-dcomp", action="store_true",
                          help="Isolated x86 CPU Canvas and DirectComposition differential")
    profiles.add_argument("--foreground-cpu-canvas", action="store_true",
                          help="Isolated x86 CPU Canvas and foreground scheduling differential")
    profiles.add_argument("--software-gpu", action="store_true",
                          help="Isolated x86 software rendering differential")
    parser.add_argument("--visibility-lifecycle", action="store_true")
    args = parser.parse_args(argv)
    try:
        require_scope(os.environ, sys.platform)
        build = Path("build")
        verify_artifacts(build)
        if args.verify_only:
            print("SWCOMPAT_X86_SDK_ARTIFACTS=VERIFIED")
            return 0
        profile = ("dxmt_cpu_canvas_foreground" if args.foreground_cpu_canvas else
                   "dxmt_software" if args.software_gpu else
                   "dxmt_cpu_canvas_no_dcomp" if args.cpu_canvas_no_dcomp else
                   "dxmt_cpu_canvas" if args.cpu_canvas else "dxmt")
        result = control(os.environ, build, profile=profile, visibility_trial=args.visibility_lifecycle)
        print("SWCOMPAT_X86_BROWSER " + json.dumps(result, sort_keys=True))
        return 0 if (result["controller"] == "PASS" and result["rendering"] == "PASS"
                     and result.get("native_window_pixels") == "VERIFIED"
                     and result["cleanup"] == "PREFIX_REAPED"
                     and (not args.visibility_lifecycle or (
                         (result.get("visibility_lifecycle") or {}).get("outcome")=="PASS"
                         and result.get("late_native_window_pixels")=="VERIFIED"
                         and result.get("restored_native_window_pixels")=="VERIFIED"))) else 1
    except (ValueError, OSError, KeyError):
        print("SWCOMPAT_X86_BROWSER=CONTROL_FAILED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
