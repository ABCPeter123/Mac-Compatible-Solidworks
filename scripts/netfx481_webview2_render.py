"""Run the existing synthetic browser render control in the verified IPD prefix.

No private installer, user navigation, browser security flags, or screenshot
artifacts. Classify the same public DOM/Canvas/layout/GDI proof as the older
independent WebView2 workflow, without inventing pixel evidence.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from scripts.netfx481_trial import validate_prefix, wineboot_restart
from scripts.netfx40_legacy import _terminate_private_setup_wineserver
from scripts.netfx481_webview2_restart_gate import operational
from scripts import webview2_render_report as render
from scripts import webview2_canvas_report as canvas
from scripts import webview2_layout_report as layout
from scripts import webview2_gdi_report as gdi
from scripts.webview2_render_gate import classify, load_report

# Only local synthetic HTML. No sandbox, origin, certificate or security
# switches; no flags are inherited by the private installer.
PROFILES = {
    "default": (),
    "focus": (),
    "dxmt": (),
    # Keep GPU composition enabled; isolate accelerated Canvas and DComp separately.
    "dxmt_cpu_canvas": ("--disable-accelerated-2d-canvas",),
    "dxmt_cpu_canvas_no_dcomp": ("--disable-accelerated-2d-canvas", "--disable-direct-composition"),
    "dxmt_software": ("--disable-gpu", "--disable-gpu-compositing", "--disable-accelerated-2d-canvas"),
    "foreground": ("--disable-background-timer-throttling", "--disable-renderer-backgrounding",
                   "--disable-backgrounding-occluded-windows"),
    "software_foreground": ("--disable-gpu", "--disable-gpu-compositing",
                            "--disable-features=Vulkan", "--disable-background-timer-throttling",
                            "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows"),
}


def measure(log: str, exit_code: int, screenshot: bytes | None, runtime: dict, *, restart: dict | None = None) -> dict:
    return classify(runtime, render.summarize(log, exit_code, screenshot),
                    gdi.summarize(log), canvas.summarize(log), layout.summarize(log),
                    operational_restart=restart)


def run(wine: Path, prefix: Path, probe: Path, runtime: dict, restart: dict, *, profile: str = "default") -> dict:
    validate_prefix(prefix)
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if (os.name == "nt" or prefix.is_symlink()
            or prefix.resolve() != root / "netfx40-msxml3-prefix"
            or wine.is_symlink() or not wine.is_file() or not os.access(wine, os.X_OK)
            or probe.is_symlink() or not probe.is_file()
            or probe.name != "webview2_render_probe.exe"
            or probe.resolve().is_relative_to(prefix.resolve())
            or not (prefix / ".swcompat-webview2-disposable").is_file()
            or not operational(runtime, restart)):
        raise ValueError("Verified same-prefix browser control inputs required")
    loader = probe.parent / "WebView2Loader.dll"
    if loader.is_symlink() or not loader.is_file():
        raise ValueError("Pinned SDK loader required")
    # The existing probe emits a fixed PNG name in its current directory.
    # Isolate it from all workflow artifacts, and remove it even on failure.
    env = os.environ.copy()
    env.pop("WINEDLLOVERRIDES", None)
    env.pop("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", None)
    env.pop("SWCOMPAT_SYNTHETIC_FOCUS", None)
    env.pop("SWCOMPAT_SYNTHETIC_CPU_CANVAS", None)
    if profile in ("dxmt_software", "dxmt_cpu_canvas", "dxmt_cpu_canvas_no_dcomp"):
        env["SWCOMPAT_SYNTHETIC_CPU_CANVAS"] = "1"
    if profile == "focus":
        env["SWCOMPAT_SYNTHETIC_FOCUS"] = "1"
    if profile not in PROFILES:
        raise ValueError("Unknown bounded synthetic render profile")
    if PROFILES[profile]:
        env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = " ".join(PROFILES[profile])
    env.update(WINEPREFIX=str(prefix.resolve()), WINEARCH="win64", WINEDEBUG="-all")
    if profile.startswith("dxmt"):
        # Diagnostic only, with the authenticated built-in DXMT files in this prefix.
        env["WINEDLLOVERRIDES"] = "d3d11,dxgi,d3d10core,winemetal=b"
        env["WINEDEBUG"] = "-all,err+dcomp,warn+dcomp,err+d2d,err+module"
        env["DXMT_LOG_LEVEL"] = "info"
    with tempfile.TemporaryDirectory(prefix="swcompat-ipd-webview-") as directory:
        scratch = Path(directory)
        with tempfile.TemporaryFile() as output:
            try:
                result = subprocess.run([str(wine.resolve()), str(probe.resolve())],
                                        cwd=scratch, env=env, stdin=subprocess.DEVNULL,
                                        stdout=output, stderr=subprocess.STDOUT,
                                        timeout=240, check=False)
                code = result.returncode
            except (OSError, subprocess.TimeoutExpired):
                # Incomplete output can never establish a completed browser test.
                code = 124
            output.seek(0)
            raw = output.read(render.MAX_LOG_BYTES + 1)
        if len(raw) > render.MAX_LOG_BYTES:
            raw = b""
        png = scratch / "swcompat-webview2-preview.png"
        screenshot = None
        if not png.is_symlink() and png.is_file():
            with png.open("rb") as stream:
                screenshot = stream.read(render.MAX_PNG_BYTES + 1)
        log = raw.decode("utf-8-sig", errors="replace")
        result = measure(log, code, screenshot, runtime, restart=restart)
        # Fixed markers only; no browser output, content, paths or screenshots.
        allowed = {"POSITION": {"PASS","FAIL"}, "FOCUS": {"PASS","FAIL"},
                   "HWND": {"VISIBLE","HIDDEN"}, "FOREGROUND": {"YES","NO"},
                   "CONTROLLER": {"VISIBLE","HIDDEN","UNKNOWN"},
                   "PAGE": {"VISIBLE","NOT_VERIFIED"}, "CPU_CANVAS": {"PASS","FAIL"}, "CANVAS_MODE": {"CPU_REQUESTED","DEFAULT"}}
        for line in log.splitlines():
            if line.startswith("SWCOMPAT_WV2_HOST_") and "=" in line:
                key, value = line.removeprefix("SWCOMPAT_WV2_HOST_").split("=",1)
                if key in allowed and value in allowed[key]:
                    print("Synthetic host", profile, key, value)
        if profile.startswith("dxmt"):
            signatures = {"DXMT": ("DXMT:", "dxmt:"), "CROSS_PROCESS_WINDOW": ("cross-process swapchain not supported yet",),
                          "COMPOSITION_UNIMPLEMENTED": ("Not implemented",), "METAL_VIEW_FAILURE": ("Failed to create metal view",)}
            signatures.update({
                "IOSURFACE_BRIDGE": ("SWCOMPAT_IOSURFACE_BRIDGE_LOAD=PASS",),
                "IOSURFACE_EXPORT": ("SWCOMPAT_IOSURFACE_EXPORT=PASS",),
                "IOSURFACE_IMPORT": ("SWCOMPAT_IOSURFACE_IMPORT=PASS",),
                "IOSURFACE_EXPORT_DESCRIPTOR_REJECTED": ("SWCOMPAT_IOSURFACE_EXPORT_DESCRIPTOR=FAIL",),
                "IOSURFACE_IMPORT_DESCRIPTOR_REJECTED": ("SWCOMPAT_IOSURFACE_IMPORT_DESCRIPTOR=FAIL",),
                "IOSURFACE_TEXTURE_FAILURE": ("SWCOMPAT_IOSURFACE_EXPORT_TEXTURE=FAIL", "SWCOMPAT_IOSURFACE_IMPORT_TEXTURE=FAIL"),
                "IOSURFACE_PORT_FAILURE": ("SWCOMPAT_IOSURFACE_PORT=FAIL", "SWCOMPAT_IOSURFACE_LOOKUP=FAIL"),
                "COMPOSITION_CPU_TRANSFER": ("SWCOMPAT composition CPU readback PASS.",),
            })
            for key, patterns in signatures.items():
                print("Synthetic DXMT evidence", key, "OBSERVED" if any(p in log for p in patterns) else "NOT_OBSERVED")
        for line in log.splitlines():
            if line.startswith("SWCOMPAT_WV2_RENDER_HRESULT=") and render.HRESULT.fullmatch(line.split("=",1)[1]):
                print("Synthetic browser HRESULT", profile, line.split("=",1)[1])
        _, stage, _, _ = render.parse_markers(log, code)
        print("Synthetic browser stage", profile, stage, "exit", code)
        # Do not let a timed-out process accidentally meet the known capture
        # blocker exception using partial markers. No onward licensed launch.
        if code == 124:
            result = measure("", code, None, runtime, restart=restart)
        return result


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("wine", "prefix", "probe", "runtime", "restart", "output"):
        p.add_argument("--" + key, required=True, type=Path)
    p.add_argument("--synthetic-dxmt-software", action="store_true", help="Diagnostic synthetic browser software rendering on DXMT prefix")
    p.add_argument("--synthetic-dxmt-profile", choices=("dxmt_cpu_canvas", "dxmt_cpu_canvas_no_dcomp"), help="Synthetic GPU compositor isolation; not a deployment setting")
    p.add_argument("--synthetic-dxmt", action="store_true", help="Only authenticated disposable DXMT synthetic control")
    p.add_argument("--synthetic-focus", action="store_true", help="Activate only the synthetic probe window")
    p.add_argument("--compare-compositor-profiles", action="store_true", help="Synthetic diagnostic only; restart Wine between profiles")
    a = p.parse_args()
    if sum(bool(v) for v in (a.synthetic_dxmt_profile, a.synthetic_dxmt, a.synthetic_dxmt_software, a.synthetic_focus, a.compare_compositor_profiles)) > 1:
        p.error("Select one synthetic profile")
    if (a.output.exists() or a.output.is_symlink()
            or a.output.resolve().is_relative_to(a.prefix.resolve())):
        raise ValueError("Fresh external report required")
    runtime, restart = load_report(a.runtime), load_report(a.restart)
    if a.compare_compositor_profiles:
        # Stop old browser instances, including renderer descendants, so a
        # newly selected process-local profile cannot accidentally reuse them.
        # This path is never executed by the licensed launch workflow.
        validate_prefix(a.prefix)
        root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        if (a.prefix.is_symlink() or a.prefix.resolve() != root / "netfx40-msxml3-prefix"
                or not operational(runtime, restart)):
            raise ValueError("Verified disposable prefix required")
        profiles = {}
        for profile in ("foreground", "software_foreground"):
            if not _terminate_private_setup_wineserver(a.wine, a.prefix):
                profiles[profile] = {"session": "SHUTDOWN_FAILED", "result": None}
                break
            state = wineboot_restart(a.wine, a.prefix, timeout=120)
            if state != "COMPLETED":
                profiles[profile] = {"session": state, "result": None}
                break
            profiles[profile] = {"session": state,
                                 "result": run(a.wine, a.prefix, a.probe, runtime, restart, profile=profile)}
        cleaned = _terminate_private_setup_wineserver(a.wine, a.prefix)
        result = {"schema": 1, "profiles": profiles, "final_session_quiesced": cleaned,
                  "solidworks_compatibility": "NOT_DEMONSTRATED"}
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="ascii")
        print("Synthetic compositor differential " + json.dumps(result, sort_keys=True))
        return 0 if (cleaned and len(profiles) == 2
                     and all(v["session"] == "COMPLETED" and v["result"] is not None
                             for v in profiles.values())) else 1
    result = run(a.wine, a.prefix, a.probe, runtime, restart, profile=a.synthetic_dxmt_profile or ("dxmt_software" if a.synthetic_dxmt_software else "dxmt" if a.synthetic_dxmt else "focus" if a.synthetic_focus else "default"))
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="ascii")
    print("Same-prefix WebView2 rendering " + json.dumps(result, sort_keys=True))
    # The existing explicitly known capture blocker is diagnostic only.
    return 0 if result["diagnostic_complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
