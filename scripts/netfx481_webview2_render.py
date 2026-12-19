"""Run the existing synthetic browser render control in the verified IPD prefix.

No private installer, user navigation, browser security flags, or screenshot
artifacts. Classify the same public DOM/Canvas/layout/GDI proof as the older
independent WebView2 workflow, without inventing pixel evidence.
"""
from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from scripts.webview2_synthetic_shape import parse_synthetic_shape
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
FOREGROUND_SCHEDULING = ("--disable-background-timer-throttling", "--disable-renderer-backgrounding",
                         "--disable-backgrounding-occluded-windows")

PROFILES = {
    "default": (),
    "focus": (),
    "dxmt": (),
    # Keep GPU composition enabled; isolate accelerated Canvas and DComp separately.
    "dxmt_cpu_canvas": ("--disable-accelerated-2d-canvas",),
    "dxmt_cpu_canvas_foreground": ("--disable-accelerated-2d-canvas",) + FOREGROUND_SCHEDULING,
    "dxmt_cpu_canvas_no_dcomp": ("--disable-accelerated-2d-canvas", "--disable-direct-composition"),
    "dxmt_software": ("--disable-gpu", "--disable-gpu-compositing", "--disable-accelerated-2d-canvas"),
    "foreground": FOREGROUND_SCHEDULING,
    "software_foreground": ("--disable-gpu", "--disable-gpu-compositing",
                            "--disable-features=Vulkan", "--disable-background-timer-throttling",
                            "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows"),
}


def measure(log: str, exit_code: int, screenshot: bytes | None, runtime: dict, *, restart: dict | None = None) -> dict:
    return classify(runtime, render.summarize(log, exit_code, screenshot),
                    gdi.summarize(log), canvas.summarize(log), layout.summarize(log),
                    operational_restart=restart)


NATIVE_RESULTS = {"MATCH", "NO_MATCH", "NOT_FOUND", "CAPTURE_FAILED", "PERMISSION_UNAVAILABLE"}

def native_result(raw: bytes, code: int) -> str:
    if code != 0 or len(raw) > 65536:
        return "OBSERVER_FAILED"
    values = [s.removeprefix("SWCOMPAT_NATIVE_WINDOW=") for s in
              raw.decode("ascii", errors="replace").splitlines()
              if s.startswith("SWCOMPAT_NATIVE_WINDOW=")]
    return values[0] if len(values)==1 and values[0] in NATIVE_RESULTS else "OBSERVER_FAILED"

# Bounded, fixed diagnostic categories. No raw process data or traces.
DCOMP_EVENTS = ("DEVICE1", "DEVICE2", "DEVICE3", "TARGET", "COMMIT", "COMPOSITE",
                "WAIT_COMMIT", "FRAME_STATS", "SURFACE_HANDLE", "SURFACE_HWND",
                "SHARED_VISUAL", "SET_CONTENT", "SET_ROOT", "DEVICE3_QI", "DEVICE3_EFFECT_UNSUPPORTED",
                "DEVICE3_FACTORY_DESKTOP", "DEVICE3_FACTORY_V1", "DEVICE3_FACTORY_REJECTED",
                "CREATE_VISUAL", "CREATE_SURFACE_FACTORY", "CREATE_SURFACE", "CREATE_VIRTUAL_SURFACE",
                "ADD_VISUAL", "SET_CLIP", "SET_TRANSFORM", "SET_CLIP_OBJECT", "CLIP_CLEAR", "CLIP_OBJECT_UNSUPPORTED",
                "PUBLISHED_FRAME_ACQUIRED", "COPY_ONLY_TRANSFER_OK", "COPY_ONLY_TRANSFER_FAILED",
                "VISUAL_TREE_RETAIN", "SET_OFFSET_X", "SET_OFFSET_Y", "SET_TRANSFORM_OBJECT",
                "SET_COMPOSITE_MODE", "SET_OPACITY_MODE", "SET_EFFECT", "TRANSFORM_CLEAR",
                "TRANSFORM_OBJECT_UNSUPPORTED", "READBACK_FOREIGN_ROOT", "READBACK_LOCAL_ROOT",
                "READBACK_TARGET_HIDDEN", "READBACK_CLIP_EMPTY", "READBACK_DC_FAILED",
                "CHILD_ROUTE_REJECTED", "CHILD_GEOMETRY_REJECTED", "CHILD_SUBSIZE_FRAME",
                "CHILD_SECTION_FAILED", "CHILD_RECEIVER_FAILED", "CHILD_ROOT_MISMATCH",
                "CHILD_TARGET_HIDDEN", "CHILD_OWNER_MISMATCH", "CHILD_ANCESTOR_MISSING",
                "CHILD_THIRD_PROCESS", "CHILD_ANCESTOR_HIDDEN", "CHILD_DEPTH_LIMIT",
                "READBACK_UNLOCK_BEFORE_DELIVERY", "READBACK_UNLOCK_BEFORE_GDI",
                "CHILD_DELIVERY_TIMEOUT", "CHILD_DELIVERY_DENIED", "CHILD_DELIVERY_FAILED",
                "CHILD_DELIVERY_UNACKNOWLEDGED", "READBACK_TREE_UNLOCK_BEFORE_DELIVERY",
                "CHILD_DELIVERY_BATCH_FULL",
                "CHILD_RECV_ROUTE",
                "CHILD_RECV_ROOT_DATA",
                "CHILD_RECV_ROOT_SURFACE",
                "CHILD_RECV_SECTION_QUERY",
                "CHILD_RECV_SECTION_MAP",
                "CHILD_RECV_SECTION_SIZE",
                "CHILD_RECV_HEADER",
                "CHILD_RECV_BOUNDS",
                "CHILD_RECV_GEOMETRY",
                "CHILD_RECV_SOURCE_DC",
                "CHILD_RECV_BITMAP",
                "CHILD_RECV_SELECT",
                "CHILD_RECV_REVALIDATE",
                "CHILD_RECV_DEST_DC",
                "CHILD_RECV_CLIP",
                "CHILD_RECV_BLEND",
                "CHILD_RECV_RETURN_OK",
                "CHILD_RECV_ENTER", "CHILD_ROOT_SURFACE_FLUSH_CALLED",
                "CHILD_ROOT_SURFACE_MISSING", "OFFSET_Y_ZERO", "OFFSET_Y_UNSUPPORTED", "MATRIX_IDENTITY", "MATRIX_UNSUPPORTED",
                "CONTENT_SWAPCHAIN_DEVICE_FAILED", "CONTENT_SURFACE_DEVICE_FAILED", "CONTENT_SURFACE_UNSUPPORTED", "CONTENT_TYPE_UNSUPPORTED", "CONTENT_D2D_DEVICE_FAILED", "CONTENT_D2D_CONTEXT_FAILED", "CONTENT_D2D_INTEROP_FAILED", "CONTENT_ATTACHED", "CONTENT_CLEARED",
                "MATRIX_TRANSLATION_INTEGRAL", "MATRIX_TRANSLATION_FRACTIONAL", "MATRIX_SCALE_POSITIVE", "MATRIX_AXIS_NONPOSITIVE", "MATRIX_AFFINE_OTHER", "MATRIX_OUT_OF_RANGE", "MATRIX_AXIS_ACCEPTED", "MATRIX_RASTERIZED", "MATRIX_RASTER_REJECTED", "MATRIX_AXIS_SMALL_SCALE", "MATRIX_AXIS_LARGE_SCALE", "MATRIX_AXIS_LARGE_TRANSLATION")
DXGI_EVENTS = ("FACTORY_ENTRY", "FACTORY_QI_UNSUPPORTED", "HWND_DEVICE_UNSUPPORTED", "COMPOSITION_CREATE", "COMPOSITION_NONZERO_FLAGS",
               "COMPOSITION_BUFFER_COUNT", "COMPOSITION_SWAP_EFFECT", "COMPOSITION_SCALING",
               "COMPOSITION_ZERO_SIZE", "COMPOSITION_ALPHA", "COMPOSITION_CREATE_OK",
               "COMPOSITION_CREATE_UNSUPPORTED", "COMPOSITION_CREATE_INVALID",
               "COMPOSITION_CREATE_OTHER_FAILURE", "HWND_CREATE", "HWND_CREATE_INVALID",
               "HWND_CREATE_OK", "HWND_CREATE_FAILURE",
               "COMPOSITION_OUTPUT_RESTRICTION", "COMPOSITION_STEREO", "COMPOSITION_SAMPLE_DESC",
               "COMPOSITION_NO_RENDER_TARGET_USAGE", "COMPOSITION_SHADER_ONLY", "COMPOSITION_ZERO_USAGE", "COMPOSITION_OTHER_USAGE",
               "COMPOSITION_DEVICE_QUERY_FAILED", "COMPOSITION_TEXTURE_INIT_FAILED",
               "COMPOSITION_MULTITHREAD_QUERY_FAILED", "COMPOSITION_MULTITHREAD_PROTECTION_FAILED",
               "SWAPCHAIN3_QI", "SWAPCHAIN_QI_UNSUPPORTED", "SWAPCHAIN_FRONT_BUFFER_OK",
               "SWAPCHAIN_PRESENT_OK", "SWAPCHAIN_PRESENT_FAILED", "SWAPCHAIN_DIRTY_PRESENT",
               "SWAPCHAIN_DIRTY_PRESENT_OK", "SWAPCHAIN_DIRTY_PRESENT_FAILED")

VISIBILITY_PHASES = ("BASELINE", "CONTROLLER_HIDDEN", "CONTROLLER_RESTORED",
                     "PARENT_HIDDEN", "PARENT_RESTORED")


def visibility_lifecycle(log: str) -> dict | None:
    """Bounded synthetic observations only; not proof of post-restore pixels."""
    prefix = "SWCOMPAT_WV2_VISIBILITY_PHASE="
    rows = [line for line in log.splitlines() if line.startswith(prefix)]
    if len(rows) != len(VISIBILITY_PHASES):
        return None
    phases = {}
    for expected, line in zip(VISIBILITY_PHASES, rows):
        match = re.fullmatch(prefix + r"([A-Z_]+),(VISIBLE|HIDDEN),(VISIBLE|HIDDEN|UNKNOWN),"
                             r"(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),([01])", line)
        if not match or match[1] != expected:
            return None
        total, visible, self_hidden, ancestor_hidden, unknown, incomplete = map(int, match.groups()[3:])
        if total > 128 or total != visible+self_hidden+ancestor_hidden+unknown:
            return None
        phases[expected] = dict(host=match[2], controller=match[3], total=total,
                                visible=visible, self_style_unset=self_hidden,
                                ancestor_visibility=ancestor_hidden, unknown=unknown,
                                incomplete=bool(incomplete))
    def status(key):
        matches = [line.removeprefix(key) for line in log.splitlines() if line.startswith(key)]
        return matches[0] if len(matches)==1 and matches[0] in {"PASS","FAIL"} else None
    outcome = status("SWCOMPAT_WV2_VISIBILITY_LIFECYCLE=")
    dom = status("SWCOMPAT_WV2_VISIBILITY_RESTORED_DOM=")
    if outcome is None or dom is None:
        return None
    expected_states = (("VISIBLE","VISIBLE"),("VISIBLE","HIDDEN"),("VISIBLE","VISIBLE"),
                       ("HIDDEN",None),("VISIBLE","VISIBLE"))
    consistent = all(phases[name]["host"]==host and phases[name]["controller"]!="UNKNOWN"
                     and (controller is None or phases[name]["controller"]==controller)
                     for name,(host,controller) in zip(VISIBILITY_PHASES,expected_states))
    if outcome=="PASS" and (not consistent or dom!="PASS"):
        return None
    return dict(phases=phases, restored_dom=dom, outcome=outcome)


def compositor_evidence(log: str) -> dict:
    topology = None
    rows = re.findall(r"^SWCOMPAT_WV2_HOST_TOPOLOGY=(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),([01])\r?$", log, re.M)
    if len(rows)==1:
        total, foreign, visible, chrome, nested, empty, truncated = map(int, rows[0])
        if total<=128 and foreign<=total and visible<=foreign and nested<=foreign and chrome<=total and empty<=total:
            topology = dict(total=total, foreign=foreign, visible_foreign=visible,
                            chrome=chrome, nested_foreign=nested, empty=empty, truncated=bool(truncated))
    exact_visibility = None
    exact_rows = re.findall(r"^SWCOMPAT_WV2_HOST_EXACT_VISIBILITY=(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),([01])\r?$", log, re.M)
    if len(exact_rows)==1 and topology is not None:
        total, visible, self_hidden, ancestor_hidden, unknown, incomplete = map(int, exact_rows[0])
        if (total<=topology["chrome"] and total==visible+self_hidden+ancestor_hidden+unknown
                and (not topology["truncated"] or incomplete)):
            exact_visibility = dict(total=total, visible=visible, self_style_unset=self_hidden,
                                    ancestor_visibility=ancestor_hidden, unknown=unknown,
                                    incomplete=bool(incomplete))
    timers = re.findall(r"^SWCOMPAT_WV2_HOST_JS_TIMERS=(TICKED|NOT_VERIFIED)\r?$", log, re.M)
    observed = set(re.findall(r"SWCOMPAT_DCOMP_API=([A-Z0-9_]+)\.", log))
    dxgi_observed = set(re.findall(r"SWCOMPAT_DXGI_API=([A-Z0-9_]+)\.", log))
    return {"window_topology": topology,
            "exact_browser_visibility": exact_visibility,
            "visibility_lifecycle": visibility_lifecycle(log),
            "javascript_timers": timers[0] if len(timers)==1 else "UNKNOWN",
            "dcomp_calls": [key for key in DCOMP_EVENTS if key in observed],
            "dxgi_calls": [key for key in DXGI_EVENTS if key in dxgi_observed],
            "owner_transfer": "OBSERVED" if "SWCOMPAT foreign child transfer PASS." in log else "NOT_OBSERVED"}

NATIVE_READY = b"SWCOMPAT_WV2_HOST_NATIVE_READY=YES"
NATIVE_STAGES = {"PREFLIGHT", "ENUMERATION", "WINDOW_FOUND", "CAPTURE_REQUEST",
                 "PIXEL_READBACK", "CAPTURE_ERROR", "INVALID_GEOMETRY",
                 "PAGE_COLORS_PRESENT", "PAGE_COLORS_ABSENT", "PAGE_COLORS_PARTIAL"}

def native_ready(raw: bytes) -> bool:
    return len(raw) <= render.MAX_LOG_BYTES and raw.splitlines().count(NATIVE_READY) == 1

def native_late_ready(raw: bytes) -> bool:
    if not native_ready(raw):
        return False
    lines = raw.splitlines()
    late = b"SWCOMPAT_WV2_HOST_NATIVE_LATE_READY=YES"
    return lines.count(late) == 1 and lines.index(NATIVE_READY) < lines.index(late)

RESTORED_READY = b"SWCOMPAT_WV2_HOST_NATIVE_RESTORED_READY=YES"
VISIBILITY_BEGIN = b"SWCOMPAT_WV2_VISIBILITY_BEGIN=YES"

PRESENT_PHASES = (
    ("early", NATIVE_READY),
    ("pre_gdi", b"SWCOMPAT_WV2_HOST_NATIVE_PRE_GDI_READY=YES"),
    ("post_gdi", b"SWCOMPAT_WV2_HOST_NATIVE_POST_GDI_READY=YES"),
    ("late", b"SWCOMPAT_WV2_HOST_NATIVE_LATE_READY=YES"),
)

def presentation_phase_ready(raw: bytes, phase: str) -> bool:
    """Reject missing, duplicate, out-of-order, and superseded phases."""
    if len(raw) > render.MAX_LOG_BYTES:
        return False
    lines = raw.splitlines()
    positions = []
    for name, marker in PRESENT_PHASES:
        if lines.count(marker) != 1:
            return False
        positions.append(lines.index(marker))
        if name == phase:
            return (positions == sorted(positions)
                    and not any(m in lines for _, m in PRESENT_PHASES[len(positions):]))
    return False

def restored_capture_ready(raw: bytes) -> bool:
    if len(raw) > render.MAX_LOG_BYTES:
        return False
    lines = raw.splitlines()
    rows = [line for line in lines if line.startswith(b"SWCOMPAT_WV2_VISIBILITY_PHASE=")]
    if len(rows) != len(VISIBILITY_PHASES):
        return False
    ordered = [marker for _, marker in PRESENT_PHASES] + [
        VISIBILITY_BEGIN, *rows, b"SWCOMPAT_WV2_VISIBILITY_RESTORED_DOM=PASS",
        b"SWCOMPAT_WV2_VISIBILITY_LIFECYCLE=PASS", RESTORED_READY]
    if any(lines.count(marker)!=1 for marker in ordered):
        return False
    positions = [lines.index(marker) for marker in ordered]
    if positions != sorted(positions):
        return False
    if sum(line.startswith(b"SWCOMPAT_WV2_VISIBILITY_BEGIN=") for line in lines)!=1:
        return False
    report = visibility_lifecycle(raw.decode("utf-8",errors="replace"))
    return report is not None and report["outcome"]=="PASS"


def phase_compositor_evidence(log: str) -> dict:
    """Fixed first-observed categories by log interval; not per-frame causality."""
    if len(log) > render.MAX_LOG_BYTES:
        return {}
    lines = log.splitlines()
    markers = [marker.decode("ascii") for _, marker in PRESENT_PHASES]
    if any(lines.count(marker) != 1 for marker in markers):
        return {}
    bounds = [lines.index(marker) for marker in markers]
    if bounds != sorted(bounds):
        return {}
    names = ["before_early", "early_to_pre_gdi", "pre_to_post_gdi",
             "post_gdi_to_late", "after_late"]
    points = [-1, *bounds, len(lines)]
    result = {}
    for name, lo, hi in zip(names, points, points[1:]):
        segment = "\n".join(lines[lo+1:hi])
        evidence = compositor_evidence(segment)
        result[name] = {"dcomp_calls": evidence["dcomp_calls"],
                        "dxgi_calls": evidence["dxgi_calls"],
                        "owner_transfer": evidence["owner_transfer"]}
    return result

def gdi_order_verified(log: str, deferred: bool) -> bool:
    lines = log.splitlines()
    mode = "SWCOMPAT_WV2_HOST_GDI_ORDER=" + ("DEFERRED" if deferred else "NORMAL")
    pre = "SWCOMPAT_WV2_HOST_NATIVE_PRE_GDI_READY=YES"
    post = "SWCOMPAT_WV2_HOST_NATIVE_POST_GDI_READY=YES"
    done = "SWCOMPAT_WV2_GDI_PROBE=COMPLETE"
    late = "SWCOMPAT_WV2_HOST_NATIVE_LATE_READY=YES"
    if sum(line.startswith("SWCOMPAT_WV2_HOST_GDI_ORDER=") for line in lines) != 1:
        return False
    expected = [pre, mode, post, done, late] if deferred else [pre, mode, done, post, late]
    return all(lines.count(marker) == 1 for marker in expected) and \
        [lines.index(marker) for marker in expected] == sorted(lines.index(marker) for marker in expected)

def native_stages(raw: bytes) -> list[str]:
    if len(raw) > 65536:
        return []
    # Unique allowlisted stages in first-observed order; never output raw logs.
    return list(dict.fromkeys(s.removeprefix("SWCOMPAT_CAPTURE_STAGE=")
        for s in raw.decode("ascii", errors="replace").splitlines()
        if s.startswith("SWCOMPAT_CAPTURE_STAGE=")
        and s.removeprefix("SWCOMPAT_CAPTURE_STAGE=") in NATIVE_STAGES))

def local_origin_evidence(log: str, requested: str) -> str:
    if requested not in {"inline", "file", "mapped"}:
        return "NOT_VERIFIED"
    markers = [line for line in log.splitlines() if line.startswith("SWCOMPAT_WV2_LOCAL_ORIGIN=")]
    return requested.upper() if markers == ["SWCOMPAT_WV2_LOCAL_ORIGIN=" + requested.upper()] else "NOT_VERIFIED"


def run(wine: Path, prefix: Path, probe: Path, runtime: dict, restart: dict, *, profile: str = "default", native_capture: Path | None = None, defer_gdi: bool = False, visibility_trial: bool = False, local_origin: str = "inline") -> dict:
    if local_origin not in {"inline", "file", "mapped"} or (local_origin != "inline" and (native_capture is None or profile != "dxmt_cpu_canvas_foreground")):
        raise ValueError("Local origins require the bounded synthetic native control")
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
    env.pop("SWCOMPAT_SYNTHETIC_LOCAL_ORIGIN", None)
    if local_origin != "inline":
        env["SWCOMPAT_SYNTHETIC_LOCAL_ORIGIN"] = local_origin
    env.pop("WINEDLLOVERRIDES", None)
    env.pop("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", None)
    env.pop("SWCOMPAT_SYNTHETIC_FOCUS", None)
    env.pop("SWCOMPAT_SYNTHETIC_CPU_CANVAS", None)
    env.pop("SWCOMPAT_SYNTHETIC_NATIVE_CAPTURE", None)
    env.pop("SWCOMPAT_SYNTHETIC_DCOMP_EVIDENCE", None)
    env.pop("SWCOMPAT_SYNTHETIC_PRESENT_PHASES", None)
    env.pop("SWCOMPAT_SYNTHETIC_DEFER_GDI", None)
    env.pop("SWCOMPAT_SYNTHETIC_VISIBILITY_LIFECYCLE", None)
    phase_trial = native_capture is not None and profile in ("dxmt", "dxmt_cpu_canvas", "dxmt_cpu_canvas_foreground", "dxmt_software")
    if visibility_trial:
        if not phase_trial or defer_gdi:
            raise ValueError("Visibility lifecycle requires ordinary synthetic native DXMT phases")
        env["SWCOMPAT_SYNTHETIC_VISIBILITY_LIFECYCLE"] = "1"
    if defer_gdi and not phase_trial:
        raise ValueError("Deferred GDI requires a synthetic native DXMT phase trial")
    if defer_gdi:
        env["SWCOMPAT_SYNTHETIC_DEFER_GDI"] = "1"
    if phase_trial:
        env["SWCOMPAT_SYNTHETIC_PRESENT_PHASES"] = "1"
    if native_capture is not None:
        if (sys.platform != "darwin" or native_capture.is_symlink() or not native_capture.is_file()
                or native_capture.name != "metal_window_capture" or not os.access(native_capture, os.X_OK)
                or native_capture.resolve().is_relative_to(prefix.resolve())):
            raise ValueError("Expected self-authored native capture control on macOS")
        env["SWCOMPAT_SYNTHETIC_NATIVE_CAPTURE"] = "1"
    if profile in ("dxmt_software", "dxmt_cpu_canvas", "dxmt_cpu_canvas_no_dcomp", "dxmt_cpu_canvas_foreground"):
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
        if native_capture is not None:
            env["SWCOMPAT_SYNTHETIC_DCOMP_EVIDENCE"] = "1"
            env["WINEDEBUG"] += ",warn+swcompatframe"
    with tempfile.TemporaryDirectory(prefix="swcompat-ipd-webview-") as directory:
        scratch = Path(directory)
        observers = {}
        phases = ("early", "pre_gdi", "post_gdi", "late") if phase_trial else ("early", "late")
        if visibility_trial:
            phases += ("restored",)
        statuses = dict.fromkeys(phases, "NOT_REQUESTED")
        capture_stages = {phase: [] for phase in phases}
        # Use a runner-local temporary file with independent read handles for
        # readiness polling, so reads cannot move the writer's file offset.
        with tempfile.TemporaryFile() as early_log, tempfile.TemporaryFile() as pre_gdi_log, tempfile.TemporaryFile() as post_gdi_log, tempfile.TemporaryFile() as late_log, tempfile.TemporaryFile() as restored_log, (scratch / "probe-private.log").open("w+b") as output:
            capture_logs = {"early": early_log, "pre_gdi": pre_gdi_log,
                            "post_gdi": post_gdi_log, "late": late_log, "restored": restored_log}
            try:
                command = [str(wine.resolve()), str(probe.resolve())]
                if native_capture is None:
                    result = subprocess.run(command, cwd=scratch, env=env,
                                            stdin=subprocess.DEVNULL, stdout=output,
                                            stderr=subprocess.STDOUT, timeout=240, check=False)
                    code = result.returncode
                else:
                    statuses = dict.fromkeys(statuses, "READY_NOT_OBSERVED")
                    start = time.monotonic()
                    with subprocess.Popen(command, cwd=scratch, env=env, stdin=subprocess.DEVNULL,
                                          stdout=output, stderr=subprocess.STDOUT) as process:
                        try:
                            # Two extra 20-second synthetic capture windows.
                            # Navigation and callback deadlines are unchanged.
                            budget = (390 if visibility_trial else 310) if phase_trial else 270
                            while process.poll() is None and time.monotonic()-start < budget:
                                with (scratch / "probe-private.log").open("rb") as reader:
                                    partial = reader.read(render.MAX_LOG_BYTES + 1)
                                if len(partial) > render.MAX_LOG_BYTES:
                                    break
                                if phase_trial:
                                    lines = partial.splitlines()
                                    for index, (phase, marker) in enumerate(PRESENT_PHASES):
                                        if any(m in lines for _, m in PRESENT_PHASES[index+1:]) or (visibility_trial and (VISIBILITY_BEGIN in lines or RESTORED_READY in lines)):
                                            if statuses[phase] == "READY_NOT_OBSERVED":
                                                statuses[phase] = "PHASE_MISSED"
                                            elif statuses[phase] == "STARTED" and observers[phase].poll() is None:
                                                observers[phase].kill()
                                                observers[phase].wait()
                                                statuses[phase] = "PHASE_OVERLAP"
                                for phase in phases:
                                    ready = (restored_capture_ready(partial) if phase == "restored" else
                                             presentation_phase_ready(partial, phase) if phase_trial else
                                             (native_ready(partial) if phase == "early" else native_late_ready(partial)))
                                    if phase != "restored" and visibility_trial and (VISIBILITY_BEGIN in lines or RESTORED_READY in lines):
                                        ready = False
                                    if statuses[phase] == "READY_NOT_OBSERVED" and ready:
                                        try:
                                            observers[phase] = subprocess.Popen([str(native_capture.resolve()), "--browser-control"],
                                                stdin=subprocess.DEVNULL, stdout=capture_logs[phase], stderr=subprocess.DEVNULL)
                                            statuses[phase] = "STARTED"
                                        except OSError:
                                            statuses[phase] = "OBSERVER_FAILED"
                                if all(v != "READY_NOT_OBSERVED" for v in statuses.values()):
                                    break
                                time.sleep(0.25)
                            code = process.wait(timeout=max(0.1, budget-(time.monotonic()-start)))
                        except (OSError, subprocess.TimeoutExpired):
                            process.kill()
                            process.wait()
                            code = 124
            except (OSError, subprocess.TimeoutExpired):
                code = 124
            finally:
                for phase, observer in observers.items():
                    if statuses[phase] == "PHASE_OVERLAP":
                        continue
                    try:
                        native_code = observer.wait(timeout=5)
                        capture_logs[phase].seek(0)
                        capture_raw = capture_logs[phase].read(65537)
                        statuses[phase] = native_result(capture_raw, native_code)
                    except subprocess.TimeoutExpired:
                        observer.kill()
                        observer.wait()
                        capture_logs[phase].seek(0)
                        capture_raw = capture_logs[phase].read(65537)
                        statuses[phase] = "OBSERVER_TIMEOUT"
                    capture_stages[phase] = native_stages(capture_raw)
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
        shape = parse_synthetic_shape(log)
        if shape is not None:
            result["synthetic_host_shape"] = shape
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
        if native_capture is not None:
            # A matching observer is independent of the browser screenshot API.
            # Require the exact post-DOM marker, a valid bounded probe result,
            # and animation progression for the new Stage 9 acceptance gate.
            ready = log.splitlines().count("SWCOMPAT_WV2_HOST_NATIVE_READY=YES")==1 and code!=124
            # Preserve the early acceptance gate unchanged. Late evidence
            # is reported separately and cannot turn an early failure green.
            native_status = statuses["early"]
            stages = capture_stages["early"]
            result["native_window_pixels"] = "VERIFIED" if ready and native_status=="MATCH" else "NOT_VERIFIED"
            result["native_capture_status"] = native_status
            result["native_capture_stages"] = stages
            late_raf = re.findall(r"^SWCOMPAT_WV2_HOST_LATE_RAF=(TICKED|STALLED|UNKNOWN)\r?$", log, re.M)
            result["late_native_capture_status"] = statuses["late"]
            result["late_native_capture_stages"] = capture_stages["late"]
            result["late_native_window_pixels"] = ("VERIFIED" if code==0 and native_late_ready(raw)
                and result["browser_screenshot_api"]=="VERIFIED" and statuses["late"]=="MATCH" else "NOT_VERIFIED")
            result["late_request_animation_frame"] = late_raf[0] if len(late_raf)==1 else "UNKNOWN"
            if phase_trial:
                pre_raf = re.findall(r"^SWCOMPAT_WV2_HOST_PRE_CANVAS_RAF=(TICKED|STALLED|UNKNOWN)\r?$", log, re.M)
                result["pre_canvas_request_animation_frame"] = pre_raf[0] if len(pre_raf)==1 and code!=124 else "UNKNOWN"
                result["presentation_phase_diagnostics"] = {
                    phase: {"status": statuses[phase], "stages": capture_stages[phase]}
                    for phase in ("pre_gdi", "post_gdi")
                }
                result["gdi_order"] = ("DEFERRED" if defer_gdi else "NORMAL") if gdi_order_verified(log, defer_gdi) and code == 0 else "NOT_VERIFIED"
                result["phase_compositor_evidence"] = phase_compositor_evidence(log) if code == 0 else {}
                print("Synthetic presentation phases", profile, result["gdi_order"],
                      result["pre_canvas_request_animation_frame"],
                      json.dumps(result["presentation_phase_diagnostics"], sort_keys=True))
                print("Synthetic phase compositor evidence", profile,
                      json.dumps(result["phase_compositor_evidence"], sort_keys=True))
            if visibility_trial:
                lifecycle = visibility_lifecycle(log)
                result["restored_native_capture_status"] = statuses["restored"]
                result["restored_native_capture_stages"] = capture_stages["restored"]
                result["restored_native_window_pixels"] = ("VERIFIED" if code==0 and
                    restored_capture_ready(raw) and statuses["restored"]=="MATCH" else "NOT_VERIFIED")
                result["visibility_lifecycle"] = lifecycle
                print("Synthetic restored native pixels", result["restored_native_window_pixels"],
                      statuses["restored"])
            result["compositor_evidence"] = compositor_evidence(log)
            print("Synthetic compositor evidence", profile, json.dumps(result["compositor_evidence"], sort_keys=True))
            print("Synthetic native observer stages", profile, ",".join(stages) or "NONE")
            print("Late native observer", profile, result["late_native_window_pixels"], statuses["late"], ",".join(capture_stages["late"]) or "NONE", result["late_request_animation_frame"])
            result["stage9_native_compositor"] = ("PASS" if result["native_window_pixels"]=="VERIFIED"
                and result["controller_and_dom"]=="PASS" and result["css_layout_hit_testing"]=="PASS"
                and result["request_animation_frame"]=="TICKED" else "NOT_VERIFIED")
            print("Synthetic native browser pixels", profile, result["native_window_pixels"], native_status)
            print("Stage 9 native compositor", profile, result["stage9_native_compositor"])
        result["local_origin"] = local_origin_evidence(log, local_origin)
        if native_capture is not None and result["local_origin"] == "NOT_VERIFIED":
            result["stage9_native_compositor"] = "NOT_VERIFIED"
        return result


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("wine", "prefix", "probe", "runtime", "restart", "output"):
        p.add_argument("--" + key, required=True, type=Path)
    p.add_argument("--synthetic-dxmt-software", action="store_true", help="Diagnostic synthetic browser software rendering on DXMT prefix")
    p.add_argument("--synthetic-dxmt-profile", choices=("dxmt_cpu_canvas", "dxmt_cpu_canvas_no_dcomp", "dxmt_cpu_canvas_foreground"), help="Synthetic GPU compositor isolation; not a deployment setting")
    p.add_argument("--synthetic-dxmt", action="store_true", help="Only authenticated disposable DXMT synthetic control")
    p.add_argument("--synthetic-focus", action="store_true", help="Activate only the synthetic probe window")
    p.add_argument("--compare-compositor-profiles", action="store_true", help="Synthetic diagnostic only; restart Wine between profiles")
    p.add_argument("--native-capture", type=Path, help="Independent exact-title synthetic browser pixel observer (macOS only)")
    p.add_argument("--synthetic-local-origin", choices=("inline", "file", "mapped"), default="inline", help="Self-authored local resource origin control")
    p.add_argument("--defer-gdi-control", action="store_true", help="Synthetic DXMT diagnostic: defer GDI until after the matched observation window")
    a = p.parse_args()
    if a.defer_gdi_control and (a.native_capture is None or not (a.synthetic_dxmt or a.synthetic_dxmt_profile == "dxmt_cpu_canvas")):
        p.error("Deferred GDI requires a synthetic native DXMT phase trial")
    if a.native_capture is not None and a.compare_compositor_profiles:
        p.error("Select a single native capture profile")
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
    result = run(a.wine, a.prefix, a.probe, runtime, restart, profile=a.synthetic_dxmt_profile or ("dxmt_software" if a.synthetic_dxmt_software else "dxmt" if a.synthetic_dxmt else "focus" if a.synthetic_focus else "default"), native_capture=a.native_capture, defer_gdi=a.defer_gdi_control, local_origin=a.synthetic_local_origin)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="ascii")
    print("Same-prefix WebView2 rendering " + json.dumps(result, sort_keys=True))
    # The existing explicitly known capture blocker is diagnostic only.
    if a.native_capture is not None:
        return 0 if result["stage9_native_compositor"]=="PASS" else 1
    return 0 if result["diagnostic_complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
