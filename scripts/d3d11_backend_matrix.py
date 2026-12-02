"""Bounded backend-specific tests with independent Wine sessions."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
from scripts.netfx40_legacy import _terminate_private_setup_wineserver
from scripts.netfx481_trial import wineboot_restart
from scripts.magevk_backend_trial import main as install_magevk
from scripts.dxmt_macos_trial import main as install_dxmt
from scripts.dxvk_macos_trial import main as install_dxvk

MARKER = re.compile(r"SWCOMPAT_D3D_(?:HARDWARE|WARP|DWM|DCOMP|D2D|FEATURE|OFFSCREEN|D2DOFF|D2DBITMAP|DCOMPSURFACE|DCOMPADAPTER)_(?:CREATE|TARGET|STAGING|MAP|PRESENT|DEVICE_REMOVED|QUERY|LOAD|HARDWARE|WARP|DXGI_DEVICE|VISUAL|FACTORY|SWAPCHAIN|CONTENT|ROOT|RENDER_TARGET|COMMIT|SWAP_DEVICE|CONTEXT|INTEROP|DEVICE_LEVEL|DEVICE1|FL91|FL92|FL93|FL100|FL101|FL110|D2D_DEVICE|SURFACE|BITMAP|BRUSH|DRAW|COPY|COMPOSITION|BEGIN_DRAW|END_DRAW|TEXTURE_INTERFACE)=[0-9A-F]{8}|SWCOMPAT_D3D_(?:HARDWARE|WARP|DCOMP|OFFSCREEN|D2DOFF|D2DBITMAP|DCOMPSURFACE)_(?:TEXTURE|WINDOW)=(?:MATCH|NOT_VERIFIED|NO_MATCH|API_FAILED)|SWCOMPAT_D3D_DCOMPADAPTER_(?:FIRST|UNSUBMITTED|SECOND)=(?:MATCH|NO_MATCH)|SWCOMPAT_D3D_DCOMPADAPTER_RESULT=COMPLETE|SWCOMPAT_D3D_PACING_(?:DEADLINE|NON_SUBMISSION|ORDERED_PIXELS)=(?:PASS|FAIL)|SWCOMPAT_D3D_PACING_RESULT=COMPLETE|SWCOMPAT_D3D_DWM_ENABLED=(?:YES|NO|UNKNOWN)|SWCOMPAT_D3D_PROBE=COMPLETE|SWCOMPAT_D3D_PHASE=(?:OFFSCREEN_BEGIN|OFFSCREEN_COMPLETE|WINDOW_BEGIN|HARDWARE_SWAPCHAIN_BEGIN|WARP_SWAPCHAIN_BEGIN|D2D_BEGIN|D2D_COMPLETE|D2DBITMAP_BEGIN|D2DBITMAP_COMPLETE|NATIVE_CAPTURE_READY|DCOMPSURFACE_BEGIN|DCOMPSURFACE_COMPLETE)")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profiles", nargs="+", choices=("default", "gl", "vulkan_original", "vulkan", "dxmt", "dxvk"), required=True)
    args = parser.parse_args()
    wine = Path(os.environ["SWCOMPAT_WINE"])
    prefix = Path(os.environ["RUNNER_TEMP"]).resolve() / "netfx40-msxml3-prefix"
    all_complete = True
    if len(set(args.profiles)) != len(args.profiles) or (any(x in args.profiles[:-1] for x in ("dxmt", "dxvk"))):
        raise ValueError("Alternative backend must be the last, unique profile")
    # Each completed iteration proves its own shutdown. Do not issue a
    # second -k against an already quiesced Wine server.
    # Start a known session first; initialization can leave an already-exited server.
    if wineboot_restart(wine, prefix) != "COMPLETED":
        raise ValueError("Unable to establish initial isolated graphics session")
    if not _terminate_private_setup_wineserver(wine, prefix):
        raise ValueError("Unable to quiesce initial isolated graphics prefix")
    for profile in args.profiles:
        if profile == "vulkan":
            install_magevk()
            library = Path(os.environ["RUNNER_TEMP"]).resolve() / "magevk-pinned/libMoltenVK.dylib"
            subprocess.run(["lipo", str(library), "-verify_arch", "x86_64"], check=True)
        if profile == "dxmt":
            install_dxmt()
            if os.environ.get("SWCOMPAT_DXMT_IOSURFACE") == "1":
                subprocess.run(["bash", "scripts/build_dxmt_iosurface_bridge.sh"], check=True)
            if os.environ.get("SWCOMPAT_DXMT_PUBLIC_FACTORY") == "1":
                if os.environ.get("SWCOMPAT_DXMT_IOSURFACE") != "1":
                    raise ValueError("Public factory experiment requires verified IOSurface bridge")
                subprocess.run(["bash", "scripts/build_dxmt_composition_factory.sh"], check=True)
        if profile == "dxvk":
            install_dxvk()
        if wineboot_restart(wine, prefix) != "COMPLETED":
            raise ValueError("Unable to restart isolated graphics prefix")
        env = dict(os.environ, WINEPREFIX=str(prefix), WINEARCH="win64", WINEDEBUG="-all,err+winediag,err+wined3d,err+vulkan,err+dcomp,warn+dcomp,err+d2d,warn+d2d")
        env.pop("WINE_D3D_CONFIG", None)
        if profile == "dxmt":
            env["WINEDLLOVERRIDES"] = "d3d11,dxgi,d3d10core,winemetal=b"
        elif profile == "dxvk":
            env["WINEDLLOVERRIDES"] = "d3d11,dxgi,d3d10core=n"
            env["DXVK_LOG_LEVEL"] = "info"
            env["DXVK_LOG_PATH"] = "none"
        elif profile != "default":
            env["WINE_D3D_CONFIG"] = "renderer=" + ("vulkan" if profile.startswith("vulkan") else profile)
        phases = [("offscreen", ["--device-only"]), ("d2d", ["--d2d-only"]), ("d2d_bitmap", ["--d2d-bitmap-only"]), ("dcomp_surface", ["--dcomp-surface-only"]), ("window", [])]
        if profile == "dxmt" and os.environ.get("SWCOMPAT_DXMT_IOSURFACE") == "1":
            phases.insert(-1, ("dcomp_adapter", ["--dcomp-adapter-only"]))
        if profile == "dxmt" and os.environ.get("SWCOMPAT_DXMT_PUBLIC_FACTORY") == "1":
            phases.insert(-1, ("pacing_public", ["--pacing-public"]))
            if os.environ.get("SWCOMPAT_CROSS_PROCESS_CHILD") == "1":
                phases.append(("cross_process_child", []))
                phases.append(("cross_process_nested", ["--nested"]))
                phases.append(("cross_process_copy", ["--nested-copy"]))
                phases.append(("cross_process_three", ["--three-process"]))
                phases.append(("cross_process_scaled", ["--nested-copy"]))
                phases.append(("cross_process_inherited_scale", ["--nested-copy"]))
        for phase, arguments in phases:
            details = 0
            observer = None
            env.pop("SWCOMPAT_NATIVE_CAPTURE", None)
            env.pop("SWCOMPAT_SYNTHETIC_DCOMP_EVIDENCE", None)
            env.pop("SWCOMPAT_FRAME_AUTH_CONTROL", None)
            env.pop("SWCOMPAT_SCALE_CONTROL", None)
            if phase == "cross_process_scaled":
                env["SWCOMPAT_SCALE_CONTROL"] = "1"
            if phase == "cross_process_inherited_scale":
                env["SWCOMPAT_SCALE_CONTROL"] = "2"
            if phase == "cross_process_three":
                env["SWCOMPAT_FRAME_AUTH_CONTROL"] = "1"
            if profile == "dxmt" and phase == "window" and os.environ.get("SWCOMPAT_DXMT_PUBLIC_FACTORY") == "1":
                env["SWCOMPAT_SYNTHETIC_DCOMP_EVIDENCE"] = "1"
                env["DXMT_LOG_LEVEL"] = "info"
            if phase == "window":
                env["SWCOMPAT_NATIVE_CAPTURE"] = "1"
                observer = subprocess.Popen(["build/metal_window_capture"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            env["WINEDEBUG"] = env["WINEDEBUG"].replace(",warn+swcompatframe", "")
            if phase in ("cross_process_copy", "cross_process_three", "cross_process_scaled", "cross_process_inherited_scale"):
                env["SWCOMPAT_SYNTHETIC_DCOMP_EVIDENCE"] = "1"
                env["WINEDEBUG"] += ",warn+swcompatframe"
            if phase in ("cross_process_child", "cross_process_nested", "cross_process_copy", "cross_process_three", "cross_process_scaled", "cross_process_inherited_scale"):
                observer = subprocess.Popen(["build/metal_window_capture", "--child-scale-control" if phase in ("cross_process_scaled", "cross_process_inherited_scale") else "--child-control"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            executable = "d3d11_cross_process_child_probe.exe" if phase in ("cross_process_child", "cross_process_nested", "cross_process_copy", "cross_process_three", "cross_process_scaled", "cross_process_inherited_scale") else "d3d11_present_probe.exe"
            with tempfile.TemporaryFile() as log:
                try:
                    p = subprocess.run([str(wine), str((Path("build") / executable).resolve()), *arguments], env=env, stdout=log, stderr=subprocess.STDOUT, timeout=90, check=False)
                    rc = p.returncode
                except subprocess.TimeoutExpired:
                    rc = 124
                log.seek(0)
                raw = log.read(262145)
            if observer is not None:
                try:
                    captured, _ = observer.communicate(timeout=40)
                except subprocess.TimeoutExpired:
                    observer.kill()
                    captured, _ = observer.communicate()
                matched_observer = False
                for line in captured.decode("ascii","replace").splitlines():
                    if re.fullmatch(r"SWCOMPAT_NATIVE_WINDOW=(?:MATCH|NO_MATCH|NOT_FOUND|CAPTURE_FAILED|PERMISSION_UNAVAILABLE)",line):
                        matched_observer = True
                        print("Native macOS",profile,line)
                for line in captured.decode("ascii", "replace").splitlines():
                    if re.fullmatch(r"SWCOMPAT_CAPTURE_STAGE=(?:PREFLIGHT|ENUMERATION|WINDOW_FOUND|CAPTURE_REQUEST|PIXEL_READBACK|CAPTURE_ERROR|INVALID_GEOMETRY)", line):
                        print("Native macOS", profile, line)
                if not matched_observer:
                    print("Native macOS", profile, "CAPTURE_PROCESS_NO_RESULT", observer.returncode)
                native_verified = observer.returncode == 0 and captured.decode("ascii", "replace").splitlines().count("SWCOMPAT_NATIVE_WINDOW=MATCH") == 1
            child_marker = re.compile(r"SWCOMPAT_CHILD_(?:OWNER=SEPARATE_PROCESS|TOPOLOGY=(?:DIRECT|NESTED|NESTED_COPY|THREE_PROCESS)|MIDDLE_RESULT=COMPLETE|AUTH_(?:MALFORMED|SPOOF|ROOT|TYPE|HIDDEN|RESTORED|LOCAL_HANDLE|TIMEOUT|TIMEOUT_RECOVERY)=(?:PASS|FAIL)|TREE_CALLER_RELEASED=YES|TREE_REMOVED=PASS|TRANSFORM_CLEAR=PASS|OFFSET_Y_ZERO=PASS|OFFSET_Y_UNSUPPORTED=PASS|MATRIX_IDENTITY=PASS|MATRIX_UNSUPPORTED=PASS|MATRIX_AXIS=PASS|MATRIX_AXIS_RANGE=PASS|MATRIX_INHERITED=PASS|CONTENT_REATTACH=PASS|CONTENT_TYPE_REJECT=PASS|DEVICE3=PASS|DEVICE3_EFFECT=(?:SUPPORTED|NOT_IMPLEMENTED)|PRESENT=PASS|RESULT=COMPLETE|HOST_OWNERSHIP=(?:PASS|FAIL)|HOST_RESULT=COMPLETE|DESKTOP=(?:MATCH|NOT_VERIFIED)|GPU_TEXTURE=(?:MATCH|NO_MATCH)|GDI_CLIP=(?:ERROR|EMPTY|NONEMPTY)|GDI_WRITE=(?:PASS|FAIL)|GDI_READ=(?:MATCH|UNAVAILABLE|NO_MATCH)|GDI_DESKTOP=(?:MATCH|NOT_VERIFIED)|FAILURE=[A-Z_]{1,32}|HRESULT=[0-9A-F]{8})")
            safe = [line for line in raw.decode("ascii", "replace").splitlines() if MARKER.fullmatch(line) or (phase in ("cross_process_child", "cross_process_nested", "cross_process_copy", "cross_process_three", "cross_process_scaled", "cross_process_inherited_scale") and child_marker.fullmatch(line))] if len(raw) <= 262144 else []
            decoded = raw.decode("ascii", "replace") if len(raw) <= 262144 else ""
            print("Graphics profile:", profile, phase, "exit:", rc)
            if profile == "dxmt" and os.environ.get("SWCOMPAT_DXMT_IOSURFACE") == "1":
                print("IOSurface bridge loaded:", "PASS" if "SWCOMPAT_IOSURFACE_BRIDGE_LOAD=PASS" in decoded else "NOT_OBSERVED")
            # Only self-authored synthetic controls run in this workflow. Capture
            # bounded library errors, not private installer or application traces.
            for line in decoded.splitlines():
                if re.search(r"(?i)(err:|fatal|assertion|terminate called|failed to|not supported|dxvk:|dxmt:)", line) and not MARKER.fullmatch(line):
                    print("Synthetic driver detail:", line[:350])
                    details += 1
                    if details >= 16: break
            print("Metal bridge diagnostic:", "UNIX_LOAD_FAILED" if "failed to load" in decoded.lower() and "winemetal" in decoded.lower() else "NOT_CLASSIFIED")
            print("Wine renderer selection:", "VULKAN" if "Using the Vulkan renderer." in decoded else "OPENGL" if "Using the OpenGL renderer." in decoded else "NOT_OBSERVED")
            categories = {
                "DXMT_CREATE_SURFACE": "d3d11_device.cpp:CreateSurface:",
                "DXMT_CONTEXT_SWAP": "SwapDeviceContextState: \"SwapDeviceContextState\"",
                "DXMT_WINDOW_ABI": "no exported symbols needed by DXMT",
                "DXVK_VULKAN_UNIX_EXCEPTION": "vkGetDeviceImageMemoryRequirements Exception 0xc0000005",
                "DCOMP_READBACK_FAILED": "SWCOMPAT composition CPU readback FAIL.",
                "D2D_DEVICE": "Failed to create a D2D device,",
                "D2D_CONTEXT": "Failed to create a D2D device context,",
                "D2D_INTEROP": "Failed to get a ID2D1GdiInteropRenderTarget,",
                "D3D11_CONTEXT_STATE": "Failed to create device context state,",
                "D2D_INPUT_LAYOUT": "Failed to create input layout",
                "D2D_VERTEX_SHADER": "Failed to create vertex shader",
                "D2D_SHADER_COMPILE": "Failed to compile",
            }
            print("Composition CPU readback:", "PASS" if "SWCOMPAT composition CPU readback PASS." in decoded else "FAIL" if "SWCOMPAT composition CPU readback FAIL." in decoded else "NOT_OBSERVED")
            print("Graphics failure categories:", ",".join(k for k,v in categories.items() if v in decoded) or "NONE_OBSERVED")
            print("\n".join(safe))
            Path("build/d3d11-present-" + profile + "-" + phase + "-sanitized.txt").write_text("\n".join(safe)+"\n", encoding="ascii")
            complete = (rc == 0 and "SWCOMPAT_D3D_PHASE=OFFSCREEN_COMPLETE" in safe and "SWCOMPAT_D3D_OFFSCREEN_TEXTURE=MATCH" in safe) if phase == "offscreen" else (rc == 0 and "SWCOMPAT_D3D_PHASE=D2D_COMPLETE" in safe and "SWCOMPAT_D3D_D2DOFF_TEXTURE=MATCH" in safe) if phase == "d2d" else (rc == 0 and "SWCOMPAT_D3D_PHASE=D2DBITMAP_COMPLETE" in safe and "SWCOMPAT_D3D_D2DBITMAP_TEXTURE=MATCH" in safe) if phase == "d2d_bitmap" else (rc == 0 and "SWCOMPAT_D3D_PHASE=DCOMPSURFACE_COMPLETE" in safe and "SWCOMPAT_D3D_DCOMPSURFACE_TEXTURE=MATCH" in safe and "SWCOMPAT_D3D_DCOMPSURFACE_WINDOW=MATCH" in safe) if phase == "dcomp_surface" else (rc == 0 and safe.count("SWCOMPAT_D3D_PROBE=COMPLETE") == 1
                        and all(any(x.startswith("SWCOMPAT_D3D_"+driver+"_CREATE=") for x in safe) for driver in ("HARDWARE", "WARP"))
                        and any(x.startswith("SWCOMPAT_D3D_DCOMP_LOAD=") for x in safe))
            if phase == "window" and os.environ.get("SWCOMPAT_REQUIRE_NATIVE_HWND") == "1":
                # A successful HRESULT or GPU staging texture alone does not prove displayed pixels.
                complete = complete and native_verified and "SWCOMPAT_D3D_HARDWARE_PRESENT=00000000" in safe
                print("Native HWND presentation gate:", "PASS" if complete else "FAIL")
            if phase == "window" and profile == "dxmt" and os.environ.get("SWCOMPAT_DXMT_PUBLIC_FACTORY") == "1":
                public_complete = all(safe.count("SWCOMPAT_D3D_DCOMP_"+marker)==1 for marker in (
                    "SWAPCHAIN=00000000", "CONTENT=00000000", "ROOT=00000000",
                    "RENDER_TARGET=00000000", "PRESENT=00000000", "COMMIT=00000000", "WINDOW=MATCH"))
                print("Public DirectComposition window gate:", "PASS" if public_complete else "FAIL")
                # Positive control of the exact trace consumed by the browser report.
                trace = all("SWCOMPAT_DXGI_API="+event+"." in decoded for event in
                            ("FACTORY_ENTRY", "COMPOSITION_CREATE", "COMPOSITION_CREATE_OK", "HWND_CREATE", "HWND_CREATE_OK"))
                print("DXGI initialization trace positive control:", "PASS" if trace else "FAIL")
                complete = complete and public_complete and trace
            if phase == "pacing_public":
                complete = rc == 0 and all(safe.count("SWCOMPAT_D3D_PACING_"+x)==1 for x in (
                    "DEADLINE=PASS", "NON_SUBMISSION=PASS", "ORDERED_PIXELS=PASS", "RESULT=COMPLETE"))
                print("Public composition pacing gate:", "PASS" if complete else "FAIL")
            if phase == "dcomp_adapter":
                complete = rc == 0 and all(safe.count("SWCOMPAT_D3D_DCOMPADAPTER_"+x)==1 for x in ("FIRST=MATCH","UNSUBMITTED=MATCH","SECOND=MATCH","RESULT=COMPLETE"))
                print("Composition adapter window regression:", "PASS" if complete else "FAIL")
            if phase in ("cross_process_child", "cross_process_nested", "cross_process_copy", "cross_process_three", "cross_process_scaled", "cross_process_inherited_scale"):
                transfer = "SWCOMPAT foreign child transfer PASS." in decoded
                print("Owner-side child transfer:", "OBSERVED" if transfer else "NOT_OBSERVED")
                lifecycle = rc == 0 and all(safe.count("SWCOMPAT_CHILD_"+marker)==1 for marker in (
                    "OWNER=SEPARATE_PROCESS", "GPU_TEXTURE=MATCH", "PRESENT=PASS", "RESULT=COMPLETE",
                    "HOST_OWNERSHIP=PASS", "HOST_RESULT=COMPLETE"))
                expected = "THREE_PROCESS" if phase == "cross_process_three" else "NESTED_COPY" if phase in ("cross_process_copy", "cross_process_scaled", "cross_process_inherited_scale") else "NESTED" if phase == "cross_process_nested" else "DIRECT"
                topology = safe.count("SWCOMPAT_CHILD_TOPOLOGY="+expected)==1
                if phase in ("cross_process_nested", "cross_process_copy", "cross_process_three", "cross_process_scaled", "cross_process_inherited_scale"):
                    topology = topology and safe.count("SWCOMPAT_CHILD_DEVICE3=PASS")==1
                complete = lifecycle and topology and native_verified and (transfer or os.environ.get("SWCOMPAT_BUILD_CHILD_TRANSFER") != "1")
                if phase in ("cross_process_copy", "cross_process_three", "cross_process_scaled", "cross_process_inherited_scale"):
                    direct_copy = "SWCOMPAT_DCOMP_API=COPY_ONLY_TRANSFER_OK." in decoded
                    print("Copy-only native transfer:", "PASS" if direct_copy else "FAIL")
                    retained = all(safe.count("SWCOMPAT_CHILD_"+event)==1 for event in ("TREE_CALLER_RELEASED=YES", "TREE_REMOVED=PASS", "TRANSFORM_CLEAR=PASS", "OFFSET_Y_ZERO=PASS", "OFFSET_Y_UNSUPPORTED=PASS", "MATRIX_IDENTITY=PASS", "MATRIX_UNSUPPORTED=PASS", "MATRIX_AXIS=PASS", "MATRIX_AXIS_RANGE=PASS", "CONTENT_REATTACH=PASS", "CONTENT_TYPE_REJECT=PASS"))
                    retained = retained and "SWCOMPAT_DCOMP_API=VISUAL_TREE_RETAIN." in decoded
                    print("Retained child visual lifetime:", "PASS" if retained else "FAIL")
                    subsize = all("SWCOMPAT_DCOMP_API="+event+"." in decoded for event in ("CHILD_SUBSIZE_FRAME", "TRANSFORM_CLEAR", "OFFSET_Y_ZERO", "OFFSET_Y_UNSUPPORTED", "MATRIX_IDENTITY", "MATRIX_UNSUPPORTED"))
                    print("Subsize native transfer and identity transform:", "PASS" if subsize else "FAIL")
                    matrix_categories = all("SWCOMPAT_DCOMP_API="+event+"." in decoded for event in (
                        "MATRIX_TRANSLATION_INTEGRAL", "MATRIX_TRANSLATION_FRACTIONAL", "MATRIX_SCALE_POSITIVE", "MATRIX_AXIS_NONPOSITIVE", "MATRIX_AFFINE_OTHER", "MATRIX_OUT_OF_RANGE"))
                    matrix_categories = matrix_categories and all("SWCOMPAT_DCOMP_API="+event+"." in decoded for event in (
                        "MATRIX_AXIS_ACCEPTED", "MATRIX_AXIS_SMALL_SCALE", "MATRIX_AXIS_LARGE_SCALE", "MATRIX_AXIS_LARGE_TRANSLATION"))
                    if phase in ("cross_process_scaled", "cross_process_inherited_scale"):
                        matrix_categories = matrix_categories and "SWCOMPAT_DCOMP_API=MATRIX_RASTERIZED." in decoded
                    if phase == "cross_process_inherited_scale":
                        matrix_categories = matrix_categories and safe.count("SWCOMPAT_CHILD_MATRIX_INHERITED=PASS")==1
                    print("Matrix classification and supported axis range:", "PASS" if matrix_categories else "FAIL")
                    content_lifecycle = all("SWCOMPAT_DCOMP_API="+event+"." in decoded for event in (
                        "CONTENT_ATTACHED", "CONTENT_CLEARED", "CONTENT_TYPE_UNSUPPORTED"))
                    print("Content clear, reattach and invalid type rejection:", "PASS" if content_lifecycle else "FAIL")
                    lock_scope = "SWCOMPAT_DCOMP_API=READBACK_UNLOCK_BEFORE_DELIVERY." in decoded
                    print("GPU lock released before child delivery:", "PASS" if lock_scope else "FAIL")
                    tree_scope = "SWCOMPAT_DCOMP_API=READBACK_TREE_UNLOCK_BEFORE_DELIVERY." in decoded
                    print("Composition tree lock released before child delivery:", "PASS" if tree_scope else "FAIL")
                    root_flush = ("SWCOMPAT_DCOMP_API=CHILD_ROOT_SURFACE_FLUSH_CALLED." in decoded
                                  and "SWCOMPAT_DCOMP_API=CHILD_RECV_RETURN_OK." in decoded)
                    print("Authenticated receiver root surface flush:", "PASS" if root_flush else "FAIL")
                    complete = complete and direct_copy and retained and subsize and matrix_categories and content_lifecycle and lock_scope and tree_scope and root_flush
                if phase == "cross_process_three":
                    three = safe.count("SWCOMPAT_CHILD_MIDDLE_RESULT=COMPLETE")==1 and "SWCOMPAT_DCOMP_API=CHILD_THIRD_PROCESS." in decoded
                    print("Three-process authenticated composition:", "PASS" if complete and three else "FAIL")
                    auth = all(safe.count("SWCOMPAT_CHILD_AUTH_"+name+"=PASS")==1 for name in ("MALFORMED","SPOOF","ROOT","TYPE","HIDDEN","RESTORED","LOCAL_HANDLE","TIMEOUT","TIMEOUT_RECOVERY"))
                    print("Frame authorization negative controls:", "PASS" if auth else "FAIL")
                    complete = complete and three and auth
                print("Cross-process child lifecycle:", "PASS" if lifecycle else "FAIL")
                print("Cross-process native host pixels:", "PASS" if native_verified else "NOT_VERIFIED")
                print("Cross-process child composition gate:", "PASS" if complete else "FAIL")
            all_complete = all_complete and complete
        if not _terminate_private_setup_wineserver(wine, prefix):
            raise ValueError("Profile session cleanup failed")
    return 0 if all_complete else 1

if __name__ == "__main__":
    raise SystemExit(main())
