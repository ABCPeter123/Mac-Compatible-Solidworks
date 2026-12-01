"""Opt-in, source-pinned owner-side child composition experiment."""
from pathlib import Path
import sys
from scripts.patch_wiage_dcomp_surface import once
from scripts.patch_wiage_device3 import patch_device3

def main(root):
    root = Path(root)
    repo = Path(__file__).resolve().parents[1]
    patches = repo / "patches"
    dcomp = root / "dlls/dcomp"
    mac = root / "dlls/winemac.drv"
    common = (patches / "wiage-child-frame.h").read_text()
    for directory in (dcomp, mac):
        (directory / "swcompat_child_frame.h").write_text(common)
    device = dcomp / "device.c"
    window = mac / "window.c"
    c = device.read_text()
    m = window.read_text()
    c = once(c, "static BOOL swcompat_composite_readback(", '#include "swcompat_child_frame.h"\n\n' +
             (patches / "wiage-child-frame-sender.c").read_text() + "static BOOL swcompat_composite_readback(")
    c = once(c, "    info.bmiHeader.biSize = sizeof(info.bmiHeader);",
             """    /* For a foreign root, the caller's DC cannot attach the root's
     * backing surface. Route through the owner, never report a local
     * GDI no-op as a successful transfer. */
    if (target->hwnd)
    {
        HWND root = GetAncestor(target->hwnd, GA_ROOT);
        DWORD pid = 0;
        if (root && root != target->hwnd && GetWindowThreadProcessId(root, &pid) &&
                pid != GetCurrentProcessId())
        {
            result = swcompat_send_child_frame(target->hwnd, root, &desc, &map);
            goto done;
        }
    }
    info.bmiHeader.biSize = sizeof(info.bmiHeader);""")
    m = once(m, "LRESULT macdrv_WindowMessage(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)",
             '#include "winternl.h"\n#include "swcompat_child_frame.h"\n\n' +
             (patches / "wiage-child-frame-receiver.c").read_text() +
             "LRESULT macdrv_WindowMessage(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)")
    m = once(m, "    case WM_MACDRV_SET_WIN_REGION:",
             "    case SWCOMPAT_CHILD_FRAME_MESSAGE:\n        return swcompat_receive_child_frame(hwnd, (HWND)wp, (HANDLE)lp);\n    case WM_MACDRV_SET_WIN_REGION:")
    # The pinned enum has four existing consecutive driver messages.
    h = (mac / "macdrv.h").read_text()
    if h.count("    WM_MACDRV_RELEASE_REMOTE_LAYER,\n};") != 1:
        raise ValueError("Unexpected private driver message layout")
    # Fixed, one-shot markers on the patched runtime only. No addresses,
    # GUIDs, process names, paths or content, even when browser calls fail.
    helper = """
static void swcompat_api_evidence(LONG *seen, const char *event)
{
    WCHAR flag[4];
    if (InterlockedCompareExchange(seen, 1, 0)) return;
    if (GetEnvironmentVariableW(L"SWCOMPAT_SYNTHETIC_DCOMP_EVIDENCE", flag, 4) == 1 && flag[0] == '1')
        WARN("SWCOMPAT_DCOMP_API=%s.\\n", event);
}
#define SWCOMPAT_API(event) do { static LONG seen; swcompat_api_evidence(&seen, event); } while (0)

"""
    def instrument(source, name, event):
        # Insert after the opening brace, before the first statement. C99
        # permits declarations after statements in the pinned Wine build.
        import re
        pattern = r"(?m)^(?:static HRESULT(?: STDMETHODCALLTYPE)?|HRESULT WINAPI|HRESULT) " + name + r"\([^;{}]*\)\n\{"
        hits = list(re.finditer(pattern, source))
        if len(hits) != 1:
            raise ValueError("Missing unique DComp instrumentation anchor: " + name)
        end = hits[0].end()
        return source[:end] + '\n    SWCOMPAT_API("' + event + '");' + source[end:]
    # Share the helper as static code in each translation unit.
    for p, source, functions in (
        (device, c, (
            ("DCompositionCreateDevice","DEVICE1"),("DCompositionCreateDevice2","DEVICE2"),
            ("DCompositionCreateDevice3","DEVICE3"),("device_CreateTargetForHwnd","TARGET"),
            ("device_Commit","COMMIT"),("do_composite","COMPOSITE"),
            ("device_CreateVisual","CREATE_VISUAL"),("desktop_device_CreateVisual","CREATE_VISUAL"),
            ("desktop_device_CreateSurfaceFactory","CREATE_SURFACE_FACTORY"),
            ("desktop_device_CreateSurface","CREATE_SURFACE"),
            ("desktop_device_CreateVirtualSurface","CREATE_VIRTUAL_SURFACE"),
            ("device_WaitForCommitCompletion","WAIT_COMMIT"),("desktop_device_WaitForCommitCompletion","WAIT_COMMIT"),
            ("device_GetFrameStatistics","FRAME_STATS"),("desktop_device_GetFrameStatistics","FRAME_STATS"),
            ("device_CreateSurfaceFromHandle","SURFACE_HANDLE"),("desktop_device_CreateSurfaceFromHandle","SURFACE_HANDLE"),
            ("device_CreateSurfaceFromHwnd","SURFACE_HWND"),("desktop_device_CreateSurfaceFromHwnd","SURFACE_HWND"),
            ("DCompositionCreateSharedVisualHandle","SHARED_VISUAL"))),
        (dcomp / "visual.c", (dcomp / "visual.c").read_text(), (("visual_SetContent","SET_CONTENT"),
            ("visual_AddVisual","ADD_VISUAL"),("visual_SetClip","SET_CLIP"),
            ("visual_SetTransform","SET_TRANSFORM"),("visual_SetClipObject","SET_CLIP_OBJECT"))),
        (dcomp / "target.c", (dcomp / "target.c").read_text(), (("target_SetRoot","SET_ROOT"),)),
    ):
        source = once(source, "WINE_DEFAULT_DEBUG_CHANNEL(dcomp);", "WINE_DEFAULT_DEBUG_CHANNEL(dcomp);\n" + helper)
        for name, event in functions:
            source = instrument(source, name, event)
        if p == device:
            source = patch_device3(root, source)
        if p.name == "visual.c":
            # The pinned compositor has no supported non-null clip setter.
            # NULL restores the only representable state: no clipping.
            # Never accept a non-null clip that would not actually be applied.
            source = once(source,
                '    FIXME("iface %p, clip %p stub!\\n", iface, clip);\n    return E_NOTIMPL;',
                '    if (!clip)\n    {\n        SWCOMPAT_API("CLIP_CLEAR");\n        return S_OK;\n    }\n'
                '    SWCOMPAT_API("CLIP_OBJECT_UNSUPPORTED");\n'
                '    FIXME("iface %p, clip %p stub!\\n", iface, clip);\n    return E_NOTIMPL;')
        p.write_text(source)
    window.write_text(m)
    print("Experimental owner-side child frame transfer installed in pinned source")

if __name__ == "__main__":
    main(sys.argv[1])
