"""Opt-in, source-pinned owner-side child composition experiment."""
from pathlib import Path
import sys
from scripts.patch_wiage_dcomp_surface import once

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
    device.write_text(c)
    window.write_text(m)
    print("Experimental owner-side child frame transfer installed in pinned source")

if __name__ == "__main__":
    main(sys.argv[1])
