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
    private = dcomp / "dcomp_private.h"
    private.write_text(once(private.read_text(), "    float offset_x;", "    float offset_x, offset_y;"))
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
            SWCOMPAT_API("READBACK_FOREIGN_ROOT");
            result = swcompat_send_child_frame(target->hwnd, root, &desc, &map);
            goto done;
        }
    }
    SWCOMPAT_API("READBACK_LOCAL_ROOT");
    info.bmiHeader.biSize = sizeof(info.bmiHeader);""")
    # The copy-only composition frames are not shader resources. A D2D
    # CreateSharedBitmap / context-state conversion is unnecessary and may
    # fail before reaching the existing CPU readback fallback.
    c = once(c, "IDXGISurface *surface, ID3D11Device1 *device, ID3D11DeviceContext *context)",
             "IDXGISurface *surface, ID3D11Device1 *device, ID3D11DeviceContext *context, BOOL opaque, UINT x, UINT dy)")
    if c.count("swcompat_composite_readback(target, dxgi_surface, d3d11_device, d3d11_device_context);") != 2:
        raise ValueError("Unexpected legacy readback callers")
    c = c.replace("swcompat_composite_readback(target, dxgi_surface, d3d11_device, d3d11_device_context);",
                  "swcompat_composite_readback(target, dxgi_surface, d3d11_device, d3d11_device_context, FALSE, 0, 0);")
    c = once(c, "if (desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM || desc.SampleDesc.Count != 1 ||",
             "if ((desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM && desc.Format != DXGI_FORMAT_R8G8B8A8_UNORM) || desc.SampleDesc.Count != 1 ||")
    c = once(c, "swcompat_send_child_frame(target->hwnd, root, &desc, &map);",
             "swcompat_send_child_frame(target->hwnd, root, &desc, &map, opaque, x, dy);")
    c = once(c, "memcpy((BYTE *)bits + y * row, (const BYTE *)map.pData + (SIZE_T)y * map.RowPitch, row);",
             "swcompat_copy_bgra_row((BYTE *)bits + y * row, (const BYTE *)map.pData + (SIZE_T)y * map.RowPitch, desc.Width, desc.Format, opaque);")
    c = once(c, "    if (x || dy)\n    {\n        RECT client;\n        if (!GetClientRect(target->hwnd, &client) || client.right <= 0 || client.bottom <= 0 ||\n                x > (UINT)client.right || dy > (UINT)client.bottom ||\n                desc.Width > (UINT)client.right - x || desc.Height > (UINT)client.bottom - dy)\n        {\n            SWCOMPAT_API("COPY_ONLY_TRANSLATION_UNSUPPORTED");\n            goto done;\n        }\n    }\n    dst = GetDCEx(target->hwnd, 0, style);\n    if (dst) result = GdiAlphaBlend",
             """    if (!target->hwnd || !IsWindowVisible(target->hwnd))
    {
        SWCOMPAT_API("READBACK_TARGET_HIDDEN");
        goto done;
    }
    dst = GetDCEx(target->hwnd, 0, style);
    if (dst)
    {
        RECT clip;
        int kind = GetClipBox(dst, &clip);
        if (kind == ERROR || kind == NULLREGION)
        {
            SWCOMPAT_API("READBACK_CLIP_EMPTY");
            goto done;
        }
    }
    else SWCOMPAT_API("READBACK_DC_FAILED");
    if (dst) result = GdiAlphaBlend""")
    c = once(c, "GdiAlphaBlend(dst, 0, 0, desc.Width, desc.Height,",
             "GdiAlphaBlend(dst, x, dy, desc.Width, desc.Height,")
    c = once(c, "src, 0, 0, desc.Width, desc.Height, blend);\ndone:",
             "src, 0, 0, desc.Width, desc.Height, blend);\n    if (result) GdiFlush();\ndone:")
    c = once(c, "static HRESULT do_composite(const struct composition_target *target, struct composition_visual *visual)",
             """/* Bypass D2D only for actual published, copy-only private swapchain
 * snapshots. Use the same checked staging and owner-side transfer path.
 * No drawing buffer is sampled, and the actual transfer result is reported. */
static BOOL swcompat_composite_copy_only(const struct composition_target *target,
        IDXGISurface *surface, BOOL opaque, UINT x, UINT dy)
{
    ID3D11Device1 *device = NULL;
    ID3D11DeviceContext *context = NULL;
    ID3D11Multithread *thread = NULL;
    BOOL result = FALSE;
    if (FAILED(IDXGISurface_GetDevice(surface, &IID_ID3D11Device1, (void **)&device))) goto done;
    ID3D11Device1_GetImmediateContext(device, &context);
    if (!context || FAILED(ID3D11DeviceContext_QueryInterface(context, &IID_ID3D11Multithread, (void **)&thread))) goto done;
    ID3D11Multithread_SetMultithreadProtected(thread, TRUE);
    if (!ID3D11Multithread_GetMultithreadProtected(thread)) goto done;
    ID3D11Multithread_Enter(thread);
    result = swcompat_composite_readback(target, surface, device, context, opaque, x, dy);
    ID3D11Multithread_Leave(thread);
done:
    if (thread) ID3D11Multithread_Release(thread);
    if (context) ID3D11DeviceContext_Release(context);
    if (device) ID3D11Device1_Release(device);
    if (result) SWCOMPAT_API("COPY_ONLY_TRANSFER_OK");
    else SWCOMPAT_API("COPY_ONLY_TRANSFER_FAILED");
    return result;
}

static HRESULT do_composite(const struct composition_target *target, struct composition_visual *visual)""")
    c = once(c, "    struct composition_visual *child_visual;\n    IDXGISurface *dxgi_surface;\n    HRESULT hr;",
             "    struct composition_visual *child_visual;\n    IDXGISurface *dxgi_surface;\n    HRESULT hr;\n    BOOL copy_only = FALSE, opaque = FALSE;")
    c = once(c, "                    UINT64 sequence = 0;\n                    hr = source->lpVtbl->AcquirePresentedFrame",
             """                    UINT64 sequence = 0;
                    DXGI_SWAP_CHAIN_DESC1 desc1;
                    if (SUCCEEDED(IDXGISwapChain1_GetDesc1(swapchain, &desc1)) && !desc1.BufferUsage)
                    {
                        copy_only = TRUE;
                        opaque = desc1.AlphaMode == DXGI_ALPHA_MODE_IGNORE;
                    }
                    hr = source->lpVtbl->AcquirePresentedFrame""")
    c = once(c, "                        if (!frame || !sequence) hr = E_FAIL;",
             "                        SWCOMPAT_API(\"PUBLISHED_FRAME_ACQUIRED\");\n                        if (!frame || !sequence) hr = E_FAIL;")
    c = once(c, "        do_composite_dxgi_surface(target, visual, dxgi_surface);",
             """        if (copy_only)
        {
            /* The compositor lock protects parent links and offsets.
             * Bounded integral translation only: no scaling or fractional
             * sampling, no unrelated root painting. */
            struct composition_visual *ancestor;
            double x = 0, y = 0;
            unsigned int depth = 0;
            for (ancestor = visual; ancestor && depth < 128; ancestor = ancestor->parent, ++depth)
            {
                x += ancestor->offset_x;
                y += ancestor->offset_y;
            }
            if (!ancestor && x >= 0 && y >= 0 && x <= 4096 && y <= 4096 &&
                    x == (UINT)x && y == (UINT)y)
            {
                if (x || y) SWCOMPAT_API("COPY_ONLY_TRANSLATED");
                swcompat_composite_copy_only(target, dxgi_surface, opaque, (UINT)x, (UINT)y);
            }
            else SWCOMPAT_API("COPY_ONLY_TRANSLATION_UNSUPPORTED");
        }
        else do_composite_dxgi_surface(target, visual, dxgi_surface);""")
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
            ("visual_SetTransform","SET_TRANSFORM"),("visual_SetClipObject","SET_CLIP_OBJECT"),
            ("visual_SetOffsetX","SET_OFFSET_X"),("visual_SetOffsetY","SET_OFFSET_Y"),
            ("visual_SetTransformObject","SET_TRANSFORM_OBJECT"),("visual_SetCompositeMode","SET_COMPOSITE_MODE"),
            ("visual_SetOpacityMode","SET_OPACITY_MODE"),("visual_SetEffect","SET_EFFECT"))),
        (dcomp / "target.c", (dcomp / "target.c").read_text(), (("target_SetRoot","SET_ROOT"),)),
    ):
        source = once(source, "WINE_DEFAULT_DEBUG_CHANNEL(dcomp);", "WINE_DEFAULT_DEBUG_CHANNEL(dcomp);\n" + helper)
        for name, event in functions:
            source = instrument(source, name, event)
        if p == device:
            source = patch_device3(root, source)
        if p.name == "visual.c":
            # A DComp parent owns attached child references until removal.
            # Otherwise releasing a caller's COM reference destroys content
            # still in the visual tree. Detach before releasing; the existing
            # DComp lock is recursive (target_SetRoot already releases under it).
            source = once(source,
                """        LIST_FOR_EACH_ENTRY(child, &visual->child_visuals, struct composition_visual, entry)
        {
            list_remove(&child->entry);
            child->is_child = FALSE;
            child->parent = NULL;
        }""",
                """        while (!list_empty(&visual->child_visuals))
        {
            child = LIST_ENTRY(list_head(&visual->child_visuals), struct composition_visual, entry);
            list_remove(&child->entry);
            child->is_child = FALSE;
            child->parent = NULL;
            IUnknown_Release(&child->IDCompositionVisualUnknown_iface);
        }""")
            source = once(source,
                "    struct composition_visual *child_visual_impl, *ref_visual_impl = NULL;",
                "    struct composition_visual *child_visual_impl, *ref_visual_impl = NULL, *ancestor;")
            source = once(source,
                """    if (child_visual_impl->is_root || child_visual_impl->is_child)
        return E_INVALIDARG;

    dcomp_lock();
    if (reference_visual)""",
                """    dcomp_lock();
    if (child_visual_impl->is_root || child_visual_impl->is_child)
    {
        dcomp_unlock();
        return E_INVALIDARG;
    }
    /* Prevent self-parenting and cycles before acquiring the tree ref. */
    for (ancestor = parent_visual_impl; ancestor; ancestor = ancestor->parent)
    {
        if (ancestor == child_visual_impl)
        {
            dcomp_unlock();
            return E_INVALIDARG;
        }
    }
    if (reference_visual)""")
            source = once(source,
                """    child_visual_impl->is_child = TRUE;
    child_visual_impl->parent = parent_visual_impl;""",
                """    IUnknown_AddRef(&child_visual_impl->IDCompositionVisualUnknown_iface);
    child_visual_impl->is_child = TRUE;
    child_visual_impl->parent = parent_visual_impl;
    SWCOMPAT_API("VISUAL_TREE_RETAIN");""")
            source = once(source,
                """    list_remove(&child_visual_impl->entry);
    child_visual_impl->is_child = FALSE;
    child_visual_impl->parent = NULL;
    dcomp_unlock();""",
                """    list_remove(&child_visual_impl->entry);
    child_visual_impl->is_child = FALSE;
    child_visual_impl->parent = NULL;
    IUnknown_Release(&child_visual_impl->IDCompositionVisualUnknown_iface);
    dcomp_unlock();""")
            source = once(source,
                """    LIST_FOR_EACH_ENTRY(child_visual_impl, &parent_visual_impl->child_visuals, struct composition_visual, entry)
    {
        list_remove(&child_visual_impl->entry);
        child_visual_impl->is_child = FALSE;
        child_visual_impl->parent = NULL;
    }""",
                """    while (!list_empty(&parent_visual_impl->child_visuals))
    {
        child_visual_impl = LIST_ENTRY(list_head(&parent_visual_impl->child_visuals), struct composition_visual, entry);
        list_remove(&child_visual_impl->entry);
        child_visual_impl->is_child = FALSE;
        child_visual_impl->parent = NULL;
        IUnknown_Release(&child_visual_impl->IDCompositionVisualUnknown_iface);
    }""")
            # Retain finite bounded integral offsets; the private copy-only
            # renderer composes inherited translation. Other rendering
            # paths retain their previous limitations.
            source = once(source,
                "    visual->offset_x = offset_x;\n    return S_OK;",
                """    if (!(offset_x >= 0 && offset_x <= 4096) || offset_x != (UINT)offset_x)
        return E_NOTIMPL;
    dcomp_lock();
    visual->offset_x = offset_x;
    dcomp_unlock();
    return S_OK;""")
            source = once(source,
                '    FIXME("iface %p, offset_y %f stub!\\n", iface, offset_y);\n    return E_NOTIMPL;',
                """    struct composition_visual *visual = impl_from_IDCompositionVisualUnknown(iface);
    if (!(offset_y >= 0 && offset_y <= 4096) || offset_y != (UINT)offset_y)
        return E_NOTIMPL;
    dcomp_lock();
    visual->offset_y = offset_y;
    dcomp_unlock();
    return S_OK;""")
            # Null restores the only representable transform: identity.
            source = once(source,
                '    FIXME("iface %p, transform %p stub!\\n", iface, transform);\n    return E_NOTIMPL;',
                '    if (!transform)\n    {\n        SWCOMPAT_API("TRANSFORM_CLEAR");\n        return S_OK;\n    }\n'
                '    SWCOMPAT_API("TRANSFORM_OBJECT_UNSUPPORTED");\n'
                '    FIXME("iface %p, transform %p stub!\\n", iface, transform);\n    return E_NOTIMPL;')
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
