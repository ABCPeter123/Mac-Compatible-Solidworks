"""Experimental pinned Wiage DirectComposition surface factory integration."""
from pathlib import Path
import sys

def once(s, old, new):
    if s.count(old) != 1:
        raise ValueError("Pinned DirectComposition source anchor mismatch")
    return s.replace(old, new, 1)

def main(root):
    root = Path(root)/"dlls/dcomp"
    header, device, surface = (root/x for x in ("dcomp_private.h", "device.c", "surface.c"))
    h,c,f = (p.read_text() for p in (header,device,surface))
    h = once(h, "    IDCompositionSurfaceUnknown *drawing_surface;",
             "    IDCompositionSurfaceUnknown *drawing_surface;\n    IUnknown *rendering_device;")
    c = once(c, "        free(device);\n    }\n\n    return ref;",
             "        if (device->rendering_device) IUnknown_Release(device->rendering_device);\n        free(device);\n    }\n\n    return ref;")
    begin = c.index("static HRESULT STDMETHODCALLTYPE device_CreateSurface(")
    end = c.index("static HRESULT STDMETHODCALLTYPE device_CreateVirtualSurface(", begin)
    c = c[:begin]+"""static HRESULT STDMETHODCALLTYPE device_CreateSurface(IDCompositionDevice *iface,
        UINT width, UINT height, DXGI_FORMAT pixel_format, DXGI_ALPHA_MODE alpha_mode,
        IDCompositionSurface **surface)
{
    struct composition_device *device = impl_from_IDCompositionDevice(iface);
    IDCompositionSurfaceFactory *factory;
    HRESULT hr;
    if (!surface) return E_POINTER;
    *surface = NULL;
    if (!device->rendering_device) return E_NOTIMPL;
    hr = create_surface_factory(device, device->rendering_device, &factory);
    if (FAILED(hr)) return hr;
    hr = IDCompositionSurfaceFactory_CreateSurface(factory, width, height, pixel_format, alpha_mode, surface);
    IDCompositionSurfaceFactory_Release(factory);
    return hr;
}

"""+c[end:]
    begin = c.index("static HRESULT STDMETHODCALLTYPE desktop_device_CreateSurface(")
    end = c.index("static HRESULT STDMETHODCALLTYPE desktop_device_CreateVirtualSurface(", begin)
    c = c[:begin]+"""static HRESULT STDMETHODCALLTYPE desktop_device_CreateSurface(IDCompositionDeviceUnknown *iface,
        UINT width, UINT height, DXGI_FORMAT pixel_format, DXGI_ALPHA_MODE alpha_mode,
        IDCompositionSurface **surface)
{
    struct composition_device *device = impl_from_IDCompositionDeviceUnknown(iface);
    return device_CreateSurface(&device->IDCompositionDevice_iface, width, height, pixel_format, alpha_mode, surface);
}

"""+c[end:]
    c = once(c, "static HRESULT create_device(int version, REFIID iid, void **out)",
             "static HRESULT create_device(int version, IUnknown *rendering_device, REFIID iid, void **out)")
    c = once(c, "    device->version = version;\n    device->ref = 1;",
             "    device->version = version;\n    device->ref = 1;\n    device->rendering_device = rendering_device;\n    if (rendering_device) IUnknown_AddRef(rendering_device);")
    for version,arg in [(1,"(IUnknown *)dxgi_device"),(2,"rendering_device"),(3,"rendering_device")]:
        c = once(c, f"return create_device({version}, iid, device);", f"return create_device({version}, {arg}, iid, device);")
    f = once(f,"    factory = calloc(1, sizeof(*factory));\n    if (!factory)\n        return E_OUTOFMEMORY;",
             "    factory = calloc(1, sizeof(*factory));\n    if (!factory)\n    {\n        if (IsEqualGUID(iid, &IID_IDXGIDevice)) IDXGIDevice_Release(dxgi_device);\n        else ID2D1Device_Release(d2d_device);\n        return E_OUTOFMEMORY;\n    }")
    # Exact upstream source: DXMT exposes IDXGISurface but GetDC is a stub.
    # Keep the existing compositor path as primary. Use a real mapped staging
    # texture and top-down DIB on the known GDI incompatibility.
    helper = "/* Narrow CPU transfer fallback for GDI-incompatible BGRA surfaces.\n * The caller already holds the device's multithread lock. Preserve\n * premultiplied alpha, and never claim success without a real transfer.\n */\nstatic BOOL swcompat_composite_readback(const struct composition_target *target,\n        IDXGISurface *surface, ID3D11Device1 *device, ID3D11DeviceContext *context)\n{\n    ID3D11Texture2D *texture = NULL, *staging = NULL;\n    D3D11_TEXTURE2D_DESC desc;\n    D3D11_MAPPED_SUBRESOURCE map;\n    BITMAPINFO info = {0};\n    HDC src = NULL, dst = NULL;\n    HBITMAP bitmap = NULL;\n    HGDIOBJ previous = NULL;\n    void *bits = NULL;\n    BOOL result = FALSE, mapped = FALSE;\n    DWORD style = DCX_USESTYLE | DCX_CACHE;\n    const BLENDFUNCTION blend = {AC_SRC_OVER, 0, 255, AC_SRC_ALPHA};\n    UINT y;\n    SIZE_T row;\n    HRESULT hr;\n\n    hr = IDXGISurface_QueryInterface(surface, &IID_ID3D11Texture2D, (void **)&texture);\n    if (FAILED(hr)) goto done;\n    ID3D11Texture2D_GetDesc(texture, &desc);\n    if (desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM || desc.SampleDesc.Count != 1 ||\n            desc.MipLevels != 1 || desc.ArraySize != 1 || !desc.Width || !desc.Height ||\n            desc.Width > 8192 || desc.Height > 8192) goto done;\n    row = (SIZE_T)desc.Width * 4;\n    desc.Usage = D3D11_USAGE_STAGING;\n    desc.BindFlags = 0;\n    desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;\n    desc.MiscFlags = 0;\n    hr = ID3D11Device1_CreateTexture2D(device, &desc, NULL, &staging);\n    if (FAILED(hr)) goto done;\n    ID3D11DeviceContext_CopyResource(context, (ID3D11Resource *)staging, (ID3D11Resource *)texture);\n    hr = ID3D11DeviceContext_Map(context, (ID3D11Resource *)staging, 0, D3D11_MAP_READ, 0, &map);\n    if (FAILED(hr)) goto done;\n    mapped = TRUE;\n    if (!map.pData || map.RowPitch < row) goto done;\n\n    info.bmiHeader.biSize = sizeof(info.bmiHeader);\n    info.bmiHeader.biWidth = desc.Width;\n    info.bmiHeader.biHeight = -(LONG)desc.Height;\n    info.bmiHeader.biPlanes = 1;\n    info.bmiHeader.biBitCount = 32;\n    info.bmiHeader.biCompression = BI_RGB;\n    src = CreateCompatibleDC(NULL);\n    if (!src) goto done;\n    bitmap = CreateDIBSection(src, &info, DIB_RGB_COLORS, &bits, NULL, 0);\n    if (!bitmap || !bits) goto done;\n    previous = SelectObject(src, bitmap);\n    if (!previous || previous == HGDI_ERROR) goto done;\n    for (y = 0; y < desc.Height; ++y)\n        memcpy((BYTE *)bits + y * row, (const BYTE *)map.pData + (SIZE_T)y * map.RowPitch, row);\n    ID3D11DeviceContext_Unmap(context, (ID3D11Resource *)staging, 0);\n    mapped = FALSE;\n    if (!target->topmost) style |= DCX_CLIPCHILDREN;\n    dst = GetDCEx(target->hwnd, 0, style);\n    if (dst) result = GdiAlphaBlend(dst, 0, 0, desc.Width, desc.Height,\n            src, 0, 0, desc.Width, desc.Height, blend);\ndone:\n    if (dst) ReleaseDC(target->hwnd, dst);\n    if (src && previous && previous != HGDI_ERROR) SelectObject(src, previous);\n    if (bitmap) DeleteObject(bitmap);\n    if (src) DeleteDC(src);\n    if (mapped) ID3D11DeviceContext_Unmap(context, (ID3D11Resource *)staging, 0);\n    if (staging) ID3D11Texture2D_Release(staging);\n    if (texture) ID3D11Texture2D_Release(texture);\n    WARN(\"SWCOMPAT composition CPU readback %s.\\n\", result ? \"PASS\" : \"FAIL\");\n    return result;\n}\n\n"
    c = once(c, "static void do_composite_dxgi_surface(", helper+"static void do_composite_dxgi_surface(")
    c = once(c, '        ERR("Failed to create a bitmap, hr %#lx.\\n", hr);\n        goto done;\n    }\n\n    if (FAILED(hr = ID2D1DeviceContext_CreateSharedBitmap',
             '        ERR("Failed to create a bitmap, hr %#lx.\\n", hr);\n        swcompat_composite_readback(target, dxgi_surface, d3d11_device, d3d11_device_context);\n        goto done;\n    }\n\n    if (FAILED(hr = ID2D1DeviceContext_CreateSharedBitmap')
    c = once(c, '        ERR("GetDC failed, hr %#lx.\\n", hr);\n        ID2D1DeviceContext_SetTarget',
             '        ERR("GetDC failed, hr %#lx.\\n", hr);\n        swcompat_composite_readback(target, dxgi_surface, d3d11_device, d3d11_device_context);\n        ID2D1DeviceContext_SetTarget')
    if "static static " in c:
        raise ValueError("Duplicate storage qualifier after patch")
    f = once(f, "        IDXGISurface *dxgi_surface;\n        DXGI_SURFACE_DESC desc;\n\n        desc.Width = width;\n        desc.Height = height;\n        desc.Format = pixel_format;\n        desc.SampleDesc.Count = 1;\n        desc.SampleDesc.Quality = 0;\n        /* TODO: What about alpha_mode ? */\n\n        hr = IDXGIDevice_CreateSurface((IDXGIDevice *)factory->rendering_device, &desc, 1,\n                DXGI_USAGE_BACK_BUFFER | DXGI_USAGE_SHADER_INPUT, NULL, &dxgi_surface);",
             "        IDXGISurface *dxgi_surface = NULL;\n        ID3D11Device *device = NULL;\n        ID3D11Texture2D *texture = NULL;\n        D3D11_TEXTURE2D_DESC desc = {0};\n\n        /* DXMT's IDXGIDevice::CreateSurface aborts. Allocate on the same\n         * D3D11 device, using the real resource and surface interfaces. */\n        hr = IUnknown_QueryInterface(factory->rendering_device, &IID_ID3D11Device, (void **)&device);\n        if (FAILED(hr)) return hr;\n        desc.Width = width;\n        desc.Height = height;\n        desc.MipLevels = 1;\n        desc.ArraySize = 1;\n        desc.Format = pixel_format;\n        desc.SampleDesc.Count = 1;\n        desc.Usage = D3D11_USAGE_DEFAULT;\n        desc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;\n        hr = ID3D11Device_CreateTexture2D(device, &desc, NULL, &texture);\n        ID3D11Device_Release(device);\n        if (FAILED(hr)) return hr;\n        hr = ID3D11Texture2D_QueryInterface(texture, &IID_IDXGISurface, (void **)&dxgi_surface);\n        ID3D11Texture2D_Release(texture);")
    f = once(f, "        texture_desc.MiscFlags = D3D11_RESOURCE_MISC_GUARDED;\n        if (surface->pixel_format == DXGI_FORMAT_B8G8R8A8_UNORM)\n            texture_desc.MiscFlags |= D3D11_RESOURCE_MISC_GDI_COMPATIBLE;",
             "        /* This experimental surface uses ordinary renderable textures.\n         * GDI presentation is handled by the compositor readback path. */\n        texture_desc.MiscFlags = 0;")
    f = once(f, "    if (FAILED(hr))\n        return hr;\n\n    offset->x = rect->left;",
             "    if (FAILED(hr))\n    {\n        dcomp_lock();\n        if (device->drawing_surface == &surface->IDCompositionSurfaceUnknown_iface)\n            device->drawing_surface = NULL;\n        dcomp_unlock();\n        return hr;\n    }\n\n    offset->x = rect->left;")
    f = once(f, "    surface = calloc(1, sizeof(*surface));\n    if (!surface)\n        return E_OUTOFMEMORY;",
             "    surface = calloc(1, sizeof(*surface));\n    if (!surface)\n    {\n        IUnknown_Release(physical_surface);\n        return E_OUTOFMEMORY;\n    }")
    c = once(c, "static HRESULT do_composite(const struct composition_target *target, struct composition_visual *visual)",
             "/* Experimental private snapshot interface, identical to the self-authored\n * IDXGISwapChain1 adapter. It does not change normal DXGI swapchains. */\nstatic const IID swcompat_frame_source_iid =\n    {0x53be49c5, 0x38e1, 0x4c05, {0x97,0xe9,0x5a,0x32,0xa9,0xe2,0xa7,0x48}};\nstruct swcompat_frame_source;\nstruct swcompat_frame_source_vtbl\n{\n    HRESULT (STDMETHODCALLTYPE *QueryInterface)(struct swcompat_frame_source *, REFIID, void **);\n    ULONG (STDMETHODCALLTYPE *AddRef)(struct swcompat_frame_source *);\n    ULONG (STDMETHODCALLTYPE *Release)(struct swcompat_frame_source *);\n    HRESULT (STDMETHODCALLTYPE *AcquirePresentedFrame)(struct swcompat_frame_source *, ID3D11Texture2D **, UINT64 *);\n};\nstruct swcompat_frame_source { const struct swcompat_frame_source_vtbl *lpVtbl; };\n\nstatic HRESULT do_composite(const struct composition_target *target, struct composition_visual *visual)")
    c = once(c, "            /* The front buffer is the last back buffer because the composition swapchain must\n                     * be created with DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL */\n            hr = IDXGISwapChain1_GetBuffer(swapchain, 0, &IID_IDXGISurface,\n                                           (void **)&dxgi_surface);",
             "            {\n                struct swcompat_frame_source *source = NULL;\n                hr = IDXGISwapChain1_QueryInterface(swapchain, &swcompat_frame_source_iid, (void **)&source);\n                if (SUCCEEDED(hr))\n                {\n                    ID3D11Texture2D *frame = NULL;\n                    UINT64 sequence = 0;\n                    hr = source->lpVtbl->AcquirePresentedFrame(source, &frame, &sequence);\n                    source->lpVtbl->Release(source);\n                    if (hr == DXGI_ERROR_NOT_FOUND)\n                    {\n                        IDXGISwapChain1_Release(swapchain);\n                        goto children; /* no Present yet; never sample the drawing buffer */\n                    }\n                    if (SUCCEEDED(hr))\n                    {\n                        if (!frame || !sequence) hr = E_FAIL;\n                        else hr = ID3D11Texture2D_QueryInterface(frame, &IID_IDXGISurface, (void **)&dxgi_surface);\n                    }\n                    if (frame) ID3D11Texture2D_Release(frame);\n                }\n                else if (hr == E_NOINTERFACE)\n                    hr = IDXGISwapChain1_GetBuffer(swapchain, 0, &IID_IDXGISurface, (void **)&dxgi_surface);\n            }")
    c = once(c, "    LIST_FOR_EACH_ENTRY(child_visual, &visual->child_visuals, struct composition_visual, entry)\n    {\n        do_composite(target, child_visual);",
             "children:\n    LIST_FOR_EACH_ENTRY(child_visual, &visual->child_visuals, struct composition_visual, entry)\n    {\n        do_composite(target, child_visual);")
    header.write_text(h)
    device.write_text(c)
    surface.write_text(f)
    print("Patched DirectComposition device surface creation through existing factory")

if __name__ == "__main__":
    main(sys.argv[1])
