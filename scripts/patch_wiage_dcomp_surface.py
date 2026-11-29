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
    header.write_text(h)
    device.write_text(c)
    surface.write_text(f)
    print("Patched DirectComposition device surface creation through existing factory")

if __name__ == "__main__":
    main(sys.argv[1])
