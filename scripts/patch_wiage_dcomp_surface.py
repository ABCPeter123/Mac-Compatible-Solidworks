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
    c = once(c, "HRESULT create_device(int version, REFIID iid, void **out)",
             "static HRESULT create_device(int version, IUnknown *rendering_device, REFIID iid, void **out)")
    c = once(c, "    device->version = version;\n    device->ref = 1;",
             "    device->version = version;\n    device->ref = 1;\n    device->rendering_device = rendering_device;\n    if (rendering_device) IUnknown_AddRef(rendering_device);")
    for version,arg in [(1,"(IUnknown *)dxgi_device"),(2,"rendering_device"),(3,"rendering_device")]:
        c = once(c, f"return create_device({version}, iid, device);", f"return create_device({version}, {arg}, iid, device);")
    f = once(f,"    factory = calloc(1, sizeof(*factory));\n    if (!factory)\n        return E_OUTOFMEMORY;",
             "    factory = calloc(1, sizeof(*factory));\n    if (!factory)\n    {\n        if (IsEqualGUID(iid, &IID_IDXGIDevice)) IDXGIDevice_Release(dxgi_device);\n        else ID2D1Device_Release(d2d_device);\n        return E_OUTOFMEMORY;\n    }")
    header.write_text(h)
    device.write_text(c)
    surface.write_text(f)
    print("Patched DirectComposition device surface creation through existing factory")

if __name__ == "__main__":
    main(sys.argv[1])
