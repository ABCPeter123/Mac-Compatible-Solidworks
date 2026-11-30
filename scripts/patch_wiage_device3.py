"""Give the public Device3 interface its own ABI-correct vtable.

Pinned Wine's desktop device derives from Device2, as does Device3, but their
extension slots are different. Do not advertise desktop slots as effects.
Unsupported effect creation remains E_NOTIMPL with a cleared output.
"""
import re
from scripts.patch_wiage_dcomp_surface import once

BASE_METHODS = (
    "QueryInterface", "AddRef", "Release", "Commit", "WaitForCommitCompletion",
    "GetFrameStatistics", "CreateVisual", "CreateSurfaceFactory", "CreateSurface",
    "CreateVirtualSurface", "CreateTranslateTransform", "CreateScaleTransform",
    "CreateRotateTransform", "CreateSkewTransform", "CreateMatrixTransform",
    "CreateTransformGroup", "CreateTranslateTransform3D", "CreateScaleTransform3D",
    "CreateRotateTransform3D", "CreateMatrixTransform3D", "CreateTransform3DGroup",
    "CreateEffectGroup", "CreateRectangleClip", "CreateAnimation",
)

def patch_device3(root, source):
    header = root / "dlls/dcomp/dcomp_private.h"
    private = once(header.read_text(),
        "    IDCompositionDeviceUnknown IDCompositionDeviceUnknown_iface;",
        "    IDCompositionDeviceUnknown IDCompositionDeviceUnknown_iface;\n"
        "    IDCompositionDevice3 IDCompositionDevice3_iface;")
    # Use the exact pinned public IDL to generate the effect signatures.
    idl = (root / "include/dcomp.idl").read_text()
    block = re.search(r"interface IDCompositionDevice3 : IDCompositionDevice2\s*\{([^}]+)\}", idl)
    if not block:
        raise ValueError("Missing Device3 public IDL")
    effects = re.findall(r"HRESULT (Create\w+Effect)\((IDComposition\w+Effect) \*\*effect\);", block[1])
    if len(effects) != 13:
        raise ValueError("Unexpected Device3 extension layout")
    wrappers = []
    for name in BASE_METHODS:
        pattern = (r"static (HRESULT|ULONG) STDMETHODCALLTYPE desktop_device_" + name +
                   r"\(IDCompositionDeviceUnknown \*iface([^)]*)\)\n\{")
        matches = list(re.finditer(pattern, source))
        if len(matches) != 1:
            raise ValueError("Unexpected Device2 base method " + name)
        kind, args = matches[0].groups()
        names = []
        if args:
            for arg in args.strip().lstrip(",").split(","):
                match = re.search(r"([A-Za-z_]\w*)\s*$", arg)
                if not match:
                    raise ValueError("Unexpected parameter " + arg)
                names.append(match[1])
        forwarded = ", " + ", ".join(names) if names else ""
        wrappers.append(
            f"static {kind} STDMETHODCALLTYPE device3_{name}(IDCompositionDevice3 *iface{args})\n"
            "{\n"
            "    struct composition_device *device = CONTAINING_RECORD(iface, struct composition_device, IDCompositionDevice3_iface);\n"
            f"    return desktop_device_{name}(&device->IDCompositionDeviceUnknown_iface{forwarded});\n"
            "}\n")
    for name, typ in effects:
        wrappers.append(
            f"static HRESULT STDMETHODCALLTYPE device3_{name}(IDCompositionDevice3 *iface, {typ} **effect)\n"
            "{\n"
            "    if (!effect) return E_POINTER;\n"
            "    *effect = NULL;\n"
            '    SWCOMPAT_API("DEVICE3_EFFECT_UNSUPPORTED");\n'
            "    return E_NOTIMPL;\n"
            "}\n")
    vtable = ("static const IDCompositionDevice3Vtbl device3_vtbl =\n{\n" +
              "".join("    device3_" + name + ",\n" for name in
                      list(BASE_METHODS) + [name for name, _ in effects]) + "};\n\n")
    source = once(source, "static HRESULT create_device(int version, IUnknown *rendering_device, REFIID iid, void **out)",
                  "\n".join(wrappers) + "\n" + vtable +
                  "static HRESULT create_device(int version, IUnknown *rendering_device, REFIID iid, void **out)")
    source = once(source, "    device->IDCompositionDeviceUnknown_iface.lpVtbl = &desktop_device_vtbl;",
                  "    device->IDCompositionDeviceUnknown_iface.lpVtbl = &desktop_device_vtbl;\n"
                  "    device->IDCompositionDevice3_iface.lpVtbl = &device3_vtbl;")
    source = once(source, "    else if ((device->version >= 2\n",
                  "    else if (device->version >= 3 && IsEqualGUID(iid, &IID_IDCompositionDevice3))\n"
                  "    {\n"
                  "        IUnknown_AddRef(&device->IDCompositionDevice_iface);\n"
                  "        *out = &device->IDCompositionDevice3_iface;\n"
                  "        SWCOMPAT_API(\"DEVICE3_QI\");\n"
                  "        return S_OK;\n"
                  "    }\n"
                  "    else if ((device->version >= 2\n")
    source = once(source, "                  || IsEqualGUID(iid, &IID_IDCompositionDevice3)\n", "")
    # Match the documented factory contract and Chromium's real sequence:
    # request DesktopDevice from DCompositionCreateDevice3, then QI Device3.
    # Do not accept a direct Device3 factory IID rejected on native Windows.
    anchor = (
        "    if (!IsEqualIID(iid, &IID_IDCompositionDevice)\n"
        "            && !IsEqualIID(iid, &IID_IDCompositionDesktopDevice))\n"
        "        return E_NOINTERFACE;\n\n"
        "    return create_device(3, rendering_device, iid, device);"
    )
    source = once(source, anchor,
        "    if (IsEqualIID(iid, &IID_IDCompositionDesktopDevice))\n"
        "        SWCOMPAT_API(\"DEVICE3_FACTORY_DESKTOP\");\n"
        "    else if (IsEqualIID(iid, &IID_IDCompositionDevice))\n"
        "        SWCOMPAT_API(\"DEVICE3_FACTORY_V1\");\n"
        "    else\n"
        "    {\n"
        "        SWCOMPAT_API(\"DEVICE3_FACTORY_REJECTED\");\n"
        "        return E_NOINTERFACE;\n"
        "    }\n"
        "    return create_device(3, rendering_device, iid, device);")
    header.write_text(private)
    return source
