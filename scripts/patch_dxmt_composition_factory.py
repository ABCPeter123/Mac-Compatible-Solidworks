"""Prepare a PE-only build of the exact upstream DXGI factory.

The original DXMT winemetal PE and native shader compiler remain untouched.
The headers originate from the locally verified composition adapter.
"""
from pathlib import Path
import sys

def once(s,a,b):
    if s.count(a)!=1:
        raise ValueError("Pinned DXMT factory patch anchor mismatch")
    return s.replace(a,b,1)

def main():
    source=Path(sys.argv[1]).resolve(strict=True)
    local=Path(sys.argv[2]).resolve(strict=True)
    headers=local/"compat/dxmt"
    dst=source/"src/dxgi"
    for name in ("composition_frame_queue.hpp","composition_swapchain.hpp"):
        s=(headers/name).read_text()
        s=once(s,"#include <wrl/client.h>","#include \"com/com_pointer.hpp\"") if name=="composition_frame_queue.hpp" else s
        s=s.replace("Microsoft::WRL::ComPtr<","dxmt::Com<").replace(".Get()",".ptr()")
        if name=="composition_frame_queue.hpp":
            s=once(s,"return drawing_.CopyTo(out);","*out=drawing_.ref();return S_OK;")
            s=once(s,"HRESULT h=presented_.CopyTo(out);","*out=presented_.ref();HRESULT h=S_OK;")
            s=once(s,"return front_.CopyTo(out);","*out=front_.ref();return S_OK;")
        else:
            s=once(s,'struct __declspec(uuid("53BE49C5-38E1-4C05-97E9-5A32A9E2A748")) ICompositionFrameSource : IUnknown {',
                   'inline constexpr GUID frame_source_iid={0x53be49c5,0x38e1,0x4c05,{0x97,0xe9,0x5a,0x32,0xa9,0xe2,0xa7,0x48}};\nstruct ICompositionFrameSource : IUnknown {')
            s=once(s,"__uuidof(ICompositionFrameSource)","frame_source_iid")
            s=once(s,"ctx.As(&thread)","ctx->QueryInterface(IID_PPV_ARGS(&thread))")
            s=once(s,'#include "composition_frame_queue.hpp"', '''#include "composition_frame_queue.hpp"
#include "log/log.hpp"
#include <cstdlib>
#include <cstring>
#define SWCOMPAT_SWAPCHAIN_EVIDENCE(event) do { \\
    const char *enabled = std::getenv("SWCOMPAT_SYNTHETIC_DCOMP_EVIDENCE"); \\
    static std::atomic_flag seen = ATOMIC_FLAG_INIT; \\
    if (enabled && std::strcmp(enabled, "1") == 0 && !seen.test_and_set()) \\
        dxmt::Logger::warn(std::string("SWCOMPAT_DXGI_API=") + event + "."); \\
} while (0)
''')
        (dst/name).write_text(s)
    f=dst/"dxgi_factory.cpp"
    s=f.read_text()
    s=once(s,'#include "Metal.hpp"','#include "Metal.hpp"\n#include "composition_swapchain.hpp"')
    old="""  HRESULT STDMETHODCALLTYPE CreateSwapChainForComposition(
      IUnknown *pDevice, const DXGI_SWAP_CHAIN_DESC1 *pDesc,
      IDXGIOutput *pRestrictToOutput, IDXGISwapChain1 **ppSwapChain) final {
    InitReturnPtr(ppSwapChain);

    ERR("Not implemented");
    return E_NOTIMPL;
  }"""
    new="""  HRESULT STDMETHODCALLTYPE CreateSwapChainForComposition(
      IUnknown *pDevice, const DXGI_SWAP_CHAIN_DESC1 *pDesc,
      IDXGIOutput *pRestrictToOutput, IDXGISwapChain1 **ppSwapChain) final {
    // The experimental subset rejects unsupported descriptors and operations.
    return swcompat::CompositionSwapChain::create(this, pDevice, pDesc,
                                                  pRestrictToOutput, ppSwapChain);
  }"""
    s=once(s,old,new)
    # Opt-in, one-shot categories only. No raw GUIDs, HWNDs, resource data,
    # dimensions or application names are emitted by the added trace.
    s=once(s, 'namespace dxmt {\n', '''#include <atomic>
#include <cstdlib>
#include <cstring>

namespace dxmt {

// Each expansion records a fixed category at most once per process.
// Preserve real HRESULTs, descriptors and all original validation.
#define SWCOMPAT_DXGI_EVIDENCE(event) do { \\
    const char *enabled = std::getenv("SWCOMPAT_SYNTHETIC_DCOMP_EVIDENCE"); \\
    static std::atomic_flag seen = ATOMIC_FLAG_INIT; \\
    if (enabled && std::strcmp(enabled, "1") == 0 && !seen.test_and_set()) \\
        WARN("SWCOMPAT_DXGI_API=", event, "."); \\
} while (0)

''')
    s=once(s, '    if (logQueryInterfaceError(__uuidof(IDXGIFactory2), riid)) {',
           '    SWCOMPAT_DXGI_EVIDENCE("FACTORY_QI_UNSUPPORTED");\n'
           '    if (logQueryInterfaceError(__uuidof(IDXGIFactory2), riid)) {')
    s=once(s, '''    // The experimental subset rejects unsupported descriptors and operations.
    return swcompat::CompositionSwapChain::create(this, pDevice, pDesc,
                                                  pRestrictToOutput, ppSwapChain);''',
           '''    SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_CREATE");
    if (pRestrictToOutput) SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_OUTPUT_RESTRICTION");
    if (pDesc) {
      if (pDesc->Stereo) SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_STEREO");
      if (pDesc->SampleDesc.Count != 1 || pDesc->SampleDesc.Quality)
        SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_SAMPLE_DESC");
      if (!(pDesc->BufferUsage & DXGI_USAGE_RENDER_TARGET_OUTPUT))
        SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_NO_RENDER_TARGET_USAGE");
      if (pDesc->BufferUsage == DXGI_USAGE_SHADER_INPUT)
        SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_SHADER_ONLY");
      if (!pDesc->BufferUsage)
        SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_ZERO_USAGE");
      if (pDesc->BufferUsage & ~(DXGI_USAGE_RENDER_TARGET_OUTPUT | DXGI_USAGE_SHADER_INPUT))
        SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_OTHER_USAGE");
      if (pDesc->Flags) SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_NONZERO_FLAGS");
      if (pDesc->BufferCount != 2) SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_BUFFER_COUNT");
      if (pDesc->SwapEffect != DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL)
        SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_SWAP_EFFECT");
      if (pDesc->Scaling != DXGI_SCALING_STRETCH)
        SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_SCALING");
      if (!pDesc->Width || !pDesc->Height)
        SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_ZERO_SIZE");
      if (pDesc->AlphaMode != DXGI_ALPHA_MODE_PREMULTIPLIED &&
          pDesc->AlphaMode != DXGI_ALPHA_MODE_IGNORE)
        SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_ALPHA");
    }
    HRESULT hr = swcompat::CompositionSwapChain::create(this, pDevice, pDesc,
                                                        pRestrictToOutput, ppSwapChain);
    if (SUCCEEDED(hr)) SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_CREATE_OK");
    else if (hr == DXGI_ERROR_UNSUPPORTED) SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_CREATE_UNSUPPORTED");
    else if (hr == DXGI_ERROR_INVALID_CALL) SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_CREATE_INVALID");
    else SWCOMPAT_DXGI_EVIDENCE("COMPOSITION_CREATE_OTHER_FAILURE");
    return hr;''')
    s=once(s, '''    if (!ppSwapChain || !pDesc || !hWnd || !pDevice)
      return DXGI_ERROR_INVALID_CALL;''',
           '''    SWCOMPAT_DXGI_EVIDENCE("HWND_CREATE");
    if (!ppSwapChain || !pDesc || !hWnd || !pDevice) {
      SWCOMPAT_DXGI_EVIDENCE("HWND_CREATE_INVALID");
      return DXGI_ERROR_INVALID_CALL;
    }''')
    s=once(s, '''    return swapchain_factory->CreateSwapChain(this, hWnd, &desc, &fsDesc,
                                              ppSwapChain);''',
           '''    HRESULT hr = swapchain_factory->CreateSwapChain(this, hWnd, &desc, &fsDesc,
                                                       ppSwapChain);
    if (SUCCEEDED(hr)) SWCOMPAT_DXGI_EVIDENCE("HWND_CREATE_OK");
    else SWCOMPAT_DXGI_EVIDENCE("HWND_CREATE_FAILURE");
    return hr;''')
    s=once(s, '''extern "C" HRESULT __stdcall CreateDXGIFactory2(UINT Flags, REFIID riid,
                                                void **ppFactory) {
  try {''',
           '''extern "C" HRESULT __stdcall CreateDXGIFactory2(UINT Flags, REFIID riid,
                                                void **ppFactory) {
  SWCOMPAT_DXGI_EVIDENCE("FACTORY_ENTRY");
  try {''')
    # This captures failure to obtain the internal device factory as well.
    s=once(s, '''      ERR("Unsupported device type");
      return DXGI_ERROR_UNSUPPORTED;''',
           '''      SWCOMPAT_DXGI_EVIDENCE("HWND_DEVICE_UNSUPPORTED");
      ERR("Unsupported device type");
      return DXGI_ERROR_UNSUPPORTED;''')
    f.write_text(s)
    # No Darwin LLVM rebuild. The authenticated upstream binary supplies
    # winemetal and all shader compiler calls through its original PE exports.
    a=source/"src/airconv/meson.build"
    a.write_text(once(a.read_text(),
      "if cpu_family == 'x86_64' or cpu_family == 'aarch64' or not dxmt_crossbuild\n  subdir('darwin')\nendif",
      "# Native shader compiler supplied by authenticated upstream package."))
    b=source/"src/winemetal/meson.build"
    b.write_text("""winebuild = find_program(get_option('wine_build_path') / 'tools/winebuild/winebuild')
winemetal_import = cc.find_library('winemetal', dirs: [meson.project_source_root() / 'swcompat-imports'], static: true)
winemetal_dep = declare_dependency(
  dependencies: [winemetal_import],
  include_directories: [include_directories('.')])
""")
    c=source/"src/meson.build"
    c.write_text(once(c.read_text(),"subdir('d3d11')\nsubdir('d3d10')",
                     "# Only DXGI PE target; original D3D11 and D3D10 are retained."))
    print("Patched exact upstream factory; isolated DXGI PE-only build configured")

if __name__=="__main__":
    main()
