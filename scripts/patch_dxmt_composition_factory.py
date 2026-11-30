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
        else:
            s=once(s,'struct __declspec(uuid("53BE49C5-38E1-4C05-97E9-5A32A9E2A748")) ICompositionFrameSource : IUnknown {',
                   'inline constexpr GUID frame_source_iid={0x53be49c5,0x38e1,0x4c05,{0x97,0xe9,0x5a,0x32,0xa9,0xe2,0xa7,0x48}};\nstruct ICompositionFrameSource : IUnknown {')
            s=once(s,"__uuidof(ICompositionFrameSource)","frame_source_iid")
            s=once(s,"ctx.As(&thread)","ctx->QueryInterface(IID_PPV_ARGS(&thread))")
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
    f.write_text(once(s,old,new))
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
