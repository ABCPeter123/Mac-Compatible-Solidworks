#define main original_graphics_control_main
#include "d3d11_present_probe.cpp"
#undef main
#include <vector>

static bool front_matches(ID3D11Device *dev, ID3D11DeviceContext *ctx,
                          IDXGISwapChain3 *swap,int r,int g,int b,UINT x=160,UINT y=120){
    ComPtr<ID3D11Texture2D> front,back,staging;
    if(FAILED(swap->GetBuffer(1,IID_PPV_ARGS(&front)))||
        FAILED(swap->GetBuffer(0,IID_PPV_ARGS(&back)))||front.Get()==back.Get())return false;
    D3D11_TEXTURE2D_DESC td={};front->GetDesc(&td);
    if(td.Width!=320||td.Height!=240||td.Format!=DXGI_FORMAT_B8G8R8A8_UNORM)return false;
    td.Usage=D3D11_USAGE_STAGING;td.BindFlags=0;td.MiscFlags=0;td.CPUAccessFlags=D3D11_CPU_ACCESS_READ;
    if(FAILED(dev->CreateTexture2D(&td,nullptr,&staging)))return false;
    ctx->CopyResource(staging.Get(),front.Get());
    D3D11_MAPPED_SUBRESOURCE mapped={};
    if(FAILED(ctx->Map(staging.Get(),0,D3D11_MAP_READ,0,&mapped)))return false;
    bool ok=false;
    if(mapped.pData&&mapped.RowPitch>=td.Width*4){
        const BYTE *p=static_cast<const BYTE*>(mapped.pData)+y*mapped.RowPitch+x*4;
        ok=channel_matches(p[0],b)&&channel_matches(p[1],g)&&channel_matches(p[2],r)&&p[3]>=253;
    }
    ctx->Unmap(staging.Get(),0);
    return ok;
}

// Real shader-only resource: upload a self-authored BGRA color and
// read the submitted front texture. Do not obtain a render-target view.
static bool shader_only_control(ID3D11Device *dev, ID3D11DeviceContext *ctx,
                                IDXGIFactory2 *factory, DXGI_SWAP_CHAIN_DESC1 desc){
    desc.BufferUsage=DXGI_USAGE_SHADER_INPUT;
    ComPtr<IDXGISwapChain1> swap;
    HRESULT h=factory->CreateSwapChainForComposition(dev,&desc,nullptr,&swap);
    report("DCOMPADAPTER","SHADER_ONLY_CREATE",h);
    if(FAILED(h)||!swap)return false;
    ComPtr<IDXGISwapChain3> swap3;
    ComPtr<ID3D11Texture2D> back;
    ComPtr<ID3D11ShaderResourceView> srv;
    if(FAILED(swap.As(&swap3))||FAILED(swap->GetBuffer(0,IID_PPV_ARGS(&back)))||
        FAILED(dev->CreateShaderResourceView(back.Get(),nullptr,&srv)))return false;
    DXGI_SWAP_CHAIN_DESC1 actual={};
    if(FAILED(swap->GetDesc1(&actual))||actual.BufferUsage!=desc.BufferUsage)return false;
    // Windows may allocate additional internal capabilities; the public
    // usage contract and actual shader view/copy/present are the test.
    std::vector<UINT> pixels(size_t(desc.Width)*desc.Height,0xff1dcd5b);
    ctx->UpdateSubresource(back.Get(),0,nullptr,pixels.data(),desc.Width*4,0);
    if(FAILED(swap->Present(0,0))||!front_matches(dev,ctx,swap3.Get(),29,205,91))return false;
    puts("SWCOMPAT_PUBLIC_SHADER_ONLY=PASS");fflush(stdout);
    return true;
}

// Chromium software-output sequence: zero-usage swapchain, CPU staging
// copy, then Present1 damage. First establish a full initialized frame.
static bool copy_only_control(ID3D11Device *dev, ID3D11DeviceContext *ctx,
                              IDXGIFactory2 *factory, DXGI_SWAP_CHAIN_DESC1 desc){
    desc.BufferUsage=0;
    ComPtr<IDXGISwapChain1> swap;
    HRESULT h=factory->CreateSwapChainForComposition(dev,&desc,nullptr,&swap);
    report("DCOMPADAPTER","COPY_ONLY_CREATE",h);
    if(FAILED(h)||!swap)return false;
    ComPtr<IDXGISwapChain3> swap3;
    ComPtr<ID3D11Texture2D> back,staging;
    DXGI_SWAP_CHAIN_DESC1 actual={};
    if(FAILED(swap.As(&swap3))||FAILED(swap->GetDesc1(&actual))||actual.BufferUsage!=0||
        FAILED(swap->GetBuffer(0,IID_PPV_ARGS(&back))))return false;
    D3D11_TEXTURE2D_DESC td={};back->GetDesc(&td);
    td.Usage=D3D11_USAGE_STAGING;td.BindFlags=0;td.MiscFlags=0;
    td.CPUAccessFlags=D3D11_CPU_ACCESS_WRITE;
    if(FAILED(dev->CreateTexture2D(&td,nullptr,&staging)))return false;
    auto fill=[&](UINT color){
        D3D11_MAPPED_SUBRESOURCE map={};
        if(FAILED(ctx->Map(staging.Get(),0,D3D11_MAP_WRITE,0,&map)))return false;
        bool valid=map.pData&&map.RowPitch>=td.Width*4;
        if(valid)for(UINT y=0;y<td.Height;++y){
            UINT *row=reinterpret_cast<UINT*>(static_cast<BYTE*>(map.pData)+y*map.RowPitch);
            for(UINT x=0;x<td.Width;++x)row[x]=color;
        }
        ctx->Unmap(staging.Get(),0);
        return valid;
    };
    if(!fill(0xff1dcd5b))return false;
    ctx->CopyResource(back.Get(),staging.Get());
    DXGI_PRESENT_PARAMETERS full={};
    if(FAILED(swap->Present1(0,0,&full))||!front_matches(dev,ctx,swap3.Get(),29,205,91))return false;
    // Establish known contents in both logical buffers. Native flip-model
    // callers must maintain undamaged regions across rotating buffers.
    if(FAILED(swap->GetBuffer(0,IID_PPV_ARGS(&back))))return false;
    ctx->CopyResource(back.Get(),staging.Get());
    if(FAILED(swap->Present1(0,0,&full)))return false;
    if(FAILED(swap->GetBuffer(0,IID_PPV_ARGS(&back)))||!fill(0xff135393))return false;
    D3D11_BOX box={120,80,0,200,160,1};
    ctx->CopySubresourceRegion(back.Get(),0,120,80,0,staging.Get(),0,&box);
    RECT damage={120,80,200,160};
    DXGI_PRESENT_PARAMETERS partial={};partial.DirtyRectsCount=1;partial.pDirtyRects=&damage;
    if(FAILED(swap->Present1(0,0,&partial))||
        !front_matches(dev,ctx,swap3.Get(),19,83,147)||
        !front_matches(dev,ctx,swap3.Get(),29,205,91,20,20))return false;
    puts("SWCOMPAT_PUBLIC_COPY_ONLY=PASS");
    puts("SWCOMPAT_PUBLIC_DIRTY_PIXELS=PASS");fflush(stdout);
    return true;
}

static int public_factory(bool api_only){
    WNDCLASSW wc={};wc.lpfnWndProc=wndproc;wc.hInstance=GetModuleHandleW(nullptr);
    wc.lpszClassName=L"SWCompatDCompAdapter";
    if(!RegisterClassW(&wc))return 2;
    HWND window=CreateWindowExW(0,wc.lpszClassName,L"Synthetic composition swapchain adapter",WS_OVERLAPPEDWINDOW,
        100,100,360,300,nullptr,nullptr,wc.hInstance,nullptr);
    if(!window)return 2;
    ShowWindow(window,SW_SHOWNORMAL);UpdateWindow(window);pump();
    ComPtr<ID3D11Device> dev;ComPtr<ID3D11DeviceContext> ctx;
    HRESULT h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_HARDWARE,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
    if(FAILED(h))h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_WARP,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
    report("DCOMPADAPTER","CREATE",h);if(FAILED(h)||!dev)return 1;
    ComPtr<IDXGIDevice> dxgi;ComPtr<IDXGIAdapter> adapter;ComPtr<IDXGIFactory2> factory;
    if(FAILED(h=dev.As(&dxgi))||FAILED(h=dxgi->GetAdapter(&adapter))||FAILED(h=adapter->GetParent(IID_PPV_ARGS(&factory))))return 1;
    DXGI_SWAP_CHAIN_DESC1 desc={};desc.Width=320;desc.Height=240;desc.Format=DXGI_FORMAT_B8G8R8A8_UNORM;
    desc.SampleDesc.Count=1;desc.BufferUsage=DXGI_USAGE_RENDER_TARGET_OUTPUT|DXGI_USAGE_SHADER_INPUT;
    desc.BufferCount=2;desc.Scaling=DXGI_SCALING_STRETCH;desc.SwapEffect=DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    desc.AlphaMode=DXGI_ALPHA_MODE_PREMULTIPLIED;
    if(!shader_only_control(dev.Get(),ctx.Get(),factory.Get(),desc)||
        !copy_only_control(dev.Get(),ctx.Get(),factory.Get(),desc))return 1;
    ComPtr<IDXGISwapChain1> swap;
    h=factory->CreateSwapChainForComposition(dev.Get(),&desc,nullptr,&swap);
    report("DCOMPADAPTER","SWAPCHAIN",h);if(FAILED(h)||!swap)return 1;
    ComPtr<IDXGISwapChain3> swap3;
    if(FAILED(swap.As(&swap3)))return 1;
    UINT source_w=0,source_h=0;
    DXGI_MATRIX_3X2_F matrix={};
    if(FAILED(swap3->GetSourceSize(&source_w,&source_h))||source_w!=320||source_h!=240||
        FAILED(swap3->GetMatrixTransform(&matrix))||matrix._11!=1||matrix._22!=1||
        matrix._12!=0||matrix._21!=0||matrix._31!=0||matrix._32!=0)return 1;
    puts("SWCOMPAT_PUBLIC_SWAPCHAIN3=PASS");fflush(stdout);
    HMODULE lib=LoadLibraryW(L"dcomp.dll");
    using Creator=HRESULT(WINAPI*)(IDXGIDevice*,REFIID,void**);
    auto create=lib?reinterpret_cast<Creator>(GetProcAddress(lib,"DCompositionCreateDevice")):nullptr;
    if(!create)return 1;
    ComPtr<IDCompositionDevice> comp;ComPtr<IDCompositionTarget> target;ComPtr<IDCompositionVisual> visual;
    if(FAILED(h=create(dxgi.Get(),IID_PPV_ARGS(&comp)))||
        FAILED(h=comp->CreateTargetForHwnd(window,TRUE,&target))||
        FAILED(h=comp->CreateVisual(&visual))||
        FAILED(h=visual->SetClip(static_cast<IDCompositionClip*>(nullptr)))||
        FAILED(h=visual->SetContent(swap.Get()))||
        FAILED(h=target->SetRoot(visual.Get()))||FAILED(h=comp->Commit())){
        report("DCOMPADAPTER","COMMIT",h);return 1;
    }
    puts("SWCOMPAT_PUBLIC_CLIP_CLEAR=PASS");fflush(stdout);
    report("DCOMPADAPTER","COMMIT",S_OK);
    ComPtr<ID3D11Texture2D> draw;ComPtr<ID3D11RenderTargetView> view;
    if(FAILED(h=swap->GetBuffer(0,IID_PPV_ARGS(&draw)))||FAILED(h=dev->CreateRenderTargetView(draw.Get(),nullptr,&view)))return 1;
    const float green[]={29.f/255,205.f/255,91.f/255,1},blue[]={19.f/255,83.f/255,147.f/255,1};
    ctx->ClearRenderTargetView(view.Get(),green);
    if(FAILED(h=swap->Present(0,0))){report("DCOMPADAPTER","PRESENT",h);return 1;}
    if(!front_matches(dev.Get(),ctx.Get(),swap3.Get(),29,205,91))return 1;
    puts("SWCOMPAT_PUBLIC_FRONT_FIRST=MATCH");fflush(stdout);
    if(api_only){
        ctx->ClearRenderTargetView(view.Get(),blue);
        if(!front_matches(dev.Get(),ctx.Get(),swap3.Get(),29,205,91))return 1;
        if(FAILED(swap->Present(0,0)))return 1;
        if(!front_matches(dev.Get(),ctx.Get(),swap3.Get(),19,83,147))return 1;
        puts("SWCOMPAT_PUBLIC_FRONT_SECOND=MATCH");fflush(stdout);
        UINT count=0;
        if(FAILED(swap->GetLastPresentCount(&count))||count<2)return 1;
        puts("SWCOMPAT_PUBLIC_FACTORY_API=PASS");fflush(stdout);
        visual->SetContent(nullptr);target->SetRoot(nullptr);comp->Commit();DestroyWindow(window);return 0;
    }
    bool first=adapter_window_matches(window,29,205,91);
    printf("SWCOMPAT_D3D_DCOMPADAPTER_FIRST=%s\n",first?"MATCH":"NO_MATCH");fflush(stdout);
    if(!first)return 1;
    ctx->ClearRenderTargetView(view.Get(),blue);ctx->Flush();
    // Observe the existing presented green frame over many refresh cycles.
    bool isolated=true;
    for(int i=0;i<30;++i){
        pump();Sleep(30);
        HDC dc=GetDC(window);COLORREF p=dc?GetPixel(dc,160,120):CLR_INVALID;
        if(dc)ReleaseDC(window,dc);
        isolated=isolated&&p!=CLR_INVALID&&channel_matches(GetRValue(p),29)&&channel_matches(GetGValue(p),205)&&channel_matches(GetBValue(p),91);
    }
    printf("SWCOMPAT_D3D_DCOMPADAPTER_UNSUBMITTED=%s\n",isolated?"MATCH":"NO_MATCH");fflush(stdout);
    if(!isolated||!front_matches(dev.Get(),ctx.Get(),swap3.Get(),29,205,91))return 1;
    if(FAILED(h=swap->Present(0,0))){report("DCOMPADAPTER","PRESENT",h);return 1;}
    if(!front_matches(dev.Get(),ctx.Get(),swap3.Get(),19,83,147))return 1;
    puts("SWCOMPAT_PUBLIC_FRONT_SECOND=MATCH");fflush(stdout);
    bool second=adapter_window_matches(window,19,83,147);
    printf("SWCOMPAT_D3D_DCOMPADAPTER_SECOND=%s\n",second?"MATCH":"NO_MATCH");fflush(stdout);
    visual->SetContent(nullptr);target->SetRoot(nullptr);comp->Commit();
    DestroyWindow(window);
    if(!second)return 1;
    puts("SWCOMPAT_D3D_DCOMPADAPTER_RESULT=COMPLETE");fflush(stdout);return 0;
}

int main(int argc,char **argv){
    if(argc==1)return public_factory(false);
    if(argc==2&&!std::strcmp(argv[1],"--api-only"))return public_factory(true);
    return 2;
}
