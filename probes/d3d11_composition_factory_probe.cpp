#define main original_graphics_control_main
#include "d3d11_present_probe.cpp"
#undef main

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
    ComPtr<IDXGISwapChain1> swap;
    h=factory->CreateSwapChainForComposition(dev.Get(),&desc,nullptr,&swap);
    report("DCOMPADAPTER","SWAPCHAIN",h);if(FAILED(h)||!swap)return 1;
    HMODULE lib=LoadLibraryW(L"dcomp.dll");
    using Creator=HRESULT(WINAPI*)(IDXGIDevice*,REFIID,void**);
    auto create=lib?reinterpret_cast<Creator>(GetProcAddress(lib,"DCompositionCreateDevice")):nullptr;
    if(!create)return 1;
    ComPtr<IDCompositionDevice> comp;ComPtr<IDCompositionTarget> target;ComPtr<IDCompositionVisual> visual;
    if(FAILED(h=create(dxgi.Get(),IID_PPV_ARGS(&comp)))||
        FAILED(h=comp->CreateTargetForHwnd(window,TRUE,&target))||
        FAILED(h=comp->CreateVisual(&visual))||
        FAILED(h=visual->SetContent(swap.Get()))||
        FAILED(h=target->SetRoot(visual.Get()))||FAILED(h=comp->Commit())){
        report("DCOMPADAPTER","COMMIT",h);return 1;
    }
    report("DCOMPADAPTER","COMMIT",S_OK);
    ComPtr<ID3D11Texture2D> draw;ComPtr<ID3D11RenderTargetView> view;
    if(FAILED(h=swap->GetBuffer(0,IID_PPV_ARGS(&draw)))||FAILED(h=dev->CreateRenderTargetView(draw.Get(),nullptr,&view)))return 1;
    const float green[]={29.f/255,205.f/255,91.f/255,1},blue[]={19.f/255,83.f/255,147.f/255,1};
    ctx->ClearRenderTargetView(view.Get(),green);
    if(FAILED(h=swap->Present(0,0))){report("DCOMPADAPTER","PRESENT",h);return 1;}
    if(api_only){
        ctx->ClearRenderTargetView(view.Get(),blue);
        if(FAILED(swap->Present(0,0)))return 1;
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
    if(!isolated)return 1;
    if(FAILED(h=swap->Present(0,0))){report("DCOMPADAPTER","PRESENT",h);return 1;}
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
