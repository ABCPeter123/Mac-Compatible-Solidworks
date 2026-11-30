// Self-authored synthetic D3D11/DXGI control, no vendor content.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d11_1.h>
#include <dxgi1_2.h>
#include <dcomp.h>
#include <d2d1_1.h>
#include <dwmapi.h>
#include <wrl/client.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "../compat/dxmt/composition_swapchain.hpp"
using Microsoft::WRL::ComPtr;
static void report(const char *driver,const char *stage,HRESULT hr) {
    printf("SWCOMPAT_D3D_%s_%s=%08lX\n",driver,stage,static_cast<unsigned long>(static_cast<DWORD>(hr)));
    fflush(stdout);
}
static LRESULT CALLBACK wndproc(HWND w,UINT m,WPARAM a,LPARAM b){return DefWindowProcW(w,m,a,b);}
static void pump() {
    MSG m={}; for(int i=0;i<1000 && PeekMessageW(&m,nullptr,0,0,PM_REMOVE);++i){
        TranslateMessage(&m); DispatchMessageW(&m);
    }
}
static bool channel_matches(int x,int y){return std::abs(x-y)<=2;}
static void run(const char *name,D3D_DRIVER_TYPE driver,HWND w){
    ComPtr<ID3D11Device> dev; ComPtr<ID3D11DeviceContext> ctx; ComPtr<IDXGISwapChain> swap;
    DXGI_SWAP_CHAIN_DESC sd={};
    sd.BufferDesc.Width=320; sd.BufferDesc.Height=240; sd.BufferDesc.Format=DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.SampleDesc.Count=1; sd.BufferUsage=DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount=2; sd.OutputWindow=w; sd.Windowed=TRUE; sd.SwapEffect=DXGI_SWAP_EFFECT_DISCARD;
    printf("SWCOMPAT_D3D_PHASE=%s_SWAPCHAIN_BEGIN\n",name);fflush(stdout);
    HRESULT h=D3D11CreateDeviceAndSwapChain(nullptr,driver,nullptr,0,nullptr,0,D3D11_SDK_VERSION,&sd,&swap,&dev,nullptr,&ctx);
    report(name,"CREATE",h); if(FAILED(h)||!dev||!ctx||!swap)return;
    ComPtr<ID3D11Texture2D> back,staging; ComPtr<ID3D11RenderTargetView> view;
    h=swap->GetBuffer(0,IID_PPV_ARGS(&back));
    if(SUCCEEDED(h))h=dev->CreateRenderTargetView(back.Get(),nullptr,&view);
    report(name,"TARGET",h); if(FAILED(h)||!view)return;
    D3D11_TEXTURE2D_DESC d={};back->GetDesc(&d);d.Usage=D3D11_USAGE_STAGING;
    d.BindFlags=0;d.CPUAccessFlags=D3D11_CPU_ACCESS_READ;d.MiscFlags=0;
    h=dev->CreateTexture2D(&d,nullptr,&staging);report(name,"STAGING",h);if(FAILED(h)||!staging)return;
    const float colors[2][4]={{19.f/255,83.f/255,147.f/255,1.f},{29.f/255,205.f/255,91.f/255,1.f}};
    const int expected[2][3]={{19,83,147},{29,205,91}};
    bool match=true;
    for(int i=0;i<2;++i){
        ctx->ClearRenderTargetView(view.Get(),colors[i]);ctx->CopyResource(staging.Get(),back.Get());
        D3D11_MAPPED_SUBRESOURCE map={};h=ctx->Map(staging.Get(),0,D3D11_MAP_READ,0,&map);
        if(FAILED(h)){match=false;break;}
        if(!map.pData||map.RowPitch<320*4)match=false;
        else{auto p=static_cast<const BYTE*>(map.pData)+120*map.RowPitch+160*4;
             match=match&&channel_matches(p[0],expected[i][0])&&channel_matches(p[1],expected[i][1])&&channel_matches(p[2],expected[i][2])&&p[3]>=253;}
        ctx->Unmap(staging.Get(),0);
    }
    report(name,"MAP",h);printf("SWCOMPAT_D3D_%s_TEXTURE=%s\n",name,match?"MATCH":"NOT_VERIFIED");fflush(stdout);
    ctx->ClearRenderTargetView(view.Get(),colors[1]);h=swap->Present(1,0);report(name,"PRESENT",h);
    // Give the native capture process time to observe this known synthetic
    // window only. Never enable this hold in the private installer trial.
    wchar_t capture[4]={};
    bool native_hold=GetEnvironmentVariableW(L"SWCOMPAT_NATIVE_CAPTURE",capture,4)==1&&capture[0]==L'1';
    if(native_hold&&std::strcmp(name,"HARDWARE")==0&&SUCCEEDED(h)){
        puts("SWCOMPAT_D3D_PHASE=NATIVE_CAPTURE_READY");fflush(stdout);
        for(int i=0;i<480;++i){pump();Sleep(25);}
    }else for(int i=0;i<20;++i){pump();Sleep(25);}
    HDC dc=GetDC(w);COLORREF p=dc?GetPixel(dc,160,120):CLR_INVALID;if(dc)ReleaseDC(w,dc);
    printf("SWCOMPAT_D3D_%s_WINDOW=%s\n",name,p==CLR_INVALID?"API_FAILED":
        (channel_matches(GetRValue(p),29)&&channel_matches(GetGValue(p),205)&&channel_matches(GetBValue(p),91))?"MATCH":"NO_MATCH");
    report(name,"DEVICE_REMOVED",dev->GetDeviceRemovedReason());ctx->ClearState();ctx->Flush();
}
// Separately test the DirectComposition visual tree, not the classic HWND swapchain.
static void run_composition(HWND w){
    HMODULE lib=LoadLibraryW(L"dcomp.dll");
    if(!lib){report("DCOMP","LOAD",HRESULT_FROM_WIN32(GetLastError()));return;}
    using CreateDevice=HRESULT(WINAPI*)(IDXGIDevice*,REFIID,void**);
    auto create=reinterpret_cast<CreateDevice>(GetProcAddress(lib,"DCompositionCreateDevice"));
    report("DCOMP","LOAD",create?S_OK:HRESULT_FROM_WIN32(GetLastError()));
    if(!create)return;
    // Keep the module loaded until process exit, after all COM references release.
    ComPtr<ID3D11Device> dev;ComPtr<ID3D11DeviceContext> ctx;
    HRESULT h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_HARDWARE,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
    report("DCOMP","HARDWARE",h);
    if(FAILED(h)){
        h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_WARP,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
        report("DCOMP","WARP",h);
    }
    if(FAILED(h)||!dev||!ctx)return;
    report("FEATURE","DEVICE_LEVEL",static_cast<HRESULT>(dev->GetFeatureLevel()));
    ComPtr<ID3D11Device1> dev1;
    h=dev.As(&dev1);
    report("FEATURE","DEVICE1",h);
    if(SUCCEEDED(h)&&dev1){
        const D3D_FEATURE_LEVEL levels[]={D3D_FEATURE_LEVEL_9_1,D3D_FEATURE_LEVEL_9_2,
            D3D_FEATURE_LEVEL_9_3,D3D_FEATURE_LEVEL_10_0,D3D_FEATURE_LEVEL_10_1,D3D_FEATURE_LEVEL_11_0};
        const char *names[]={"FL91","FL92","FL93","FL100","FL101","FL110"};
        for(int i=0;i<6;++i){
            ComPtr<ID3DDeviceContextState> state;
            D3D_FEATURE_LEVEL chosen=static_cast<D3D_FEATURE_LEVEL>(0);
            HRESULT check=dev1->CreateDeviceContextState(0,&levels[i],1,D3D11_SDK_VERSION,
                __uuidof(ID3D11Device1),&chosen,&state);
            report("FEATURE",names[i],check);
        }
    }
    ComPtr<IDXGIDevice> dxgi;h=dev.As(&dxgi);
    report("DCOMP","DXGI_DEVICE",h);if(FAILED(h))return;
    ComPtr<IDCompositionDevice> composition;
    h=create(dxgi.Get(),IID_PPV_ARGS(&composition));
    report("DCOMP","CREATE",h);if(FAILED(h)||!composition)return;
    ComPtr<IDCompositionTarget> target;
    h=composition->CreateTargetForHwnd(w,TRUE,&target);
    report("DCOMP","TARGET",h);if(FAILED(h)||!target)return;
    ComPtr<IDCompositionVisual> visual;h=composition->CreateVisual(&visual);
    report("DCOMP","VISUAL",h);if(FAILED(h)||!visual)return;
    ComPtr<IDXGIAdapter> adapter;ComPtr<IDXGIFactory2> factory;
    h=dxgi->GetAdapter(&adapter);
    if(SUCCEEDED(h))h=adapter->GetParent(IID_PPV_ARGS(&factory));
    report("DCOMP","FACTORY",h);if(FAILED(h)||!factory)return;
    DXGI_SWAP_CHAIN_DESC1 desc={};desc.Width=320;desc.Height=240;
    desc.Format=DXGI_FORMAT_B8G8R8A8_UNORM;desc.SampleDesc.Count=1;
    desc.BufferUsage=DXGI_USAGE_RENDER_TARGET_OUTPUT;desc.BufferCount=2;
    desc.Scaling=DXGI_SCALING_STRETCH;desc.SwapEffect=DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    desc.AlphaMode=DXGI_ALPHA_MODE_PREMULTIPLIED;
    ComPtr<IDXGISwapChain1> swap;
    h=factory->CreateSwapChainForComposition(dev.Get(),&desc,nullptr,&swap);
    report("DCOMP","SWAPCHAIN",h);if(FAILED(h)||!swap)return;
    // Reproduce the public API sequence used by Wine's visual SetContent.
    // Record each stage independently, then invoke the original API unchanged.
    ComPtr<IDXGIDevice> swap_device;
    HRESULT d2d_hr=swap->GetDevice(IID_PPV_ARGS(&swap_device));
    report("D2D","SWAP_DEVICE",d2d_hr);
    if(SUCCEEDED(d2d_hr)&&swap_device){
        ComPtr<ID2D1Device> d2d;
        d2d_hr=D2D1CreateDevice(swap_device.Get(),nullptr,&d2d);
        report("D2D","CREATE",d2d_hr);
        if(SUCCEEDED(d2d_hr)&&d2d){
            ComPtr<ID2D1DeviceContext> context;
            d2d_hr=d2d->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE,&context);
            report("D2D","CONTEXT",d2d_hr);
            if(SUCCEEDED(d2d_hr)&&context){
                ComPtr<ID2D1GdiInteropRenderTarget> interop;
                d2d_hr=context.As(&interop);
                report("D2D","INTEROP",d2d_hr);
            }
        }
    }
    h=visual->SetContent(swap.Get());
    report("DCOMP","CONTENT",h);if(FAILED(h))return;
    h=target->SetRoot(visual.Get());
    report("DCOMP","ROOT",h);if(FAILED(h))return;
    ComPtr<ID3D11Texture2D> back;ComPtr<ID3D11RenderTargetView> view;
    h=swap->GetBuffer(0,IID_PPV_ARGS(&back));
    if(SUCCEEDED(h))h=dev->CreateRenderTargetView(back.Get(),nullptr,&view);
    report("DCOMP","RENDER_TARGET",h);if(FAILED(h)||!view)return;
    const float green[]={29.f/255,205.f/255,91.f/255,1.f};
    ctx->ClearRenderTargetView(view.Get(),green);
    h=swap->Present(1,0);report("DCOMP","PRESENT",h);
    if(FAILED(h))return;
    h=composition->Commit();report("DCOMP","COMMIT",h);
    if(FAILED(h))return;
    for(int i=0;i<40;++i){pump();Sleep(25);}
    HDC dc=GetDC(w);COLORREF p=dc?GetPixel(dc,160,120):CLR_INVALID;if(dc)ReleaseDC(w,dc);
    printf("SWCOMPAT_D3D_DCOMP_WINDOW=%s\n",p==CLR_INVALID?"API_FAILED":
        (channel_matches(GetRValue(p),29)&&channel_matches(GetGValue(p),205)&&channel_matches(GetBValue(p),91))?"MATCH":"NO_MATCH");
    fflush(stdout);
}

// Run independently of HWND and swapchain creation, so a driver abort
// during presentation cannot conceal successful offscreen initialization.
static int device_only(){
    puts("SWCOMPAT_D3D_PHASE=OFFSCREEN_BEGIN");fflush(stdout);
    ComPtr<ID3D11Device> dev;ComPtr<ID3D11DeviceContext> ctx;
    const D3D_FEATURE_LEVEL levels[]={D3D_FEATURE_LEVEL_11_0,D3D_FEATURE_LEVEL_10_1,
        D3D_FEATURE_LEVEL_10_0,D3D_FEATURE_LEVEL_9_3};
    D3D_FEATURE_LEVEL actual=static_cast<D3D_FEATURE_LEVEL>(0);
    HRESULT h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_HARDWARE,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        levels,4,D3D11_SDK_VERSION,&dev,&actual,&ctx);
    report("OFFSCREEN","CREATE",h);
    if(FAILED(h)||!dev||!ctx)return 0;
    report("OFFSCREEN","DEVICE_LEVEL",static_cast<HRESULT>(actual));
    D3D11_TEXTURE2D_DESC desc={};desc.Width=16;desc.Height=16;desc.MipLevels=1;desc.ArraySize=1;
    desc.Format=DXGI_FORMAT_R8G8B8A8_UNORM;desc.SampleDesc.Count=1;
    desc.Usage=D3D11_USAGE_DEFAULT;desc.BindFlags=D3D11_BIND_RENDER_TARGET;
    ComPtr<ID3D11Texture2D> texture,staging;ComPtr<ID3D11RenderTargetView> target;
    h=dev->CreateTexture2D(&desc,nullptr,&texture);report("OFFSCREEN","TARGET",h);
    if(FAILED(h)||!texture)return 0;
    h=dev->CreateRenderTargetView(texture.Get(),nullptr,&target);report("OFFSCREEN","RENDER_TARGET",h);
    if(FAILED(h)||!target)return 0;
    desc.Usage=D3D11_USAGE_STAGING;desc.BindFlags=0;desc.CPUAccessFlags=D3D11_CPU_ACCESS_READ;
    h=dev->CreateTexture2D(&desc,nullptr,&staging);report("OFFSCREEN","STAGING",h);
    if(FAILED(h)||!staging)return 0;
    const float c[]={19.f/255,83.f/255,147.f/255,1.f};
    ctx->ClearRenderTargetView(target.Get(),c);ctx->CopyResource(staging.Get(),texture.Get());
    D3D11_MAPPED_SUBRESOURCE mapped={};h=ctx->Map(staging.Get(),0,D3D11_MAP_READ,0,&mapped);
    report("OFFSCREEN","MAP",h);
    bool match=false;
    if(SUCCEEDED(h)){
        const auto p=static_cast<const BYTE*>(mapped.pData);
        match=p&&mapped.RowPitch>=64&&channel_matches(p[0],19)&&channel_matches(p[1],83)&&channel_matches(p[2],147)&&p[3]>=253;
        ctx->Unmap(staging.Get(),0);
    }
    printf("SWCOMPAT_D3D_OFFSCREEN_TEXTURE=%s\n",match?"MATCH":"NOT_VERIFIED");fflush(stdout);
    puts("SWCOMPAT_D3D_PHASE=OFFSCREEN_COMPLETE");fflush(stdout);return 0;
}

// Test actual Direct2D drawing without creating any HWND or swapchain.
// A context creation success alone is insufficient: DXMT currently does
// not validate every CreateDeviceContextState parameter.
static int d2d_only(){
    puts("SWCOMPAT_D3D_PHASE=D2D_BEGIN");fflush(stdout);
    ComPtr<ID3D11Device> dev;ComPtr<ID3D11DeviceContext> ctx;
    const D3D_FEATURE_LEVEL levels[]={D3D_FEATURE_LEVEL_11_0,D3D_FEATURE_LEVEL_10_0,D3D_FEATURE_LEVEL_9_3};
    D3D_FEATURE_LEVEL actual=static_cast<D3D_FEATURE_LEVEL>(0);
    HRESULT h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_HARDWARE,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        levels,3,D3D11_SDK_VERSION,&dev,&actual,&ctx);
    report("D2DOFF","CREATE",h);if(FAILED(h)||!dev||!ctx)return 0;
    report("D2DOFF","DEVICE_LEVEL",static_cast<HRESULT>(actual));
    ComPtr<IDXGIDevice> dxgi;
    h=dev.As(&dxgi);report("D2DOFF","DXGI_DEVICE",h);if(FAILED(h))return 0;
    ComPtr<ID2D1Device> d2d;
    h=D2D1CreateDevice(dxgi.Get(),nullptr,&d2d);report("D2DOFF","D2D_DEVICE",h);
    if(FAILED(h)||!d2d)return 0;
    ComPtr<ID2D1DeviceContext> dc;
    h=d2d->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE,&dc);
    report("D2DOFF","CONTEXT",h);if(FAILED(h)||!dc)return 0;
    ComPtr<ID2D1GdiInteropRenderTarget> interop;
    h=dc.As(&interop);report("D2DOFF","INTEROP",h);
    D3D11_TEXTURE2D_DESC desc={};desc.Width=64;desc.Height=64;desc.MipLevels=1;desc.ArraySize=1;
    desc.Format=DXGI_FORMAT_B8G8R8A8_UNORM;desc.SampleDesc.Count=1;
    desc.Usage=D3D11_USAGE_DEFAULT;desc.BindFlags=D3D11_BIND_RENDER_TARGET|D3D11_BIND_SHADER_RESOURCE;
    ComPtr<ID3D11Texture2D> tex,staging;
    h=dev->CreateTexture2D(&desc,nullptr,&tex);report("D2DOFF","TARGET",h);
    if(FAILED(h)||!tex)return 0;
    ComPtr<IDXGISurface> surface;
    h=tex.As(&surface);report("D2DOFF","SURFACE",h);if(FAILED(h))return 0;
    D2D1_BITMAP_PROPERTIES1 props={};
    props.pixelFormat.format=DXGI_FORMAT_B8G8R8A8_UNORM;
    props.pixelFormat.alphaMode=D2D1_ALPHA_MODE_PREMULTIPLIED;
    props.dpiX=96;props.dpiY=96;
    props.bitmapOptions=D2D1_BITMAP_OPTIONS_TARGET|D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
    ComPtr<ID2D1Bitmap1> bitmap;
    h=dc->CreateBitmapFromDxgiSurface(surface.Get(),&props,&bitmap);
    report("D2DOFF","BITMAP",h);if(FAILED(h)||!bitmap)return 0;
    ComPtr<ID2D1SolidColorBrush> brush;
    D2D1_COLOR_F fg={29.f/255,205.f/255,91.f/255,1.f};
    h=dc->CreateSolidColorBrush(fg,&brush);report("D2DOFF","BRUSH",h);
    if(FAILED(h)||!brush)return 0;
    D2D1_COLOR_F bg={19.f/255,83.f/255,147.f/255,1.f};
    D2D1_RECT_F rect={16,16,48,48};
    dc->SetTarget(bitmap.Get());dc->BeginDraw();dc->Clear(bg);
    dc->FillRectangle(rect,brush.Get());h=dc->EndDraw();
    report("D2DOFF","DRAW",h);dc->SetTarget(nullptr);if(FAILED(h))return 0;
    desc.Usage=D3D11_USAGE_STAGING;desc.BindFlags=0;desc.CPUAccessFlags=D3D11_CPU_ACCESS_READ;
    h=dev->CreateTexture2D(&desc,nullptr,&staging);report("D2DOFF","STAGING",h);
    if(FAILED(h)||!staging)return 0;
    ctx->CopyResource(staging.Get(),tex.Get());
    D3D11_MAPPED_SUBRESOURCE map={};h=ctx->Map(staging.Get(),0,D3D11_MAP_READ,0,&map);
    report("D2DOFF","MAP",h);bool match=false;
    if(SUCCEEDED(h)){
        if(map.pData&&map.RowPitch>=256){
            auto base=static_cast<const BYTE*>(map.pData);
            auto a=base+4*map.RowPitch+16, b=base+32*map.RowPitch+128;
            match=channel_matches(a[2],19)&&channel_matches(a[1],83)&&channel_matches(a[0],147)&&a[3]>=253
                &&channel_matches(b[2],29)&&channel_matches(b[1],205)&&channel_matches(b[0],91)&&b[3]>=253;
        }
        ctx->Unmap(staging.Get(),0);
    }
    printf("SWCOMPAT_D3D_D2DOFF_TEXTURE=%s\n",match?"MATCH":"NOT_VERIFIED");
    puts("SWCOMPAT_D3D_PHASE=D2D_COMPLETE");fflush(stdout);return 0;
}

// Native D2D bitmap ownership can avoid querying IDXGISurface on DXMT.
static int d2d_bitmap_only(){
    puts("SWCOMPAT_D3D_PHASE=D2DBITMAP_BEGIN");fflush(stdout);
    ComPtr<ID3D11Device> dev;ComPtr<ID3D11DeviceContext> ctx;
    HRESULT h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_HARDWARE,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
    if(FAILED(h)){h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_WARP,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);}
    report("D2DBITMAP","CREATE",h);if(FAILED(h)||!dev)return 0;
    ComPtr<IDXGIDevice> dxgi;
    h=dev.As(&dxgi);report("D2DBITMAP","DXGI_DEVICE",h);if(FAILED(h))return 0;
    ComPtr<ID2D1Device> d2d;
    h=D2D1CreateDevice(dxgi.Get(),nullptr,&d2d);report("D2DBITMAP","D2D_DEVICE",h);
    if(FAILED(h)||!d2d)return 0;
    ComPtr<ID2D1DeviceContext> dc;
    h=d2d->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE,&dc);
    report("D2DBITMAP","CONTEXT",h);if(FAILED(h)||!dc)return 0;
    D2D1_BITMAP_PROPERTIES1 props={};
    props.pixelFormat.format=DXGI_FORMAT_B8G8R8A8_UNORM;
    props.pixelFormat.alphaMode=D2D1_ALPHA_MODE_PREMULTIPLIED;
    props.dpiX=96;props.dpiY=96;
    props.bitmapOptions=D2D1_BITMAP_OPTIONS_TARGET;
    D2D1_SIZE_U size={64,64};
    ComPtr<ID2D1Bitmap1> target,readback;
    h=dc->CreateBitmap(size,nullptr,0,&props,&target);
    report("D2DBITMAP","BITMAP",h);if(FAILED(h)||!target)return 0;
    ComPtr<ID2D1SolidColorBrush> brush;
    D2D1_COLOR_F fg={29.f/255,205.f/255,91.f/255,1.f};
    h=dc->CreateSolidColorBrush(fg,&brush);report("D2DBITMAP","BRUSH",h);
    if(FAILED(h)||!brush)return 0;
    D2D1_COLOR_F bg={19.f/255,83.f/255,147.f/255,1.f};
    D2D1_RECT_F rect={16,16,48,48};
    dc->SetTarget(target.Get());dc->BeginDraw();dc->Clear(bg);
    dc->FillRectangle(rect,brush.Get());h=dc->EndDraw();
    report("D2DBITMAP","DRAW",h);dc->SetTarget(nullptr);if(FAILED(h))return 0;
    props.bitmapOptions=D2D1_BITMAP_OPTIONS_CPU_READ|D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
    h=dc->CreateBitmap(size,nullptr,0,&props,&readback);
    report("D2DBITMAP","STAGING",h);if(FAILED(h)||!readback)return 0;
    h=readback->CopyFromBitmap(nullptr,target.Get(),nullptr);
    report("D2DBITMAP","COPY",h);if(FAILED(h))return 0;
    D2D1_MAPPED_RECT map={};h=readback->Map(D2D1_MAP_OPTIONS_READ,&map);
    report("D2DBITMAP","MAP",h);bool match=false;
    if(SUCCEEDED(h)){
        if(map.bits&&map.pitch>=256){
            auto a=map.bits+4*map.pitch+16,b=map.bits+32*map.pitch+128;
            match=channel_matches(a[2],19)&&channel_matches(a[1],83)&&channel_matches(a[0],147)&&a[3]>=253
                &&channel_matches(b[2],29)&&channel_matches(b[1],205)&&channel_matches(b[0],91)&&b[3]>=253;
        }
        readback->Unmap();
    }
    printf("SWCOMPAT_D3D_D2DBITMAP_TEXTURE=%s\n",match?"MATCH":"NOT_VERIFIED");
    puts("SWCOMPAT_D3D_PHASE=D2DBITMAP_COMPLETE");fflush(stdout);return 0;
}

static int dcomp_surface_only(){
    puts("SWCOMPAT_D3D_PHASE=DCOMPSURFACE_BEGIN");fflush(stdout);
    WNDCLASSW wc={};wc.lpfnWndProc=wndproc;wc.hInstance=GetModuleHandleW(nullptr);
    wc.lpszClassName=L"SWCompatDCompSurface";
    if(!RegisterClassW(&wc))return 2;
    HWND window=CreateWindowExW(0,wc.lpszClassName,L"Synthetic DComp surface",WS_OVERLAPPEDWINDOW,
        100,100,360,300,nullptr,nullptr,wc.hInstance,nullptr);
    if(!window)return 2;
    ShowWindow(window,SW_SHOWNORMAL);UpdateWindow(window);pump();
    ComPtr<ID3D11Device> dev;ComPtr<ID3D11DeviceContext> ctx;
    HRESULT h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_HARDWARE,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
    if(FAILED(h))h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_WARP,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
    report("DCOMPSURFACE","CREATE",h);if(FAILED(h)||!dev)return 0;
    ComPtr<IDXGIDevice> dxgi;h=dev.As(&dxgi);report("DCOMPSURFACE","DXGI_DEVICE",h);
    if(FAILED(h))return 0;
    HMODULE lib=LoadLibraryW(L"dcomp.dll");
    using Creator=HRESULT(WINAPI*)(IDXGIDevice*,REFIID,void**);
    auto create=lib?reinterpret_cast<Creator>(GetProcAddress(lib,"DCompositionCreateDevice")):nullptr;
    if(!create){report("DCOMPSURFACE","LOAD",E_FAIL);return 0;}
    ComPtr<IDCompositionDevice> comp;h=create(dxgi.Get(),IID_PPV_ARGS(&comp));
    report("DCOMPSURFACE","COMPOSITION",h);if(FAILED(h)||!comp)return 0;
    ComPtr<IDCompositionSurface> surface;
    h=comp->CreateSurface(320,240,DXGI_FORMAT_B8G8R8A8_UNORM,DXGI_ALPHA_MODE_PREMULTIPLIED,&surface);
    report("DCOMPSURFACE","SURFACE",h);if(FAILED(h)||!surface)return 0;
    POINT offset={};ComPtr<IDXGISurface> buffer;
    h=surface->BeginDraw(nullptr,IID_PPV_ARGS(&buffer),&offset);
    report("DCOMPSURFACE","BEGIN_DRAW",h);if(FAILED(h)||!buffer)return 0;
    ComPtr<ID3D11Texture2D> texture;h=buffer.As(&texture);
    report("DCOMPSURFACE","TEXTURE_INTERFACE",h);if(FAILED(h)||!texture)return 0;
    ComPtr<ID3D11RenderTargetView> view;
    h=dev->CreateRenderTargetView(texture.Get(),nullptr,&view);
    report("DCOMPSURFACE","RENDER_TARGET",h);if(FAILED(h)||!view)return 0;
    const float green[]={29.f/255,205.f/255,91.f/255,1.f};
    ctx->ClearRenderTargetView(view.Get(),green);ctx->Flush();
    D3D11_TEXTURE2D_DESC d={};texture->GetDesc(&d);
    d.Usage=D3D11_USAGE_STAGING;d.BindFlags=0;d.CPUAccessFlags=D3D11_CPU_ACCESS_READ;d.MiscFlags=0;
    ComPtr<ID3D11Texture2D> staging;h=dev->CreateTexture2D(&d,nullptr,&staging);
    report("DCOMPSURFACE","STAGING",h);
    bool match=false;
    if(SUCCEEDED(h)&&staging){
        ctx->CopyResource(staging.Get(),texture.Get());
        D3D11_MAPPED_SUBRESOURCE map={};h=ctx->Map(staging.Get(),0,D3D11_MAP_READ,0,&map);
        report("DCOMPSURFACE","MAP",h);
        if(SUCCEEDED(h)){
            // BeginDraw can return an atlas with an offset, not a texture
            // whose center corresponds to the requested surface rectangle.
            const long sx=offset.x+160,sy=offset.y+120;
            const bool bgra=d.Format==DXGI_FORMAT_B8G8R8A8_UNORM||d.Format==DXGI_FORMAT_B8G8R8A8_UNORM_SRGB;
            const bool rgba=d.Format==DXGI_FORMAT_R8G8B8A8_UNORM||d.Format==DXGI_FORMAT_R8G8B8A8_UNORM_SRGB;
            if(map.pData&&map.RowPitch>=d.Width*4&&sx>=0&&sy>=0&&
                static_cast<UINT>(sx)<d.Width&&static_cast<UINT>(sy)<d.Height&&(bgra||rgba)){
                const auto p=static_cast<const BYTE*>(map.pData)+sy*map.RowPitch+sx*4;
                match=channel_matches(p[bgra?2:0],29)&&channel_matches(p[1],205)&&channel_matches(p[bgra?0:2],91)&&p[3]>=253;
            }
            ctx->Unmap(staging.Get(),0);
        }
    }
    printf("SWCOMPAT_D3D_DCOMPSURFACE_TEXTURE=%s\n",match?"MATCH":"NOT_VERIFIED");fflush(stdout);
    view.Reset();texture.Reset();buffer.Reset();
    h=surface->EndDraw();report("DCOMPSURFACE","END_DRAW",h);if(FAILED(h))return 0;
    ComPtr<IDCompositionTarget> target;h=comp->CreateTargetForHwnd(window,TRUE,&target);
    report("DCOMPSURFACE","TARGET",h);if(FAILED(h))return 0;
    ComPtr<IDCompositionVisual> visual;h=comp->CreateVisual(&visual);
    report("DCOMPSURFACE","VISUAL",h);if(FAILED(h))return 0;
    h=visual->SetContent(surface.Get());report("DCOMPSURFACE","CONTENT",h);if(FAILED(h))return 0;
    h=target->SetRoot(visual.Get());report("DCOMPSURFACE","ROOT",h);if(FAILED(h))return 0;
    h=comp->Commit();report("DCOMPSURFACE","COMMIT",h);if(FAILED(h))return 0;
    for(int i=0;i<80;++i){pump();Sleep(25);}
    HDC dc=GetDC(window);COLORREF p=dc?GetPixel(dc,160,120):CLR_INVALID;
    if(dc)ReleaseDC(window,dc);
    printf("SWCOMPAT_D3D_DCOMPSURFACE_WINDOW=%s\n",p==CLR_INVALID?"API_FAILED":
        channel_matches(GetRValue(p),29)&&channel_matches(GetGValue(p),205)&&channel_matches(GetBValue(p),91)?"MATCH":"NO_MATCH");
    puts("SWCOMPAT_D3D_PHASE=DCOMPSURFACE_COMPLETE");fflush(stdout);
    DestroyWindow(window);return 0;
}

// Exercise the actual patched Wine compositor with a real, windowless
// IDXGISwapChain1 object. Not a replacement for the public factory probe.
static bool adapter_window_matches(HWND window,int r,int g,int b){
    for(int i=0;i<80;++i){
        pump();Sleep(25);
        HDC dc=GetDC(window);COLORREF p=dc?GetPixel(dc,160,120):CLR_INVALID;
        if(dc)ReleaseDC(window,dc);
        if(p!=CLR_INVALID&&channel_matches(GetRValue(p),r)&&channel_matches(GetGValue(p),g)&&channel_matches(GetBValue(p),b))return true;
    }
    return false;
}
static int dcomp_adapter_only(){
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
    h=swcompat::CompositionSwapChain::create(factory.Get(),dev.Get(),&desc,nullptr,&swap);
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

// Validate the local adapter on Windows and actual public factory on DXMT.
static int pacing_only(bool public_factory){
    ComPtr<ID3D11Device> dev;ComPtr<ID3D11DeviceContext> ctx;
    HRESULT h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_HARDWARE,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
    if(FAILED(h))h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_WARP,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
    if(FAILED(h)||!dev||!ctx)return 1;
    ComPtr<IDXGIDevice> dxgi;ComPtr<IDXGIAdapter> adapter;ComPtr<IDXGIFactory2> factory;
    if(FAILED(dev.As(&dxgi))||FAILED(dxgi->GetAdapter(&adapter))||FAILED(adapter->GetParent(IID_PPV_ARGS(&factory))))return 1;
    DXGI_SWAP_CHAIN_DESC1 desc={};desc.Width=64;desc.Height=64;desc.Format=DXGI_FORMAT_B8G8R8A8_UNORM;
    desc.SampleDesc.Count=1;desc.BufferUsage=DXGI_USAGE_RENDER_TARGET_OUTPUT;desc.BufferCount=2;
    desc.Scaling=DXGI_SCALING_STRETCH;desc.SwapEffect=DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    desc.AlphaMode=DXGI_ALPHA_MODE_PREMULTIPLIED;
    ComPtr<IDXGISwapChain1> swap;
    h=public_factory?factory->CreateSwapChainForComposition(dev.Get(),&desc,nullptr,&swap):
        swcompat::CompositionSwapChain::create(factory.Get(),dev.Get(),&desc,nullptr,&swap);
    if(FAILED(h)||!swap)return 1;
    ComPtr<swcompat::ICompositionFrameSource> source;
    if(FAILED(swap.As(&source)))return 1;
    ComPtr<ID3D11Texture2D> draw,frame,staging;ComPtr<ID3D11RenderTargetView> view;
    uint64_t seq=0;
    if(source->AcquirePresentedFrame(&frame,&seq)!=DXGI_ERROR_NOT_FOUND||frame||seq)return 1;
    if(FAILED(swap->GetBuffer(0,IID_PPV_ARGS(&draw)))||FAILED(dev->CreateRenderTargetView(draw.Get(),nullptr,&view)))return 1;
    D3D11_TEXTURE2D_DESC td={};draw->GetDesc(&td);td.Usage=D3D11_USAGE_STAGING;
    td.BindFlags=0;td.MiscFlags=0;td.CPUAccessFlags=D3D11_CPU_ACCESS_READ;
    if(FAILED(dev->CreateTexture2D(&td,nullptr,&staging)))return 1;
    auto check=[&](uint64_t expected,int red,int green,int blue){
        frame.Reset();seq=0;UINT count=0;
        if(FAILED(source->AcquirePresentedFrame(&frame,&seq))||!frame||seq!=expected||
            FAILED(swap->GetLastPresentCount(&count))||count!=expected)return false;
        ctx->CopyResource(staging.Get(),frame.Get());D3D11_MAPPED_SUBRESOURCE mapped={};
        if(FAILED(ctx->Map(staging.Get(),0,D3D11_MAP_READ,0,&mapped)))return false;
        const BYTE *p=static_cast<const BYTE*>(mapped.pData);
        bool ok=p&&mapped.RowPitch>=256&&channel_matches(p[0],blue)&&channel_matches(p[1],green)&&
            channel_matches(p[2],red)&&p[3]>=253;
        ctx->Unmap(staging.Get(),0);return ok;
    };
    const float green[]={29.f/255,205.f/255,91.f/255,1},blue[]={19.f/255,83.f/255,147.f/255,1};
    DEVMODEW mode={};mode.dmSize=sizeof(mode);
    LARGE_INTEGER freq={},start={},end={};
    if(!EnumDisplaySettingsExW(nullptr,ENUM_CURRENT_SETTINGS,&mode,0)||!(mode.dmFields&DM_DISPLAYFREQUENCY)||
        mode.dmDisplayFrequency<20||mode.dmDisplayFrequency>360||!QueryPerformanceFrequency(&freq))return 1;
    // Measure the two consecutive presents without intervening readbacks.
    ctx->ClearRenderTargetView(view.Get(),green);
    if(FAILED(swap->Present(4,0))||!QueryPerformanceCounter(&start))return 1;
    ctx->ClearRenderTargetView(view.Get(),blue);
    if(FAILED(swap->Present(1,0))||!QueryPerformanceCounter(&end))return 1;
    double elapsed=double(end.QuadPart-start.QuadPart)/double(freq.QuadPart);
    bool paced=elapsed>=3.5/double(mode.dmDisplayFrequency)&&elapsed<2.0;
    printf("SWCOMPAT_D3D_PACING_DEADLINE=%s\n",paced?"PASS":"FAIL");fflush(stdout);
    if(!paced||!check(2,19,83,147))return 1;
    // TEST and rejected inputs must not publish the new drawing.
    ctx->ClearRenderTargetView(view.Get(),green);
    if(swap->Present(5,0)!=DXGI_ERROR_INVALID_CALL||swap->Present(1,DXGI_PRESENT_DO_NOT_WAIT)!=DXGI_ERROR_UNSUPPORTED||
        FAILED(swap->Present(4,DXGI_PRESENT_TEST))||!check(2,19,83,147))return 1;
    puts("SWCOMPAT_D3D_PACING_NON_SUBMISSION=PASS");
    if(FAILED(swap->Present(2,0))||!check(3,29,205,91))return 1;
    ctx->ClearRenderTargetView(view.Get(),blue);
    if(FAILED(swap->Present1(3,0,nullptr))||!check(4,19,83,147))return 1;
    ctx->ClearRenderTargetView(view.Get(),green);
    if(FAILED(swap->Present(0,0))||!check(5,29,205,91))return 1;
    puts("SWCOMPAT_D3D_PACING_ORDERED_PIXELS=PASS");
    puts("SWCOMPAT_D3D_PACING_RESULT=COMPLETE");fflush(stdout);return 0;
}

int main(int argc,char **argv){
    if(argc==2 && std::strcmp(argv[1],"--pacing-local")==0)return pacing_only(false);
    if(argc==2 && std::strcmp(argv[1],"--pacing-public")==0)return pacing_only(true);
    if(argc==2 && std::strcmp(argv[1],"--dcomp-adapter-only")==0)return dcomp_adapter_only();
    if(argc==2 && std::strcmp(argv[1],"--dcomp-surface-only")==0)return dcomp_surface_only();
    if(argc==2 && std::strcmp(argv[1],"--d2d-bitmap-only")==0)return d2d_bitmap_only();
    if(argc==2 && std::strcmp(argv[1],"--d2d-only")==0)return d2d_only();
    if(argc==2 && std::strcmp(argv[1],"--device-only")==0)return device_only();
    if(argc!=1)return 2;
    puts("SWCOMPAT_D3D_PHASE=WINDOW_BEGIN");fflush(stdout);
    WNDCLASSW wc={};wc.lpfnWndProc=wndproc;wc.hInstance=GetModuleHandleW(nullptr);wc.lpszClassName=L"SWCompatSyntheticD3D11";
    if(!RegisterClassW(&wc))return 2;
    HWND w=CreateWindowExW(0,wc.lpszClassName,L"Synthetic D3D11 control",WS_OVERLAPPEDWINDOW,100,100,360,300,nullptr,nullptr,wc.hInstance,nullptr);
    if(!w)return 2;ShowWindow(w,SW_SHOWNORMAL);UpdateWindow(w);pump();
    BOOL enabled=FALSE;HRESULT h=DwmIsCompositionEnabled(&enabled);report("DWM","QUERY",h);
    printf("SWCOMPAT_D3D_DWM_ENABLED=%s\n",FAILED(h)?"UNKNOWN":enabled?"YES":"NO");
    run("HARDWARE",D3D_DRIVER_TYPE_HARDWARE,w);run("WARP",D3D_DRIVER_TYPE_WARP,w);
    DestroyWindow(w);
    HWND cw=CreateWindowExW(0,wc.lpszClassName,L"Synthetic DirectComposition control",WS_OVERLAPPEDWINDOW,100,100,360,300,nullptr,nullptr,wc.hInstance,nullptr);
    if(!cw)return 2;
    ShowWindow(cw,SW_SHOWNORMAL);UpdateWindow(cw);pump();
    run_composition(cw);DestroyWindow(cw);
    puts("SWCOMPAT_D3D_PROBE=COMPLETE");return 0;
}
