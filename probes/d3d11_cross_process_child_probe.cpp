// Independent browser-shaped cross-process HWND composition control.
// Parent owns a blue host; a separate child process owns a green DComp visual.
// No vendor code, cross-process target access bypass, or private data.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <dcomp.h>
#include <wrl/client.h>
#include <cstdio>
#include <cwchar>
#include <cstdlib>
#include <cstdint>
#include <vector>
using Microsoft::WRL::ComPtr;
static const wchar_t *host_class=L"SWCompatCrossProcessHost";
static const wchar_t *child_class=L"SWCompatCrossProcessChild";
static const wchar_t *middle_class=L"SWCompatCrossProcessMiddle";
static void pump(){
    MSG m={};
    for(unsigned i=0;i<1000&&PeekMessageW(&m,nullptr,0,0,PM_REMOVE);++i){
        TranslateMessage(&m);DispatchMessageW(&m);
    }
}
static int fail(const char *stage,HRESULT hr){
    printf("SWCOMPAT_CHILD_FAILURE=%s\nSWCOMPAT_CHILD_HRESULT=%08lX\n",stage,
           static_cast<unsigned long>(static_cast<DWORD>(hr)));fflush(stdout);return 1;
}
static LRESULT CALLBACK proc(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    return DefWindowProcW(w,msg,wp,lp);
}
static bool register_window(const wchar_t *name,HBRUSH brush){
    WNDCLASSW wc={};wc.lpfnWndProc=proc;wc.hInstance=GetModuleHandleW(nullptr);
    wc.lpszClassName=name;wc.hbrBackground=brush;
    return RegisterClassW(&wc)!=0;
}
// Three process-local test synchronization events. The names identify only
// our own synthetic root, not any vendor window or external application.
// The host creates them before spawning descendants and rejects collisions.
struct PauseEvents {
    HANDLE request=nullptr, paused=nullptr, resumed=nullptr;
    ~PauseEvents(){
        if(request)CloseHandle(request);
        if(paused)CloseHandle(paused);
        if(resumed)CloseHandle(resumed);
    }
    static HANDLE open(HWND root,const wchar_t *suffix,bool create){
        DWORD pid=0;
        if(!GetWindowThreadProcessId(root,&pid)||!pid)return nullptr;
        wchar_t name[128]={};
        if(swprintf_s(name,128,L"Local\\SWCompatFramePause_%lu_%llx_%ls",
            static_cast<unsigned long>(pid),
            static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(root)),suffix)<0)return nullptr;
        if(!create)return OpenEventW(SYNCHRONIZE|EVENT_MODIFY_STATE,FALSE,name);
        SetLastError(ERROR_SUCCESS);
        HANDLE h=CreateEventW(nullptr,TRUE,FALSE,name);
        if(h&&GetLastError()==ERROR_ALREADY_EXISTS){CloseHandle(h);return nullptr;}
        return h;
    }
    bool init(HWND root,bool create){
        request=open(root,L"request",create);
        paused=open(root,L"paused",create);
        resumed=open(root,L"resumed",create);
        return request&&paused&&resumed;
    }
};
// Only exercised by the isolated patched-Wine synthetic control. The
// messages reference self-authored test windows and local test objects;
// no external application data or handles are accessed.
static bool authorization_controls(HWND w,HWND parent,HWND root){
    constexpr UINT message=0x80001004u;
    HANDLE section=CreateFileMappingW(INVALID_HANDLE_VALUE,nullptr,PAGE_READWRITE,0,4096,nullptr);
    HANDLE event=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    if(!section||!event){if(section)CloseHandle(section);if(event)CloseHandle(event);return false;}
    // All-zero header deliberately invalid. The server may deliver the
    // actual section, but the receiver must never acknowledge its pixels.
    auto send=[&](HWND receiver,HWND claimed_child,HANDLE object,DWORD_PTR &reply){
        reply=0;
        SetLastError(ERROR_SUCCESS);
        return SendMessageTimeoutW(receiver,message,reinterpret_cast<WPARAM>(claimed_child),
            reinterpret_cast<LPARAM>(object),SMTO_ABORTIFHUNG|SMTO_BLOCK,1000,&reply)!=0;
    };
    DWORD_PTR reply=0;
    // Establish that valid-route messages actually reach a live receiver:
    // malformed content must yield a completed message and a zero reply.
    bool malformed=send(root,w,section,reply)&&reply==0;
    // Parent belongs to the intermediate, not the current renderer.
    bool spoof=!send(root,parent,section,reply)&&GetLastError()==ERROR_ACCESS_DENIED;
    // Intermediate is not the top-level root.
    bool wrong_root=!send(parent,w,section,reply)&&GetLastError()==ERROR_ACCESS_DENIED;
    // A kernel event is not a frame section.
    bool wrong_type=!send(root,w,event,reply)&&GetLastError()!=ERROR_TIMEOUT&&GetLastError()!=ERROR_SUCCESS;
    ShowWindow(w,SW_HIDE);pump();
    bool hidden=!IsWindowVisible(w)&&!send(root,w,section,reply)&&GetLastError()==ERROR_ACCESS_DENIED;
    ShowWindow(w,SW_SHOW);UpdateWindow(w);pump();
    bool restored=IsWindowVisible(w)&&send(root,w,section,reply)&&reply==0;
    // Establish ordinary delivery first, then hold the receiver's actual
    // window thread out of its message pump. A malformed section ensures
    // this control never paints pixels, even on an unexpected late dispatch.
    PauseEvents pause;
    bool timeout=false,recovered=false;
    if(restored&&pause.init(root,false)&&SetEvent(pause.request)&&
        WaitForSingleObject(pause.paused,5000)==WAIT_OBJECT_0){
        reply=0;
        SetLastError(ERROR_SUCCESS);
        BOOL sent=SendMessageTimeoutW(root,message,reinterpret_cast<WPARAM>(w),
            reinterpret_cast<LPARAM>(section),SMTO_ABORTIFHUNG|SMTO_BLOCK,100,&reply);
        DWORD send_error=GetLastError();
        timeout=!sent&&send_error==ERROR_TIMEOUT;
        // Never retry until the receiver has explicitly left its blocked
        // interval. A successful zero reply verifies a fresh dispatch.
        if(WaitForSingleObject(pause.resumed,5000)==WAIT_OBJECT_0)
            recovered=send(root,w,section,reply)&&reply==0;
    }
    CloseHandle(event);CloseHandle(section);
    printf("SWCOMPAT_CHILD_AUTH_TIMEOUT=%s\n",timeout?"PASS":"FAIL");
    printf("SWCOMPAT_CHILD_AUTH_TIMEOUT_RECOVERY=%s\n",recovered?"PASS":"FAIL");
    printf("SWCOMPAT_CHILD_AUTH_MALFORMED=%s\n",malformed?"PASS":"FAIL");
    printf("SWCOMPAT_CHILD_AUTH_SPOOF=%s\n",spoof?"PASS":"FAIL");
    printf("SWCOMPAT_CHILD_AUTH_ROOT=%s\n",wrong_root?"PASS":"FAIL");
    printf("SWCOMPAT_CHILD_AUTH_TYPE=%s\n",wrong_type?"PASS":"FAIL");
    printf("SWCOMPAT_CHILD_AUTH_HIDDEN=%s\n",hidden?"PASS":"FAIL");
    printf("SWCOMPAT_CHILD_AUTH_RESTORED=%s\n",restored?"PASS":"FAIL");fflush(stdout);
    return malformed&&spoof&&wrong_root&&wrong_type&&hidden&&restored&&timeout&&recovered;
}
static int child(HWND parent,DWORD expected_pid,bool copy_only){
    DWORD owner=0;
    if(!IsWindow(parent)||!GetWindowThreadProcessId(parent,&owner)||owner!=expected_pid||
        owner==GetCurrentProcessId())return fail("PARENT_OWNER",E_INVALIDARG);
    if(!register_window(child_class,nullptr))return fail("CHILD_CLASS",HRESULT_FROM_WIN32(GetLastError()));
    HWND root=GetAncestor(parent,GA_ROOT);
    bool nested=root!=parent;
    if(!root||!IsWindow(root))return fail("ROOT",E_FAIL);
    HWND w=CreateWindowExW(0,child_class,L"",WS_CHILD|WS_VISIBLE,nested?80:120,nested?50:80,copy_only?260:240,copy_only?180:160,
                           parent,nullptr,GetModuleHandleW(nullptr),nullptr);
    if(!w)return fail("CHILD_CREATE",HRESULT_FROM_WIN32(GetLastError()));
    DWORD child_owner=0;GetWindowThreadProcessId(w,&child_owner);
    if(GetParent(w)!=parent||child_owner!=GetCurrentProcessId())
        return fail("CHILD_OWNER",E_FAIL);
    puts("SWCOMPAT_CHILD_OWNER=SEPARATE_PROCESS");
    DWORD root_owner=0;GetWindowThreadProcessId(root,&root_owner);
    bool three=nested&&root_owner!=owner&&root_owner!=child_owner;
    printf("SWCOMPAT_CHILD_TOPOLOGY=%s\n",three?"THREE_PROCESS":copy_only?"NESTED_COPY":nested?"NESTED":"DIRECT");fflush(stdout);
    ShowWindow(w,SW_SHOW);UpdateWindow(w);pump();
    wchar_t auth_flag[4]={};
    if(three&&GetEnvironmentVariableW(L"SWCOMPAT_FRAME_AUTH_CONTROL",auth_flag,4)==1&&auth_flag[0]==L'1'){
        if(!authorization_controls(w,parent,root))return fail("AUTHORIZATION",E_FAIL);
    }
    // Independently exercise the same child DC used by the compositor's
    // CPU transfer, before creating any GPU resource. A successful GDI
    // call alone is not evidence that a foreign parent received the pixels.
    // GetDC is the documented SDK entry point; pinned Wine implements it
    // via NtUserGetDCEx(hwnd, 0, DCX_USESTYLE).
    HDC direct=GetDC(w);
    RECT clip={},area={0,0,240,160};
    int region=direct?GetClipBox(direct,&clip):ERROR;
    HBRUSH magenta=CreateSolidBrush(RGB(211,37,173));
    BOOL painted=direct&&magenta&&FillRect(direct,&area,magenta);
    GdiFlush();
    COLORREF sample=direct?GetPixel(direct,120,80):CLR_INVALID;
    if(direct)ReleaseDC(w,direct);
    if(magenta)DeleteObject(magenta);
    printf("SWCOMPAT_CHILD_GDI_CLIP=%s\n",region==ERROR?"ERROR":region==NULLREGION?"EMPTY":"NONEMPTY");
    printf("SWCOMPAT_CHILD_GDI_WRITE=%s\n",painted?"PASS":"FAIL");
    printf("SWCOMPAT_CHILD_GDI_READ=%s\n",sample==RGB(211,37,173)?"MATCH":sample==CLR_INVALID?"UNAVAILABLE":"NO_MATCH");fflush(stdout);
    // Allow the host to sample the independent GDI phase before GPU drawing.
    ULONGLONG direct_start=GetTickCount64();
    while(GetTickCount64()-direct_start<2000){pump();Sleep(15);}
    ComPtr<ID3D11Device> dev;ComPtr<ID3D11DeviceContext> ctx;
    HRESULT h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_HARDWARE,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
    if(FAILED(h))h=D3D11CreateDevice(nullptr,D3D_DRIVER_TYPE_WARP,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
    if(FAILED(h)||!dev||!ctx)return fail("DEVICE",h);
    ComPtr<IDXGIDevice> dxgi;ComPtr<IDXGIAdapter> adapter;ComPtr<IDXGIFactory2> factory;
    if(FAILED(h=dev.As(&dxgi))||FAILED(h=dxgi->GetAdapter(&adapter))||
        FAILED(h=adapter->GetParent(IID_PPV_ARGS(&factory))))return fail("FACTORY",h);
    HMODULE lib=LoadLibraryW(L"dcomp.dll");
    using Creator=HRESULT(WINAPI*)(IDXGIDevice*,REFIID,void**);
    auto create=lib?reinterpret_cast<Creator>(GetProcAddress(lib,"DCompositionCreateDevice")):nullptr;
    if(!create)return fail("DCOMP_LOAD",E_NOINTERFACE);
    ComPtr<IDCompositionDevice> comp;ComPtr<IDCompositionTarget> target;ComPtr<IDCompositionVisual> visual;
    ComPtr<IDCompositionDevice3> device3;
    ComPtr<IDCompositionDesktopDevice> desktop;
    if(nested){
        using Creator3=HRESULT(WINAPI*)(IUnknown*,REFIID,void**);
        auto create3=reinterpret_cast<Creator3>(GetProcAddress(lib,"DCompositionCreateDevice3"));
        if(!create3)return fail("DEVICE3_EXPORT",E_NOINTERFACE);
        // Microsoft documents the factory IID as DesktopDevice or v1.
        // Chromium uses DesktopDevice with IDXGIDevice, then QI Device3.
        ComPtr<IDCompositionDevice3> rejected;
        h=create3(dxgi.Get(),IID_PPV_ARGS(&rejected));
        if(h!=E_NOINTERFACE||rejected)return fail("DEVICE3_DIRECT_IID",E_FAIL);
        if(FAILED(h=create3(dxgi.Get(),IID_PPV_ARGS(&desktop)))||!desktop)return fail("DEVICE3_CREATE",h);
        if(FAILED(h=desktop.As(&device3))||!device3)return fail("DEVICE3_QUERY",h);
        ComPtr<IDCompositionDevice2> base;
        ComPtr<IDCompositionDesktopDevice> roundtrip;
        ComPtr<IUnknown> a,b;
        if(FAILED(h=device3.As(&base))||FAILED(h=device3.As(&roundtrip))||
            roundtrip.Get()!=desktop.Get()||
            FAILED(h=device3.As(&a))||FAILED(h=desktop.As(&b))||a.Get()!=b.Get())
            return fail("DEVICE3_IDENTITY",FAILED(h)?h:E_FAIL);
        ComPtr<IDCompositionGaussianBlurEffect> effect;
        h=device3->CreateGaussianBlurEffect(&effect);
        if((SUCCEEDED(h)&&!effect)||(FAILED(h)&&effect))
            return fail("DEVICE3_EFFECT_ABI",E_FAIL);
        if(FAILED(h)&&h!=E_NOTIMPL)return fail("DEVICE3_EFFECT_ABI",h);
        printf("SWCOMPAT_CHILD_DEVICE3_EFFECT=%s\n",SUCCEEDED(h)?"SUPPORTED":"NOT_IMPLEMENTED");
        puts("SWCOMPAT_CHILD_DEVICE3=PASS");fflush(stdout);
    }else if(FAILED(h=create(dxgi.Get(),IID_PPV_ARGS(&comp))))return fail("DCOMP_DEVICE",h);
    // This intentionally tests only the child's own HWND, as on Windows.
    h=nested?desktop->CreateTargetForHwnd(w,TRUE,&target):comp->CreateTargetForHwnd(w,TRUE,&target);
    if(FAILED(h))return fail("DCOMP_TARGET",h);
    DXGI_SWAP_CHAIN_DESC1 desc={};desc.Width=240;desc.Height=160;desc.Format=DXGI_FORMAT_B8G8R8A8_UNORM;
    desc.SampleDesc.Count=1;desc.BufferUsage=copy_only?0:DXGI_USAGE_RENDER_TARGET_OUTPUT;desc.BufferCount=2;
    desc.Scaling=DXGI_SCALING_STRETCH;desc.SwapEffect=DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    desc.AlphaMode=copy_only?DXGI_ALPHA_MODE_IGNORE:DXGI_ALPHA_MODE_PREMULTIPLIED;
    ComPtr<IDXGISwapChain1> swap;ComPtr<ID3D11Texture2D> back;ComPtr<ID3D11RenderTargetView> view;
    if(FAILED(h=factory->CreateSwapChainForComposition(dev.Get(),&desc,nullptr,&swap)))return fail("SWAPCHAIN",h);
    if(nested){
        ComPtr<IDCompositionVisual2> v2;
        if(FAILED(h=device3->CreateVisual(&v2))||FAILED(h=v2.As(&visual)))return fail("DEVICE3_VISUAL",h);
    }else if(FAILED(h=comp->CreateVisual(&visual)))return fail("VISUAL_CREATE",h);
    ComPtr<IDCompositionVisual> container;
    if(FAILED(h=visual->SetContent(swap.Get())))return fail("VISUAL_CONTENT",h);
    if(copy_only){
        // Exercise real clear and reattachment before relinquishing the
        // caller reference. The later native pixel gate proves recovery.
        if(FAILED(h=visual->SetContent(nullptr)))return fail("CONTENT_CLEAR",h);
        if(FAILED(h=visual->SetContent(swap.Get())))return fail("CONTENT_REATTACH",h);
        puts("SWCOMPAT_CHILD_CONTENT_REATTACH=PASS");fflush(stdout);
        if(FAILED(h=visual->SetTransform(static_cast<IDCompositionTransform*>(nullptr))))return fail("TRANSFORM_CLEAR",h);
        puts("SWCOMPAT_CHILD_TRANSFORM_CLEAR=PASS");fflush(stdout);
        if(FAILED(h=visual->SetOffsetY(0.f)))return fail("OFFSET_Y_ZERO",h);
        if(FAILED(h=visual->SetOffsetY(-0.f)))return fail("OFFSET_Y_ZERO",h);
        puts("SWCOMPAT_CHILD_OFFSET_Y_ZERO=PASS");fflush(stdout);
        D2D_MATRIX_3X2_F identity={};
        identity._11=identity._22=1.f;
        if(FAILED(h=visual->SetTransform(identity)))return fail("MATRIX_IDENTITY",h);
        puts("SWCOMPAT_CHILD_MATRIX_IDENTITY=PASS");fflush(stdout);
        // The patched renderer has no nonzero Y translation yet. Native
        // Windows is not subject to this deliberately scoped limitation.
        wchar_t evidence_flag[4]={};
        if(GetEnvironmentVariableW(L"SWCOMPAT_SYNTHETIC_DCOMP_EVIDENCE",evidence_flag,4)==1 && evidence_flag[0]==L'1'){
            // A D3D device is neither a swapchain nor a composition
            // surface. Rejection must preserve the prior attached content.
            if(visual->SetContent(dev.Get())!=E_INVALIDARG)
                return fail("CONTENT_TYPE_REJECT",E_FAIL);
            puts("SWCOMPAT_CHILD_CONTENT_TYPE_REJECT=PASS");fflush(stdout);
            if(visual->SetOffsetY(1.f)!=E_NOTIMPL || visual->SetOffsetY(-1.f)!=E_NOTIMPL)
                return fail("OFFSET_Y_UNSUPPORTED",E_FAIL);
            puts("SWCOMPAT_CHILD_OFFSET_Y_UNSUPPORTED=PASS");fflush(stdout);
            D2D_MATRIX_3X2_F translated=identity, scaled=identity, sheared=identity;
            D2D_MATRIX_3X2_F fractional=identity, reflected=identity, excessive=identity, tiny=identity;
            tiny._11=tiny._22=1.f/1024.f;
            translated._31=-5000.f;
            scaled._11=32.f;
            sheared._12=0.5f;
            fractional._32=5000.25f;
            reflected._22=-1.f;
            excessive._31=65537.f;
            if(FAILED(h=visual->SetTransform(translated)) ||
               FAILED(h=visual->SetTransform(scaled)) ||
               FAILED(h=visual->SetTransform(fractional)) ||
               FAILED(h=visual->SetTransform(tiny)))
                return fail("MATRIX_AXIS_RANGE",h);
            puts("SWCOMPAT_CHILD_MATRIX_AXIS_RANGE=PASS");fflush(stdout);
            if(visual->SetTransform(sheared)!=E_NOTIMPL ||
               visual->SetTransform(reflected)!=E_NOTIMPL ||
               visual->SetTransform(excessive)!=E_NOTIMPL)
                return fail("MATRIX_UNSUPPORTED",E_FAIL);
            puts("SWCOMPAT_CHILD_MATRIX_UNSUPPORTED=PASS");fflush(stdout);
            D2D_MATRIX_3X2_F axis=identity;
            axis._11=axis._22=0.75f; axis._31=50.f; axis._32=15.f;
            if(FAILED(h=visual->SetTransform(axis)))return fail("MATRIX_AXIS_ACCEPT",h);
            wchar_t scale_flag[4]={};
            DWORD scale_len=GetEnvironmentVariableW(L"SWCOMPAT_SCALE_CONTROL",scale_flag,4);
            if(scale_len==1 && scale_flag[0]==L'2'){
                // Parent matrix later maps (.5*x+24,.5*y+20) to
                // (.75*x+50,.75*y+15). Both matrices must be applied.
                axis._11=axis._22=0.5f; axis._31=24.f; axis._32=20.f;
                if(FAILED(h=visual->SetTransform(axis)))return fail("MATRIX_CHILD_AXIS",h);
            }else if(!(scale_len==1 && scale_flag[0]==L'1')){
                if(FAILED(h=visual->SetTransform(identity)))return fail("MATRIX_AXIS_RESET",h);
            }
            puts("SWCOMPAT_CHILD_MATRIX_AXIS=PASS");fflush(stdout);
        }
    }
    if(copy_only){
        // Exercise the actual tree's ownership, not just a root visual.
        // The caller relinquishes its reference before the first Commit.
        ComPtr<IDCompositionVisual2> v2;
        if(FAILED(h=device3->CreateVisual(&v2))||FAILED(h=v2.As(&container))||
            FAILED(h=container->AddVisual(visual.Get(),TRUE,nullptr))||
            FAILED(h=target->SetRoot(container.Get())))return fail("TREE",h);
        wchar_t inherited_flag[4]={};
        if(GetEnvironmentVariableW(L"SWCOMPAT_SCALE_CONTROL",inherited_flag,4)==1 && inherited_flag[0]==L'2'){
            D2D_MATRIX_3X2_F parent_axis={};
            parent_axis._11=parent_axis._22=1.5f;
            parent_axis._31=14.f; parent_axis._32=-15.f;
            if(FAILED(h=container->SetTransform(parent_axis)))return fail("MATRIX_PARENT_AXIS",h);
            puts("SWCOMPAT_CHILD_MATRIX_INHERITED=PASS");fflush(stdout);
        }
        visual.Reset();
        puts("SWCOMPAT_CHILD_TREE_CALLER_RELEASED=YES");fflush(stdout);
    }else if(FAILED(h=target->SetRoot(visual.Get())))return fail("VISUAL",h);
    if(FAILED(h=swap->GetBuffer(0,IID_PPV_ARGS(&back))))return fail("BUFFER",h);
    if(copy_only){
        // Alpha is deliberately zero: IGNORE must display opaque RGB.
        std::vector<UINT> pixels(240*160,0x001dcd5b);
        wchar_t scale_flag[4]={};
        if(GetEnvironmentVariableW(L"SWCOMPAT_SCALE_CONTROL",scale_flag,4)==1 &&
            (scale_flag[0]==L'1'||scale_flag[0]==L'2'))
            for(UINT y=0;y<160;++y)for(UINT x=20;x<60;++x) pixels[y*240+x]=0x00df301c;
        ctx->UpdateSubresource(back.Get(),0,nullptr,pixels.data(),240*4,0);
    }else{
        if(FAILED(h=dev->CreateRenderTargetView(back.Get(),nullptr,&view)))return fail("BUFFER",h);
        const float green[]={29.f/255,205.f/255,91.f/255,1};
        ctx->ClearRenderTargetView(view.Get(),green);
    }
    // Verify real GPU storage independently of child-window transfer.
    D3D11_TEXTURE2D_DESC td={};back->GetDesc(&td);
    td.Usage=D3D11_USAGE_STAGING;td.BindFlags=0;td.CPUAccessFlags=D3D11_CPU_ACCESS_READ;td.MiscFlags=0;
    ComPtr<ID3D11Texture2D> staging;
    if(FAILED(h=dev->CreateTexture2D(&td,nullptr,&staging)))return fail("GPU_STAGING",h);
    ctx->CopyResource(staging.Get(),back.Get());
    D3D11_MAPPED_SUBRESOURCE mapped={};
    if(FAILED(h=ctx->Map(staging.Get(),0,D3D11_MAP_READ,0,&mapped)))return fail("GPU_MAP",h);
    bool texture_match=false;
    if(mapped.pData&&mapped.RowPitch>=td.Width*4&&td.Width==240&&td.Height==160){
        const BYTE *p=static_cast<const BYTE*>(mapped.pData)+80*mapped.RowPitch+120*4;
        texture_match=std::abs(int(p[0])-91)<=2&&std::abs(int(p[1])-205)<=2&&
                      std::abs(int(p[2])-29)<=2&&(copy_only?p[3]<=2:p[3]>=253);
    }
    ctx->Unmap(staging.Get(),0);
    printf("SWCOMPAT_CHILD_GPU_TEXTURE=%s\n",texture_match?"MATCH":"NO_MATCH");fflush(stdout);
    if(!texture_match)return fail("GPU_PIXELS",E_FAIL);
    if(copy_only){
        RECT damage={0,0,240,160};
        DXGI_PRESENT_PARAMETERS params={};params.DirtyRectsCount=1;params.pDirtyRects=&damage;
        h=swap->Present1(1,0,&params);
    }else h=swap->Present(1,0);
    if(FAILED(h))return fail("PRESENT",h);
    h=nested?device3->Commit():comp->Commit();
    if(FAILED(h))return fail("COMMIT",h);
    puts("SWCOMPAT_CHILD_PRESENT=PASS");fflush(stdout);
    ULONGLONG start=GetTickCount64();
    while(GetTickCount64()-start<12000){
        if(!IsWindow(parent)||GetParent(w)!=parent)return fail("PARENT_LOST",E_FAIL);
        pump();Sleep(15);
    }
    if(FAILED(h=dev->GetDeviceRemovedReason()))return fail("DEVICE_REMOVED",h);
    puts("SWCOMPAT_CHILD_RESULT=COMPLETE");fflush(stdout);
    if(copy_only){
        if(FAILED(h=container->RemoveAllVisuals()))return fail("TREE_REMOVE",h);
        puts("SWCOMPAT_CHILD_TREE_REMOVED=PASS");fflush(stdout);
    }else visual->SetContent(nullptr);
    target->SetRoot(nullptr);
    if(nested)device3->Commit();else comp->Commit();
    target.Reset();visual.Reset();comp.Reset();desktop.Reset();device3.Reset();DestroyWindow(w);return 0;
}
// Intermediate owns a real visible child and launches a distinct renderer.
// It inherits the root's explicitly redirected standard handles.
static int middle(HWND root,DWORD expected_pid){
    DWORD pid=0;
    if(!GetWindowThreadProcessId(root,&pid)||pid!=expected_pid||pid==GetCurrentProcessId())
        return fail("MIDDLE_ROOT",E_INVALIDARG);
    HBRUSH brush=CreateSolidBrush(RGB(19,83,147));
    if(!brush||!register_window(middle_class,brush))return fail("MIDDLE_CLASS",E_FAIL);
    HWND w=CreateWindowExW(0,middle_class,L"",WS_CHILD|WS_VISIBLE|WS_CLIPCHILDREN,
        40,30,400,260,root,nullptr,GetModuleHandleW(nullptr),nullptr);
    if(!w||GetAncestor(w,GA_ROOT)!=root)return fail("MIDDLE_WINDOW",E_FAIL);
    UpdateWindow(w);pump();
    wchar_t exe[4096]={},command[8192]={};
    DWORD n=GetModuleFileNameW(nullptr,exe,4096);
    if(!n||n>=4096||swprintf_s(command,8192,L"\"%ls\" --child-copy %llu %lu",exe,
        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(w)),
        static_cast<unsigned long>(GetCurrentProcessId()))<0)return fail("MIDDLE_PATH",E_FAIL);
    STARTUPINFOW si={};si.cb=sizeof(si);si.dwFlags=STARTF_USESTDHANDLES;
    si.hStdInput=GetStdHandle(STD_INPUT_HANDLE);si.hStdOutput=GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError=GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi={};
    if(!CreateProcessW(exe,command,nullptr,nullptr,TRUE,0,nullptr,nullptr,&si,&pi))
        return fail("MIDDLE_START",HRESULT_FROM_WIN32(GetLastError()));
    CloseHandle(pi.hThread);
    ULONGLONG start=GetTickCount64();DWORD wait=WAIT_TIMEOUT,code=1;
    while(GetTickCount64()-start<30000){
        pump();
        wait=WaitForSingleObject(pi.hProcess,20);
        if(wait!=WAIT_TIMEOUT)break;
    }
    bool ok=wait==WAIT_OBJECT_0&&GetExitCodeProcess(pi.hProcess,&code)&&code==0;
    if(wait!=WAIT_OBJECT_0){TerminateProcess(pi.hProcess,1);WaitForSingleObject(pi.hProcess,5000);}
    CloseHandle(pi.hProcess);DestroyWindow(w);
    UnregisterClassW(middle_class,GetModuleHandleW(nullptr));DeleteObject(brush);
    if(!ok)return fail("MIDDLE_LIFECYCLE",E_FAIL);
    puts("SWCOMPAT_CHILD_MIDDLE_RESULT=COMPLETE");fflush(stdout);return 0;
}
static int host(bool nested,bool copy_only=false,bool three=false){
    HBRUSH brush=CreateSolidBrush(RGB(19,83,147));
    if(!brush||!register_window(host_class,brush))return fail("HOST_CLASS",E_FAIL);
    RECT size={0,0,480,320};
    if(!AdjustWindowRectEx(&size,WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,FALSE,0))return fail("HOST_SIZE",E_FAIL);
    HWND w=CreateWindowExW(0,host_class,L"SWCOMPAT cross-process composition control",
        WS_OVERLAPPEDWINDOW|WS_CLIPCHILDREN,100,100,size.right-size.left,size.bottom-size.top,
        nullptr,nullptr,GetModuleHandleW(nullptr),nullptr);
    if(!w)return fail("HOST_WINDOW",HRESULT_FROM_WIN32(GetLastError()));
    ShowWindow(w,SW_SHOWNORMAL);UpdateWindow(w);pump();
    wchar_t auth_flag[4]={};
    const bool auth_trial=three&&GetEnvironmentVariableW(L"SWCOMPAT_FRAME_AUTH_CONTROL",auth_flag,4)==1&&auth_flag[0]==L'1';
    if(auth_trial){
        // Self-owned event must survive an unauthenticated same-thread
        // private message. Never use a handle belonging to another process.
        HANDLE sentinel=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        if(!sentinel)return fail("LOCAL_HANDLE_CREATE",E_FAIL);
        DWORD_PTR reply=0;
        SendMessageTimeoutW(w,0x80001004u,reinterpret_cast<WPARAM>(w),
            reinterpret_cast<LPARAM>(sentinel),SMTO_ABORTIFHUNG|SMTO_BLOCK,1000,&reply);
        bool intact=reply==0&&SetEvent(sentinel)&&WaitForSingleObject(sentinel,0)==WAIT_OBJECT_0;
        if(intact)CloseHandle(sentinel);
        puts(intact?"SWCOMPAT_CHILD_AUTH_LOCAL_HANDLE=PASS":"SWCOMPAT_CHILD_AUTH_LOCAL_HANDLE=FAIL");
        fflush(stdout);
        if(!intact)return fail("LOCAL_HANDLE",E_FAIL);
    }
    PauseEvents pause;
    if(auth_trial&&!pause.init(w,true))return fail("PAUSE_EVENTS",E_FAIL);
    bool pause_serviced=false;
    HWND parent=w;
    if(nested&&!three){
        parent=CreateWindowExW(0,host_class,L"",WS_CHILD|WS_VISIBLE|WS_CLIPCHILDREN,
            40,30,400,260,w,nullptr,GetModuleHandleW(nullptr),nullptr);
        if(!parent||GetAncestor(parent,GA_ROOT)!=w)return fail("NESTED_HOST",E_FAIL);
        UpdateWindow(parent);pump();
    }
    wchar_t exe[4096]={},command[8192]={};
    DWORD n=GetModuleFileNameW(nullptr,exe,4096);
    if(!n||n>=4096||swprintf_s(command,8192,L"\"%ls\" %ls %llu %lu",exe,three?L"--middle":copy_only?L"--child-copy":L"--child",
        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(parent)),
        static_cast<unsigned long>(GetCurrentProcessId()))<0)return fail("SELF_PATH",E_FAIL);
    // Explicitly inherit stdout/stderr into the renderer, including when
    // the host is redirected to a runner-local log rather than a console.
    STARTUPINFOW si={};si.cb=sizeof(si);PROCESS_INFORMATION pi={};
    HANDLE out=nullptr,err=nullptr;
    if(!DuplicateHandle(GetCurrentProcess(),GetStdHandle(STD_OUTPUT_HANDLE),GetCurrentProcess(),
        &out,0,TRUE,DUPLICATE_SAME_ACCESS))return fail("STDOUT",HRESULT_FROM_WIN32(GetLastError()));
    if(!DuplicateHandle(GetCurrentProcess(),out,GetCurrentProcess(),&err,0,TRUE,DUPLICATE_SAME_ACCESS)){
        CloseHandle(out);return fail("STDERR",E_FAIL);
    }
    SECURITY_ATTRIBUTES sa={sizeof(sa),nullptr,TRUE};
    HANDLE in=CreateFileW(L"NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,nullptr);
    if(in==INVALID_HANDLE_VALUE){CloseHandle(out);CloseHandle(err);return fail("STDIN",E_FAIL);}
    si.dwFlags=STARTF_USESTDHANDLES;si.hStdInput=in;si.hStdOutput=out;si.hStdError=err;
    BOOL started=CreateProcessW(exe,command,nullptr,nullptr,TRUE,0,nullptr,nullptr,&si,&pi);
    DWORD start_error=started?0:GetLastError();
    CloseHandle(in);CloseHandle(out);CloseHandle(err);
    if(!started)return fail("CHILD_START",HRESULT_FROM_WIN32(start_error));
    CloseHandle(pi.hThread);
    bool seen=false,desktop_match=false,gdi_match=false;DWORD code=1;ULONGLONG start=GetTickCount64();
    DWORD wait=WAIT_TIMEOUT;
    while(GetTickCount64()-start<35000){
        if(auth_trial&&!pause_serviced&&WaitForSingleObject(pause.request,0)==WAIT_OBJECT_0){
            pause_serviced=true;
            // This is deliberately the root HWND's owning thread.
            // Wait on no external operation and resume after a fixed bound.
            if(SetEvent(pause.paused)){
                Sleep(700);
                SetEvent(pause.resumed);
            }
        }
        pump();
        HWND actual_parent=parent;
        if(three)actual_parent=FindWindowExW(w,nullptr,middle_class,nullptr);
        HWND cw=actual_parent?FindWindowExW(actual_parent,nullptr,child_class,nullptr):nullptr;DWORD pid=0,mid_pid=0;
        bool middle_ok=!three||(actual_parent&&GetWindowThreadProcessId(actual_parent,&mid_pid)&&mid_pid==pi.dwProcessId);
        if(cw&&middle_ok&&GetWindowThreadProcessId(cw,&pid)&&
            (three?(pid!=mid_pid&&pid!=GetCurrentProcessId()):pid==pi.dwProcessId)&&
            GetParent(cw)==actual_parent&&GetAncestor(cw,GA_ROOT)==w&&IsWindowVisible(cw)){
            seen=true;
            if(!desktop_match||!gdi_match){
                POINT origin={0,0};HDC dc=GetDC(nullptr);
                if(dc&&ClientToScreen(w,&origin)){
                    auto match=[&](int x,int y,int r,int g,int b){
                        COLORREF p=GetPixel(dc,origin.x+x,origin.y+y);
                        return p!=CLR_INVALID&&std::abs(int(GetRValue(p))-r)<=20&&
                            std::abs(int(GetGValue(p))-g)<=20&&std::abs(int(GetBValue(p))-b)<=20;
                    };
                    bool margins=match(48,160,19,83,147)&&match(432,160,19,83,147);
                    desktop_match=desktop_match||(margins&&match(240,160,29,205,91));
                    gdi_match=gdi_match||(margins&&match(240,160,211,37,173));
                }
                if(dc)ReleaseDC(nullptr,dc);
            }
        }
        wait=WaitForSingleObject(pi.hProcess,20);
        if(wait!=WAIT_TIMEOUT)break;
    }
    bool exited=wait==WAIT_OBJECT_0&&GetExitCodeProcess(pi.hProcess,&code);
    if(!exited){TerminateProcess(pi.hProcess,1);WaitForSingleObject(pi.hProcess,5000);}
    CloseHandle(pi.hProcess);
    printf("SWCOMPAT_CHILD_HOST_OWNERSHIP=%s\n",seen?"PASS":"FAIL");
    printf("SWCOMPAT_CHILD_DESKTOP=%s\n",desktop_match?"MATCH":"NOT_VERIFIED");
    printf("SWCOMPAT_CHILD_GDI_DESKTOP=%s\n",gdi_match?"MATCH":"NOT_VERIFIED");fflush(stdout);
    DestroyWindow(w);UnregisterClassW(host_class,GetModuleHandleW(nullptr));DeleteObject(brush);
    if(!exited||code||!seen)return fail("CHILD_LIFECYCLE",E_FAIL);
    puts("SWCOMPAT_CHILD_HOST_RESULT=COMPLETE");fflush(stdout);return 0;
}
int wmain(int argc,wchar_t **argv){
    if(argc==1)return host(false);
    if(argc==2&&!wcscmp(argv[1],L"--nested"))return host(true);
    if(argc==2&&!wcscmp(argv[1],L"--nested-copy"))return host(true,true);
    if(argc==2&&!wcscmp(argv[1],L"--three-process"))return host(true,true,true);
    if(argc!=4||(wcscmp(argv[1],L"--child")&&wcscmp(argv[1],L"--child-copy")&&wcscmp(argv[1],L"--middle")))return 2;
    wchar_t *end1=nullptr,*end2=nullptr;
    auto raw=wcstoull(argv[2],&end1,10);auto pid=wcstoul(argv[3],&end2,10);
    if(!raw||!pid||!end1||*end1||!end2||*end2)return 2;
    if(!wcscmp(argv[1],L"--middle"))return middle(reinterpret_cast<HWND>(static_cast<uintptr_t>(raw)),static_cast<DWORD>(pid));
    return child(reinterpret_cast<HWND>(static_cast<uintptr_t>(raw)),static_cast<DWORD>(pid),!wcscmp(argv[1],L"--child-copy"));
}
