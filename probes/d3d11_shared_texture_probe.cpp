// Original synthetic Direct3D cross-device and cross-process sharing probe.
// No application memory, private media, or browser user data is accessed.
#include <windows.h>
#include <d3d11_1.h>
#include <dxgi1_2.h>
#include <wrl/client.h>
#include <objbase.h>
#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

using Microsoft::WRL::ComPtr;
struct Handle {
    HANDLE value=nullptr;
    ~Handle(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
    Handle()=default;
    Handle(const Handle&)=delete;
    Handle& operator=(const Handle&)=delete;
};
static HRESULT report(const char *stage,HRESULT h){
    printf("SWCOMPAT_SHARED_%s=%08lX\n",stage,static_cast<unsigned long>(h));fflush(stdout);return h;
}
static void marker(const char *name,bool pass){
    printf("SWCOMPAT_SHARED_%s=%s\n",name,pass?"MATCH":"NO_MATCH");fflush(stdout);
}
struct Device {
    ComPtr<ID3D11Device> dev;
    ComPtr<ID3D11Device1> one;
    ComPtr<ID3D11DeviceContext> ctx;
    HRESULT create(D3D_DRIVER_TYPE type){
        HRESULT h=D3D11CreateDevice(nullptr,type,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            nullptr,0,D3D11_SDK_VERSION,&dev,nullptr,&ctx);
        return FAILED(h)?h:dev.As(&one);
    }
};
static bool paint(Device &d,ID3D11Texture2D *texture,const float *color){
    ComPtr<ID3D11RenderTargetView> view;
    if(FAILED(d.dev->CreateRenderTargetView(texture,nullptr,&view)))return false;
    d.ctx->ClearRenderTargetView(view.Get(),color);d.ctx->Flush();return true;
}
static bool readback(Device &d,ID3D11Texture2D *texture,BYTE r,BYTE g,BYTE b){
    D3D11_TEXTURE2D_DESC desc={};texture->GetDesc(&desc);
    if(desc.Width!=32||desc.Height!=32||desc.Format!=DXGI_FORMAT_B8G8R8A8_UNORM)return false;
    desc.Usage=D3D11_USAGE_STAGING;desc.BindFlags=0;desc.CPUAccessFlags=D3D11_CPU_ACCESS_READ;desc.MiscFlags=0;
    ComPtr<ID3D11Texture2D> staging;
    if(FAILED(d.dev->CreateTexture2D(&desc,nullptr,&staging)))return false;
    d.ctx->CopyResource(staging.Get(),texture);
    D3D11_MAPPED_SUBRESOURCE mapped={};
    if(FAILED(d.ctx->Map(staging.Get(),0,D3D11_MAP_READ,0,&mapped)))return false;
    bool match=mapped.pData&&mapped.RowPitch>=128;
    if(match){
        const auto p=static_cast<const BYTE*>(mapped.pData);
        for(UINT y: {0u,16u,31u})for(UINT x: {0u,16u,31u}){
            const BYTE *q=p+y*mapped.RowPitch+x*4;
            match=match&&q[0]==b&&q[1]==g&&q[2]==r&&q[3]==255;
        }
    }
    d.ctx->Unmap(staging.Get(),0);return match;
}
static const float first[]={29.f/255,205.f/255,91.f/255,1};
static const float second[]={19.f/255,83.f/255,147.f/255,1};
static int child(const wchar_t *name,D3D_DRIVER_TYPE type){
    Device d;if(FAILED(report("CHILD_DEVICE",d.create(type))))return 21;
    ComPtr<ID3D11Texture2D> texture;
    if(FAILED(report("CHILD_OPEN",d.one->OpenSharedResourceByName(name,
        DXGI_SHARED_RESOURCE_READ|DXGI_SHARED_RESOURCE_WRITE,IID_PPV_ARGS(&texture)))))return 22;
    ComPtr<IDXGIKeyedMutex> mutex;
    if(FAILED(report("CHILD_MUTEX",texture.As(&mutex))))return 23;
    if(report("CHILD_ACQUIRE",mutex->AcquireSync(2,5000))!=S_OK)return 24;
    bool read=readback(d,texture.Get(),29,205,91);marker("CHILD_READ",read);
    bool wrote=read&&paint(d,texture.Get(),second);
    HRESULT release=report("CHILD_RELEASE",mutex->ReleaseSync(3));
    return read&&wrote&&release==S_OK?0:25;
}
static int parent(D3D_DRIVER_TYPE type){
    Device d;if(FAILED(report("PARENT_DEVICE",d.create(type))))return 1;
    D3D11_TEXTURE2D_DESC desc={};desc.Width=32;desc.Height=32;desc.MipLevels=1;desc.ArraySize=1;
    desc.Format=DXGI_FORMAT_B8G8R8A8_UNORM;desc.SampleDesc.Count=1;desc.Usage=D3D11_USAGE_DEFAULT;
    desc.BindFlags=D3D11_BIND_RENDER_TARGET|D3D11_BIND_SHADER_RESOURCE;
    desc.MiscFlags=D3D11_RESOURCE_MISC_SHARED_NTHANDLE|D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX;
    ComPtr<ID3D11Texture2D> texture;
    if(FAILED(report("CREATE_TEXTURE",d.dev->CreateTexture2D(&desc,nullptr,&texture))))return 2;
    ComPtr<IDXGIResource1> resource;ComPtr<IDXGIKeyedMutex> mutex;
    if(FAILED(report("RESOURCE1",texture.As(&resource))))return 3;
    if(FAILED(report("PARENT_MUTEX",texture.As(&mutex))))return 4;
    GUID id={};if(FAILED(CoCreateGuid(&id)))return 5;
    wchar_t guid[40]={};if(!StringFromGUID2(id,guid,40))return 5;
    const std::wstring name=std::wstring(L"Local\\SWCompatShared")+guid;
    Handle handle;
    if(FAILED(report("CREATE_HANDLE",resource->CreateSharedHandle(nullptr,
        DXGI_SHARED_RESOURCE_READ|DXGI_SHARED_RESOURCE_WRITE,name.c_str(),&handle.value))))return 6;
    if(report("PARENT_ACQUIRE",mutex->AcquireSync(0,5000))!=S_OK)return 7;
    bool painted=paint(d,texture.Get(),first);
    HRESULT release=report("PARENT_RELEASE",mutex->ReleaseSync(1));
    if(!painted||release!=S_OK)return 8;
    // A second independent device opens the NT handle in this process.
    Device d2;if(FAILED(report("SECOND_DEVICE",d2.create(type))))return 9;
    ComPtr<ID3D11Texture2D> other;
    if(FAILED(report("SECOND_OPEN",d2.one->OpenSharedResource1(handle.value,IID_PPV_ARGS(&other)))))return 10;
    ComPtr<IDXGIKeyedMutex> other_mutex;
    if(FAILED(report("SECOND_MUTEX",other.As(&other_mutex))))return 11;
    if(report("SECOND_ACQUIRE",other_mutex->AcquireSync(1,5000))!=S_OK)return 12;
    bool shared=readback(d2,other.Get(),29,205,91);marker("SECOND_READ",shared);
    if(report("SECOND_RELEASE",other_mutex->ReleaseSync(2))!=S_OK||!shared)return 13;
    // Spawn the original probe only, without inheriting unrelated handles.
    wchar_t executable[32768]={};
    DWORD n=GetModuleFileNameW(nullptr,executable,32768);
    if(!n||n>=32768)return 14;
    std::wstring command=L"\""+std::wstring(executable)+L"\" --child \""+name+L"\" "+
        (type==D3D_DRIVER_TYPE_WARP?L"warp":L"hardware");
    std::vector<wchar_t> args(command.begin(),command.end());args.push_back(0);
    STARTUPINFOW si={};si.cb=sizeof(si);PROCESS_INFORMATION pi={};
    if(!CreateProcessW(executable,args.data(),nullptr,nullptr,FALSE,0,nullptr,nullptr,&si,&pi)){
        report("CHILD_LAUNCH",HRESULT_FROM_WIN32(GetLastError()));return 15;
    }
    Handle process,thread;process.value=pi.hProcess;thread.value=pi.hThread;
    report("CHILD_LAUNCH",S_OK);
    DWORD wait=WaitForSingleObject(process.value,20000);
    if(wait!=WAIT_OBJECT_0){
        TerminateProcess(process.value,1);WaitForSingleObject(process.value,3000);
        report("CHILD_WAIT",HRESULT_FROM_WIN32(ERROR_TIMEOUT));return 16;
    }
    DWORD code=~0u;
    if(!GetExitCodeProcess(process.value,&code))return 17;
    report("CHILD_EXIT",static_cast<HRESULT>(code));
    if(code!=0)return 17;
    if(report("RETURN_ACQUIRE",mutex->AcquireSync(3,5000))!=S_OK)return 18;
    bool roundtrip=readback(d,texture.Get(),19,83,147);marker("RETURN_READ",roundtrip);
    if(report("RETURN_RELEASE",mutex->ReleaseSync(4))!=S_OK||!roundtrip)return 19;
    puts("SWCOMPAT_SHARED_RESULT=COMPLETE");fflush(stdout);return 0;
}
// Separate each allocation mode in its own process so an abort cannot
// hide the remaining diagnostics. Ordinary textures are the control.
static int allocation(const wchar_t *mode,D3D_DRIVER_TYPE type){
    UINT flags=0;
    bool keyed=false,nt=false;
    if(!wcscmp(mode,L"legacy"))flags=D3D11_RESOURCE_MISC_SHARED;
    else if(!wcscmp(mode,L"keyed")){flags=D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX;keyed=true;}
    else if(!wcscmp(mode,L"nt_keyed")){flags=D3D11_RESOURCE_MISC_SHARED_KEYEDMUTEX|D3D11_RESOURCE_MISC_SHARED_NTHANDLE;keyed=true;nt=true;}
    else if(wcscmp(mode,L"ordinary"))return 20;
    Device d;if(FAILED(report("ALLOC_DEVICE",d.create(type))))return 1;
    D3D11_TEXTURE2D_DESC desc={};desc.Width=32;desc.Height=32;desc.MipLevels=1;desc.ArraySize=1;
    desc.Format=DXGI_FORMAT_B8G8R8A8_UNORM;desc.SampleDesc.Count=1;desc.Usage=D3D11_USAGE_DEFAULT;
    desc.BindFlags=D3D11_BIND_RENDER_TARGET|D3D11_BIND_SHADER_RESOURCE;desc.MiscFlags=flags;
    ComPtr<ID3D11Texture2D> t;
    if(FAILED(report("ALLOC_TEXTURE",d.dev->CreateTexture2D(&desc,nullptr,&t))))return 2;
    ComPtr<IDXGIResource1> resource;
    if(FAILED(report("ALLOC_RESOURCE",t.As(&resource))))return 3;
    ComPtr<IDXGIKeyedMutex> mutex;
    if(keyed){
        if(FAILED(report("ALLOC_MUTEX",t.As(&mutex))))return 4;
        if(report("ALLOC_ACQUIRE",mutex->AcquireSync(0,5000))!=S_OK)return 5;
    }
    bool match=paint(d,t.Get(),first)&&readback(d,t.Get(),29,205,91);
    marker("ALLOC_PIXELS",match);
    if(keyed&&report("ALLOC_RELEASE",mutex->ReleaseSync(1))!=S_OK)return 6;
    if(!match)return 7;
    if(!flags)return 0;
    HANDLE legacy=nullptr;Handle owned;
    HRESULT h=nt?resource->CreateSharedHandle(nullptr,DXGI_SHARED_RESOURCE_READ|DXGI_SHARED_RESOURCE_WRITE,nullptr,&owned.value):
        resource->GetSharedHandle(&legacy);
    if(FAILED(report("ALLOC_HANDLE",h))||!(nt?owned.value:legacy))return 8;
    return 0;
}
int wmain(int argc,wchar_t **argv){
    if(argc==4&&wcscmp(argv[1],L"--allocation")==0&&(wcscmp(argv[3],L"hardware")==0||wcscmp(argv[3],L"warp")==0))
        return allocation(argv[2],wcscmp(argv[3],L"warp")==0?D3D_DRIVER_TYPE_WARP:D3D_DRIVER_TYPE_HARDWARE);
    if(argc==2&&(wcscmp(argv[1],L"hardware")==0||wcscmp(argv[1],L"warp")==0))
        return parent(wcscmp(argv[1],L"warp")==0?D3D_DRIVER_TYPE_WARP:D3D_DRIVER_TYPE_HARDWARE);
    if(argc==4&&wcscmp(argv[1],L"--child")==0&&wcsncmp(argv[2],L"Local\\SWCompatShared{",20)==0
        &&(wcscmp(argv[3],L"hardware")==0||wcscmp(argv[3],L"warp")==0))
        return child(argv[2],wcscmp(argv[3],L"warp")==0?D3D_DRIVER_TYPE_WARP:D3D_DRIVER_TYPE_HARDWARE);
    return 20;
}
