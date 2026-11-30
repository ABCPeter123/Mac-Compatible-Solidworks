#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <wrl/client.h>
#include <cstdio>
#include <cstring>
#include "../compat/dxmt/composition_frame_queue.hpp"
#include "../compat/dxmt/composition_swapchain.hpp"
using Microsoft::WRL::ComPtr;
using swcompat::CompositionFrameQueue;
static bool check(const char *name,bool pass){
    printf("SWCOMPAT_FRAME_%s=%s\n",name,pass?"PASS":"FAIL");fflush(stdout);return pass;
}
static bool paint(ID3D11Device *dev,ID3D11DeviceContext *ctx,ID3D11Texture2D *t,const float *c){
    ComPtr<ID3D11RenderTargetView> view;
    if(FAILED(dev->CreateRenderTargetView(t,nullptr,&view)))return false;
    ctx->ClearRenderTargetView(view.Get(),c);return true;
}
static bool pixels(ID3D11Device *dev,ID3D11DeviceContext *ctx,ID3D11Texture2D *t,BYTE r,BYTE g,BYTE b){
    D3D11_TEXTURE2D_DESC d={};t->GetDesc(&d);
    if(d.Width!=32||d.Height!=32||d.Format!=DXGI_FORMAT_B8G8R8A8_UNORM)return false;
    d.Usage=D3D11_USAGE_STAGING;d.BindFlags=0;d.CPUAccessFlags=D3D11_CPU_ACCESS_READ;d.MiscFlags=0;
    ComPtr<ID3D11Texture2D> staging;
    if(FAILED(dev->CreateTexture2D(&d,nullptr,&staging)))return false;
    ctx->CopyResource(staging.Get(),t);D3D11_MAPPED_SUBRESOURCE m={};
    if(FAILED(ctx->Map(staging.Get(),0,D3D11_MAP_READ,0,&m)))return false;
    bool ok=m.pData&&m.RowPitch>=128;
    if(ok)for(UINT y=0;y<32;++y)for(UINT x=0;x<32;++x){
        auto p=static_cast<const BYTE*>(m.pData)+y*m.RowPitch+x*4;
        ok=ok&&p[0]==b&&p[1]==g&&p[2]==r&&p[3]==255;
    }
    ctx->Unmap(staging.Get(),0);return ok;
}
static bool swapchain_control(ID3D11Device *dev,ID3D11DeviceContext *ctx){
    ComPtr<IDXGIDevice> dxgi;ComPtr<IDXGIAdapter> adapter;ComPtr<IDXGIFactory2> factory;
    if(!check("SWAP_FACTORY",SUCCEEDED(dev->QueryInterface(IID_PPV_ARGS(&dxgi)))&&
        SUCCEEDED(dxgi->GetAdapter(&adapter))&&SUCCEEDED(adapter->GetParent(IID_PPV_ARGS(&factory)))))return false;
    DXGI_SWAP_CHAIN_DESC1 desc={};desc.Width=32;desc.Height=32;desc.Format=DXGI_FORMAT_B8G8R8A8_UNORM;
    desc.SampleDesc.Count=1;desc.BufferUsage=DXGI_USAGE_RENDER_TARGET_OUTPUT|DXGI_USAGE_SHADER_INPUT;
    desc.BufferCount=2;desc.Scaling=DXGI_SCALING_STRETCH;desc.SwapEffect=DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    desc.AlphaMode=DXGI_ALPHA_MODE_PREMULTIPLIED;
    ComPtr<IDXGISwapChain1> swap;
    if(!check("SWAP_CREATE",swcompat::CompositionSwapChain::create(factory.Get(),dev,&desc,nullptr,&swap)==S_OK&&swap))return false;
    ComPtr<swcompat::ICompositionFrameSource> source;
    ComPtr<IUnknown> identity,other;
    if(!check("SWAP_IDENTITY",SUCCEEDED(swap.As(&source))&&SUCCEEDED(swap.As(&identity))&&
        SUCCEEDED(source.As(&other))&&identity.Get()==other.Get()))return false;
    ComPtr<ID3D11Device> actual;ComPtr<IDXGIFactory2> actualFactory;
    DXGI_SWAP_CHAIN_DESC1 actualDesc={};
    if(!check("SWAP_DESCRIPTOR",SUCCEEDED(swap->GetDevice(IID_PPV_ARGS(&actual)))&&actual.Get()==dev&&
        SUCCEEDED(swap->GetParent(IID_PPV_ARGS(&actualFactory)))&&actualFactory.Get()==factory.Get()&&
        SUCCEEDED(swap->GetDesc1(&actualDesc))&&actualDesc.Width==32&&actualDesc.Height==32&&actualDesc.BufferCount==2))return false;
    ComPtr<ID3D11Texture2D> draw,one,two,empty;
    uint64_t seq=99;UINT count=99;
    if(!check("SWAP_EMPTY",source->AcquirePresentedFrame(&empty,&seq)==DXGI_ERROR_NOT_FOUND&&
        !empty&&seq==0&&swap->GetLastPresentCount(&count)==S_OK&&count==0))return false;
    if(!check("SWAP_BUFFER",swap->GetBuffer(0,IID_PPV_ARGS(&draw))==S_OK&&draw&&
        swap->GetBuffer(1,IID_PPV_ARGS(&empty))==DXGI_ERROR_INVALID_CALL&&!empty))return false;
    const float green[]={29.f/255,205.f/255,91.f/255,1},blue[]={19.f/255,83.f/255,147.f/255,1};
    if(!check("SWAP_PRESENT",paint(dev,ctx,draw.Get(),green)&&swap->Present(0,0)==S_OK&&
        source->AcquirePresentedFrame(&one,&seq)==S_OK&&seq==1&&pixels(dev,ctx,one.Get(),29,205,91)))return false;
    if(!check("SWAP_TEST",paint(dev,ctx,draw.Get(),blue)&&swap->Present(0,DXGI_PRESENT_TEST)==S_OK&&
        swap->GetLastPresentCount(&count)==S_OK&&count==1&&pixels(dev,ctx,one.Get(),29,205,91)))return false;
    DXGI_PRESENT_PARAMETERS params={};
    if(!check("SWAP_PRESENT1",swap->Present1(0,0,&params)==S_OK&&
        source->AcquirePresentedFrame(&two,&seq)==S_OK&&seq==2&&pixels(dev,ctx,two.Get(),19,83,147)&&
        pixels(dev,ctx,one.Get(),29,205,91)&&swap->GetLastPresentCount(&count)==S_OK&&count==2))return false;
    if(!check("SWAP_UNSUPPORTED",swap->ResizeBuffers(2,64,64,desc.Format,0)==DXGI_ERROR_UNSUPPORTED&&
        swap->Present(1,0)==DXGI_ERROR_UNSUPPORTED&&swap->GetLastPresentCount(&count)==S_OK&&count==2))return false;
    swap.Reset();identity.Reset();other.Reset();source.Reset();
    return check("SWAP_RETAINED",pixels(dev,ctx,two.Get(),19,83,147));
}

int main(int argc,char **argv){
    if(argc!=2||(strcmp(argv[1],"warp")&&strcmp(argv[1],"hardware")))return 2;
    const auto type=strcmp(argv[1],"warp")?D3D_DRIVER_TYPE_HARDWARE:D3D_DRIVER_TYPE_WARP;
    ComPtr<ID3D11Device> dev;ComPtr<ID3D11DeviceContext> ctx;
    HRESULT h=D3D11CreateDevice(nullptr,type,nullptr,D3D11_CREATE_DEVICE_BGRA_SUPPORT,nullptr,0,
        D3D11_SDK_VERSION,&dev,nullptr,&ctx);
    if(!check("DEVICE",SUCCEEDED(h)&&dev&&ctx))return 1;
    CompositionFrameQueue q;
    if(!check("INITIALIZE",q.initialize(dev.Get(),32,32,DXGI_FORMAT_B8G8R8A8_UNORM)==S_OK))return 1;
    ComPtr<ID3D11Texture2D> drawing,a,b,c;uint64_t seq=99;
    if(!check("EMPTY",q.acquire(&a,&seq)==DXGI_ERROR_NOT_FOUND&&!a&&seq==0))return 1;
    if(!check("DRAW_BUFFER",q.drawing_buffer(&drawing)==S_OK&&drawing))return 1;
    const float green[]={29.f/255,205.f/255,91.f/255,1};
    const float blue[]={19.f/255,83.f/255,147.f/255,1};
    if(!check("FIRST_SUBMIT",paint(dev.Get(),ctx.Get(),drawing.Get(),green)&&q.submit(0,0)==S_OK&&
            q.acquire(&a,&seq)==S_OK&&a&&seq==1&&a.Get()!=drawing.Get()))return 1;
    if(!check("FIRST_PIXELS",pixels(dev.Get(),ctx.Get(),a.Get(),29,205,91)))return 1;
    if(!check("UNSUBMITTED_ISOLATION",paint(dev.Get(),ctx.Get(),drawing.Get(),blue)&&
            q.acquire(&c,&seq)==S_OK&&seq==1&&pixels(dev.Get(),ctx.Get(),c.Get(),29,205,91)))return 1;
    c.Reset();
    if(!check("TEST_NO_SUBMISSION",q.submit(0,DXGI_PRESENT_TEST)==S_OK&&
            q.acquire(&c,&seq)==S_OK&&seq==1&&c.Get()==a.Get()))return 1;
    c.Reset();
    if(!check("INVALID_NO_SUBMISSION",q.submit(5,0)==DXGI_ERROR_INVALID_CALL&&
            q.submit(1,0)==DXGI_ERROR_UNSUPPORTED&&q.acquire(&c,&seq)==S_OK&&seq==1))return 1;
    c.Reset();
    if(!check("SECOND_SUBMIT",q.submit(0,0)==S_OK&&q.acquire(&b,&seq)==S_OK&&
            b&&seq==2&&b.Get()!=a.Get()))return 1;
    if(!check("SECOND_PIXELS",pixels(dev.Get(),ctx.Get(),b.Get(),19,83,147)))return 1;
    if(!check("RETAINED_FRAME",pixels(dev.Get(),ctx.Get(),a.Get(),29,205,91)))return 1;
    if(!check("DEVICE_HEALTH",dev->GetDeviceRemovedReason()==S_OK))return 1;
    if(!swapchain_control(dev.Get(),ctx.Get()))return 1;
    puts("SWCOMPAT_FRAME_RESULT=COMPLETE");fflush(stdout);return 0;
}
