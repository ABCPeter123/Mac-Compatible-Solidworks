#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <wrl/client.h>
#include <cstdio>
#include <cstring>
#include "../compat/dxmt/composition_frame_queue.hpp"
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
    puts("SWCOMPAT_FRAME_RESULT=COMPLETE");fflush(stdout);return 0;
}
