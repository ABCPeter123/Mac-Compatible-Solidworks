#pragma once
// Experimental same-thread IDXGISwapChain1 adapter for a windowless
// composition consumer. Actual GPU copies are made on Present. The private
// snapshot interface is not a Windows API, and must be explicitly consumed
// by the compatibility compositor. The pinned DXGI source build wires this
// into CreateSwapChainForComposition.
#include <dxgi1_2.h>
#include <d3d11_4.h>
#include <atomic>
#include <new>
#include "composition_frame_queue.hpp"

namespace swcompat {
struct __declspec(uuid("53BE49C5-38E1-4C05-97E9-5A32A9E2A748")) ICompositionFrameSource : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE AcquirePresentedFrame(ID3D11Texture2D **frame, uint64_t *sequence)=0;
};
class CompositionSwapChain final : public IDXGISwapChain1, public ICompositionFrameSource {
    std::atomic<ULONG> refs_{1};
    Microsoft::WRL::ComPtr<ID3D11Device> device_;
    Microsoft::WRL::ComPtr<IDXGIFactory2> factory_;
    CompositionFrameQueue queue_;
    DXGI_SWAP_CHAIN_DESC1 desc_{};
    UINT count_=0;
    DXGI_RGBA background_{0,0,0,0};
    CompositionSwapChain()=default;
    ~CompositionSwapChain()=default;
public:
    static HRESULT create(IDXGIFactory2 *factory,IUnknown *device,const DXGI_SWAP_CHAIN_DESC1 *desc,
                          IDXGIOutput *restrict_output,IDXGISwapChain1 **out) {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(!factory||!device||!desc||!desc->Width||!desc->Height)return DXGI_ERROR_INVALID_CALL;
        // Only the tested copy-based, two-logical-buffer subset. No promise
        // of physical flip timing, multiple writable indices, resizing or output restriction.
        // Nonzero Present intervals use bounded display-rate software pacing.
        if(restrict_output||desc->Stereo||desc->SampleDesc.Count!=1||desc->SampleDesc.Quality||
            desc->BufferCount!=2||desc->Scaling!=DXGI_SCALING_STRETCH||
            desc->SwapEffect!=DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL||desc->Flags||
            (desc->AlphaMode!=DXGI_ALPHA_MODE_PREMULTIPLIED&&desc->AlphaMode!=DXGI_ALPHA_MODE_IGNORE)||
            !(desc->BufferUsage&DXGI_USAGE_RENDER_TARGET_OUTPUT)||
            (desc->BufferUsage&~(DXGI_USAGE_RENDER_TARGET_OUTPUT|DXGI_USAGE_SHADER_INPUT)))
            return DXGI_ERROR_UNSUPPORTED;
        auto self=new(std::nothrow) CompositionSwapChain;
        if(!self)return E_OUTOFMEMORY;
        HRESULT h=device->QueryInterface(IID_PPV_ARGS(&self->device_));
        if(SUCCEEDED(h))h=self->queue_.initialize(self->device_.Get(),desc->Width,desc->Height,desc->Format);
        if(FAILED(h)){delete self;return h;}
        Microsoft::WRL::ComPtr<ID3D11DeviceContext> ctx;
        Microsoft::WRL::ComPtr<ID3D11Multithread> thread;
        self->device_->GetImmediateContext(&ctx);
        if(!ctx || FAILED(h=ctx.As(&thread))){delete self;return ctx?h:E_FAIL;}
        thread->SetMultithreadProtected(TRUE);
        if(!thread->GetMultithreadProtected()){delete self;return E_FAIL;}
        self->factory_=factory;self->desc_=*desc;
        *out=static_cast<IDXGISwapChain1 *>(self);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid,void **out) override {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(iid==__uuidof(IUnknown)||iid==__uuidof(IDXGIObject)||iid==__uuidof(IDXGIDeviceSubObject)||
            iid==__uuidof(IDXGISwapChain)||iid==__uuidof(IDXGISwapChain1))
            *out=static_cast<IDXGISwapChain1 *>(this);
        else if(iid==__uuidof(ICompositionFrameSource))*out=static_cast<ICompositionFrameSource *>(this);
        else return E_NOINTERFACE;
        AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {return ++refs_;}
    ULONG STDMETHODCALLTYPE Release() override {ULONG n=--refs_;if(!n)delete this;return n;}
    // Keep object-local private data on its permanently retained drawing texture.
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID id,UINT size,const void *data) override {
        Microsoft::WRL::ComPtr<ID3D11Texture2D> t;
        HRESULT h=queue_.drawing_buffer(&t);return FAILED(h)?h:t->SetPrivateData(id,size,data);
    }
    HRESULT STDMETHODCALLTYPE SetPrivateDataInterface(REFGUID id,const IUnknown *value) override {
        Microsoft::WRL::ComPtr<ID3D11Texture2D> t;
        HRESULT h=queue_.drawing_buffer(&t);return FAILED(h)?h:t->SetPrivateDataInterface(id,value);
    }
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID id,UINT *size,void *data) override {
        Microsoft::WRL::ComPtr<ID3D11Texture2D> t;
        HRESULT h=queue_.drawing_buffer(&t);return FAILED(h)?h:t->GetPrivateData(id,size,data);
    }
    HRESULT STDMETHODCALLTYPE GetParent(REFIID iid,void **out) override {return factory_->QueryInterface(iid,out);}
    HRESULT STDMETHODCALLTYPE GetDevice(REFIID iid,void **out) override {return device_->QueryInterface(iid,out);}
    HRESULT STDMETHODCALLTYPE Present(UINT interval,UINT flags) override {
        if(flags!=DXGI_PRESENT_TEST&&count_==UINT_MAX)return DXGI_ERROR_INVALID_CALL;
        HRESULT h=queue_.submit(interval,flags);
        if(h==S_OK&&flags!=DXGI_PRESENT_TEST)++count_;
        return h;
    }
    HRESULT STDMETHODCALLTYPE Present1(UINT interval,UINT flags,const DXGI_PRESENT_PARAMETERS *params) override {
        if(params&&(params->DirtyRectsCount||params->pScrollRect||params->pScrollOffset))
            return DXGI_ERROR_UNSUPPORTED;
        return Present(interval,flags);
    }
    HRESULT STDMETHODCALLTYPE GetBuffer(UINT index,REFIID iid,void **out) override {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(index!=0)return DXGI_ERROR_INVALID_CALL;
        Microsoft::WRL::ComPtr<ID3D11Texture2D> t;
        HRESULT h=queue_.drawing_buffer(&t);return FAILED(h)?h:t->QueryInterface(iid,out);
    }
    HRESULT STDMETHODCALLTYPE SetFullscreenState(BOOL,IDXGIOutput *) override {return DXGI_ERROR_INVALID_CALL;}
    HRESULT STDMETHODCALLTYPE GetFullscreenState(BOOL *full,IDXGIOutput **target) override {
        if(full)*full=FALSE;if(target)*target=nullptr;return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetDesc(DXGI_SWAP_CHAIN_DESC *out) override {
        if(!out)return E_POINTER;
        *out={};out->BufferDesc.Width=desc_.Width;out->BufferDesc.Height=desc_.Height;
        out->BufferDesc.Format=desc_.Format;out->SampleDesc=desc_.SampleDesc;
        out->BufferUsage=desc_.BufferUsage;out->BufferCount=desc_.BufferCount;
        out->Windowed=TRUE;out->SwapEffect=desc_.SwapEffect;out->Flags=desc_.Flags;return S_OK;
    }
    HRESULT STDMETHODCALLTYPE ResizeBuffers(UINT,UINT,UINT,DXGI_FORMAT,UINT) override {return DXGI_ERROR_UNSUPPORTED;}
    HRESULT STDMETHODCALLTYPE ResizeTarget(const DXGI_MODE_DESC *) override {return DXGI_ERROR_INVALID_CALL;}
    HRESULT STDMETHODCALLTYPE GetContainingOutput(IDXGIOutput **out) override {if(!out)return E_POINTER;*out=nullptr;return DXGI_ERROR_UNSUPPORTED;}
    HRESULT STDMETHODCALLTYPE GetFrameStatistics(DXGI_FRAME_STATISTICS *out) override {if(!out)return E_POINTER;*out={};return DXGI_ERROR_UNSUPPORTED;}
    HRESULT STDMETHODCALLTYPE GetLastPresentCount(UINT *out) override {if(!out)return E_POINTER;*out=count_;return S_OK;}
    HRESULT STDMETHODCALLTYPE GetDesc1(DXGI_SWAP_CHAIN_DESC1 *out) override {if(!out)return E_POINTER;*out=desc_;return S_OK;}
    HRESULT STDMETHODCALLTYPE GetFullscreenDesc(DXGI_SWAP_CHAIN_FULLSCREEN_DESC *out) override {if(!out)return E_POINTER;*out={};out->Windowed=TRUE;return S_OK;}
    HRESULT STDMETHODCALLTYPE GetHwnd(HWND *out) override {if(!out)return E_POINTER;*out=nullptr;return DXGI_ERROR_INVALID_CALL;}
    HRESULT STDMETHODCALLTYPE GetCoreWindow(REFIID,void **out) override {if(!out)return E_POINTER;*out=nullptr;return DXGI_ERROR_INVALID_CALL;}
    BOOL STDMETHODCALLTYPE IsTemporaryMonoSupported() override {return FALSE;}
    HRESULT STDMETHODCALLTYPE GetRestrictToOutput(IDXGIOutput **out) override {if(!out)return E_POINTER;*out=nullptr;return S_OK;}
    HRESULT STDMETHODCALLTYPE SetBackgroundColor(const DXGI_RGBA *color) override {if(!color)return E_POINTER;background_=*color;return S_OK;}
    HRESULT STDMETHODCALLTYPE GetBackgroundColor(DXGI_RGBA *color) override {if(!color)return E_POINTER;*color=background_;return S_OK;}
    HRESULT STDMETHODCALLTYPE SetRotation(DXGI_MODE_ROTATION rotation) override {return rotation==DXGI_MODE_ROTATION_IDENTITY?S_OK:DXGI_ERROR_UNSUPPORTED;}
    HRESULT STDMETHODCALLTYPE GetRotation(DXGI_MODE_ROTATION *rotation) override {if(!rotation)return E_POINTER;*rotation=DXGI_MODE_ROTATION_IDENTITY;return S_OK;}
    HRESULT STDMETHODCALLTYPE AcquirePresentedFrame(ID3D11Texture2D **out,uint64_t *sequence) override {return queue_.acquire(out,sequence);}
};
}
