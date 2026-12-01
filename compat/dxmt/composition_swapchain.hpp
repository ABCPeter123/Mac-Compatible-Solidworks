#pragma once
// Experimental same-thread IDXGISwapChain1 adapter for a windowless
// composition consumer. Actual GPU copies are made on Present. The private
// snapshot interface is not a Windows API, and must be explicitly consumed
// by the compatibility compositor. The pinned DXGI source build wires this
// into CreateSwapChainForComposition.
#include <dxgi1_4.h>
#include <d3d11_4.h>
#include <atomic>
#include <new>
#include "composition_frame_queue.hpp"

#ifndef SWCOMPAT_SWAPCHAIN_EVIDENCE
#define SWCOMPAT_SWAPCHAIN_EVIDENCE(event) ((void)0)
#endif

namespace swcompat {
struct __declspec(uuid("53BE49C5-38E1-4C05-97E9-5A32A9E2A748")) ICompositionFrameSource : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE AcquirePresentedFrame(ID3D11Texture2D **frame, uint64_t *sequence)=0;
};
class CompositionSwapChain final : public IDXGISwapChain3, public ICompositionFrameSource {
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
            (desc->BufferUsage&~(DXGI_USAGE_RENDER_TARGET_OUTPUT|DXGI_USAGE_SHADER_INPUT)))
            return DXGI_ERROR_UNSUPPORTED;
        auto self=new(std::nothrow) CompositionSwapChain;
        if(!self)return E_OUTOFMEMORY;
        HRESULT h=device->QueryInterface(IID_PPV_ARGS(&self->device_));
        if(FAILED(h)){SWCOMPAT_SWAPCHAIN_EVIDENCE("COMPOSITION_DEVICE_QUERY_FAILED");delete self;return h;}
        // Match requested logical D3D11 buffer bind capabilities. Zero usage
        // is copy-only, as used by Chromium's software-output swapchain. Shader-only
        // surfaces can be populated with CopyResource/UpdateSubresource;
        // they do not acquire an unrequested render-target bind capability.
        UINT bind_flags=0;
        if(desc->BufferUsage&DXGI_USAGE_RENDER_TARGET_OUTPUT)bind_flags|=D3D11_BIND_RENDER_TARGET;
        if(desc->BufferUsage&DXGI_USAGE_SHADER_INPUT)bind_flags|=D3D11_BIND_SHADER_RESOURCE;
        h=self->queue_.initialize(self->device_.Get(),desc->Width,desc->Height,desc->Format,bind_flags);
        if(FAILED(h)){SWCOMPAT_SWAPCHAIN_EVIDENCE("COMPOSITION_TEXTURE_INIT_FAILED");delete self;return h;}
        Microsoft::WRL::ComPtr<ID3D11DeviceContext> ctx;
        Microsoft::WRL::ComPtr<ID3D11Multithread> thread;
        self->device_->GetImmediateContext(&ctx);
        if(!ctx || FAILED(h=ctx.As(&thread))){SWCOMPAT_SWAPCHAIN_EVIDENCE("COMPOSITION_MULTITHREAD_QUERY_FAILED");delete self;return ctx?h:E_FAIL;}
        thread->SetMultithreadProtected(TRUE);
        if(!thread->GetMultithreadProtected()){SWCOMPAT_SWAPCHAIN_EVIDENCE("COMPOSITION_MULTITHREAD_PROTECTION_FAILED");delete self;return E_FAIL;}
        self->factory_=factory;self->desc_=*desc;
        *out=static_cast<IDXGISwapChain1 *>(self);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid,void **out) override {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(iid==__uuidof(IUnknown)||iid==__uuidof(IDXGIObject)||iid==__uuidof(IDXGIDeviceSubObject)||
            iid==__uuidof(IDXGISwapChain)||iid==__uuidof(IDXGISwapChain1)||
            iid==__uuidof(IDXGISwapChain2)||iid==__uuidof(IDXGISwapChain3)){
            if(iid==__uuidof(IDXGISwapChain3))SWCOMPAT_SWAPCHAIN_EVIDENCE("SWAPCHAIN3_QI");
            *out=static_cast<IDXGISwapChain3 *>(this);
        }
        else if(iid==__uuidof(ICompositionFrameSource))*out=static_cast<ICompositionFrameSource *>(this);
        else {SWCOMPAT_SWAPCHAIN_EVIDENCE("SWAPCHAIN_QI_UNSUPPORTED");return E_NOINTERFACE;}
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
        if(h==S_OK&&flags!=DXGI_PRESENT_TEST){++count_;SWCOMPAT_SWAPCHAIN_EVIDENCE("SWAPCHAIN_PRESENT_OK");}
        else if(FAILED(h))SWCOMPAT_SWAPCHAIN_EVIDENCE("SWAPCHAIN_PRESENT_FAILED");
        return h;
    }
    HRESULT STDMETHODCALLTYPE Present1(UINT interval,UINT flags,const DXGI_PRESENT_PARAMETERS *params) override {
        if(!params)return Present(interval,flags);
        if(params->pScrollRect||params->pScrollOffset)return DXGI_ERROR_UNSUPPORTED;
        if(!params->DirtyRectsCount)return Present(interval,flags);
        SWCOMPAT_SWAPCHAIN_EVIDENCE("SWAPCHAIN_DIRTY_PRESENT");
        if(flags!=DXGI_PRESENT_TEST&&count_==UINT_MAX)return DXGI_ERROR_INVALID_CALL;
        HRESULT h=queue_.submit(interval,flags,params->pDirtyRects,params->DirtyRectsCount);
        if(h==S_OK&&flags!=DXGI_PRESENT_TEST){
            ++count_;
            SWCOMPAT_SWAPCHAIN_EVIDENCE("SWAPCHAIN_DIRTY_PRESENT_OK");
        }else if(FAILED(h))SWCOMPAT_SWAPCHAIN_EVIDENCE("SWAPCHAIN_DIRTY_PRESENT_FAILED");
        return h;
    }
    HRESULT STDMETHODCALLTYPE GetBuffer(UINT index,REFIID iid,void **out) override {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(index>1)return DXGI_ERROR_INVALID_CALL;
        Microsoft::WRL::ComPtr<ID3D11Texture2D> t;
        HRESULT h=index==0?queue_.drawing_buffer(&t):queue_.front_buffer(&t);
        if(SUCCEEDED(h))h=t->QueryInterface(iid,out);
        if(SUCCEEDED(h)&&index==1)SWCOMPAT_SWAPCHAIN_EVIDENCE("SWAPCHAIN_FRONT_BUFFER_OK");
        return h;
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
    // D3D11 logical buffer identities are stable in this copy-based model.
    // Only full-source, identity transform, SDR RGB and non-waitable
    // composition are supported. Reject unsupported state changes rather
    // than advertise a hardware flip queue, HDR, or latency signaling.
    HRESULT STDMETHODCALLTYPE SetSourceSize(UINT w,UINT h) override {
        return w==desc_.Width&&h==desc_.Height?S_OK:DXGI_ERROR_UNSUPPORTED;
    }
    HRESULT STDMETHODCALLTYPE GetSourceSize(UINT *w,UINT *h) override {
        if(!w||!h)return E_POINTER;*w=desc_.Width;*h=desc_.Height;return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetMaximumFrameLatency(UINT) override {return DXGI_ERROR_INVALID_CALL;}
    HRESULT STDMETHODCALLTYPE GetMaximumFrameLatency(UINT *latency) override {
        if(!latency)return E_POINTER;*latency=0;return DXGI_ERROR_INVALID_CALL;
    }
    HANDLE STDMETHODCALLTYPE GetFrameLatencyWaitableObject() override {return nullptr;}
    HRESULT STDMETHODCALLTYPE SetMatrixTransform(const DXGI_MATRIX_3X2_F *m) override {
        if(!m)return E_POINTER;
        return m->_11==1&&m->_12==0&&m->_21==0&&m->_22==1&&m->_31==0&&m->_32==0
            ?S_OK:DXGI_ERROR_UNSUPPORTED;
    }
    HRESULT STDMETHODCALLTYPE GetMatrixTransform(DXGI_MATRIX_3X2_F *m) override {
        if(!m)return E_POINTER;*m={1,0,0,1,0,0};return S_OK;
    }
    UINT STDMETHODCALLTYPE GetCurrentBackBufferIndex() override {return 0;}
    HRESULT STDMETHODCALLTYPE CheckColorSpaceSupport(DXGI_COLOR_SPACE_TYPE color,UINT *support) override {
        if(!support)return E_POINTER;
        *support=color==DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709?DXGI_SWAP_CHAIN_COLOR_SPACE_SUPPORT_FLAG_PRESENT:0;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE SetColorSpace1(DXGI_COLOR_SPACE_TYPE color) override {
        return color==DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709?S_OK:DXGI_ERROR_UNSUPPORTED;
    }
    HRESULT STDMETHODCALLTYPE ResizeBuffers1(UINT,UINT,UINT,DXGI_FORMAT,UINT,const UINT *,IUnknown *const *) override {
        return DXGI_ERROR_UNSUPPORTED;
    }
    HRESULT STDMETHODCALLTYPE AcquirePresentedFrame(ID3D11Texture2D **out,uint64_t *sequence) override {return queue_.acquire(out,sequence);}
};
}
