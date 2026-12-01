#pragma once
// Experimental building block for a composition swapchain, not a DXGI
// swapchain implementation. No HWND, dummy window or fake Present success.
// Drawing and submission use one producer thread. Snapshot retrieval is
// synchronized; any consumer using the immediate context on another thread
// must enable D3D11 multithread protection before sharing the object.
#include <d3d11.h>
#include <wrl/client.h>
#include <cstdint>
#include <utility>
#include <mutex>

namespace swcompat {
class CompositionFrameQueue {
    using Texture = Microsoft::WRL::ComPtr<ID3D11Texture2D>;
    Microsoft::WRL::ComPtr<ID3D11Device> device_;
    Microsoft::WRL::ComPtr<ID3D11DeviceContext> context_;
    // Stable D3D11 logical back/front textures, plus an immutable snapshot
    // for the asynchronous compositor. Front is updated only on submission.
    Texture drawing_, front_, presented_;
    // One producer; the compositor may acquire retained frames concurrently.
    mutable std::mutex snapshot_lock_;
    D3D11_TEXTURE2D_DESC desc_{};
    uint64_t sequence_=0;
    // One producer owns these QPC deadlines. No locks held while pacing.
    LONGLONG hold_until_=0;

    static HRESULT refresh_period(LONGLONG *ticks,LONGLONG *frequency){
        DEVMODEW mode={};mode.dmSize=sizeof(mode);
        LARGE_INTEGER qpf={};
        if(!EnumDisplaySettingsExW(nullptr,ENUM_CURRENT_SETTINGS,&mode,0)||
            !(mode.dmFields&DM_DISPLAYFREQUENCY)||mode.dmDisplayFrequency<20||mode.dmDisplayFrequency>360||
            !QueryPerformanceFrequency(&qpf)||qpf.QuadPart<=0||qpf.QuadPart>10000000000LL)
            return DXGI_ERROR_NOT_CURRENTLY_AVAILABLE;
        *frequency=qpf.QuadPart;
        *ticks=(qpf.QuadPart+mode.dmDisplayFrequency-1)/mode.dmDisplayFrequency;
        return S_OK;
    }
    static HRESULT wait_until(LONGLONG deadline,LONGLONG frequency){
        LARGE_INTEGER now={};
        if(!QueryPerformanceCounter(&now))return E_FAIL;
        if(deadline<=now.QuadPart)return S_OK;
        if(deadline-now.QuadPart>frequency)return DXGI_ERROR_NOT_CURRENTLY_AVAILABLE;
        // Round up to avoid early release; never spin or wait indefinitely.
        for(unsigned attempt=0;attempt<16;++attempt){
            LONGLONG remaining=deadline-now.QuadPart;
            if(remaining<=0)return S_OK;
            Sleep(static_cast<DWORD>((remaining*1000+frequency-1)/frequency));
            if(!QueryPerformanceCounter(&now))return E_FAIL;
        }
        return now.QuadPart>=deadline?S_OK:DXGI_ERROR_NOT_CURRENTLY_AVAILABLE;
    }
public:
    CompositionFrameQueue()=default;
    CompositionFrameQueue(const CompositionFrameQueue&)=delete;
    CompositionFrameQueue& operator=(const CompositionFrameQueue&)=delete;

    HRESULT initialize(ID3D11Device *device, UINT width, UINT height, DXGI_FORMAT format,
                       UINT bind_flags=D3D11_BIND_RENDER_TARGET|D3D11_BIND_SHADER_RESOURCE){
        if(device_ || !device || !width || !height || width>8192 || height>8192 ||
            (format!=DXGI_FORMAT_B8G8R8A8_UNORM && format!=DXGI_FORMAT_R8G8B8A8_UNORM))
            return E_INVALIDARG;
        D3D11_TEXTURE2D_DESC d={};
        d.Width=width;d.Height=height;d.MipLevels=1;d.ArraySize=1;
        d.Format=format;d.SampleDesc.Count=1;d.Usage=D3D11_USAGE_DEFAULT;
        // Zero bind flags are valid for copy-only default GPU textures.
        if(bind_flags&~(D3D11_BIND_RENDER_TARGET|D3D11_BIND_SHADER_RESOURCE))return E_INVALIDARG;
        d.BindFlags=bind_flags;
        Texture drawing, front;
        HRESULT h=device->CreateTexture2D(&d,nullptr,&drawing);
        if(FAILED(h))return h;
        h=device->CreateTexture2D(&d,nullptr,&front);
        if(FAILED(h))return h;
        Microsoft::WRL::ComPtr<ID3D11DeviceContext> ctx;
        device->GetImmediateContext(&ctx);
        if(!ctx)return E_FAIL;
        device_=device;context_=std::move(ctx);drawing_=std::move(drawing);front_=std::move(front);desc_=d;
        return S_OK;
    }
    HRESULT drawing_buffer(ID3D11Texture2D **out) const {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(!drawing_)return DXGI_ERROR_INVALID_CALL;
        return drawing_.CopyTo(out);
    }
    HRESULT front_buffer(ID3D11Texture2D **out) const {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(!front_)return DXGI_ERROR_INVALID_CALL;
        return front_.CopyTo(out);
    }
    HRESULT submit(UINT sync_interval, UINT flags, const RECT *dirty=nullptr, UINT dirty_count=0){
        if(!device_||!drawing_||sync_interval>4||dirty_count>256||(dirty_count&&!dirty))return DXGI_ERROR_INVALID_CALL;
        for(UINT i=0;i<dirty_count;++i){
            const RECT &r=dirty[i];
            if(r.left<0||r.top<0||r.right<=r.left||r.bottom<=r.top||
                static_cast<UINT>(r.right)>desc_.Width||static_cast<UINT>(r.bottom)>desc_.Height)
                return DXGI_ERROR_INVALID_CALL;
        }
        // TEST never submits, advances the sequence, or changes a deadline.
        if(flags==DXGI_PRESENT_TEST)return S_OK;
        if(flags)return DXGI_ERROR_UNSUPPORTED;
        LONGLONG period=0,frequency=0;
        if(sync_interval){
            HRESULT timing=refresh_period(&period,&frequency);
            if(FAILED(timing))return timing;
            // Retain the previous nonzero-interval frame for its requested
            // refresh periods. Interval zero explicitly supersedes the hold.
            // Wine's compositor polls on a timer; this is software cadence,
            // not hardware vblank, flip queue or scanout acknowledgement.
            timing=wait_until(hold_until_,frequency);
            if(FAILED(timing))return timing;
        }
        if(sequence_==UINT64_MAX)return E_FAIL;
        Texture next;
        HRESULT h=device_->CreateTexture2D(&desc_,nullptr,&next);
        if(FAILED(h))return h;
        // Copy-based partial presentation: retain the last complete frame
        // outside damage. On the first presentation there is no prior frame,
        // so the caller's complete drawing buffer supplies initial contents.
        Texture previous;
        if(dirty_count){
            std::lock_guard<std::mutex> lock(snapshot_lock_);
            previous=presented_;
        }
        if(previous){
            context_->CopyResource(next.Get(),previous.Get());
            for(UINT i=0;i<dirty_count;++i){
                const RECT &r=dirty[i];
                D3D11_BOX box={static_cast<UINT>(r.left),static_cast<UINT>(r.top),0,
                    static_cast<UINT>(r.right),static_cast<UINT>(r.bottom),1};
                context_->CopySubresourceRegion(next.Get(),0,box.left,box.top,0,drawing_.Get(),0,&box);
            }
        }else context_->CopyResource(next.Get(),drawing_.Get());
        context_->CopyResource(front_.Get(),next.Get());
        context_->Flush();
        // Flush submits work, but is not a CPU completion barrier. GPU
        // copies/readbacks must be ordered on this same immediate context.
        h=device_->GetDeviceRemovedReason();
        if(FAILED(h))return h;
        LARGE_INTEGER published={};
        if(sync_interval&&(!QueryPerformanceCounter(&published)||published.QuadPart>INT64_MAX-period*sync_interval))return E_FAIL;
        {
            std::lock_guard<std::mutex> lock(snapshot_lock_);
            presented_=std::move(next);
            ++sequence_;
            hold_until_=sync_interval?published.QuadPart+period*sync_interval:0;
        }
        return S_OK;
    }
    HRESULT acquire(ID3D11Texture2D **out,uint64_t *sequence) const {
        if(!out||!sequence)return E_POINTER;
        *out=nullptr;*sequence=0;
        std::lock_guard<std::mutex> lock(snapshot_lock_);
        if(!presented_)return DXGI_ERROR_NOT_FOUND;
        HRESULT h=presented_.CopyTo(out);
        if(SUCCEEDED(h))*sequence=sequence_;
        return h;
    }
};
}
