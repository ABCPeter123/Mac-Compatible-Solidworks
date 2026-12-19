#pragma once
// Self-authored COM provider for testing virtual MSAA child enumeration.
#include <windows.h>
#include <oleacc.h>
#include <new>

class VirtualCensusFixture final : public IAccessible, public IEnumVARIANT {
    LONG refs = 1;
    ULONG cursor = 0;
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id, void **out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (id == IID_IUnknown || id == IID_IDispatch || id == IID_IAccessible)
            *out = static_cast<IAccessible *>(this);
        else if (id == IID_IEnumVARIANT)
            *out = static_cast<IEnumVARIANT *>(this);
        else return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return InterlockedIncrement(&refs); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG count = InterlockedDecrement(&refs);
        if (!count) delete this;
        return count;
    }
    HRESULT STDMETHODCALLTYPE GetTypeInfoCount(UINT *count) override {
        if (!count) return E_POINTER;
        *count = 0; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetTypeInfo(UINT, LCID, ITypeInfo **) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetIDsOfNames(REFIID, LPOLESTR *, UINT, LCID, DISPID *) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Invoke(DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *,
                                     EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE get_accChildCount(long *count) override {
        if (!count) return E_POINTER;
        *count = 2; return S_OK;
    }
    HRESULT STDMETHODCALLTYPE get_accChild(VARIANT, IDispatch **child) override {
        if (!child) return E_POINTER;
        *child = nullptr; return S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE get_accRole(VARIANT child, VARIANT *role) override {
        if (!role) return E_POINTER;
        VariantInit(role);
        if (V_VT(&child) != VT_I4 || V_I4(&child) < 0 || V_I4(&child) > 2) return E_INVALIDARG;
        V_VT(role) = VT_I4;
        V_I4(role) = V_I4(&child) == 1 ? ROLE_SYSTEM_PUSHBUTTON :
                     V_I4(&child) == 2 ? ROLE_SYSTEM_STATICTEXT : ROLE_SYSTEM_CLIENT;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE get_accState(VARIANT child, VARIANT *state) override {
        if (!state) return E_POINTER;
        VariantInit(state);
        if (V_VT(&child) != VT_I4 || V_I4(&child) < 0 || V_I4(&child) > 2) return E_INVALIDARG;
        V_VT(state) = VT_I4;
        V_I4(state) = V_I4(&child) == 1 ? STATE_SYSTEM_FOCUSABLE : 0;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Next(ULONG count, VARIANT *items, ULONG *fetched) override {
        if (!items || (!fetched && count != 1)) return E_POINTER;
        ULONG n = 0;
        while (n < count && cursor < 2) {
            VariantInit(&items[n]);
            V_VT(&items[n]) = VT_I4;
            V_I4(&items[n]) = static_cast<LONG>(++cursor);
            ++n;
        }
        if (fetched) *fetched = n;
        return n == count ? S_OK : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Skip(ULONG count) override {
        ULONG remaining = 2 - cursor;
        cursor += count < remaining ? count : remaining;
        return count <= remaining ? S_OK : S_FALSE;
    }
    HRESULT STDMETHODCALLTYPE Reset() override { cursor = 0; return S_OK; }
    HRESULT STDMETHODCALLTYPE Clone(IEnumVARIANT **out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        auto *copy = new (std::nothrow) VirtualCensusFixture;
        if (!copy) return E_OUTOFMEMORY;
        copy->cursor = cursor;
        *out = static_cast<IEnumVARIANT *>(copy);
        return S_OK;
    }
#define SWCOMPAT_ACCESSIBLE_UNSUPPORTED(name, args) \
    HRESULT STDMETHODCALLTYPE name args override { return E_NOTIMPL; }
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(get_accParent, (IDispatch **))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(get_accName, (VARIANT, BSTR *))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(get_accValue, (VARIANT, BSTR *))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(get_accDescription, (VARIANT, BSTR *))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(get_accHelp, (VARIANT, BSTR *))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(get_accHelpTopic, (BSTR *, VARIANT, long *))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(get_accKeyboardShortcut, (VARIANT, BSTR *))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(get_accFocus, (VARIANT *))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(get_accSelection, (VARIANT *))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(get_accDefaultAction, (VARIANT, BSTR *))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(accSelect, (long, VARIANT))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(accLocation, (long *, long *, long *, long *, VARIANT))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(accNavigate, (long, VARIANT, VARIANT *))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(accHitTest, (long, long, VARIANT *))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(accDoDefaultAction, (VARIANT))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(put_accName, (VARIANT, BSTR))
    SWCOMPAT_ACCESSIBLE_UNSUPPORTED(put_accValue, (VARIANT, BSTR))
#undef SWCOMPAT_ACCESSIBLE_UNSUPPORTED
};
