#pragma once
// Read-only virtual MSAA descendants of an already authenticated HWND.
// No names, values, text, actions, or identifiers are exported.
#include <windows.h>
#include <oleacc.h>
#include <algorithm>

struct MsaaVirtualCensus {
    unsigned examined = 0, pushbuttons = 0, enabled = 0;
    bool observed = false, bounded = false;
    ULONGLONG deadline = 0;
};

static void msaa_virtual_role(IAccessible *acc, VARIANT child, HWND hwnd, MsaaVirtualCensus &out) {
    VARIANT role, state;
    VariantInit(&role); VariantInit(&state);
    if (FAILED(acc->get_accRole(child, &role)) || V_VT(&role) != VT_I4) {
        out.bounded = true;
    } else if (V_I4(&role) == ROLE_SYSTEM_PUSHBUTTON) {
        ++out.pushbuttons;
        if (FAILED(acc->get_accState(child, &state)) || V_VT(&state) != VT_I4) {
            out.bounded = true;
        } else if (!(V_I4(&state) & (STATE_SYSTEM_UNAVAILABLE | STATE_SYSTEM_INVISIBLE |
                                      STATE_SYSTEM_OFFSCREEN)) &&
                   IsWindowEnabled(hwnd) && IsWindowVisible(hwnd)) {
            ++out.enabled;
        }
    }
    VariantClear(&role); VariantClear(&state);
}

static void msaa_virtual_walk(IAccessible *acc, HWND hwnd, MsaaVirtualCensus &out, unsigned depth = 0) {
    if (!acc) { out.bounded = true; return; }
    out.observed = true;
    if (GetTickCount64() >= out.deadline || out.examined >= 64) { out.bounded = true; return; }
    LONG count = 0;
    if (FAILED(acc->get_accChildCount(&count)) || count < 0) { out.bounded = true; return; }
    if (!count) return;
    if (depth >= 4) { out.bounded = true; return; }
    const LONG requested = std::min<LONG>(count, static_cast<LONG>(64 - out.examined));
    if (requested < count) out.bounded = true;
    VARIANT children[64];
    for (auto &child : children) VariantInit(&child);
    LONG obtained = 0;
    HRESULT hr = AccessibleChildren(acc, 0, requested, children, &obtained);
    if (FAILED(hr) || obtained < 0 || obtained > requested) {
        out.bounded = true;
    } else {
        if (obtained != requested) out.bounded = true;
        for (LONG i = 0; i < obtained; ++i) {
            if (GetTickCount64() >= out.deadline || out.examined >= 64) {
                out.bounded = true; break;
            }
            VARIANT &child = children[i];
            IDispatch *dispatch = nullptr;
            bool release_dispatch = false;
            if (V_VT(&child) == VT_DISPATCH) {
                dispatch = V_DISPATCH(&child);
            } else if (V_VT(&child) == VT_I4 && V_I4(&child) > 0) {
                if (SUCCEEDED(acc->get_accChild(child, &dispatch)) && dispatch)
                    release_dispatch = true;
                else {
                    if (dispatch) dispatch->Release();
                    dispatch = nullptr;
                }
            } else {
                out.bounded = true; continue;
            }
            if (!dispatch) {
                if (V_VT(&child) != VT_I4) { out.bounded = true; continue; }
                ++out.examined;
                msaa_virtual_role(acc, child, hwnd, out);
                continue;
            }
            IAccessible *nested = nullptr;
            HRESULT qi = dispatch->QueryInterface(IID_IAccessible, reinterpret_cast<void **>(&nested));
            if (release_dispatch) dispatch->Release();
            if (FAILED(qi) || !nested) { out.bounded = true; continue; }
            HWND mapped = nullptr;
            if (SUCCEEDED(WindowFromAccessibleObject(nested, &mapped)) && mapped == hwnd) {
                VARIANT self;
                VariantInit(&self); V_VT(&self) = VT_I4; V_I4(&self) = CHILDID_SELF;
                ++out.examined;
                msaa_virtual_role(nested, self, hwnd, out);
                msaa_virtual_walk(nested, hwnd, out, depth + 1);
            } else {
                out.bounded = true;
            }
            nested->Release();
        }
    }
    for (auto &child : children) VariantClear(&child);
}
