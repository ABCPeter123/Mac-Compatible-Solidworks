#pragma once
// Read-only virtual MSAA descendants of an already authenticated HWND.
// No names, values, text, actions, or identifiers are exported.
#include <windows.h>
#include <oleacc.h>
#include <algorithm>
#include <cstdio>
#include <cstddef>

struct MsaaVirtualCensus {
    unsigned examined = 0, pushbuttons = 0, enabled = 0;
    bool observed = false, bounded = false;
    ULONGLONG deadline = 0, elapsed_ms = 0;
    unsigned limits = 0;
};

enum MsaaVirtualLimit : unsigned {
    VirtualTime = 1, VirtualItems = 2, VirtualDepth = 4, VirtualChildCount = 8,
    VirtualEnumeration = 16, VirtualMapping = 32, VirtualRoleState = 64, VirtualProvider = 128,
    VirtualInterface = 256, VirtualNoWindow = 512, VirtualOutsideScope = 1024
};
// The relay consumes this exact packet. Keep diagnostic limits with the counts.
static bool msaa_virtual_format_packet(char *buffer, std::size_t capacity, const MsaaVirtualCensus &out) {
    const int written = !out.observed
        ? std::snprintf(buffer, capacity, "SWCOMPAT_PRIVATE_VIRTUAL_CENSUS=UNAVAILABLE")
        : std::snprintf(buffer, capacity, "SWCOMPAT_PRIVATE_VIRTUAL_CENSUS=%s,%u,%u,%u,%u",
            out.bounded ? "BOUNDED" : "OBSERVED", out.examined, out.pushbuttons, out.enabled, out.limits);
    return written >= 0 && static_cast<std::size_t>(written) < capacity;
}

static void msaa_virtual_limit(MsaaVirtualCensus &out, MsaaVirtualLimit reason) {
    out.bounded = true;
    out.limits |= static_cast<unsigned>(reason);
}

static void msaa_virtual_role(IAccessible *acc, VARIANT child, HWND hwnd, MsaaVirtualCensus &out) {
    VARIANT role, state;
    VariantInit(&role); VariantInit(&state);
    if (FAILED(acc->get_accRole(child, &role)) || V_VT(&role) != VT_I4) {
        msaa_virtual_limit(out, VirtualRoleState);
    } else if (V_I4(&role) == ROLE_SYSTEM_PUSHBUTTON) {
        ++out.pushbuttons;
        if (FAILED(acc->get_accState(child, &state)) || V_VT(&state) != VT_I4) {
            msaa_virtual_limit(out, VirtualRoleState);
        } else if (!(V_I4(&state) & (STATE_SYSTEM_UNAVAILABLE | STATE_SYSTEM_INVISIBLE |
                                      STATE_SYSTEM_OFFSCREEN)) &&
                   IsWindowEnabled(hwnd) && IsWindowVisible(hwnd)) {
            ++out.enabled;
        }
    }
    VariantClear(&role); VariantClear(&state);
}

using MsaaVirtualAllowed = bool (*)(void *, HWND);
static void msaa_virtual_walk(IAccessible *acc, HWND hwnd, MsaaVirtualCensus &out,
                              MsaaVirtualAllowed allowed = nullptr, void *scope = nullptr, unsigned depth = 0) {
    if (!acc) { msaa_virtual_limit(out, VirtualProvider); return; }
    out.observed = true;
    if (GetTickCount64() >= out.deadline) { msaa_virtual_limit(out, VirtualTime); return; }
    if (out.examined >= 64) { msaa_virtual_limit(out, VirtualItems); return; }
    LONG count = 0;
    if (FAILED(acc->get_accChildCount(&count)) || count < 0) {
        msaa_virtual_limit(out, VirtualChildCount); return;
    }
    if (!count) return;
    if (depth >= 4) { msaa_virtual_limit(out, VirtualDepth); return; }
    const LONG requested = std::min<LONG>(count, static_cast<LONG>(64 - out.examined));
    if (requested < count) msaa_virtual_limit(out, VirtualItems);
    VARIANT children[64];
    for (auto &child : children) VariantInit(&child);
    LONG obtained = 0;
    HRESULT hr = AccessibleChildren(acc, 0, requested, children, &obtained);
    if (FAILED(hr) || obtained < 0 || obtained > requested) {
        msaa_virtual_limit(out, VirtualEnumeration);
    } else {
        if (obtained != requested) msaa_virtual_limit(out, VirtualEnumeration);
        for (LONG i = 0; i < obtained; ++i) {
            if (GetTickCount64() >= out.deadline) {
                msaa_virtual_limit(out, VirtualTime); break;
            }
            if (out.examined >= 64) { msaa_virtual_limit(out, VirtualItems); break; }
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
                msaa_virtual_limit(out, VirtualProvider); continue;
            }
            if (!dispatch) {
                if (V_VT(&child) != VT_I4) { msaa_virtual_limit(out, VirtualProvider); continue; }
                ++out.examined;
                msaa_virtual_role(acc, child, hwnd, out);
                continue;
            }
            IAccessible *nested = nullptr;
            HRESULT qi = dispatch->QueryInterface(IID_IAccessible, reinterpret_cast<void **>(&nested));
            if (release_dispatch) dispatch->Release();
            if (FAILED(qi) || !nested) {
                if (nested) nested->Release();
                msaa_virtual_limit(out, VirtualInterface); continue;
            }
            HWND mapped = nullptr;
            if (FAILED(WindowFromAccessibleObject(nested, &mapped)) || !mapped) {
                msaa_virtual_limit(out, VirtualNoWindow);
            } else if (mapped == hwnd || (allowed && allowed(scope, mapped))) {
                VARIANT self;
                VariantInit(&self); V_VT(&self) = VT_I4; V_I4(&self) = CHILDID_SELF;
                ++out.examined;
                msaa_virtual_role(nested, self, mapped, out);
                msaa_virtual_walk(nested, mapped, out, allowed, scope, depth + 1);
            } else {
                msaa_virtual_limit(out, VirtualOutsideScope);
            }
            nested->Release();
        }
    }
    for (auto &child : children) VariantClear(&child);
}

// Charge only the optional traversal against its budget. The mandatory HWND
// census between calls must not consume the virtual-child budget.
static void msaa_virtual_sample(IAccessible *acc, HWND hwnd, MsaaVirtualCensus &out,
                                MsaaVirtualAllowed allowed, void *scope) {
    constexpr ULONGLONG budget = 1500;
    out.observed = true;
    if (out.elapsed_ms >= budget) { msaa_virtual_limit(out, VirtualTime); return; }
    const ULONGLONG start = GetTickCount64();
    out.deadline = start + (budget - out.elapsed_ms);
    msaa_virtual_walk(acc, hwnd, out, allowed, scope);
    out.elapsed_ms += GetTickCount64() - start;
    if (out.elapsed_ms >= budget) msaa_virtual_limit(out, VirtualTime);
}
