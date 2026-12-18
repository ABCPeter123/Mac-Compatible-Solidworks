#pragma once
// Read-only, bounded MSAA census of a caller-authenticated window tree.
// Do not query accessible names, descriptions, values, text, default action
// strings, or invoke any provider actions. No HWND/PID leaves this helper.
#include <windows.h>
#include <oleacc.h>
#include <vector>

struct MsaaCensus {
    unsigned examined = 0, mapped = 0, pushbuttons = 0, enabled = 0;
    bool complete = false;
    const char *failure = "ROOT_INVALID";
};

static MsaaCensus msaa_census_failure(const char *reason) {
    MsaaCensus out;
    out.failure = reason;
    return out;
}

struct MsaaWalk {
    HWND root;
    DWORD owner;
    std::vector<HWND> windows;
    bool rejected = false;
    const char *failure = nullptr;
};

static BOOL CALLBACK msaa_census_child(HWND hwnd, LPARAM arg) {
    auto &walk = *reinterpret_cast<MsaaWalk *>(arg);
    DWORD owner = 0;
    if (walk.windows.size() >= 64) {
        walk.rejected = true; walk.failure = "WINDOW_LIMIT"; return FALSE;
    }
    if (!GetWindowThreadProcessId(hwnd, &owner) || !IsChild(walk.root, hwnd)) {
        walk.rejected = true; walk.failure = "WINDOW_CHANGED"; return FALSE;
    }
    if (owner != walk.owner) {
        walk.rejected = true; walk.failure = "OWNER_MISMATCH"; return FALSE;
    }
    walk.windows.push_back(hwnd);
    return TRUE;
}

static bool msaa_census_owner(HWND hwnd, HWND root, DWORD owner) {
    DWORD observed = 0;
    return IsWindow(hwnd) && GetWindowThreadProcessId(hwnd, &observed) &&
        observed == owner && (hwnd == root || IsChild(root, hwnd));
}

static MsaaCensus msaa_readonly_census(HWND root, DWORD owner) {
    MsaaCensus out;
    if (!owner || !msaa_census_owner(root, root, owner)) return out;
    MsaaWalk walk{root, owner, {root}};
    EnumChildWindows(root, msaa_census_child, reinterpret_cast<LPARAM>(&walk));
    if (walk.rejected) return msaa_census_failure(walk.failure);
    HRESULT initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(initialized)) return msaa_census_failure("COM_INIT_FAILED");
    // The caller must impose a process-level timeout: COM providers may block.
    bool stable = true;
    for (HWND hwnd : walk.windows) {
        if (!msaa_census_owner(hwnd, root, owner)) { stable = false; break; }
        ++out.examined;
        IAccessible *acc = nullptr;
        if (FAILED(AccessibleObjectFromWindow(hwnd, OBJID_CLIENT, IID_IAccessible,
                reinterpret_cast<void **>(&acc))) || !acc) continue;
        HWND mapped = nullptr;
        VARIANT self, role, state;
        VariantInit(&self); VariantInit(&role); VariantInit(&state);
        V_VT(&self) = VT_I4; V_I4(&self) = CHILDID_SELF;
        if (SUCCEEDED(WindowFromAccessibleObject(acc, &mapped)) && mapped == hwnd &&
            msaa_census_owner(hwnd, root, owner)) {
            ++out.mapped;
            if (SUCCEEDED(acc->get_accRole(self, &role)) && V_VT(&role) == VT_I4 &&
                V_I4(&role) == ROLE_SYSTEM_PUSHBUTTON) {
                ++out.pushbuttons;
                if (SUCCEEDED(acc->get_accState(self, &state)) && V_VT(&state) == VT_I4 &&
                    !(V_I4(&state) & (STATE_SYSTEM_UNAVAILABLE | STATE_SYSTEM_INVISIBLE)) &&
                    IsWindowEnabled(hwnd) && IsWindowVisible(hwnd)) ++out.enabled;
            }
        }
        VariantClear(&role); VariantClear(&state);
        acc->Release();
        if (!msaa_census_owner(hwnd, root, owner)) { stable = false; break; }
    }
    CoUninitialize();
    MsaaWalk after{root, owner, {root}};
    EnumChildWindows(root, msaa_census_child, reinterpret_cast<LPARAM>(&after));
    // Never expose a partially trusted result.
    if (!stable) return msaa_census_failure("WINDOW_CHANGED");
    if (after.rejected || walk.windows != after.windows ||
        !msaa_census_owner(root, root, owner)) return msaa_census_failure("TREE_CHANGED");
    out.complete = true;
    out.failure = nullptr;
    return out;
}
