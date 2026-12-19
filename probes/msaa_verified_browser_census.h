#pragma once
// Included after ChainNode and browser_descendant_snapshot. Read-only fallback
// for a held window with verified browser descendants. No names, text, values,
// actions, HWNDs or PIDs are returned to the host.
#include <utility>
#include <cstring>
#include "msaa_virtual_census.h"

struct BrowserCensusWindow {
    HWND hwnd;
    HWND parent;
    DWORD pid;
};

struct BrowserCensusWalk {
    HWND root;
    std::vector<BrowserCensusWindow> windows;
    bool rejected = false;
    const char *failure = nullptr;
};

static BOOL CALLBACK browser_census_child(HWND hwnd, LPARAM arg) {
    auto &walk = *reinterpret_cast<BrowserCensusWalk *>(arg);
    DWORD pid = 0;
    if (walk.windows.size() >= 64) {
        walk.rejected = true; walk.failure = "WINDOW_LIMIT"; return FALSE;
    }
    HWND parent = GetAncestor(hwnd, GA_PARENT);
    if (!GetWindowThreadProcessId(hwnd, &pid) || !pid || !parent ||
        !IsChild(walk.root, hwnd) || std::any_of(walk.windows.begin(), walk.windows.end(),
            [hwnd](const BrowserCensusWindow &entry) { return entry.hwnd == hwnd; })) {
        walk.rejected = true; walk.failure = "WINDOW_CHANGED"; return FALSE;
    }
    walk.windows.push_back({hwnd, parent, pid});
    return TRUE;
}

// Enumeration follows z-order, which can change without changing the tree.
static bool browser_census_same_windows(const BrowserCensusWalk &before,
                                         const BrowserCensusWalk &after) {
    if (before.root != after.root || before.rejected || after.rejected ||
        before.windows.size() != after.windows.size()) return false;
    for (const auto &entry : before.windows) {
        auto it = std::find_if(after.windows.begin(), after.windows.end(),
            [&entry](const BrowserCensusWindow &other) {
                return entry.hwnd == other.hwnd && entry.parent == other.parent && entry.pid == other.pid;
            });
        if (it == after.windows.end()) return false;
    }
    return true;
}

static bool browser_census_window_live(const BrowserCensusWindow &entry, HWND root) {
    return msaa_census_owner(entry.hwnd, root, entry.pid) &&
        (entry.hwnd == root || GetAncestor(entry.hwnd, GA_PARENT) == entry.parent);
}

// Only re-map virtual objects to HWNDs already covered by the verified walk.
static bool browser_census_mapped_allowed(void *context, HWND hwnd) {
    if (!context || !hwnd) return false;
    auto &walk = *static_cast<BrowserCensusWalk *>(context);
    auto found = std::find_if(walk.windows.begin(), walk.windows.end(),
        [hwnd](const BrowserCensusWindow &entry) { return entry.hwnd == hwnd; });
    return found != walk.windows.end() && browser_census_window_live(*found, walk.root);
}

struct BrowserCensusProcess {
    HANDLE handle;
    ChainNode identity;
};

struct BrowserCensusProcesses {
    std::vector<BrowserCensusProcess> entries;
    ~BrowserCensusProcesses() {
        for (const auto &entry : entries) CloseHandle(entry.handle);
    }
    BrowserCensusProcesses() = default;
    BrowserCensusProcesses(const BrowserCensusProcesses &) = delete;
    BrowserCensusProcesses &operator=(const BrowserCensusProcesses &) = delete;
};

static const char *browser_census_live(HANDLE root, const ChainNode &root_identity,
                                HANDLE owner, const ChainNode &owner_identity,
                                const BrowserCensusWalk &walk,
                                const BrowserCensusProcesses &processes) {
    ChainNode live = {};
    if (!read_chain_node(root, live) || live.pid != root_identity.pid ||
        live.created != root_identity.created || !read_chain_node(owner, live) ||
        live.pid != owner_identity.pid || live.created != owner_identity.created)
        return "PROCESS_CHANGED";
    for (const auto &process : processes.entries)
        if (!read_chain_node(process.handle, live) || live.pid != process.identity.pid ||
            live.created != process.identity.created) return "PROCESS_CHANGED";
    for (const auto &window : walk.windows)
        if (!browser_census_window_live(window, walk.root)) return "WINDOW_CHANGED";
    return nullptr;
}

static MsaaCensus msaa_readonly_verified_browser_census(
        HANDLE root, HWND window, HANDLE owner, const wchar_t *family,
        MsaaVirtualCensus *virtual_out = nullptr) {
    ChainNode root_identity = {}, owner_identity = {};
    if (!family || !read_chain_node(root, root_identity) ||
        !read_chain_node(owner, owner_identity) ||
        !msaa_census_owner(window, window, owner_identity.pid))
        return msaa_census_failure("ROOT_INVALID");
    BrowserCensusWalk walk{window, {{window, nullptr, owner_identity.pid}}};
    EnumChildWindows(window, browser_census_child, reinterpret_cast<LPARAM>(&walk));
    if (walk.rejected) return msaa_census_failure(walk.failure);

    BrowserCensusProcesses processes;
    bool foreign = false;
    for (const auto &entry : walk.windows) {
        DWORD pid = entry.pid;
        auto found = std::find_if(processes.entries.begin(), processes.entries.end(),
            [pid](const BrowserCensusProcess &p) { return p.identity.pid == pid; });
        if (found != processes.entries.end()) continue;
        if (processes.entries.size() >= 8) return msaa_census_failure("WINDOW_LIMIT");
        HANDLE handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
        ChainNode identity = {};
        if (!handle || !read_chain_node(handle, identity) || identity.pid != pid) {
            if (handle) CloseHandle(handle);
            return msaa_census_failure("WINDOW_CHANGED");
        }
        processes.entries.push_back({handle, identity});
        if (pid == owner_identity.pid) {
            if (identity.created != owner_identity.created) return msaa_census_failure("WINDOW_CHANGED");
        } else {
            foreign = true;
            if (std::strcmp(browser_descendant_snapshot(root, family, pid), "OBSERVED"))
                return msaa_census_failure("OWNER_MISMATCH");
        }
    }
    if (!foreign) return msaa_census_failure("NO_FOREIGN_CHILD");
    if (const char *failure = browser_census_live(root, root_identity, owner, owner_identity, walk, processes))
        return msaa_census_failure(failure);
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED)))
        return msaa_census_failure("COM_INIT_FAILED");

    MsaaCensus out;
    MsaaVirtualCensus virtual_result;
    bool stable = true;
    for (const auto &entry : walk.windows) {
        HWND hwnd = entry.hwnd;
        if (!browser_census_window_live(entry, window)) { stable = false; break; }
        ++out.examined;
        IAccessible *acc = nullptr;
        HRESULT result = AccessibleObjectFromWindow(hwnd, OBJID_CLIENT, IID_IAccessible,
                                                     reinterpret_cast<void **>(&acc));
        if (SUCCEEDED(result) && acc) {
            HWND mapped = nullptr;
            VARIANT self, role, state;
            VariantInit(&self); VariantInit(&role); VariantInit(&state);
            V_VT(&self) = VT_I4; V_I4(&self) = CHILDID_SELF;
            if (SUCCEEDED(WindowFromAccessibleObject(acc, &mapped)) && mapped == hwnd &&
                browser_census_window_live(entry, window)) {
                ++out.mapped;
                if (virtual_out) msaa_virtual_sample(acc, hwnd, virtual_result, browser_census_mapped_allowed, &walk);
                if (SUCCEEDED(acc->get_accRole(self, &role)) && V_VT(&role) == VT_I4 &&
                    V_I4(&role) == ROLE_SYSTEM_PUSHBUTTON) {
                    ++out.pushbuttons;
                    if (SUCCEEDED(acc->get_accState(self, &state)) && V_VT(&state) == VT_I4 &&
                        !(V_I4(&state) & (STATE_SYSTEM_UNAVAILABLE | STATE_SYSTEM_INVISIBLE)) &&
                        IsWindowEnabled(hwnd) && IsWindowVisible(hwnd)) ++out.enabled;
                }
            }
            VariantClear(&role); VariantClear(&state);
        }
        if (acc) acc->Release();
        if (!browser_census_window_live(entry, window)) { stable = false; break; }
    }
    CoUninitialize();
    BrowserCensusWalk after{window, {{window, nullptr, owner_identity.pid}}};
    EnumChildWindows(window, browser_census_child, reinterpret_cast<LPARAM>(&after));
    if (!stable) return msaa_census_failure("WINDOW_CHANGED");
    if (after.rejected) return msaa_census_failure(after.failure);
    if (!browser_census_same_windows(walk, after)) return msaa_census_failure("WINDOW_SET_CHANGED");
    if (const char *failure = browser_census_live(root, root_identity, owner, owner_identity, walk, processes))
        return msaa_census_failure(failure);
    for (const auto &process : processes.entries)
        if (process.identity.pid != owner_identity.pid &&
            std::strcmp(browser_descendant_snapshot(root, family, process.identity.pid), "OBSERVED"))
            return msaa_census_failure("ANCESTRY_CHANGED");
    if (const char *failure = browser_census_live(root, root_identity, owner, owner_identity, walk, processes))
        return msaa_census_failure(failure);
    if (virtual_out) *virtual_out = virtual_result;
    out.complete = true;
    out.failure = nullptr;
    return out;
}

// Retry only transient window topology changes. Every attempt performs a
// complete authenticated census and must retain the same bound root.
template<class Sample, class Retained, class Pause>
static MsaaCensus msaa_browser_census_retry(Sample sample, Retained retained, Pause pause) {
    constexpr DWORD delays[] = {250, 1000, 2000};
    for (unsigned attempt = 0; ; ++attempt) {
        if (!retained()) return msaa_census_failure("PROCESS_CHANGED");
        MsaaCensus result = sample();
        if (!retained()) return msaa_census_failure("PROCESS_CHANGED");
        const bool transient = !result.complete && result.failure &&
            (!std::strcmp(result.failure, "WINDOW_CHANGED") ||
             !std::strcmp(result.failure, "WINDOW_SET_CHANGED"));
        if (!transient || attempt == 3) return result;
        pause(delays[attempt]);
    }
}
