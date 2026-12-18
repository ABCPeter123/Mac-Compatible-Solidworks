#pragma once
// Included after ChainNode and browser_descendant_snapshot. Read-only fallback
// for a held window with verified browser descendants. No names, text, values,
// actions, HWNDs or PIDs are returned to the host.
#include <utility>

using BrowserCensusWindow = std::pair<HWND, DWORD>;

struct BrowserCensusWalk {
    HWND root;
    std::vector<BrowserCensusWindow> windows;
    bool rejected = false;
};

static BOOL CALLBACK browser_census_child(HWND hwnd, LPARAM arg) {
    auto &walk = *reinterpret_cast<BrowserCensusWalk *>(arg);
    DWORD pid = 0;
    if (walk.windows.size() >= 64 || !GetWindowThreadProcessId(hwnd, &pid) ||
        !pid || !IsChild(walk.root, hwnd)) {
        walk.rejected = true;
        return FALSE;
    }
    walk.windows.emplace_back(hwnd, pid);
    return TRUE;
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

static bool browser_census_live(HANDLE root, const ChainNode &root_identity,
                                HANDLE owner, const ChainNode &owner_identity,
                                const BrowserCensusWalk &walk,
                                const BrowserCensusProcesses &processes) {
    ChainNode live = {};
    if (!read_chain_node(root, live) || live.pid != root_identity.pid ||
        live.created != root_identity.created || !read_chain_node(owner, live) ||
        live.pid != owner_identity.pid || live.created != owner_identity.created)
        return false;
    for (const auto &process : processes.entries)
        if (!read_chain_node(process.handle, live) || live.pid != process.identity.pid ||
            live.created != process.identity.created) return false;
    for (const auto &window : walk.windows)
        if (!msaa_census_owner(window.first, walk.root, window.second)) return false;
    return true;
}

static MsaaCensus msaa_readonly_verified_browser_census(
        HANDLE root, HWND window, HANDLE owner, const wchar_t *family) {
    ChainNode root_identity = {}, owner_identity = {};
    if (!family || !read_chain_node(root, root_identity) ||
        !read_chain_node(owner, owner_identity) ||
        !msaa_census_owner(window, window, owner_identity.pid))
        return msaa_census_failure("ROOT_INVALID");
    BrowserCensusWalk walk{window, {{window, owner_identity.pid}}};
    EnumChildWindows(window, browser_census_child, reinterpret_cast<LPARAM>(&walk));
    if (walk.rejected) return msaa_census_failure("WINDOW_CHANGED");

    BrowserCensusProcesses processes;
    bool foreign = false;
    for (const auto &entry : walk.windows) {
        DWORD pid = entry.second;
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
    if (!foreign) return msaa_census_failure("TREE_CHANGED");
    if (!browser_census_live(root, root_identity, owner, owner_identity, walk, processes))
        return msaa_census_failure("WINDOW_CHANGED");
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED)))
        return msaa_census_failure("COM_INIT_FAILED");

    MsaaCensus out;
    bool stable = true;
    for (const auto &entry : walk.windows) {
        HWND hwnd = entry.first;
        if (!msaa_census_owner(hwnd, window, entry.second)) { stable = false; break; }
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
                msaa_census_owner(hwnd, window, entry.second)) {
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
        }
        if (acc) acc->Release();
        if (!msaa_census_owner(hwnd, window, entry.second)) { stable = false; break; }
    }
    CoUninitialize();
    BrowserCensusWalk after{window, {{window, owner_identity.pid}}};
    EnumChildWindows(window, browser_census_child, reinterpret_cast<LPARAM>(&after));
    if (!stable || after.rejected || walk.windows != after.windows ||
        !browser_census_live(root, root_identity, owner, owner_identity, walk, processes))
        return msaa_census_failure("TREE_CHANGED");
    for (const auto &process : processes.entries)
        if (process.identity.pid != owner_identity.pid &&
            std::strcmp(browser_descendant_snapshot(root, family, process.identity.pid), "OBSERVED"))
            return msaa_census_failure("OWNER_MISMATCH");
    if (!browser_census_live(root, root_identity, owner, owner_identity, walk, processes))
        return msaa_census_failure("TREE_CHANGED");
    out.complete = true;
    out.failure = nullptr;
    return out;
}
