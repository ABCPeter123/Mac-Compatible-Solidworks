#pragma once
// Read-only, bounded description of the held browser window hierarchy.
// No window titles, paths, process IDs or raw styles leave the probe.
struct BrowserStructureNode {
    HWND window, parent;
    DWORD pid;
    LONG_PTR style, extended;
};

struct BrowserStructure {
    bool complete = false;
    unsigned count = 0, same_owner = 0, min_depth = 0, max_depth = 0;
    unsigned styles = 0, widgets = 0;
    const char *architecture = "UNAVAILABLE";
};

static const char *browser_process_architecture(HANDLE process) {
    using QueryMachine = BOOL (WINAPI *)(HANDLE, USHORT *, USHORT *);
    const auto query = reinterpret_cast<QueryMachine>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"));
    if (query) {
        USHORT machine = 0, native = 0;
        if (query(process, &machine, &native)) {
            const USHORT value = machine ? machine : native;
            if (value == IMAGE_FILE_MACHINE_I386) return "X86";
            if (value == IMAGE_FILE_MACHINE_AMD64) return "X64";
            if (value == IMAGE_FILE_MACHINE_ARM64) return "ARM64";
            return "OTHER";
        }
    }
    BOOL wow = FALSE;
    SYSTEM_INFO info = {};
    if (!IsWow64Process(process, &wow)) return "UNAVAILABLE";
    GetNativeSystemInfo(&info);
    if (info.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64)
        return wow ? "X86" : "X64";
    if (info.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL && !wow) return "X86";
    if (info.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64 && !wow) return "ARM64";
    return "OTHER";
}

static bool browser_structure_node(HWND window, BrowserStructureNode &node) {
    node.window = window;
    node.parent = GetAncestor(window, GA_PARENT);
    if (!GetWindowThreadProcessId(window, &node.pid) || !node.pid) return false;
    SetLastError(ERROR_SUCCESS);
    node.style = GetWindowLongPtrW(window, GWL_STYLE);
    if (!node.style && GetLastError() != ERROR_SUCCESS) return false;
    SetLastError(ERROR_SUCCESS);
    node.extended = GetWindowLongPtrW(window, GWL_EXSTYLE);
    return node.extended || GetLastError() == ERROR_SUCCESS;
}

static BrowserStructure browser_structure(HANDLE root, HWND bound, HANDLE owner,
                                           const wchar_t *family = L"msedgewebview2.exe") {
    BrowserStructure result;
    ChainNode root_before = {}, owner_before = {};
    DWORD bound_pid = 0;
    if (!read_chain_node(root, root_before) || !read_chain_node(owner, owner_before) ||
        !GetWindowThreadProcessId(bound, &bound_pid) || bound_pid != owner_before.pid)
        return result;
    result.architecture = browser_process_architecture(owner);
    BrowserChildScan scan;
    EnumChildWindows(bound, collect_browser_children, reinterpret_cast<LPARAM>(&scan));
    if (scan.capped) return result;
    std::vector<BrowserStructureNode> nodes;
    std::vector<HWND> visible;
    for (HWND child : scan.windows) {
        bool readable = false;
        if (!browser_child_class(child, readable)) {
            if (!readable) return result;
            continue;
        }
        if (!IsWindowVisible(child)) continue;
        if (++result.count > 16 || !IsChild(bound, child)) return result;
        visible.push_back(child);
        wchar_t name[128] = {};
        int length = GetClassNameW(child, name, 128);
        if (length <= 0 || length >= 127) return result;
        if (!std::wcscmp(name, L"Chrome_RenderWidgetHostHWND")) ++result.widgets;
        DWORD pid = 0;
        if (!GetWindowThreadProcessId(child, &pid) || !pid) return result;
        if (pid == owner_before.pid) ++result.same_owner;
        else if (std::strcmp(browser_descendant_snapshot(root, family, pid), "OBSERVED")) return result;
        HWND current = child;
        unsigned depth = 0;
        while (current != bound && depth < 32) {
            BrowserStructureNode node = {};
            if (!browser_structure_node(current, node)) return result;
            for (unsigned i = 0; i < depth; ++i)
                if (nodes[nodes.size() - 1 - i].window == current) return result;
            nodes.push_back(node);
            current = node.parent;
            ++depth;
        }
        if (current != bound || !depth) return result;
        BrowserStructureNode bound_node = {};
        if (!browser_structure_node(bound, bound_node)) return result;
        nodes.push_back(bound_node);
        if (!result.min_depth || depth < result.min_depth) result.min_depth = depth;
        if (depth > result.max_depth) result.max_depth = depth;
    }
    for (const auto &node : nodes) {
        BrowserStructureNode live = {};
        if (!browser_structure_node(node.window, live) || live.parent != node.parent ||
            live.pid != node.pid || live.style != node.style || live.extended != node.extended)
            return result;
        if (node.style & WS_CLIPCHILDREN) result.styles |= 1;
        if (node.style & WS_CLIPSIBLINGS) result.styles |= 2;
        if (node.extended & WS_EX_LAYERED) result.styles |= 4;
        if (node.extended & WS_EX_COMPOSITED) result.styles |= 8;
        if (node.extended & WS_EX_TRANSPARENT) result.styles |= 16;
    }
    BrowserChildScan final_scan;
    EnumChildWindows(bound, collect_browser_children, reinterpret_cast<LPARAM>(&final_scan));
    if (final_scan.capped || final_scan.windows != scan.windows) return result;
    for (HWND child : visible) {
        DWORD pid = 0;
        if (!IsWindowVisible(child) || !IsChild(bound, child) ||
            !GetWindowThreadProcessId(child, &pid) || !pid ||
            (pid != owner_before.pid && std::strcmp(browser_descendant_snapshot(root, family, pid), "OBSERVED")))
            return result;
    }
    ChainNode root_after = {}, owner_after = {};
    DWORD final_pid = 0;
    if (!read_chain_node(root, root_after) || root_after.pid != root_before.pid ||
        root_after.created != root_before.created || !read_chain_node(owner, owner_after) ||
        owner_after.pid != owner_before.pid || owner_after.created != owner_before.created ||
        !GetWindowThreadProcessId(bound, &final_pid) || final_pid != owner_before.pid)
        return result;
    result.complete = true;
    return result;
}

static void print_browser_structure(const BrowserStructure &value) {
    if (!value.complete) { puts("SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=UNAVAILABLE"); return; }
    if (!value.count) {
        std::printf("SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=NOT_OBSERVED,ARCH=%s\n", value.architecture);
        return;
    }
    std::printf("SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=OBSERVED,COUNT=%u,SAME=%u,MIN=%u,MAX=%u,STYLE=%u,WIDGETS=%u,ARCH=%s\n",
                value.count, value.same_owner, value.min_depth, value.max_depth,
                value.styles, value.widgets, value.architecture);
}

static bool browser_structure_self_test() {
    HINSTANCE instance = GetModuleHandleW(nullptr);
    WNDCLASSW wc = {};
    wc.hInstance = instance;
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"SWCompatBrowserStructureFixture";
    if (!RegisterClassW(&wc)) return false;
    wc.lpszClassName = L"Chrome_RenderWidgetHostHWND";
    if (!RegisterClassW(&wc)) return false;
    HWND root = CreateWindowExW(0, L"SWCompatBrowserStructureFixture", L"",
        WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN, 20, 20, 400, 300, nullptr, nullptr, instance, nullptr);
    if (!root) return false;
    HWND child = CreateWindowExW(0, wc.lpszClassName, L"", WS_CHILD | WS_VISIBLE,
        0, 0, 200, 150, root, nullptr, instance, nullptr);
    HANDLE self = GetCurrentProcess();
    BrowserStructure direct = browser_structure(self, root, self);
    bool ok = child && direct.complete && direct.count == 1 && direct.same_owner == 1 &&
        direct.min_depth == 1 && direct.max_depth == 1 && direct.widgets == 1 &&
        (direct.styles & 1) && std::strcmp(direct.architecture, "UNAVAILABLE");
    HWND middle = CreateWindowExW(0, L"SWCompatBrowserStructureFixture", L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 0, 0, 250, 200, root, nullptr, instance, nullptr);
    if (child && middle) {
        SetParent(child, middle);
        BrowserStructure nested = browser_structure(self, root, self);
        ok = ok && nested.complete && nested.count == 1 && nested.min_depth == 2 &&
            nested.max_depth == 2 && (nested.styles & 2);
    } else ok = false;
    if (child) ShowWindow(child, SW_HIDE);
    BrowserStructure hidden = browser_structure(self, root, self);
    ok = ok && hidden.complete && hidden.count == 0 && !browser_structure(nullptr, root, self).complete;
    DestroyWindow(root);
    UnregisterClassW(L"Chrome_RenderWidgetHostHWND", instance);
    UnregisterClassW(L"SWCompatBrowserStructureFixture", instance);
    return ok;
}
