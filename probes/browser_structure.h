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
    unsigned widget_target_hits = 0, widget_bound_child_hits = 0, widget_outside_hits = 0;
    const char *architecture = "UNAVAILABLE";
    const char *widget_layout = "UNAVAILABLE";
    const char *widget_occlusion = "UNAVAILABLE";
    const char *widget_occluder = "UNAVAILABLE";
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
                                           const wchar_t *family = L"msedgewebview2.exe",
                                           const BrowserLayoutSnapshot *snapshot = nullptr) {
    BrowserStructure result;
    ChainNode root_before = {}, owner_before = {};
    DWORD bound_pid = 0;
    if (!read_chain_node(root, root_before) || !read_chain_node(owner, owner_before) ||
        !GetWindowThreadProcessId(bound, &bound_pid) || bound_pid != owner_before.pid)
        return result;
    result.architecture = browser_process_architecture(owner);
    BrowserChildScan scan;
    if (snapshot) {
        if (!snapshot->complete) return result;
        scan.windows = snapshot->windows;
    } else EnumChildWindows(bound, collect_browser_children, reinterpret_cast<LPARAM>(&scan));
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
    if (snapshot) {
        if (snapshot->visibility.size() != snapshot->widget_classes.size()) return result;
        unsigned visible_count = 0, visible_widgets = 0;
        for (std::size_t i = 0; i < snapshot->visibility.size(); ++i) {
            if (snapshot->visibility[i].first != snapshot->widget_classes[i].first) return result;
            if (snapshot->visibility[i].second) {
                ++visible_count;
                if (snapshot->widget_classes[i].second) ++visible_widgets;
            }
        }
        if (result.count != visible_count || result.widgets != visible_widgets ||
            !browser_layout_snapshot_valid(bound, *snapshot)) return result;
        result.widget_layout = snapshot->widget_coverage;
        result.widget_occlusion = browser_occlusion_state(snapshot->widget_occlusion);
        result.widget_occluder = browser_occlusion_scope(snapshot->widget_occlusion);
        if (snapshot->widget_occlusion.complete) {
            result.widget_target_hits = snapshot->widget_occlusion.target_hits;
            result.widget_bound_child_hits = snapshot->widget_occlusion.bound_child_hits;
            result.widget_outside_hits = snapshot->widget_occlusion.outside_hits;
        }
    }
    result.complete = true;
    return result;
}

// Layout and structure must describe the same revalidated window hierarchy.
// An unstable sample produces UNAVAILABLE for both rather than conflicting reports.
static BrowserStructure browser_coherent_structure(HANDLE root, HWND bound, HANDLE owner,
                                                   const char *&layout,
                                                   const wchar_t *family = L"msedgewebview2.exe") {
    BrowserLayoutSnapshot snapshot;
    const char *coverage = browser_layout(root, bound, owner, family, &snapshot);
    BrowserStructure result = browser_structure(root, bound, owner, family, &snapshot);
    layout = result.complete ? coverage : "UNAVAILABLE";
    return result;
}

static void print_browser_structure(const BrowserStructure &value) {
    if (!value.complete) { puts("SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=UNAVAILABLE"); return; }
    if (!value.count) {
        std::printf("SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=NOT_OBSERVED,ARCH=%s\n", value.architecture);
        return;
    }
    std::printf("SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=OBSERVED,COUNT=%u,SAME=%u,MIN=%u,MAX=%u,STYLE=%u,WIDGETS=%u,ARCH=%s,WIDGET_LAYOUT=%s,WIDGET_OCCLUSION=%s,WIDGET_OCCLUDER=%s,WIDGET_HITS=%u/%u/%u\n",
                value.count, value.same_owner, value.min_depth, value.max_depth,
                value.styles, value.widgets, value.architecture, value.widget_layout,
                value.widget_occlusion, value.widget_occluder, value.widget_target_hits,
                value.widget_bound_child_hits, value.widget_outside_hits);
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
    const char *layout = "UNAVAILABLE";
    BrowserStructure direct = browser_coherent_structure(self, root, self, layout);
    bool ok = child && !std::strcmp(layout, "PARTIAL") &&
        !std::strcmp(direct.widget_layout, "PARTIAL") && direct.complete && direct.count == 1 && direct.same_owner == 1 &&
        direct.min_depth == 1 && direct.max_depth == 1 && direct.widgets == 1 &&
        (direct.styles & 1) && std::strcmp(direct.architecture, "UNAVAILABLE");
    HWND middle = CreateWindowExW(0, L"SWCompatBrowserStructureFixture", L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 0, 0, 250, 200, root, nullptr, instance, nullptr);
    if (child && middle) {
        SetParent(child, middle);
        BrowserStructure nested = browser_coherent_structure(self, root, self, layout);
        ok = ok && !std::strcmp(layout, "PARTIAL") && !std::strcmp(nested.widget_layout, "PARTIAL") &&
            nested.complete && nested.count == 1 && nested.min_depth == 2 &&
            nested.max_depth == 2 && (nested.styles & 2);
    } else ok = false;
    if (child && middle) {
        const bool moved = SetWindowPos(child, nullptr, 500, 500, 200, 150,
                                        SWP_NOZORDER | SWP_NOACTIVATE) != FALSE;
        BrowserStructure outside = browser_coherent_structure(self, root, self, layout);
        ok = ok && moved && outside.complete && outside.widgets == 1 &&
            !std::strcmp(layout, "OUTSIDE") && !std::strcmp(outside.widget_layout, "OUTSIDE");
    }
    if (child) ShowWindow(child, SW_HIDE);
    BrowserStructure hidden = browser_coherent_structure(self, root, self, layout);
    ok = ok && hidden.complete && hidden.count == 0 && !std::strcmp(layout, "NO_VISIBLE") &&
        !browser_structure(nullptr, root, self).complete;
    DestroyWindow(root);
    UnregisterClassW(L"Chrome_RenderWidgetHostHWND", instance);
    UnregisterClassW(L"SWCompatBrowserStructureFixture", instance);
    return ok;
}
