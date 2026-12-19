#pragma once
#include <utility>
// Read-only rectangular coverage of verified browser children. This does not
// measure occlusion or prove that the browser has rendered content.
struct BrowserLayoutNode {
    HWND window, parent;
    DWORD pid;
    RECT client;
};

static bool browser_client_screen_rect(HWND window, RECT &rect) {
    if (!GetClientRect(window, &rect)) return false;
    SetLastError(ERROR_SUCCESS);
    const int mapped = MapWindowPoints(window, nullptr, reinterpret_cast<POINT *>(&rect), 2);
    return mapped != 0 || GetLastError() == ERROR_SUCCESS;
}

static const char *browser_layout(HANDLE root, HWND bound, HANDLE owner,
                                  const wchar_t *family = L"msedgewebview2.exe") {
    ChainNode root_before = {}, owner_before = {};
    DWORD bound_pid = 0;
    if (!read_chain_node(root, root_before) || !read_chain_node(owner, owner_before) ||
        !GetWindowThreadProcessId(bound, &bound_pid) || bound_pid != owner_before.pid ||
        !IsWindowVisible(bound)) return "UNAVAILABLE";
    RECT base = {};
    if (!browser_client_screen_rect(bound, base)) return "UNAVAILABLE";
    const LONGLONG width = static_cast<LONGLONG>(base.right) - base.left;
    const LONGLONG height = static_cast<LONGLONG>(base.bottom) - base.top;
    if (width < 1 || height < 1 || width > 32768 || height > 32768) return "UNAVAILABLE";
    const LONGLONG area = width * height;
    BrowserChildScan scan;
    EnumChildWindows(bound, collect_browser_children, reinterpret_cast<LPARAM>(&scan));
    if (scan.capped) return "UNAVAILABLE";
    unsigned best = 0, candidates = 0;
    std::vector<std::pair<HWND, bool>> visibility;
    for (HWND child : scan.windows) {
        bool readable = false;
        if (!browser_child_class(child, readable)) {
            if (!readable) return "UNAVAILABLE";
            continue;
        }
        if (++candidates > 16 || !IsChild(bound, child)) return "UNAVAILABLE";
        DWORD pid = 0;
        if (!GetWindowThreadProcessId(child, &pid) ||
            (pid != owner_before.pid && std::strcmp(browser_descendant_snapshot(root, family, pid), "OBSERVED")))
            return "UNAVAILABLE";
        const bool visible = IsWindowVisible(child) != FALSE;
        visibility.emplace_back(child, visible);
        if (!visible) continue;
        RECT clipped = base;
        std::vector<BrowserLayoutNode> chain;
        HWND current = child;
        for (unsigned depth = 0; current != bound && depth < 32; ++depth) {
            BrowserLayoutNode node = {current, GetAncestor(current, GA_PARENT), 0, {}};
            if (!node.parent || !GetWindowThreadProcessId(current, &node.pid) || !node.pid ||
                !browser_client_screen_rect(current, node.client)) return "UNAVAILABLE";
            for (const auto &prior : chain) if (prior.window == current) return "UNAVAILABLE";
            RECT intersection = {};
            IntersectRect(&intersection, &clipped, &node.client);
            clipped = intersection;
            chain.push_back(node);
            current = node.parent;
        }
        if (current != bound || chain.empty()) return "UNAVAILABLE";
        bool still_readable = false;
        if (!browser_child_class(child, still_readable) || !IsWindowVisible(child)) return "UNAVAILABLE";
        for (const auto &node : chain) {
            RECT rect = {};
            DWORD live_pid = 0;
            if (GetAncestor(node.window, GA_PARENT) != node.parent ||
                !GetWindowThreadProcessId(node.window, &live_pid) || live_pid != node.pid ||
                !browser_client_screen_rect(node.window, rect) || !EqualRect(&rect, &node.client))
                return "UNAVAILABLE";
        }
        DWORD final_child_pid = 0;
        if (!GetWindowThreadProcessId(child, &final_child_pid) || final_child_pid != pid ||
            (pid != owner_before.pid && std::strcmp(browser_descendant_snapshot(root, family, pid), "OBSERVED")))
            return "UNAVAILABLE";
        const LONGLONG cw = static_cast<LONGLONG>(clipped.right) - clipped.left;
        const LONGLONG ch = static_cast<LONGLONG>(clipped.bottom) - clipped.top;
        const LONGLONG covered = cw > 0 && ch > 0 ? cw * ch : 0;
        const unsigned rank = covered == 0 ? 1 : covered * 100 < area * 5 ? 2 :
                              covered * 2 < area ? 3 : 4;
        best = (std::max)(best, rank);
    }
    BrowserChildScan final_scan;
    EnumChildWindows(bound, collect_browser_children, reinterpret_cast<LPARAM>(&final_scan));
    if (final_scan.capped || final_scan.windows != scan.windows) return "UNAVAILABLE";
    for (const auto &entry : visibility)
        if ((IsWindowVisible(entry.first) != FALSE) != entry.second) return "UNAVAILABLE";
    ChainNode root_after = {}, owner_after = {};
    RECT final_base = {};
    DWORD final_pid = 0;
    if (!read_chain_node(root, root_after) || root_after.pid != root_before.pid ||
        root_after.created != root_before.created || !read_chain_node(owner, owner_after) ||
        owner_after.pid != owner_before.pid || owner_after.created != owner_before.created ||
        !GetWindowThreadProcessId(bound, &final_pid) || final_pid != bound_pid || !IsWindowVisible(bound) ||
        !browser_client_screen_rect(bound, final_base) || !EqualRect(&base, &final_base))
        return "UNAVAILABLE";
    const char *states[] = {"NO_VISIBLE", "OUTSIDE", "SMALL", "PARTIAL", "LARGE"};
    return states[best];
}

static bool browser_layout_self_test() {
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"SWCompatBrowserLayoutFixture";
    if (!RegisterClassW(&wc)) return false;
    wc.lpszClassName = L"Chrome_RenderWidgetHostHWND";
    if (!RegisterClassW(&wc)) return false;
    HWND root = CreateWindowExW(WS_EX_TOOLWINDOW, L"SWCompatBrowserLayoutFixture", L"",
        WS_POPUP | WS_VISIBLE, 20, 20, 400, 300, nullptr, nullptr, wc.hInstance, nullptr);
    if (!root) return false;
    HWND child = CreateWindowW(wc.lpszClassName, L"", WS_CHILD | WS_VISIBLE,
        10, 10, 20, 20, root, nullptr, wc.hInstance, nullptr);
    const HANDLE self = GetCurrentProcess();
    auto matches = [&](const char *expected) {
        return !std::strcmp(browser_layout(self, root, self), expected);
    };
    auto resize = [&](int x, int y, int w, int h) {
        return SetWindowPos(child, nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE) != FALSE;
    };
    bool ok = child && matches("SMALL") && resize(10,10,200,150) && matches("PARTIAL") &&
        resize(10,10,350,250) && matches("LARGE") && resize(500,500,20,20) && matches("OUTSIDE");
    if (child) ShowWindow(child, SW_HIDE);
    ok = ok && matches("NO_VISIBLE");
    HWND container = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE, 0, 0, 20, 20,
                                   root, nullptr, wc.hInstance, nullptr);
    if (child && container) {
        SetParent(child, container);
        ShowWindow(child, SW_SHOWNOACTIVATE);
        ok = ok && resize(0,0,200,150) && matches("SMALL");
    } else ok = false;
    ok = ok && !std::strcmp(browser_layout(nullptr, root, self), "UNAVAILABLE");
    DestroyWindow(root);
    return ok;
}
