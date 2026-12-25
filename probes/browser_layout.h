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

// A completed snapshot can be reused by the structure census. Publish nothing
// until the window set, visibility and geometry have all been revalidated.
struct BrowserOcclusionSample {
    bool complete = false;
    HWND widget = nullptr;
    RECT region = {};
    unsigned target_hits = 0, bound_child_hits = 0, outside_hits = 0;
};

struct BrowserLayoutSnapshot {
    bool complete = false;
    std::vector<HWND> windows;
    std::vector<std::pair<HWND, bool>> visibility, widget_classes;
    std::vector<BrowserLayoutNode> geometry;
    RECT base = {};
    const char *widget_coverage = "UNAVAILABLE";
    BrowserOcclusionSample widget_occlusion;
};

static bool browser_layout_widget(HWND window, bool &widget) {
    wchar_t name[128] = {};
    const int n = GetClassNameW(window, name, 128);
    if (n <= 0 || n >= 127) return false;
    widget = !std::wcscmp(name, L"Chrome_RenderWidgetHostHWND");
    return true;
}

static bool browser_layout_sample_occlusion(HWND bound, HWND widget, const RECT &region,
                                                BrowserOcclusionSample &sample) {
    const int width = region.right - region.left, height = region.bottom - region.top;
    if (width < 3 || height < 3 || !IsWindow(widget) || !IsWindowVisible(widget) ||
        !IsChild(bound, widget)) return false;
    sample = BrowserOcclusionSample{};
    sample.widget = widget;
    sample.region = region;
    for (int y = 0; y < 3; ++y) for (int x = 0; x < 3; ++x) {
        POINT point = {region.left + width * (2 * x + 1) / 6,
                       region.top + height * (2 * y + 1) / 6};
        HWND hit = WindowFromPoint(point);
        if (!hit) return false;
        if (hit == widget || IsChild(widget, hit)) ++sample.target_hits;
        else if (hit == bound || IsChild(bound, hit)) ++sample.bound_child_hits;
        else ++sample.outside_hits;
    }
    sample.complete = sample.target_hits + sample.bound_child_hits + sample.outside_hits == 9;
    return sample.complete;
}

static const char *browser_occlusion_state(const BrowserOcclusionSample &sample) {
    if (!sample.complete) return "UNAVAILABLE";
    if (sample.target_hits == 9) return "CLEAR";
    return sample.target_hits ? "PARTIAL" : "COVERED";
}

static const char *browser_occlusion_scope(const BrowserOcclusionSample &sample) {
    if (!sample.complete) return "UNAVAILABLE";
    if (!sample.bound_child_hits && !sample.outside_hits) return "NONE";
    if (sample.bound_child_hits && sample.outside_hits) return "MIXED";
    return sample.bound_child_hits ? "BOUND_CHILD" : "OUTSIDE_BOUND";
}

static bool browser_layout_snapshot_valid(HWND bound, const BrowserLayoutSnapshot &snapshot) {
    RECT base = {};
    if (!snapshot.complete || !browser_client_screen_rect(bound, base) ||
        !EqualRect(&base, &snapshot.base)) return false;
    for (const auto &entry : snapshot.visibility)
        if ((IsWindowVisible(entry.first) != FALSE) != entry.second) return false;
    for (const auto &entry : snapshot.widget_classes) {
        bool widget = false, readable = false;
        if (!browser_child_class(entry.first, readable) ||
            !browser_layout_widget(entry.first, widget) || widget != entry.second) return false;
    }
    for (const auto &node : snapshot.geometry) {
        RECT rect = {};
        DWORD pid = 0;
        if (GetAncestor(node.window, GA_PARENT) != node.parent ||
            !GetWindowThreadProcessId(node.window, &pid) || pid != node.pid ||
            !browser_client_screen_rect(node.window, rect) || !EqualRect(&rect, &node.client))
            return false;
    }
    if (snapshot.widget_occlusion.complete) {
        BrowserOcclusionSample live;
        if (!browser_layout_sample_occlusion(bound, snapshot.widget_occlusion.widget,
                                              snapshot.widget_occlusion.region, live) ||
            live.target_hits != snapshot.widget_occlusion.target_hits ||
            live.bound_child_hits != snapshot.widget_occlusion.bound_child_hits ||
            live.outside_hits != snapshot.widget_occlusion.outside_hits) return false;
    }
    return true;
}

static const char *browser_layout(HANDLE root, HWND bound, HANDLE owner,
                                  const wchar_t *family = L"msedgewebview2.exe",
                                  BrowserLayoutSnapshot *snapshot = nullptr) {
    if (snapshot) *snapshot = BrowserLayoutSnapshot{};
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
    unsigned best = 0, best_widget = 0, candidates = 0;
    std::vector<std::pair<HWND, bool>> visibility, widget_classes;
    std::vector<BrowserLayoutNode> geometry;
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
        bool widget = false;
        if (!browser_layout_widget(child, widget)) return "UNAVAILABLE";
        const bool visible = IsWindowVisible(child) != FALSE;
        visibility.emplace_back(child, visible);
        widget_classes.emplace_back(child, widget);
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
        if (snapshot) geometry.insert(geometry.end(), chain.begin(), chain.end());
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
        const unsigned prior_widget_rank = best_widget;
        if (widget) best_widget = (std::max)(best_widget, rank);
        if (snapshot && widget && covered && rank >= prior_widget_rank) {
            BrowserOcclusionSample candidate;
            const bool sampled = browser_layout_sample_occlusion(bound, child, clipped, candidate);
            const bool better = rank > prior_widget_rank ||
                !snapshot->widget_occlusion.complete ||
                candidate.target_hits > snapshot->widget_occlusion.target_hits;
            if (better) {
                if (sampled) snapshot->widget_occlusion = candidate;
                else snapshot->widget_occlusion = BrowserOcclusionSample{};
            }
        }
    }
    BrowserChildScan final_scan;
    EnumChildWindows(bound, collect_browser_children, reinterpret_cast<LPARAM>(&final_scan));
    if (final_scan.capped || final_scan.windows != scan.windows) return "UNAVAILABLE";
    for (const auto &entry : visibility)
        if ((IsWindowVisible(entry.first) != FALSE) != entry.second) return "UNAVAILABLE";
    for (const auto &entry : widget_classes) {
        bool widget = false;
        if (!browser_layout_widget(entry.first, widget) || widget != entry.second)
            return "UNAVAILABLE";
    }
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
    if (snapshot) {
        snapshot->windows = scan.windows;
        snapshot->visibility = visibility;
        snapshot->widget_classes = widget_classes;
        snapshot->geometry = geometry;
        snapshot->base = base;
        snapshot->widget_coverage = states[best_widget];
        snapshot->complete = true;
    }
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
    wc.lpszClassName = L"SWCompatBrowserOccluderFixture";
    if (!RegisterClassW(&wc)) return false;
    HWND root = CreateWindowExW(WS_EX_TOOLWINDOW, L"SWCompatBrowserLayoutFixture", L"",
        WS_POPUP | WS_VISIBLE, 20, 20, 400, 300, nullptr, nullptr, wc.hInstance, nullptr);
    if (!root) return false;
    HWND child = CreateWindowW(L"Chrome_RenderWidgetHostHWND", L"", WS_CHILD | WS_VISIBLE,
        10, 10, 20, 20, root, nullptr, wc.hInstance, nullptr);
    const HANDLE self = GetCurrentProcess();
    if (!SetWindowPos(root, HWND_TOPMOST, 20, 20, 400, 300, SWP_NOACTIVATE)) return false;
    auto matches = [&](const char *expected) {
        return !std::strcmp(browser_layout(self, root, self), expected);
    };
    auto occlusion_matches = [&](const char *case_name, const char *state, const char *scope) {
        BrowserLayoutSnapshot snapshot;
        const char *coverage = browser_layout(self, root, self, L"msedgewebview2.exe", &snapshot);
        const char *actual_state = browser_occlusion_state(snapshot.widget_occlusion);
        const char *actual_scope = browser_occlusion_scope(snapshot.widget_occlusion);
        const bool passed = !std::strcmp(coverage, "LARGE") &&
            !std::strcmp(actual_state, state) && !std::strcmp(actual_scope, scope);
        std::printf("SWCOMPAT_BROWSER_OCCLUSION_%s=%s,%s\n", case_name, actual_state, actual_scope);
        return passed;
    };
    auto resize = [&](int x, int y, int w, int h) {
        return SetWindowPos(child, nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE) != FALSE;
    };
    bool ok = child && matches("SMALL") && resize(10,10,200,150) && matches("PARTIAL") &&
        resize(10,10,350,250) && matches("LARGE") && occlusion_matches("CLEAR", "CLEAR", "NONE") &&
        resize(500,500,20,20) && matches("OUTSIDE");
    HWND overlay = CreateWindowW(L"SWCompatBrowserOccluderFixture", L"",
        WS_CHILD | WS_VISIBLE, 10, 10, 120, 250, root, nullptr, wc.hInstance, nullptr);
    if (overlay && child) {
        SetWindowPos(overlay, HWND_TOP, 10, 10, 120, 250, SWP_NOACTIVATE);
        ok = ok && resize(10,10,350,250) && occlusion_matches("PARTIAL", "PARTIAL", "BOUND_CHILD");
        SetWindowPos(overlay, HWND_TOP, 10, 10, 350, 250, SWP_NOACTIVATE);
        ok = ok && occlusion_matches("COVERED", "COVERED", "BOUND_CHILD");
        DestroyWindow(overlay);
        ok = ok && occlusion_matches("CLEAR", "CLEAR", "NONE");
    } else ok = false;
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
