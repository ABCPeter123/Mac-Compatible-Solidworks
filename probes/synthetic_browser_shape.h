#pragma once
// Synthetic control only. Report bounded window relationships and style categories.
struct SyntheticShapeScan {
    std::vector<HWND> windows;
    bool capped = false;
};
static BOOL CALLBACK synthetic_shape_collect(HWND window, LPARAM data) {
    auto &scan = *reinterpret_cast<SyntheticShapeScan *>(data);
    if (scan.windows.size() >= 128) { scan.capped = true; return FALSE; }
    scan.windows.push_back(window);
    return TRUE;
}
static bool synthetic_shape_style(HWND window, unsigned &flags) {
    SetLastError(ERROR_SUCCESS);
    LONG_PTR style = GetWindowLongPtrW(window, GWL_STYLE);
    if (!style && GetLastError() != ERROR_SUCCESS) return false;
    SetLastError(ERROR_SUCCESS);
    LONG_PTR extended = GetWindowLongPtrW(window, GWL_EXSTYLE);
    if (!extended && GetLastError() != ERROR_SUCCESS) return false;
    flags = ((style & WS_CLIPCHILDREN) ? 1u : 0u) |
            ((style & WS_CLIPSIBLINGS) ? 2u : 0u) |
            ((extended & WS_EX_LAYERED) ? 4u : 0u) |
            ((extended & WS_EX_COMPOSITED) ? 8u : 0u) |
            ((extended & WS_EX_TRANSPARENT) ? 16u : 0u);
    return true;
}
static void synthetic_browser_shape(HWND bound) {
    auto unavailable = []() { puts("SWCOMPAT_WV2_SYNTHETIC_SHAPE=UNAVAILABLE"); };
    SyntheticShapeScan scan;
    EnumChildWindows(bound, synthetic_shape_collect, reinterpret_cast<LPARAM>(&scan));
    if (scan.capped) { unavailable(); return; }
    unsigned count=0, same=0, low=0, high=0, targets=0, parents=0, widgets=0, widget_style=0, base=0;
    if (!synthetic_shape_style(bound, base)) { unavailable(); return; }
    for (HWND child : scan.windows) {
        wchar_t name[128] = {};
        int n = GetClassNameW(child, name, 128);
        if (n <= 0 || n >= 127) { unavailable(); return; }
        bool widget = !std::wcscmp(name, L"Chrome_RenderWidgetHostHWND");
        if (!widget && std::wcscmp(name, L"Chrome_WidgetWin_0") &&
            std::wcscmp(name, L"Chrome_WidgetWin_1")) continue;
        if (!IsWindowVisible(child)) continue;
        if (++count > 16 || !IsChild(bound, child)) { unavailable(); return; }
        DWORD pid = 0;
        if (!GetWindowThreadProcessId(child, &pid) || !pid) { unavailable(); return; }
        if (pid == GetCurrentProcessId()) ++same;
        unsigned flags = 0;
        if (!synthetic_shape_style(child, flags)) { unavailable(); return; }
        targets |= flags;
        if (widget) { ++widgets; widget_style |= flags; }
        HWND current = GetAncestor(child, GA_PARENT);
        unsigned depth = 1;
        while (current && current != bound && depth < 32) {
            if (!synthetic_shape_style(current, flags)) { unavailable(); return; }
            parents |= flags;
            HWND next = GetAncestor(current, GA_PARENT);
            if (next == current) { unavailable(); return; }
            current = next;
            ++depth;
        }
        if (current != bound) { unavailable(); return; }
        if (!low || depth < low) low = depth;
        if (depth > high) high = depth;
    }
    SyntheticShapeScan after;
    EnumChildWindows(bound, synthetic_shape_collect, reinterpret_cast<LPARAM>(&after));
    if (after.capped || after.windows != scan.windows || !count) { unavailable(); return; }
    std::printf("SWCOMPAT_WV2_SYNTHETIC_SHAPE=COUNT=%u,SAME=%u,MIN=%u,MAX=%u,BOUND=%u,TARGET=%u,PARENT=%u,WIDGET=%u,WIDGETS=%u\n",
                count, same, low, high, base, targets, parents, widget_style, widgets);
    std::fflush(stdout);
}
