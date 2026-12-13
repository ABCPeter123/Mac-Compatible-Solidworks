#include <windows.h>
#include <cstdint>
#include <cstdio>

static LRESULT CALLBACK paint(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps = {};
        HDC dc = BeginPaint(hwnd, &ps);
        RECT r = {};
        GetClientRect(hwnd, &r);
        FillRect(dc, &r, (HBRUSH)GetStockObject(WHITE_BRUSH));
        EndPaint(hwnd, &ps);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int main() {
    WNDCLASSW wc = {};
    wc.lpfnWndProc = paint;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"SWCompatSyntheticHwndBinding";
    if (!RegisterClassW(&wc)) return 1;
    // Same sizes; titles used only as an independent synthetic oracle.
    HWND a = CreateWindowW(wc.lpszClassName, L"SWCOMPAT mapping fixture A",
        WS_OVERLAPPEDWINDOW, 100, 100, 320, 240, nullptr, nullptr, wc.hInstance, nullptr);
    HWND b = CreateWindowW(wc.lpszClassName, L"SWCOMPAT mapping fixture B",
        WS_OVERLAPPEDWINDOW, 460, 100, 320, 240, nullptr, nullptr, wc.hInstance, nullptr);
    if (!a || !b || a == b) return 1;
    ShowWindow(a, SW_SHOWNORMAL);
    ShowWindow(b, SW_SHOWNORMAL);
    UpdateWindow(a);
    UpdateWindow(b);
    std::printf("SWCOMPAT_SYNTHETIC_HWND_PAIR=%llu,%llu\n",
        (unsigned long long)(uintptr_t)a, (unsigned long long)(uintptr_t)b);
    std::fflush(stdout);
    const ULONGLONG end = GetTickCount64() + 20000;
    while (GetTickCount64() < end && IsWindow(a) && IsWindow(b)) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(10);
    }
    if (!IsWindow(a) || !IsWindow(b)) return 1;
    DestroyWindow(b);
    DestroyWindow(a);
    return 0;
}
