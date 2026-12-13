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
    const ULONGLONG start = GetTickCount64();
    const ULONGLONG end = start + 55000;
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    bool removed = false;
    bool complete = false;
    bool removed_a = false;
    while (GetTickCount64() < end) {
        DWORD available = 0;
        if (!PeekNamedPipe(input, nullptr, 0, nullptr, &available, nullptr)) return 1;
        if (available) {
            char command = 0;
            DWORD read = 0;
            if (!ReadFile(input, &command, 1, &read, nullptr) || read != 1) return 1;
            if (command == 'D' && !removed && IsWindow(b)) {
                if (!DestroyWindow(b) || IsWindow(b)) return 1;
                removed = true;
            } else if (command == 'E' && removed && !removed_a && IsWindow(a)) {
                if (!DestroyWindow(a) || IsWindow(a)) return 1;
                removed_a = true;
            } else if (command == 'Q' && removed && removed_a && !IsWindow(a)) {
                complete = true;
                break;
            } else return 1;
        }
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(10);
    }
    return complete && removed && removed_a && !IsWindow(a) && !IsWindow(b) ? 0 : 1;
}
