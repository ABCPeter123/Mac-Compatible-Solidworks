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

static constexpr UINT command_message = WM_APP + 31;
struct CommandInput {
    HANDLE input;
    DWORD target;
};
static int fail(const char *stage) {
    std::fprintf(stderr, "SWCOMPAT_SYNTHETIC_FIXTURE_FAIL=%s\n", stage);
    std::fflush(stderr);
    return 1;
}
// Blocking ReadFile is already used by the verified root identity fixture.
// Keep it off the window thread; the command queue remains responsive.
static DWORD WINAPI read_commands(void *arg) {
    const auto *state = static_cast<const CommandInput *>(arg);
    for (;;) {
        char command = 0;
        DWORD read = 0;
        if (!ReadFile(state->input, &command, 1, &read, nullptr) || read != 1) {
            PostThreadMessageW(state->target, command_message, 0, 0);
            return 1;
        }
        if (!PostThreadMessageW(state->target, command_message,
                                static_cast<unsigned char>(command), 0)) return 1;
        if (command == 'Q') return 0;
    }
}

int main() {
    WNDCLASSW wc = {};
    wc.lpfnWndProc = paint;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"SWCompatSyntheticHwndBinding";
    if (!RegisterClassW(&wc)) return fail("CLASS");
    // Same sizes; titles used only as an independent synthetic oracle.
    HWND a = CreateWindowW(wc.lpszClassName, L"SWCOMPAT mapping fixture A",
        WS_OVERLAPPEDWINDOW, 100, 100, 320, 240, nullptr, nullptr, wc.hInstance, nullptr);
    HWND b = CreateWindowW(wc.lpszClassName, L"SWCOMPAT mapping fixture B",
        WS_OVERLAPPEDWINDOW, 460, 100, 320, 240, nullptr, nullptr, wc.hInstance, nullptr);
    if (!a || !b || a == b) return fail("CREATE");
    ShowWindow(a, SW_SHOWNORMAL);
    ShowWindow(b, SW_SHOWNORMAL);
    UpdateWindow(a);
    UpdateWindow(b);
    MSG msg = {};
    PeekMessageW(&msg, nullptr, 0, 0, PM_NOREMOVE);
    CommandInput input = {GetStdHandle(STD_INPUT_HANDLE), GetCurrentThreadId()};
    HANDLE reader = CreateThread(nullptr, 0, read_commands, &input, 0, nullptr);
    if (!reader) return fail("READER_START");
    std::printf("SWCOMPAT_SYNTHETIC_HWND_PAIR=%llu,%llu\n",
        (unsigned long long)(uintptr_t)a, (unsigned long long)(uintptr_t)b);
    std::fflush(stdout);
    const ULONGLONG end = GetTickCount64() + 55000;
    bool removed_b = false, removed_a = false, complete = false;
    while (GetTickCount64() < end && !complete) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (!msg.hwnd && msg.message == command_message) {
                if (msg.wParam == 'D' && !removed_b && IsWindow(b)) {
                    if (!DestroyWindow(b) || IsWindow(b)) { fail("DESTROY_B"); ExitProcess(1); }
                    removed_b = true;
                } else if (msg.wParam == 'E' && removed_b && !removed_a && IsWindow(a)) {
                    if (!DestroyWindow(a) || IsWindow(a)) { fail("DESTROY_A"); ExitProcess(1); }
                    removed_a = true;
                } else if (msg.wParam == 'Q' && removed_b && removed_a && !IsWindow(a)) {
                    complete = true;
                    break;
                } else { fail(msg.wParam == 0 ? "READ" : "COMMAND"); ExitProcess(1); }
            } else {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        if (!complete) Sleep(10);
    }
    if (!complete) {
        CancelSynchronousIo(reader);
        // The reader borrows stack state; terminate the whole fixture rather
        // than return through that frame with a potentially active reader.
        fail("DEADLINE");
        ExitProcess(1);
    }
    DWORD code = 1;
    const bool joined = WaitForSingleObject(reader, 2000) == WAIT_OBJECT_0 &&
        GetExitCodeThread(reader, &code) && code == 0;
    if (!joined) {
        fail("READER_JOIN");
        ExitProcess(1);
    }
    CloseHandle(reader);
    return removed_a && removed_b && !IsWindow(a) && !IsWindow(b) ? 0 : fail("FINAL_STATE");
}
