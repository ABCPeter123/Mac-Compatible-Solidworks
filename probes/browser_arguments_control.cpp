// Self-authored fixtures only. This program never accepts a PID or arbitrary target.
#include <windows.h>
#include <cstdio>
#include <string>
#include <vector>
#include <cwchar>
#include "browser_arguments.h"

static const wchar_t *all_switches =
    L" --disable-accelerated-2d-canvas --disable-background-timer-throttling"
    L" --disable-renderer-backgrounding --disable-backgrounding-occluded-windows";

#if defined(_WIN64)
static bool test_fixture(const std::wstring &image, const wchar_t *args, unsigned expected, bool subprocess = false) {
    std::wstring command = L"\"" + image + L"\" --fixture" + args;
    std::vector<wchar_t> mutable_command(command.begin(), command.end());
    mutable_command.push_back(L'\0');
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child = {};
    if (!CreateProcessW(image.c_str(), mutable_command.data(), nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &child))
        return false;
    HANDLE query = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE,
                               FALSE, child.dwProcessId);
    BrowserArgumentEvidence evidence = query ? inspect_browser_arguments(query) : BrowserArgumentEvidence{};
    if (query) CloseHandle(query);
    // Terminate only the suspended fixture created above, never an arbitrary process.
    bool cleaned = TerminateProcess(child.hProcess, 0) &&
                   WaitForSingleObject(child.hProcess, 10000) == WAIT_OBJECT_0;
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return cleaned && evidence.complete && evidence.switches == expected && evidence.subprocess == subprocess;
}

static int self_test() {
    wchar_t path[32768] = {};
    DWORD size = GetModuleFileNameW(nullptr, path, 32768);
    if (!size || size >= 32768) return 1;
    std::wstring x64(path), x86(path);
    size_t slash = x86.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return 1;
    x86 = x86.substr(0, slash) + L"\\webview-x86\\browser_arguments_control.exe";
    const std::wstring images[] = {x64, x86};
    const char *views[] = {"64", "32"};
    for (unsigned i = 0; i < 2; ++i) {
        bool baseline = test_fixture(images[i],
            L" --disable-accelerated-2d-canvas-extra --other=--disable-renderer-backgrounding", 0);
        bool switches = test_fixture(images[i], all_switches, 15);
        bool subprocess = test_fixture(images[i], L" --type=renderer --disable-accelerated-2d-canvas", 1, true);
        std::printf("SWCOMPAT_BROWSER_ARGUMENT_CONTROL_%s_BASE=%s\n", views[i], baseline ? "PASS" : "UNVERIFIED");
        std::printf("SWCOMPAT_BROWSER_ARGUMENT_CONTROL_%s_FLAGS=%s\n", views[i], switches ? "PASS" : "UNVERIFIED");
        std::printf("SWCOMPAT_BROWSER_ARGUMENT_CONTROL_%s_SUBPROCESS=%s\n", views[i], subprocess ? "PASS" : "UNVERIFIED");
        if (!baseline || !switches || !subprocess) return 1;
    }
    return 0;
}
#endif

int wmain(int argc, wchar_t **argv) {
    if (argc >= 2 && !std::wcscmp(argv[1], L"--fixture")) return 0;
#if defined(_WIN64)
    if (argc == 2 && !std::wcscmp(argv[1], L"--self-test")) return self_test();
#endif
    return 2;
}
