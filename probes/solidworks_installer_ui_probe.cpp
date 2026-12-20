/* Read-only, privacy-safe installer HWND responsiveness and GDI diagnostics.
 *
 * No window titles, screenshots, pixel colors, process paths, serials,
 * command lines, clipboard contents, or proprietary binaries leave this probe.
 * Counts, responsiveness and GDI variation are only heuristic evidence,
 * never proof of visible macOS pixels or successful SOLIDWORKS installation.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <objbase.h>
#include <oleauto.h>
#include "msaa_readonly_census.h"
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>
#include <unordered_set>
#include <algorithm>
#include <cstdint>
#include "delegated_native_job.h"
#include "host_family.h"

struct ProcessRow {
    DWORD pid;
    DWORD parent;
    bool candidate;
};

static bool installer_name(const wchar_t *name) {
    std::wstring s(name ? name : L"");
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t ch) {
        return static_cast<wchar_t>(std::towlower(ch));
    });
    return s == L"solidworkssetup.exe" || s == L"sldim.exe"
        || s == L"setup.exe" || s == L"sldimdownloader.exe"
        || s == L"solidworks installation manager.exe";
}

enum class Surface { FAILURE, UNIFORM, NONUNIFORM };
enum class FailureStage {
    NONE, CLIENT_RECT, CLIENT_TOO_SMALL, SOURCE_DC,
    MEMORY_DC, DIB_CREATE, BITMAP_SELECT, STRETCH_BLT
};

struct GdiSample {
    Surface surface = Surface::FAILURE;
    Surface direct_pixel = Surface::FAILURE;
    FailureStage failure = FailureStage::CLIENT_RECT;
};

static Surface sample_direct_getpixel(HDC source, int width, int height) {
    std::unordered_set<COLORREF> colors;
    /* Always sample bounded coordinates within the client rect.
     * RGB values are used only for process-local aggregate variation.
     */
    for (int y = 1; y <= 4; ++y) {
        for (int x = 1; x <= 4; ++x) {
            const COLORREF pixel = GetPixel(source, width * x / 5, height * y / 5);
            if (pixel == CLR_INVALID) return Surface::FAILURE;
            colors.insert(pixel);
            if (colors.size() >= 2) return Surface::NONUNIFORM;
        }
    }
    return Surface::UNIFORM;
}

static GdiSample sample_client_gdi(HWND window) {
    GdiSample result;
    RECT client = {};
    if (!GetClientRect(window, &client)) return result;
    const int width = client.right - client.left;
    const int height = client.bottom - client.top;
    if (width < 100 || height < 100) {
        result.failure = FailureStage::CLIENT_TOO_SMALL;
        return result;
    }
    HDC source = GetDC(window);
    if (!source) {
        result.failure = FailureStage::SOURCE_DC;
        return result;
    }
    result.direct_pixel = sample_direct_getpixel(source, width, height);
    HDC target = CreateCompatibleDC(source);
    if (!target) {
        result.failure = FailureStage::MEMORY_DC;
        ReleaseDC(window, source);
        return result;
    }
    BITMAPINFO info = {};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = 32;
    info.bmiHeader.biHeight = -32;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    void *pixels = nullptr;
    HBITMAP bitmap = CreateDIBSection(source, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
    if (!bitmap || !pixels) {
        result.failure = FailureStage::DIB_CREATE;
    } else {
        HGDIOBJ prior = SelectObject(target, bitmap);
        if (!prior || prior == HGDI_ERROR) {
            result.failure = FailureStage::BITMAP_SELECT;
        } else {
            SetStretchBltMode(target, COLORONCOLOR);
            const BOOL copied = StretchBlt(target, 0, 0, 32, 32,
                source, width / 5, height / 5, width * 3 / 5, height * 3 / 5, SRCCOPY);
            if (!copied) {
                result.failure = FailureStage::STRETCH_BLT;
            } else {
                const auto *rgb = static_cast<const uint32_t *>(pixels);
                std::unordered_set<uint32_t> colors;
                for (size_t i = 0; i < 32 * 32 && colors.size() < 2; ++i)
                    colors.insert(rgb[i] & 0x00FFFFFFu);
                result.surface = colors.size() >= 2 ? Surface::NONUNIFORM : Surface::UNIFORM;
                result.failure = FailureStage::NONE;
            }
            SelectObject(target, prior);
        }
    }
    if (bitmap) DeleteObject(bitmap);
    DeleteDC(target);
    ReleaseDC(window, source);
    return result;
}

static const char *failure_name(FailureStage stage) {
    switch (stage) {
        case FailureStage::NONE: return "NONE";
        case FailureStage::CLIENT_RECT: return "CLIENT_RECT_FAILED";
        case FailureStage::CLIENT_TOO_SMALL: return "CLIENT_TOO_SMALL";
        case FailureStage::SOURCE_DC: return "SOURCE_DC_FAILED";
        case FailureStage::MEMORY_DC: return "MEMORY_DC_FAILED";
        case FailureStage::DIB_CREATE: return "DIB_CREATE_FAILED";
        case FailureStage::BITMAP_SELECT: return "BITMAP_SELECT_FAILED";
        case FailureStage::STRETCH_BLT: return "STRETCH_BLT_FAILED";
    }
    return "UNKNOWN";
}

static bool responds_to_null(HWND hwnd) {
    DWORD_PTR ignored = 0;
    return SendMessageTimeoutW(hwnd, WM_NULL, 0, 0,
        SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &ignored) != 0;
}

struct WindowCounts {
    int parent_layered = 0;
    int parent_no_redirection = 0;
    int child_visible = 0;
    int child_layered = 0;
    int child_no_redirection = 0;
    int child_sampled = 0;
    int child_gdi_nonuniform = 0;
    int child_gdi_uniform = 0;
    int child_gdi_failed = 0;
    int visible_large = 0;
    int candidate_visible = 0;
    int owned_visible = 0;
    int responsive = 0;
    int unresponsive = 0;
    int nonuniform = 0;
    int uniform = 0;
    int failed_readback = 0;
    int direct_nonuniform = 0;
    int direct_uniform = 0;
    FailureStage first_failure = FailureStage::NONE;
    std::unordered_set<DWORD> candidate_ids;
};

/* Only aggregate window flags and bounded GDI variation, never handles,
 * class names, text, pixels, URLs or external process information.
 * Child HWNDs may belong to an embedded browser or separate UI process.
 */
#ifndef WS_EX_NOREDIRECTIONBITMAP
#define WS_EX_NOREDIRECTIONBITMAP 0x00200000L
#endif
struct ChildWalk {
    WindowCounts *counts;
    int visited = 0;
};
static BOOL CALLBACK enumerate_child(HWND hwnd, LPARAM userdata) {
    auto *walk = reinterpret_cast<ChildWalk *>(userdata);
    if (++walk->visited > 128) return FALSE;
    RECT area = {};
    if (!IsWindowVisible(hwnd) || !GetWindowRect(hwnd, &area)
        || area.right - area.left < 100 || area.bottom - area.top < 100)
        return TRUE;
    WindowCounts *counts = walk->counts;
    ++counts->child_visible;
    const LONG_PTR ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    if (ex & WS_EX_LAYERED) ++counts->child_layered;
    if (ex & WS_EX_NOREDIRECTIONBITMAP) ++counts->child_no_redirection;
    if (counts->child_sampled >= 8) return TRUE;
    ++counts->child_sampled;
    const GdiSample child = sample_client_gdi(hwnd);
    if (child.surface == Surface::NONUNIFORM) ++counts->child_gdi_nonuniform;
    else if (child.surface == Surface::UNIFORM) ++counts->child_gdi_uniform;
    else ++counts->child_gdi_failed;
    return TRUE;
}

static BOOL CALLBACK enumerate(HWND hwnd, LPARAM userdata) {
    auto *counts = reinterpret_cast<WindowCounts *>(userdata);
    if (!IsWindowVisible(hwnd)) return TRUE;
    const bool owned_popup = GetWindow(hwnd, GW_OWNER) != nullptr;
    /* Owned, visible top-level dialogs may contain the actual installer UI.
     * Include them without collecting window titles or owner HWND values. */
    RECT bounds = {};
    if (!GetWindowRect(hwnd, &bounds) || bounds.right - bounds.left < 160 ||
        bounds.bottom - bounds.top < 100) return TRUE;
    ++counts->visible_large;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (!counts->candidate_ids.count(pid)) return TRUE;
    ++counts->candidate_visible;
    if (owned_popup) ++counts->owned_visible;
    const LONG_PTR ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    if (ex & WS_EX_LAYERED) ++counts->parent_layered;
    if (ex & WS_EX_NOREDIRECTIONBITMAP) ++counts->parent_no_redirection;
    ChildWalk walk = {counts};
    EnumChildWindows(hwnd, enumerate_child, reinterpret_cast<LPARAM>(&walk));
    if (responds_to_null(hwnd)) ++counts->responsive;
    else ++counts->unresponsive;
    const GdiSample sample = sample_client_gdi(hwnd);
    switch (sample.surface) {
        case Surface::NONUNIFORM: ++counts->nonuniform; break;
        case Surface::UNIFORM: ++counts->uniform; break;
        case Surface::FAILURE:
            ++counts->failed_readback;
            if (counts->first_failure == FailureStage::NONE)
                counts->first_failure = sample.failure;
            break;
    }
    if (sample.direct_pixel == Surface::NONUNIFORM) ++counts->direct_nonuniform;
    if (sample.direct_pixel == Surface::UNIFORM) ++counts->direct_uniform;
    return TRUE;
}

static unsigned census_fixture_clicks = 0;
static LRESULT CALLBACK test_wndproc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (msg == WM_COMMAND && LOWORD(wparam) == 101 && HIWORD(wparam) == BN_CLICKED && lparam)
        ++census_fixture_clicks;
    if (msg == WM_PAINT) {
        PAINTSTRUCT paint = {};
        HDC hdc = BeginPaint(hwnd, &paint);
        RECT r = {};
        GetClientRect(hwnd, &r);
        RECT top = {0, 0, r.right, r.bottom / 2};
        RECT bottom = {0, r.bottom / 2, r.right, r.bottom};
        HBRUSH blue = CreateSolidBrush(RGB(19, 83, 147));
        HBRUSH green = CreateSolidBrush(RGB(29, 205, 91));
        FillRect(hdc, &top, blue);
        FillRect(hdc, &bottom, green);
        DeleteObject(blue);
        DeleteObject(green);
        EndPaint(hwnd, &paint);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

static bool browser_census_retry_control();
static const char *virtual_census_self_test();
static const char *virtual_provider_self_test();
static bool browser_layout_self_test();
static bool browser_runtime_file_self_test();
static int self_test() {
    WNDCLASSW wc = {};
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"SWCompatSyntheticWindowProbe";
    if (!RegisterClassW(&wc)) return 1;
    HWND hwnd = CreateWindowW(wc.lpszClassName, L"synthetic no-license control",
        WS_OVERLAPPEDWINDOW, 100, 100, 360, 280,
        nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) return 1;
    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);
    const bool responsive = responds_to_null(hwnd);
    const GdiSample variation = sample_client_gdi(hwnd);
    DestroyWindow(hwnd);
    if (!responsive || variation.surface != Surface::NONUNIFORM ||
        variation.direct_pixel != Surface::NONUNIFORM ||
        variation.failure != FailureStage::NONE) {
        puts("SWCOMPAT_SW_UI_SELF_TEST=FAIL");
        return 1;
    }
    if (!browser_census_retry_control()) {
        puts("SWCOMPAT_BROWSER_CENSUS_RETRY_SELF_TEST=FAIL");
        return 1;
    }
    puts("SWCOMPAT_BROWSER_CENSUS_RETRY_SELF_TEST=PASS");
    if (std::strcmp(virtual_census_self_test(), "PASS")) {
        puts("SWCOMPAT_VIRTUAL_CENSUS_SELF_TEST=FAIL");
        return 1;
    }
    puts("SWCOMPAT_VIRTUAL_CENSUS_SELF_TEST=PASS");
    if (std::strcmp(virtual_provider_self_test(), "PASS")) {
        puts("SWCOMPAT_VIRTUAL_PROVIDER_SELF_TEST=FAIL");
        return 1;
    }
    puts("SWCOMPAT_VIRTUAL_PROVIDER_SELF_TEST=PASS");
    if (!browser_layout_self_test()) {
        puts("SWCOMPAT_BROWSER_LAYOUT_SELF_TEST=FAIL");
        return 1;
    }
    puts("SWCOMPAT_BROWSER_LAYOUT_SELF_TEST=PASS");
    if (!browser_runtime_file_self_test()) {
        puts("SWCOMPAT_BROWSER_RUNTIME_FILE_SELF_TEST=FAIL");
        return 1;
    }
    puts("SWCOMPAT_BROWSER_RUNTIME_FILE_SELF_TEST=PASS");
    if (!delegated_job_lease_self_test()) {
        puts("SWCOMPAT_JOB_LEASE_SELF_TEST=FAIL");
        return 1;
    }
    puts("SWCOMPAT_JOB_LEASE_SELF_TEST=PASS");
    puts("SWCOMPAT_SW_UI_SELF_TEST=PASS");
    return 0;
}

// Self-authored native observer fixture only; never modifies vendor windows.
static int owner_capture_fixture(bool ambiguous = false, bool late = false, int late_secondary = 0,
                                 bool long_lived = false) {
    WNDCLASSW wc = {};
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"SWCompatOwnerCaptureFixture";
    wchar_t title_free_flag[4] = {};
    const bool title_free = GetEnvironmentVariableW(L"SWCOMPAT_SYNTHETIC_TITLE_FREE",
        title_free_flag, 4) == 1 && title_free_flag[0] == L'1';
    HWND hwnd = RegisterClassW(&wc) ? CreateWindowW(wc.lpszClassName,
        title_free ? L"SWCOMPAT alternate fixture R" : L"SWCOMPAT owner capture fixture", WS_OVERLAPPEDWINDOW,
        100, 100, 360, 280, nullptr, nullptr, wc.hInstance, nullptr) : nullptr;
    if (!hwnd) return 1;
    HWND second = nullptr;
    if (ambiguous) {
        second = CreateWindowW(wc.lpszClassName, L"SWCOMPAT second synthetic fixture",
            WS_OVERLAPPEDWINDOW, 500, 100, 360, 280, nullptr, nullptr, wc.hInstance, nullptr);
        if (!second) { DestroyWindow(hwnd); return 1; }
        ShowWindow(second, SW_SHOWNORMAL);
        UpdateWindow(second);
    }
    wchar_t census_flag[4] = {};
    const bool census_requested = GetEnvironmentVariableW(L"SWCOMPAT_ROOT_MSAA_CENSUS",
        census_flag, 4) == 1 && census_flag[0] == L'1';
    if (census_requested && !CreateWindowW(L"BUTTON", L"Self-authored census fixture",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 8, 8, 100, 32, hwnd,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(101)), wc.hInstance, nullptr)) {
        DestroyWindow(hwnd); return 1;
    }
    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);
    DWORD owner = 0;
    GetWindowThreadProcessId(hwnd, &owner);
    if (owner != GetCurrentProcessId()) { DestroyWindow(hwnd); return 1; }
    puts("SWCOMPAT_OWNER_FIXTURE=READY");
    std::fflush(stdout);
    const ULONGLONG started = GetTickCount64();
    const ULONGLONG deadline = started + (long_lived ? 75000 : late_secondary ? 45000 : late ? 35000 : 20000);
    bool resized = false;
    bool secondary_created = false;
    while (GetTickCount64() < deadline && IsWindow(hwnd)) {
        // Only the self-authored late fixture exercises a same-HWND resize.
        if (late && !resized && GetTickCount64() - started >= 8000) {
            if (!SetWindowPos(hwnd, nullptr, 0, 0, 460, 340,
                              SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)) {
                DestroyWindow(hwnd); return 1;
            }
            resized = true;
        }
        if (late_secondary && !secondary_created && GetTickCount64() - started >= 8000) {
            second = CreateWindowW(wc.lpszClassName,
                title_free ? L"SWCOMPAT alternate fixture S" : L"SWCOMPAT secondary late fixture",
                WS_OVERLAPPEDWINDOW, 600, 100, 360, 280, nullptr, nullptr, wc.hInstance, nullptr);
            if (!second) { DestroyWindow(hwnd); return 1; }
            ShowWindow(second, SW_SHOWNOACTIVATE);
            UpdateWindow(second);
            secondary_created = true;
        }
        // Mode 1 clears the competing window; mode 2 keeps it visible.
        if (late_secondary == 1 && second && GetTickCount64() - started >= 23000) {
            DestroyWindow(second);
            second = nullptr;
        }
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(10);
    }
    if (!IsWindow(hwnd)) return 1;
    if (second) DestroyWindow(second);
    DestroyWindow(hwnd);
    return census_requested && census_fixture_clicks ? 1 : 0;
}

// Synthetic-only bootstrapper: parent stays alive while a real Win32
// CreateProcess child owns the visible fixture. No proprietary input.
// Verify an actual held child process handle, its Toolhelp parent link and
// the exact owner of one responsive visible HWND. Do not consult titles.
struct ChildIdentity {
    DWORD pid;
    HWND hwnd = nullptr;
    unsigned count = 0;
};
static BOOL CALLBACK find_child_identity(HWND hwnd, LPARAM arg) {
    auto *identity = reinterpret_cast<ChildIdentity *>(arg);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != identity->pid || !IsWindowVisible(hwnd)) return TRUE;
    RECT r = {};
    if (!GetWindowRect(hwnd, &r) || r.right-r.left < 160 || r.bottom-r.top < 100)
        return TRUE;
    ++identity->count;
    identity->hwnd = hwnd;
    return TRUE;
}
static bool child_parent_link(DWORD child, DWORD expected_parent) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W row = {};
    row.dwSize = sizeof(row);
    bool found = false;
    if (Process32FirstW(snapshot, &row)) {
        do {
            if (row.th32ProcessID == child) {
                found = row.th32ParentProcessID == expected_parent;
                break;
            }
        } while (Process32NextW(snapshot, &row));
    }
    CloseHandle(snapshot);
    return found;
}
static bool verify_child_window(const PROCESS_INFORMATION &child, HWND decoy) {
    const DWORD root = GetCurrentProcessId();
    if (!child.dwProcessId || child.dwProcessId == root ||
        GetProcessId(child.hProcess) != child.dwProcessId) return false;
    DWORD decoy_pid = 0;
    if (!GetWindowThreadProcessId(decoy, &decoy_pid) || decoy_pid != root) return false;
    FILETIME created = {}, exited = {}, kernel = {}, user = {};
    if (!GetProcessTimes(child.hProcess, &created, &exited, &kernel, &user)) return false;
    const ULONGLONG deadline = GetTickCount64() + 6000;
    while (GetTickCount64() < deadline && WaitForSingleObject(child.hProcess, 0) == WAIT_TIMEOUT) {
        ChildIdentity identity = {child.dwProcessId};
        if (!EnumWindows(find_child_identity, reinterpret_cast<LPARAM>(&identity))) return false;
        if (identity.count > 1) return false;
        if (identity.count == 1) {
            DWORD owner = 0;
            FILETIME again = {};
            return identity.hwnd != decoy &&
                GetWindowThreadProcessId(identity.hwnd, &owner) && owner == child.dwProcessId &&
                child_parent_link(child.dwProcessId, root) && responds_to_null(identity.hwnd) &&
                WaitForSingleObject(child.hProcess, 0) == WAIT_TIMEOUT &&
                GetProcessTimes(child.hProcess, &again, &exited, &kernel, &user) &&
                CompareFileTime(&created, &again) == 0 &&
                GetWindowThreadProcessId(identity.hwnd, &owner) && owner == child.dwProcessId;
        }
        Sleep(50);
    }
    return false;
}

// Only called by the synthetic server query control on a disposable engine.
static bool synthetic_server_identity(const PROCESS_INFORMATION &child) {
    struct Identity {
        ULONGLONG created;
        DWORD child_pid, parent_pid;
        LONG native_pid;
        DWORD reserved;
    };
    static_assert(sizeof(Identity) == 24, "Synthetic query layout");
    using Query = LONG (WINAPI *)(ULONG, PVOID, ULONG, PULONG);
    auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                       "NtQuerySystemInformation"));
    FILETIME created = {}, exited = {}, kernel = {}, user = {};
    if (!query || !GetProcessTimes(child.hProcess, &created, &exited, &kernel, &user))
        return false;
    Identity expected = {
        (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime,
        child.dwProcessId, GetCurrentProcessId(), 0, 0
    };
    auto reject = [&](Identity request) {
        ULONG length = 0;
        return query(0x53574301u, &request, sizeof(request), &length) != 0 &&
            request.native_pid == 0 && length == 0;
    };
    Identity bad = expected;
    ++bad.created;
    if (!reject(bad)) return false;
    bad = expected;
    bad.parent_pid = child.dwProcessId;
    if (!reject(bad)) return false;
    bad = expected;
    bad.child_pid = expected.parent_pid;
    if (!reject(bad)) return false;
    Identity result = expected;
    ULONG length = 0;
    if (query(0x53574301u, &result, sizeof(result), &length) != 0 ||
        length != sizeof(result) || result.native_pid <= 1 ||
        WaitForSingleObject(child.hProcess, 0) != WAIT_TIMEOUT)
        return false;
    // Private parent pipe, never a workflow log. Independent Swift oracle
    // must match this PID before any capture is requested.
    std::printf("SWCOMPAT_CHILD_NATIVE_PID=%ld\n", result.native_pid);
    std::fflush(stdout);
    return true;
}

static int owner_child_fixture(bool verify_identity = false, bool verify_server = false) {
    wchar_t executable[32768] = {};
    DWORD length = GetModuleFileNameW(nullptr, executable, 32768);
    if (!length || length >= 32768) return 1;
    std::wstring command = L"\"" + std::wstring(executable) + L"\" --owner-capture-fixture";
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION child = {};
    if (!CreateProcessW(executable, &command[0], nullptr, nullptr, TRUE, 0,
                        nullptr, nullptr, &startup, &child)) return 1;
    CloseHandle(child.hThread);
    bool identity_ok = true;
    if (verify_identity) {
        WNDCLASSW wc = {};
        wc.lpfnWndProc = test_wndproc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = L"SWCompatChildIdentityDecoy";
        // Same title, different process. It must never be selected.
        HWND decoy = RegisterClassW(&wc) ? CreateWindowW(wc.lpszClassName,
            L"SWCOMPAT owner capture fixture", WS_OVERLAPPEDWINDOW,
            500, 100, 360, 280, nullptr, nullptr, wc.hInstance, nullptr) : nullptr;
        if (decoy) {
            ShowWindow(decoy, SW_SHOWNORMAL);
            UpdateWindow(decoy);
            identity_ok = verify_child_window(child, decoy);
            DestroyWindow(decoy);
        } else identity_ok = false;
    }
    if (verify_server) identity_ok = identity_ok && synthetic_server_identity(child);
    const DWORD waited = WaitForSingleObject(child.hProcess, 35000);
    DWORD code = 1;
    if (waited == WAIT_OBJECT_0) GetExitCodeProcess(child.hProcess, &code);
    else {
        TerminateProcess(child.hProcess, 1);
        WaitForSingleObject(child.hProcess, 5000);
    }
    CloseHandle(child.hProcess);
    const bool ok = identity_ok && waited == WAIT_OBJECT_0 && code == 0;
    if (verify_identity) puts(ok ? "SWCOMPAT_CHILD_WIN32_IDENTITY=PASS" : "SWCOMPAT_CHILD_WIN32_IDENTITY=FAIL");
    return ok ? 0 : 1;
}


// Synthetic launcher -> bootstrapper -> UI child. Hold both handles across
// the host capture acknowledgement. Never accept a name or title as identity.
struct ChainNode {
    ULONGLONG created;
    DWORD pid, reserved;
};
struct ChainIdentity {
    ChainNode nodes[8];
    DWORD count;
    LONG native_pid;
};
static_assert(sizeof(ChainIdentity) == 136, "Synthetic chain layout");

static bool read_chain_node(HANDLE handle, ChainNode &node) {
    FILETIME created = {}, exited = {}, kernel = {}, user = {};
    if (WaitForSingleObject(handle, 0) != WAIT_TIMEOUT ||
        !GetProcessTimes(handle, &created, &exited, &kernel, &user)) return false;
    node = {(static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime,
            GetProcessId(handle), 0};
    return node.pid && node.created;
}

static DWORD unique_child(DWORD parent) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W row = {};
    row.dwSize = sizeof(row);
    DWORD result = 0;
    unsigned matches = 0;
    if (Process32FirstW(snapshot, &row)) {
        do {
            if (row.th32ParentProcessID == parent) {
                ++matches;
                result = row.th32ProcessID;
            }
        } while (Process32NextW(snapshot, &row));
    }
    CloseHandle(snapshot);
    return matches == 1 ? result : 0;
}

// Fixed synthetic diagnostic categories only; no process IDs or window data.
static bool chain_reject(const char *stage) {
    std::printf("SWCOMPAT_CHAIN_REJECT=%s\n", stage);
    std::fflush(stdout);
    return false;
}

static bool synthetic_chain_control(HANDLE root, HANDLE leaf) {
    using Query = LONG (WINAPI *)(ULONG, PVOID, ULONG, PULONG);
    auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                        "NtQuerySystemInformation"));
    ChainIdentity expected = {};
    expected.count = 2;
    if (!query) return chain_reject("QUERY_EXPORT");
    if (!read_chain_node(root, expected.nodes[0])) return chain_reject("ROOT_HANDLE");
    if (!read_chain_node(leaf, expected.nodes[1])) return chain_reject("LEAF_HANDLE");
    if (!child_parent_link(expected.nodes[0].pid, GetCurrentProcessId()))
        return chain_reject("ROOT_PARENT");
    if (!child_parent_link(expected.nodes[1].pid, expected.nodes[0].pid))
        return chain_reject("LEAF_PARENT");
    // Independently exercise the previously verified direct-child query.
    struct DirectIdentity {
        ULONGLONG created;
        DWORD child_pid, parent_pid;
        LONG native_pid;
        DWORD reserved;
    } direct = {expected.nodes[0].created, expected.nodes[0].pid, GetCurrentProcessId(), 0, 0};
    static_assert(sizeof(DirectIdentity) == 24, "Direct identity layout");
    ULONG direct_length = 0;
    if (query(0x53574301u, &direct, sizeof(direct), &direct_length) != 0 ||
        direct_length != sizeof(direct) || direct.native_pid <= 1)
        return chain_reject("DIRECT_ROOT_QUERY");
    ChildIdentity identity = {expected.nodes[1].pid};
    const ULONGLONG deadline = GetTickCount64() + 6000;
    do {
        identity = ChildIdentity{expected.nodes[1].pid};
        if (!EnumWindows(find_child_identity, reinterpret_cast<LPARAM>(&identity)) ||
            identity.count > 1) return chain_reject("WINDOW_ENUMERATION");
        if (identity.count == 1) break;
        Sleep(50);
    } while (GetTickCount64() < deadline);
    if (identity.count != 1) return chain_reject("WINDOW_MISSING");
    if (!responds_to_null(identity.hwnd)) return chain_reject("WINDOW_UNRESPONSIVE");
    const HWND window = identity.hwnd;
    auto reject = [&](ChainIdentity value) {
        ULONG length = 0;
        return query(0x53574302u, &value, sizeof(value), &length) != 0 &&
            value.native_pid == 0 && length == 0;
    };
    ChainIdentity bad = expected;
    ++bad.nodes[0].created;
    if (!reject(bad)) return chain_reject("NEG_ROOT_TIMESTAMP");
    bad = expected;
    ++bad.nodes[1].created;
    if (!reject(bad)) return chain_reject("NEG_LEAF_TIMESTAMP");
    bad = {};
    bad.count = 1;
    bad.nodes[0] = expected.nodes[1];
    if (!reject(bad)) return chain_reject("NEG_SKIPPED_ROOT"); // skip the bootstrapper
    bad = expected;
    bad.nodes[1] = expected.nodes[0];
    if (!reject(bad)) return chain_reject("NEG_DUPLICATE");
    bad = expected;
    bad.nodes[7] = expected.nodes[1];
    if (!reject(bad)) return chain_reject("NEG_UNUSED_NODE");
    auto resolve = [&]() -> LONG {
        ChainIdentity value = expected;
        ULONG length = 0;
        const ULONG status = static_cast<ULONG>(query(0x53574302u, &value, sizeof(value), &length));
        if (status != 0) {
            switch (status) {
            case 0xC0000022u: chain_reject("SERVER_DISABLED"); break;
            case 0xC0000004u: chain_reject("SERVER_LENGTH"); break;
            case 0xC000000Du: chain_reject("SERVER_INVALID"); break;
            case 0xC000003Eu: chain_reject("SERVER_PACKET"); break;
            case 0xC0000024u: chain_reject("SERVER_PARENT"); break;
            case 0xC0000059u: chain_reject("SERVER_TIMESTAMP"); break;
            case 0xC000010Au: chain_reject("SERVER_NOT_LIVE"); break;
            case 0xC0000225u: chain_reject("SERVER_NOT_FOUND"); break;
            default: chain_reject("SERVER_OTHER"); break;
            }
            return 0;
        }
        if (length != sizeof(value) || value.native_pid <= 1) {
            chain_reject("SERVER_REPLY");
            return 0;
        }
        return value.native_pid;
    };
    const LONG native_pid = resolve();
    if (!native_pid) return false;
    std::printf("SWCOMPAT_CHAIN_NATIVE_PID=%ld\n", native_pid);
    std::fflush(stdout);
    // The host must acknowledge independent native capture before a second
    // mapping. No result is accepted if the window or either process changed.
    char ack = 0;
    DWORD bytes = 0;
    if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), &ack, 1, &bytes, nullptr) ||
        bytes != 1 || ack != 'A') return chain_reject("ACK");
    ChainNode again[2] = {};
    if (!read_chain_node(root, again[0]) || !read_chain_node(leaf, again[1]) ||
        again[0].created != expected.nodes[0].created || again[0].pid != expected.nodes[0].pid ||
        again[1].created != expected.nodes[1].created || again[1].pid != expected.nodes[1].pid ||
        resolve() != native_pid) return chain_reject("POST_PROCESS_IDENTITY");
    ChildIdentity after = {expected.nodes[1].pid};
    DWORD owner = 0;
    const bool same = EnumWindows(find_child_identity, reinterpret_cast<LPARAM>(&after)) &&
        after.count == 1 && after.hwnd == window &&
        GetWindowThreadProcessId(window, &owner) && owner == expected.nodes[1].pid &&
        responds_to_null(window) && WaitForSingleObject(root, 0) == WAIT_TIMEOUT &&
        WaitForSingleObject(leaf, 0) == WAIT_TIMEOUT;
    return same || chain_reject("POST_WINDOW_IDENTITY");
}

static int owner_chain_fixture() {
    wchar_t executable[32768] = {};
    DWORD length = GetModuleFileNameW(nullptr, executable, 32768);
    if (!length || length >= 32768) return 1;
    std::wstring command = L"\"" + std::wstring(executable) + L"\" --owner-child-fixture";
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION root = {};
    if (!CreateProcessW(executable, &command[0], nullptr, nullptr, TRUE, 0,
                        nullptr, nullptr, &startup, &root)) return 1;
    CloseHandle(root.hThread);
    HANDLE leaf = nullptr;
    const ULONGLONG deadline = GetTickCount64() + 6000;
    while (GetTickCount64() < deadline && WaitForSingleObject(root.hProcess, 0) == WAIT_TIMEOUT) {
        DWORD pid = unique_child(root.dwProcessId);
        if (pid) leaf = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
        if (leaf) break;
        Sleep(50);
    }
    bool ok = leaf ? synthetic_chain_control(root.hProcess, leaf) : chain_reject("LEAF_DISCOVERY");
    if (leaf) CloseHandle(leaf);
    DWORD code = 1;
    if (WaitForSingleObject(root.hProcess, 35000) == WAIT_OBJECT_0)
        GetExitCodeProcess(root.hProcess, &code);
    else {
        TerminateProcess(root.hProcess, 1);
        WaitForSingleObject(root.hProcess, 5000);
    }
    CloseHandle(root.hProcess);
    ok = ok && code == 0;
    puts(ok ? "SWCOMPAT_CHAIN_WIN32_LIFETIME=PASS" : "SWCOMPAT_CHAIN_WIN32_LIFETIME=FAIL");
    return ok ? 0 : 1;
}


// Launch-scoped discovery candidate. Only self-authored fixture modes below
// can call it. Do not expose a vendor executable argument until the host
// media and consent gates have been integrated and tested.
struct RootWindowDiscovery {
    std::unordered_set<DWORD> pids;
    HWND hwnd = nullptr;
    DWORD owner = 0;
    unsigned count = 0;
};

static BOOL CALLBACK find_root_window(HWND hwnd, LPARAM arg) {
    auto *found = reinterpret_cast<RootWindowDiscovery *>(arg);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (!found->pids.count(pid) || !IsWindowVisible(hwnd)) return TRUE;
    RECT r = {};
    if (!GetWindowRect(hwnd, &r) || r.right-r.left < 160 || r.bottom-r.top < 100)
        return TRUE;
    ++found->count;
    found->hwnd = hwnd;
    found->owner = pid;
    return TRUE;
}

struct HeldChain {
    std::vector<HANDLE> handles;
    ChainIdentity identity = {};
    HWND window = nullptr;
    ~HeldChain() {
        for (HANDLE handle : handles) CloseHandle(handle);
    }
    HeldChain() = default;
    HeldChain(const HeldChain &) = delete;
    HeldChain &operator=(const HeldChain &) = delete;
};

static bool discover_root_window(HANDLE root, HeldChain &held, const char **reason = nullptr,
                                 const DelegatedLaunch *delegation = nullptr) {
    auto fail = [reason](const char *category) { if (reason) *reason = category; return false; };
    ChainNode root_node = {};
    if (!read_chain_node(root, root_node) ||
        !(delegation ? delegation->verify(root) : child_parent_link(root_node.pid, GetCurrentProcessId())))
        return fail("ROOT_LINK");
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return fail("SNAPSHOT");
    std::vector<ProcessRow> rows;
    PROCESSENTRY32W row = {};
    row.dwSize = sizeof(row);
    bool complete = Process32FirstW(snapshot, &row) != FALSE;
    if (complete) {
        do {
            if (rows.size() == 8192) { complete = false; break; }
            rows.push_back({row.th32ProcessID, row.th32ParentProcessID, false});
        } while (Process32NextW(snapshot, &row));
        if (GetLastError() != ERROR_NO_MORE_FILES) complete = false;
    }
    CloseHandle(snapshot);
    if (!complete) return fail("SNAPSHOT");
    RootWindowDiscovery found;
    found.pids.insert(root_node.pid);
    // Reject trees deeper than the bounded identity packet, rather than
    // silently overlooking potentially competing windows.
    for (unsigned depth = 0; depth < 8; ++depth) {
        auto prior = found.pids;
        for (const auto &p : rows)
            if (prior.count(p.parent)) found.pids.insert(p.pid);
        if (found.pids.size() == prior.size()) break;
        if (depth == 7) return fail("CHAIN_DEPTH");
    }
    if (!EnumWindows(find_root_window, reinterpret_cast<LPARAM>(&found))) return fail("WINDOW_ENUM");
    if (found.count == 0) return fail("NO_WINDOW");
    if (found.count != 1) return fail("AMBIGUOUS_WINDOW");
    if (!responds_to_null(found.hwnd)) return fail("UNRESPONSIVE_WINDOW");
    // Re-enumerate after the responsiveness call, which can pump startup
    // messages while a second window becomes visible.
    RootWindowDiscovery confirmed;
    confirmed.pids = found.pids;
    if (!EnumWindows(find_root_window, reinterpret_cast<LPARAM>(&confirmed)) ||
        confirmed.count != 1 || confirmed.hwnd != found.hwnd ||
        confirmed.owner != found.owner) return fail("CHAIN_RECHECK");
    std::vector<DWORD> reverse_path;
    DWORD pid = found.owner;
    while (true) {
        if (reverse_path.size() == 8 || !pid ||
            std::find(reverse_path.begin(), reverse_path.end(), pid) != reverse_path.end())
            return fail("CHAIN_RECHECK");
        reverse_path.push_back(pid);
        if (pid == root_node.pid) break;
        auto it = std::find_if(rows.begin(), rows.end(),
                               [pid](const ProcessRow &p) { return p.pid == pid; });
        if (it == rows.end() || !found.pids.count(it->parent)) return fail("CHAIN_RECHECK");
        pid = it->parent;
    }
    std::reverse(reverse_path.begin(), reverse_path.end());
    for (DWORD id : reverse_path) {
        HANDLE h = OpenProcess((delegation ? PROCESS_QUERY_INFORMATION : PROCESS_QUERY_LIMITED_INFORMATION) | SYNCHRONIZE, FALSE, id);
        if (!h) return fail("CHAIN_RECHECK");
        held.handles.push_back(h);
        const unsigned index = held.identity.count;
        ChainNode &node = held.identity.nodes[index];
        if (!read_chain_node(h, node) || node.pid != id ||
            ((index || !delegation) && !child_parent_link(id, index ? held.identity.nodes[index-1].pid : GetCurrentProcessId())) ||
            (index && node.created < held.identity.nodes[index-1].created))
            return fail("CHAIN_RECHECK");
        ++held.identity.count;
    }
    if (held.identity.nodes[0].pid != root_node.pid ||
        held.identity.nodes[0].created != root_node.created ||
        WaitForSingleObject(root, 0) != WAIT_TIMEOUT) return fail("CHAIN_RECHECK");
    DWORD owner = 0;
    if (!GetWindowThreadProcessId(found.hwnd, &owner) ||
        owner != held.identity.nodes[held.identity.count-1].pid) return fail("CHAIN_RECHECK");
    held.window = found.hwnd;
    return true;
}

static LONG resolve_held_chain(const HeldChain &held, const DelegatedLaunch *delegation = nullptr) {
    using Query = LONG (WINAPI *)(ULONG, PVOID, ULONG, PULONG);
    auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                        "NtQuerySystemInformation"));
    ChainIdentity value = held.identity;
    ULONG length = 0;
    if (!query || !value.count || value.count > 8) return 0;
    if (delegation) {
        struct JobIdentity { ChainIdentity chain; ULONGLONG job, root, terminal; };
        static_assert(sizeof(JobIdentity) == 160, "Delegated query layout");
        auto handle_value = [](HANDLE h) { return static_cast<ULONGLONG>(reinterpret_cast<uintptr_t>(h)); };
        JobIdentity request = {value, handle_value(delegation->job), handle_value(held.handles.front()),
                               handle_value(held.handles.back())};
        if (query(0x53574303u, &request, sizeof(request), &length) != 0 ||
            length != sizeof(request) || request.chain.native_pid <= 1) return 0;
        return request.chain.native_pid;
    }
    if (query(0x53574302u, &value, sizeof(value), &length) != 0 ||
        length != sizeof(value) || value.native_pid <= 1) return 0;
    return value.native_pid;
}

static bool same_held_window(const HeldChain &before, const HeldChain &after) {
    if (!before.window || before.window != after.window ||
        before.identity.count != after.identity.count) return false;
    for (unsigned i = 0; i < before.identity.count; ++i) {
        ChainNode live = {};
        const auto &node = before.identity.nodes[i];
        if (!read_chain_node(before.handles[i], live) ||
            live.pid != node.pid || live.created != node.created ||
            after.identity.nodes[i].pid != node.pid ||
            after.identity.nodes[i].created != node.created) return false;
    }
    return true;
}

static int owner_discovery_fixture(bool nested) {
    wchar_t executable[32768] = {};
    DWORD length = GetModuleFileNameW(nullptr, executable, 32768);
    if (!length || length >= 32768) return 1;
    std::wstring command = L"\"" + std::wstring(executable) +
        (nested ? L"\" --owner-child-fixture" : L"\" --owner-capture-fixture");
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION root = {};
    if (!CreateProcessW(executable, &command[0], nullptr, nullptr, TRUE, 0,
                        nullptr, nullptr, &startup, &root)) return 1;
    CloseHandle(root.hThread);
    bool ok = false;
    const ULONGLONG deadline = GetTickCount64() + 6000;
    while (GetTickCount64() < deadline && WaitForSingleObject(root.hProcess, 0) == WAIT_TIMEOUT) {
        HeldChain before;
        if (!discover_root_window(root.hProcess, before)) { Sleep(50); continue; }
        if (before.identity.count != (nested ? 2u : 1u)) break;
        LONG native = resolve_held_chain(before);
        if (!native) break;
        std::printf("SWCOMPAT_CHAIN_NATIVE_PID=%ld\n", native);
        std::fflush(stdout);
        char ack = 0;
        DWORD bytes = 0;
        if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), &ack, 1, &bytes, nullptr) ||
            bytes != 1 || ack != 'A') break;
        HeldChain after;
        ok = discover_root_window(root.hProcess, after) &&
             same_held_window(before, after) && resolve_held_chain(after) == native;
        break;
    }
    DWORD code = 1;
    if (WaitForSingleObject(root.hProcess, 35000) == WAIT_OBJECT_0)
        GetExitCodeProcess(root.hProcess, &code);
    else {
        TerminateProcess(root.hProcess, 1);
        WaitForSingleObject(root.hProcess, 5000);
    }
    CloseHandle(root.hProcess);
    ok = ok && code == 0;
    puts(ok ? "SWCOMPAT_CHAIN_WIN32_LIFETIME=PASS" : "SWCOMPAT_CHAIN_WIN32_LIFETIME=FAIL");
    return ok ? 0 : 1;
}


// The host must stage a digest-verified original file in this fixed directory.
// This candidate is not called by the active licensed workflow. Child handles
// are restricted to NUL, so installer stdout cannot impersonate the launcher.
// Read-only allowlist of modules in the already held window owner.
// A complete snapshot is still not proof of browser initialization.
static unsigned owner_module_families(DWORD owner, bool &complete, unsigned *host_flags = nullptr) {
    complete = false;
    if (host_flags) *host_flags = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, owner);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W row = {};
    row.dwSize = sizeof(row);
    unsigned flags = 0, host = 0, count = 0;
    if (Module32FirstW(snapshot, &row)) {
        do {
            if (++count > 1024) break;
            if (host_flags) host |= host_module_family(row.szModule);
            if (!_wcsicmp(row.szModule, L"WebView2Loader.dll")) flags |= 1;
            if (!_wcsicmp(row.szModule, L"libcef.dll")) flags |= 2;
            if (!_wcsicmp(row.szModule, L"mshtml.dll") || !_wcsicmp(row.szModule, L"ieframe.dll")) flags |= 4;
            if (!_wcsicmp(row.szModule, L"dcomp.dll")) flags |= 8;
            if (!_wcsicmp(row.szModule, L"d3d11.dll") || !_wcsicmp(row.szModule, L"dxgi.dll")) flags |= 16;
        } while (Module32NextW(snapshot, &row));
        complete = count <= 1024 && GetLastError() == ERROR_NO_MORE_FILES;
    }
    CloseHandle(snapshot);
    if (complete && host_flags) *host_flags = host;
    return complete ? flags : 0;
}

// The class hint is limited to the held window and never returns its name.
static const char *held_host_window_family(HWND window) {
    wchar_t name[128] = {};
    const int length = GetClassNameW(window, name, 128);
    if (length <= 0 || length >= 127) return "UNAVAILABLE";
    return host_window_family(name);
}

static bool host_window_family_control() {
    if (!host_family_self_test()) return false;
    const wchar_t *classes[] = {L"HwndWrapper[SWCompatHostFamilyFixture]",
                                L"WindowsForms10.SWCompatHostFamilyFixture"};
    const char *expected[] = {"WPF", "WINFORMS"};
    HINSTANCE instance = GetModuleHandleW(nullptr);
    for (unsigned i = 0; i < 2; ++i) {
        WNDCLASSW wc = {};
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = instance;
        wc.lpszClassName = classes[i];
        if (!RegisterClassW(&wc)) return false;
        HWND window = CreateWindowExW(0, classes[i], L"", WS_POPUP, 0, 0, 20, 20,
                                      nullptr, nullptr, instance, nullptr);
        const bool ok = window && !std::strcmp(held_host_window_family(window), expected[i]);
        if (window) DestroyWindow(window);
        UnregisterClassW(classes[i], instance);
        if (!ok) return false;
    }
    bool complete = false;
    unsigned flags = 0;
    owner_module_families(GetCurrentProcessId(), complete, &flags);
    return complete;
}

// Read-only, launch-root-scoped point-in-time browser process evidence.
// Do not infer absence of browser activity from a missing live descendant:
// a broker or previously exited ancestor may be outside this snapshot.
static const char *browser_descendant_snapshot(HANDLE root, const wchar_t *family, DWORD target = 0) {
    ChainNode anchor = {};
    if (!read_chain_node(root, anchor)) return "UNAVAILABLE";
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return "UNAVAILABLE";
    std::vector<ProcessRow> rows;
    PROCESSENTRY32W row = {};
    row.dwSize = sizeof(row);
    bool complete = Process32FirstW(snap, &row) != FALSE;
    if (complete) {
        do {
            if (rows.size() >= 8192) { complete=false; break; }
            rows.push_back({row.th32ProcessID,row.th32ParentProcessID,
                            _wcsicmp(row.szExeFile,family)==0});
        } while (Process32NextW(snap,&row));
        if (GetLastError()!=ERROR_NO_MORE_FILES) complete=false;
    }
    CloseHandle(snap);
    if (!complete) return "UNAVAILABLE";
    bool uncertain=false, found=false;
    unsigned candidates=0;
    for (const auto &candidate : rows) {
        if (!candidate.candidate || candidate.pid==anchor.pid || (target && candidate.pid!=target)) continue;
        if (++candidates>64) { uncertain=true; break; }
        std::vector<DWORD> path;
        DWORD pid=candidate.pid;
        while (pid && pid!=anchor.pid && path.size()<8 &&
               std::find(path.begin(),path.end(),pid)==path.end()) {
            path.push_back(pid);
            auto it=std::find_if(rows.begin(),rows.end(),
                [pid](const ProcessRow &r){return r.pid==pid;});
            if (it==rows.end()) break;
            pid=it->parent;
        }
        if (pid!=anchor.pid) continue;
        std::reverse(path.begin(),path.end());
        std::vector<HANDLE> handles;
        ChainNode prior=anchor;
        bool verified=true;
        for (DWORD id:path) {
            HANDLE h=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,id);
            if (!h) {verified=false;break;}
            handles.push_back(h);
            ChainNode node={};
            if (!read_chain_node(h,node)||node.pid!=id||node.created<prior.created||
                !child_parent_link(id,prior.pid)) {verified=false;break;}
            prior=node;
        }
        if (verified) {
            wchar_t image[32768]={};
            DWORD size=32768;
            if (!QueryFullProcessImageNameW(handles.back(),0,image,&size)) verified=false;
            else {
                const wchar_t *name=std::wcsrchr(image,L'\\');
                if (_wcsicmp(name?name+1:image,family)!=0) verified=false;
            }
            for (HANDLE h:handles)
                if (WaitForSingleObject(h,0)!=WAIT_TIMEOUT) verified=false;
        }
        for (HANDLE h:handles) CloseHandle(h);
        if (verified) found=true;
        else uncertain=true;
    }
    ChainNode final_root={};
    if (!read_chain_node(root,final_root)||final_root.pid!=anchor.pid||
        final_root.created!=anchor.created) return "UNAVAILABLE";
    return found?"OBSERVED":uncertain?"UNAVAILABLE":"NOT_OBSERVED";
}

#include "msaa_verified_browser_census.h"
#include "msaa_virtual_fixture.h"

// Exercise the real AccessibleChildren API with a known in-process provider.
// The standard list control can expose different children under Wine.
static const char *virtual_provider_self_test() {
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) return "COM_INIT";
    HWND window = CreateWindowW(L"STATIC", L"Self-authored provider control", WS_OVERLAPPEDWINDOW,
        0, 0, 200, 150, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    const char *stage = window ? "PASS" : "WINDOW_CREATE";
    VirtualCensusFixture *fixture = window ? new (std::nothrow) VirtualCensusFixture : nullptr;
    if (window && !fixture) stage = "PROVIDER_CREATE";
    if (fixture) {
        MsaaVirtualCensus result;
        result.deadline = GetTickCount64() + 1500;
        msaa_virtual_walk(fixture, window, result);
        if (!result.observed || result.bounded || result.examined != 2) stage = "ENUMERATION";
        else if (result.pushbuttons != 1 || result.enabled != 0) stage = "ROLE_STATE";
        fixture->Release();
    }
    if (window) DestroyWindow(window);
    CoUninitialize();
    return stage;
}

// A self-authored list and button validate the read-only accessibility path.
static const char *virtual_census_self_test() {
    if (FAILED(CoInitializeEx(nullptr, COINIT_MULTITHREADED))) return "COM_INIT";
    HWND parent = CreateWindowW(L"STATIC", L"Self-authored accessibility control",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 320, 240, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    HWND list = parent ? CreateWindowW(L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_NOTIFY,
        0, 0, 150, 100, parent, nullptr, GetModuleHandleW(nullptr), nullptr) : nullptr;
    HWND button = parent ? CreateWindowW(L"BUTTON", L"Control", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        160, 0, 100, 40, parent, nullptr, GetModuleHandleW(nullptr), nullptr) : nullptr;
    const char *result = list && button ? "PASS" : "WINDOW_CREATE";
    IAccessible *list_acc = nullptr, *button_acc = nullptr;
    if (!std::strcmp(result, "PASS") &&
        !(SendMessageW(list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"First")) >= 0 &&
          SendMessageW(list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Second")) >= 0))
        result = "LIST_INSERT";
    if (!std::strcmp(result, "PASS")) {
        HWND mapped = nullptr;
        if (FAILED(AccessibleObjectFromWindow(list, OBJID_CLIENT, IID_IAccessible,
                reinterpret_cast<void **>(&list_acc))) || !list_acc ||
            FAILED(WindowFromAccessibleObject(list_acc, &mapped)) || mapped != list)
            result = "LIST_ACCESSIBLE";
    }
    MsaaVirtualCensus census;
    census.deadline = GetTickCount64() + 1500;
    if (!std::strcmp(result, "PASS")) {
        msaa_virtual_walk(list_acc, list, census);
        if (!census.observed || census.examined < 2 || census.pushbuttons)
            result = "LIST_CHILDREN";
    }
    if (!std::strcmp(result, "PASS")) {
        HWND mapped = nullptr;
        if (FAILED(AccessibleObjectFromWindow(button, OBJID_CLIENT, IID_IAccessible,
                reinterpret_cast<void **>(&button_acc))) || !button_acc ||
            FAILED(WindowFromAccessibleObject(button_acc, &mapped)) || mapped != button)
            result = "BUTTON_ACCESSIBLE";
    }
    if (!std::strcmp(result, "PASS")) {
        VARIANT self;
        VariantInit(&self); V_VT(&self) = VT_I4; V_I4(&self) = CHILDID_SELF;
        msaa_virtual_role(button_acc, self, button, census);
        if (census.pushbuttons != 1) result = "BUTTON_ROLE";
    }
    if (button_acc) button_acc->Release();
    if (list_acc) list_acc->Release();
    if (parent) DestroyWindow(parent);
    CoUninitialize();
    return result;
}

// Only allowlisted Chromium child classes beneath the exact held HWND.
// Visibility is Win32 style/ancestor visibility, not native pixels or readiness.
struct BrowserChildScan {
    std::vector<HWND> windows;
    bool capped = false;
};
static BOOL CALLBACK collect_browser_children(HWND hwnd, LPARAM value) {
    auto &scan = *reinterpret_cast<BrowserChildScan *>(value);
    if (scan.windows.size() >= 128) { scan.capped = true; return FALSE; }
    scan.windows.push_back(hwnd);
    return TRUE;
}
static bool browser_child_class(HWND hwnd, bool &readable) {
    wchar_t name[128] = {};
    const int n = GetClassNameW(hwnd, name, 128);
    readable = n > 0 && n < 127;
    return readable && (!std::wcscmp(name,L"Chrome_WidgetWin_0") ||
        !std::wcscmp(name,L"Chrome_WidgetWin_1") ||
        !std::wcscmp(name,L"Chrome_RenderWidgetHostHWND"));
}
#include "browser_layout.h"
#include "browser_structure.h"
#include "browser_runtime_file.h"
#include "browser_arguments.h"
#include "verified_browser_arguments.h"
#include "host_token_elevation.h"

// GetWindowLongPtr can legitimately return zero; distinguish API failure.
static bool child_visible_style(HWND child, bool &visible) {
    SetLastError(ERROR_SUCCESS);
    const LONG_PTR style=GetWindowLongPtrW(child,GWL_STYLE);
    if (!style && GetLastError()!=ERROR_SUCCESS) return false;
    visible=(style & WS_VISIBLE)!=0;
    return true;
}
// Classify hidden ancestors within the bound HWND hierarchy, without exposing
// handles, titles or changing visibility. Recheck the complete bounded chain.
static const char *browser_hidden_ancestor_location(HWND child, HWND bound) {
    struct ParentSample { HWND window; bool visible; };
    std::vector<ParentSample> chain;
    HWND current=child;
    bool intermediate=false, root_hidden=false;
    for (unsigned depth=0;depth<32;++depth) {
        HWND parent=GetAncestor(current,GA_PARENT);
        bool visible=false;
        if (!parent || parent==current || !child_visible_style(parent,visible))
            return "UNAVAILABLE";
        for (const auto &node:chain) if (node.window==parent) return "UNAVAILABLE";
        chain.push_back({parent,visible});
        if (parent==bound) { root_hidden=!visible; break; }
        if (!visible) intermediate=true;
        current=parent;
    }
    if (chain.empty() || chain.back().window!=bound) return "UNAVAILABLE";
    current=child;
    for (const auto &node:chain) {
        bool visible=false;
        if (GetAncestor(current,GA_PARENT)!=node.window ||
            !child_visible_style(node.window,visible) || visible!=node.visible)
            return "UNAVAILABLE";
        current=node.window;
    }
    bool child_style=false;
    if (!child_visible_style(child,child_style) || !child_style || IsWindowVisible(child))
        return "UNAVAILABLE";
    return root_hidden?(intermediate?"BOUND_AND_INTERMEDIATE":"BOUND_ROOT"):
        intermediate?"INTERMEDIATE":"UNAVAILABLE";
}
static const char *browser_host_window(HANDLE root, HWND window, HANDLE owner,
                                       const wchar_t *family = L"msedgewebview2.exe",
                                       const char **hidden_reason = nullptr, const char **ancestor_location = nullptr) {
    if (hidden_reason) *hidden_reason="UNAVAILABLE";
    if (ancestor_location) *ancestor_location="UNAVAILABLE";
    ChainNode anchor={}, held={};
    DWORD pid=0;
    if (!read_chain_node(root,anchor) || !read_chain_node(owner,held) ||
        !GetWindowThreadProcessId(window,&pid) || pid!=held.pid) return "UNAVAILABLE";
    BrowserChildScan scan;
    EnumChildWindows(window,collect_browser_children,reinterpret_cast<LPARAM>(&scan));
    if (scan.capped) return "UNAVAILABLE";
    bool visible=false, hidden=false, uncertain=false;
    bool self_hidden=false, ancestor_hidden=false, reason_uncertain=false;
    bool root_block=false, intermediate_block=false, location_uncertain=false;
    unsigned candidates=0;
    for (HWND child:scan.windows) {
        bool readable=false;
        if (!browser_child_class(child,readable)) {
            if (!readable) uncertain=true;
            continue;
        }
        if (++candidates>16) return "UNAVAILABLE";
        DWORD child_pid=0, check_pid=0;
        if (!IsChild(window,child) || !GetWindowThreadProcessId(child,&child_pid)) {
            uncertain=true; continue;
        }
        if (child_pid!=held.pid && std::strcmp(browser_descendant_snapshot(
                root,family,child_pid),"OBSERVED")) {
            uncertain=true; continue;
        }
        const bool shown=IsWindowVisible(child)!=FALSE;
        bool style=false, final_style=false;
        const bool style_ok=child_visible_style(child,style);
        bool rechecked=false;
        if (!browser_child_class(child,rechecked) || !IsChild(window,child) ||
            !GetWindowThreadProcessId(child,&check_pid) || check_pid!=child_pid) {
            uncertain=true; continue;
        }
        if (shown!=(IsWindowVisible(child)!=FALSE)) {
            uncertain=true; continue;
        }
        if (shown) visible=true;
        else {
            hidden=true;
            if (!style_ok || !child_visible_style(child,final_style) || style!=final_style)
                reason_uncertain=true;
            else if (style) {
                ancestor_hidden=true;
                if (ancestor_location) {
                    const char *location=browser_hidden_ancestor_location(child,window);
                    if (!std::strcmp(location,"BOUND_ROOT")) root_block=true;
                    else if (!std::strcmp(location,"INTERMEDIATE")) intermediate_block=true;
                    else if (!std::strcmp(location,"BOUND_AND_INTERMEDIATE"))
                        root_block=intermediate_block=true;
                    else location_uncertain=true;
                }
            }
            else self_hidden=true;
        }
    }
    ChainNode final_root={}, final_owner={};
    if (!read_chain_node(root,final_root) || final_root.pid!=anchor.pid ||
        final_root.created!=anchor.created || !read_chain_node(owner,final_owner) ||
        final_owner.pid!=held.pid || final_owner.created!=held.created ||
        !GetWindowThreadProcessId(window,&pid) || pid!=held.pid) return "UNAVAILABLE";
    if (hidden_reason) {
        if (visible) *hidden_reason="NOT_APPLICABLE";
        else if (uncertain || reason_uncertain) *hidden_reason="UNAVAILABLE";
        else if (!hidden) *hidden_reason="NOT_APPLICABLE";
        else if (self_hidden && ancestor_hidden) *hidden_reason="MIXED";
        else if (self_hidden) *hidden_reason="SELF_STYLE_UNSET";
        else if (ancestor_hidden) *hidden_reason="ANCESTOR_VISIBILITY";
    }
    if (ancestor_location && visible) *ancestor_location="NOT_APPLICABLE";
    else if (ancestor_location && !uncertain && !reason_uncertain && !location_uncertain) {
        if (!ancestor_hidden) *ancestor_location="NOT_APPLICABLE";
        else if (root_block && intermediate_block) *ancestor_location="BOUND_AND_INTERMEDIATE";
        else if (root_block) *ancestor_location="BOUND_ROOT";
        else if (intermediate_block) *ancestor_location="INTERMEDIATE";
    }
    return visible?"VISIBLE_CLASS":uncertain?"UNAVAILABLE":hidden?"HIDDEN_CLASS":"NOT_OBSERVED";
}
// Only self-authored processes use this cross-process fixture. The supplied
// parent must belong to the launching process, never an arbitrary HWND.
static int browser_host_child_fixture(const wchar_t *argument) {
    wchar_t *end=nullptr;
    const unsigned long long value=std::wcstoull(argument,&end,10);
    if (!value || !end || *end || static_cast<uintptr_t>(value)!=value) return 1;
    HWND parent=reinterpret_cast<HWND>(static_cast<uintptr_t>(value));
    DWORD parent_pid=0;
    if (!GetWindowThreadProcessId(parent,&parent_pid) ||
        !child_parent_link(GetCurrentProcessId(),parent_pid)) return 1;
    WNDCLASSW wc={};
    wc.lpfnWndProc=DefWindowProcW;
    wc.hInstance=GetModuleHandleW(nullptr);
    wc.lpszClassName=L"Chrome_RenderWidgetHostHWND";
    if (!RegisterClassW(&wc)) return 1;
    HWND child=CreateWindowW(wc.lpszClassName,L"",WS_CHILD|WS_VISIBLE,
        5,5,100,100,parent,nullptr,wc.hInstance,nullptr);
    if (!child) return 1;
    const ULONGLONG deadline=GetTickCount64()+5000;
    while (GetTickCount64()<deadline) {
        MSG msg={};
        while (PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)) {
            TranslateMessage(&msg); DispatchMessageW(&msg);
        }
        Sleep(20);
    }
    DestroyWindow(child);
    return 0;
}
static void pump_browser_fixture_messages() {
    MSG msg={};
    while (PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)) {
        TranslateMessage(&msg); DispatchMessageW(&msg);
    }
}
static bool cross_process_browser_host_control(HWND parent) {
    wchar_t executable[32768]={};
    DWORD length=GetModuleFileNameW(nullptr,executable,32768);
    if (!length || length>=32768) return false;
    const wchar_t *family=std::wcsrchr(executable,L'\\');
    family=family?family+1:executable;
    std::wstring command=L"\""+std::wstring(executable)+L"\" --browser-host-child-fixture "+
        std::to_wstring(static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(parent)));
    STARTUPINFOW startup={}; startup.cb=sizeof(startup);
    PROCESS_INFORMATION child={};
    if (!CreateProcessW(executable,&command[0],nullptr,nullptr,FALSE,0,nullptr,nullptr,&startup,&child))
        return false;
    CloseHandle(child.hThread);
    HANDLE self=GetCurrentProcess();
    bool observed=false, rejected=false, census_rejected=false, verified_census=false, layout_verified=false;
    const ULONGLONG deadline=GetTickCount64()+8000;
    while (GetTickCount64()<deadline && WaitForSingleObject(child.hProcess,0)==WAIT_TIMEOUT) {
        pump_browser_fixture_messages();
        if (!observed && !std::strcmp(browser_host_window(self,parent,self,family),"VISIBLE_CLASS")) {
            observed=true;
            const char *layout="UNAVAILABLE", *wrong_layout="UNAVAILABLE";
            BrowserStructure shape=browser_coherent_structure(self,parent,self,layout,family);
            BrowserStructure wrong=browser_coherent_structure(self,parent,self,wrong_layout,L"SWCompatWrongFamily.exe");
            layout_verified=shape.complete && shape.widgets==1 &&
                std::strcmp(layout,"NO_VISIBLE") && std::strcmp(layout,"UNAVAILABLE") &&
                !std::strcmp(layout,shape.widget_layout) && !wrong.complete &&
                !std::strcmp(wrong_layout,"UNAVAILABLE");
            rejected=!std::strcmp(browser_host_window(self,parent,self,L"SWCompatWrongFamily.exe"),"UNAVAILABLE")
                && !std::strcmp(browser_host_window(self,parent,child.hProcess,family),"UNAVAILABLE");
            const MsaaCensus census=msaa_readonly_census(parent,GetCurrentProcessId());
            census_rejected=!census.complete && census.failure &&
                !std::strcmp(census.failure,"OWNER_MISMATCH") &&
                !census.examined && !census.mapped && !census.pushbuttons && !census.enabled;
            const MsaaCensus allowed=msaa_readonly_verified_browser_census(self,parent,self,family);
            const MsaaCensus wrong_family=msaa_readonly_verified_browser_census(
                self,parent,self,L"SWCompatWrongFamily.exe");
            const MsaaCensus wrong_owner=msaa_readonly_verified_browser_census(
                self,parent,child.hProcess,family);
            BrowserCensusWalk mapping_scope{parent, {{parent, nullptr, GetCurrentProcessId()}}};
            BrowserCensusWalk wrong_scope{parent, {{parent, nullptr, GetCurrentProcessId() + 1}}};
            const bool mapping_checked = browser_census_mapped_allowed(&mapping_scope, parent) &&
                !browser_census_mapped_allowed(&mapping_scope, GetDesktopWindow()) &&
                !browser_census_mapped_allowed(&wrong_scope, parent);
            verified_census=mapping_checked && allowed.complete && allowed.examined>=2 &&
                !wrong_family.complete && wrong_family.failure &&
                !std::strcmp(wrong_family.failure,"OWNER_MISMATCH") &&
                !wrong_owner.complete && wrong_owner.failure &&
                !std::strcmp(wrong_owner.failure,"ROOT_INVALID");
        }
        Sleep(20);
    }
    bool stopped=WaitForSingleObject(child.hProcess,0)==WAIT_OBJECT_0;
    DWORD code=1;
    if (stopped) GetExitCodeProcess(child.hProcess,&code);
    else {
        // Only terminate the fixture this control created, on a failed deadline.
        TerminateProcess(child.hProcess,1);
        WaitForSingleObject(child.hProcess,2000);
    }
    CloseHandle(child.hProcess);
    pump_browser_fixture_messages();
    const bool absent=!std::strcmp(browser_host_window(self,parent,self,family),"NOT_OBSERVED");
    if (observed&&rejected&&census_rejected&&verified_census&&layout_verified&&stopped&&code==0&&absent) {
        puts("SWCOMPAT_BROWSER_HOST_CROSS_PROCESS_CONTROL=PASS");
        puts("SWCOMPAT_BROWSER_LAYOUT_CROSS_PROCESS_CONTROL=PASS");
        puts("SWCOMPAT_MSAA_CROSS_PROCESS_REJECTION_CONTROL=PASS");
        puts("SWCOMPAT_MSAA_VERIFIED_BROWSER_CENSUS_CONTROL=PASS");
        puts("SWCOMPAT_MSAA_MAPPING_SCOPE_CONTROL=PASS");
    }
    return observed&&rejected&&census_rejected&&verified_census&&layout_verified&&stopped&&code==0&&absent;
}
static bool browser_census_retry_control() {
    unsigned samples = 0, pauses = 0, checks = 0;
    auto retained = [&]() { ++checks; return true; };
    auto pause = [&](DWORD delay) { if (delay) ++pauses; };
    auto changing = [&]() {
        ++samples;
        if (samples < 3) return msaa_census_failure("WINDOW_SET_CHANGED");
        MsaaCensus result;
        result.complete = true;
        result.failure = nullptr;
        return result;
    };
    MsaaCensus result = msaa_browser_census_retry(changing, retained, pause);
    if (!result.complete || samples != 3 || pauses != 2 || checks != 6) return false;
    samples = pauses = checks = 0;
    auto unstable = [&]() { ++samples; return msaa_census_failure("WINDOW_CHANGED"); };
    result = msaa_browser_census_retry(unstable, retained, pause);
    if (result.complete || samples != 4 || pauses != 3) return false;
    samples = pauses = checks = 0;
    auto permanent = [&]() { ++samples; return msaa_census_failure("OWNER_MISMATCH"); };
    result = msaa_browser_census_retry(permanent, retained, pause);
    if (result.complete || samples != 1 || pauses) return false;
    samples = pauses = checks = 0;
    auto lost = [&]() { return ++checks == 1; };
    result = msaa_browser_census_retry(changing, lost, pause);
    return !result.complete && result.failure && !std::strcmp(result.failure, "PROCESS_CHANGED") &&
        samples == 1 && pauses == 0;
}
static bool browser_census_topology_control(HWND root, HWND other) {
    if (!root || !other || root == other) return false;
    BrowserCensusWalk before{root, {{root, nullptr, 1}, {other, root, 2}}};
    BrowserCensusWalk after = before;
    std::swap(after.windows[0], after.windows[1]);
    if (!browser_census_same_windows(before, after)) return false;
    after.windows[0].pid = 3;
    if (browser_census_same_windows(before, after)) return false;
    after.windows[0].pid = 2;
    after.windows[0].parent = other;
    if (browser_census_same_windows(before, after)) return false;
    after.windows[0].parent = root;
    after.windows.pop_back();
    if (browser_census_same_windows(before, after)) return false;
    after = before;
    after.rejected = true;
    return !browser_census_same_windows(before, after);
}
static int browser_host_window_control() {
    WNDCLASSW wc={};
    wc.lpfnWndProc=DefWindowProcW;
    wc.hInstance=GetModuleHandleW(nullptr);
    wc.lpszClassName=L"SWCompatBrowserHostFixture";
    if (!RegisterClassW(&wc)) return 1;
    wc.lpszClassName=L"Chrome_RenderWidgetHostHWND";
    if (!RegisterClassW(&wc)) return 1;
    HWND parent=CreateWindowW(L"SWCompatBrowserHostFixture",L"",WS_OVERLAPPEDWINDOW,
        10,10,320,240,nullptr,nullptr,wc.hInstance,nullptr);
    HWND decoy=CreateWindowW(wc.lpszClassName,L"",WS_OVERLAPPEDWINDOW,
        400,10,320,240,nullptr,nullptr,wc.hInstance,nullptr);
    if (!parent || !decoy) return 1;
    if (!browser_census_topology_control(parent, decoy)) return 1;
    puts("SWCOMPAT_BROWSER_CENSUS_TOPOLOGY_CONTROL=PASS");
    ShowWindow(parent,SW_SHOWNOACTIVATE);
    ShowWindow(decoy,SW_SHOWNOACTIVATE);
    HANDLE self=GetCurrentProcess();
    const char *reason="UNAVAILABLE";
    auto check=[&](const char *status,const char *expected) {
        const char *actual=browser_host_window(self,parent,self,L"msedgewebview2.exe",&reason);
        return !std::strcmp(actual,status)&&!std::strcmp(reason,expected);
    };
    bool ok=check("NOT_OBSERVED","NOT_APPLICABLE");
    HWND child=CreateWindowW(wc.lpszClassName,L"",WS_CHILD,5,5,100,100,
        parent,nullptr,wc.hInstance,nullptr);
    ok=ok&&child&&check("HIDDEN_CLASS","SELF_STYLE_UNSET");
    if (child) ShowWindow(child,SW_SHOWNOACTIVATE);
    ok=ok&&check("VISIBLE_CLASS","NOT_APPLICABLE");
    ShowWindow(parent,SW_HIDE);
    ok=ok&&check("HIDDEN_CLASS","ANCESTOR_VISIBILITY");
    HWND hidden_child=CreateWindowW(wc.lpszClassName,L"",WS_CHILD,10,10,100,100,
        parent,nullptr,wc.hInstance,nullptr);
    ok=ok&&hidden_child&&check("HIDDEN_CLASS","MIXED");
    if (hidden_child) DestroyWindow(hidden_child);
    ShowWindow(parent,SW_SHOWNOACTIVATE);
    ok=ok&&check("VISIBLE_CLASS","NOT_APPLICABLE");
    if (child) DestroyWindow(child);
    ok=ok&&!std::strcmp(browser_host_window(self,parent,self),"NOT_OBSERVED");
    // Same aggregate MIXED reason, different hidden ancestor positions.
    HWND container=CreateWindowW(L"SWCompatBrowserHostFixture",L"",WS_CHILD|WS_VISIBLE,
        5,5,200,180,parent,nullptr,wc.hInstance,nullptr);
    HWND nested=container?CreateWindowW(wc.lpszClassName,L"",WS_CHILD|WS_VISIBLE,
        5,5,100,100,container,nullptr,wc.hInstance,nullptr):nullptr;
    HWND self_hidden_child=CreateWindowW(wc.lpszClassName,L"",WS_CHILD,
        10,10,100,100,parent,nullptr,wc.hInstance,nullptr);
    const char *location="UNAVAILABLE";
    auto check_location=[&](const char *status,const char *why,const char *where) {
        const char *actual=browser_host_window(self,parent,self,L"msedgewebview2.exe",&reason,&location);
        return !std::strcmp(actual,status)&&!std::strcmp(reason,why)&&!std::strcmp(location,where);
    };
    ok=ok&&container&&nested&&self_hidden_child&&check_location("VISIBLE_CLASS","NOT_APPLICABLE","NOT_APPLICABLE");
    if (container) ShowWindow(container,SW_HIDE);
    ok=ok&&check_location("HIDDEN_CLASS","MIXED","INTERMEDIATE");
    ShowWindow(parent,SW_HIDE);
    ok=ok&&check_location("HIDDEN_CLASS","MIXED","BOUND_AND_INTERMEDIATE");
    if (container) ShowWindow(container,SW_SHOWNOACTIVATE);
    ok=ok&&check_location("HIDDEN_CLASS","MIXED","BOUND_ROOT");
    ShowWindow(parent,SW_SHOWNOACTIVATE);
    ok=ok&&check_location("VISIBLE_CLASS","NOT_APPLICABLE","NOT_APPLICABLE");
    if (container) DestroyWindow(container);
    if (self_hidden_child) DestroyWindow(self_hidden_child);
    ok=ok&&check_location("NOT_OBSERVED","NOT_APPLICABLE","NOT_APPLICABLE");
    if (ok) puts("SWCOMPAT_BROWSER_ANCESTOR_LOCATION_CONTROL=PASS");
    ok=ok&&cross_process_browser_host_control(parent);
    DestroyWindow(decoy);
    DestroyWindow(parent);
    if (ok) puts("SWCOMPAT_BROWSER_HOST_WINDOW_CONTROL=PASS");
    return ok?0:1;
}

static int browser_descendant_control() {
    wchar_t executable[32768]={};
    DWORD length=GetModuleFileNameW(nullptr,executable,32768);
    if (!length||length>=32768) return 1;
    const wchar_t *name=std::wcsrchr(executable,L'\\');
    name=name?name+1:executable;
    if (std::strcmp(browser_descendant_snapshot(GetCurrentProcess(),name),"NOT_OBSERVED")) return 1;
    std::wstring command=L"\""+std::wstring(executable)+L"\" --owner-headless-fixture";
    STARTUPINFOW startup={};
    startup.cb=sizeof(startup);
    PROCESS_INFORMATION child={};
    if (!CreateProcessW(executable,&command[0],nullptr,nullptr,FALSE,0,nullptr,nullptr,&startup,&child)) return 1;
    CloseHandle(child.hThread);
    bool observed=false;
    const ULONGLONG deadline=GetTickCount64()+3000;
    while (GetTickCount64()<deadline) {
        if (!std::strcmp(browser_descendant_snapshot(GetCurrentProcess(),name),"OBSERVED")) {
            observed=true; break;
        }
        Sleep(50);
    }
    // Only the self-authored child created above is terminated.
    TerminateProcess(child.hProcess,0);
    bool stopped=WaitForSingleObject(child.hProcess,5000)==WAIT_OBJECT_0;
    CloseHandle(child.hProcess);
    bool absent=!std::strcmp(browser_descendant_snapshot(GetCurrentProcess(),name),"NOT_OBSERVED");
    if (observed&&stopped&&absent) puts("SWCOMPAT_BROWSER_DESCENDANT_CONTROL=PASS");
    return observed&&stopped&&absent?0:1;
}

// Synthetic retained-window recheck: a second top-level window is
// expected. The original HWND must still belong to the same live chain.
static bool recheck_retained_window(const HeldChain &held, LONG native, bool require_competitor,
                                    const DelegatedLaunch *delegation = nullptr) {
    if (!held.window || !held.identity.count || !IsWindow(held.window) ||
        !IsWindowVisible(held.window) || !responds_to_null(held.window)) return false;
    if (delegation && !delegation->verify(held.handles[0])) return false;
    for (unsigned i = 0; i < held.identity.count; ++i) {
        ChainNode live = {};
        const auto &node = held.identity.nodes[i];
        if (!read_chain_node(held.handles[i], live) ||
            live.pid != node.pid || live.created != node.created ||
            ((i || !delegation) && !child_parent_link(node.pid, i ? held.identity.nodes[i-1].pid : GetCurrentProcessId())))
            return false;
    }
    DWORD owner = 0;
    const DWORD expected = held.identity.nodes[held.identity.count-1].pid;
    if (!GetWindowThreadProcessId(held.window, &owner) || owner != expected ||
        resolve_held_chain(held, delegation) != native) return false;
    RootWindowDiscovery census;
    census.pids.insert(expected);
    if (!EnumWindows(find_root_window, reinterpret_cast<LPARAM>(&census))) return false;
    return (!require_competitor || census.count >= 2) &&
        IsWindow(held.window) && IsWindowVisible(held.window) &&
        GetWindowThreadProcessId(held.window, &owner) && owner == expected;
}

static int private_root_launch(int control) {
    wchar_t enabled[4] = {};
    if (GetEnvironmentVariableW(L"SWCOMPAT_PRIVATE_ROOT_LAUNCH", enabled, 4) != 1 ||
        enabled[0] != L'1') return 2;

    wchar_t manager_flag[4] = {};
    const bool manager_requested = GetEnvironmentVariableW(L"SWCOMPAT_ROOT_MANAGER",
        manager_flag, 4) == 1 && manager_flag[0] == L'1';
    wchar_t bound_flag[4] = {};
    const bool bound_requested = GetEnvironmentVariableW(L"SWCOMPAT_ROOT_BOUND_WINDOW",
        bound_flag, 4) == 1 && bound_flag[0] == L'1';
    const bool delegated = control == 13 || control == 14 || control == 15;
    wchar_t delegated_flag[4] = {};
    if (delegated && (!manager_requested ||
        GetEnvironmentVariableW(control != 14 ? L"SWCOMPAT_SYNTHETIC_HWND_BINDING" :
            L"SWCOMPAT_PRIVATE_DELEGATED_BOUND", delegated_flag, 4) != 1 || delegated_flag[0] != L'1' ||
        ((control == 14 || control == 15) && !bound_requested))) return 2;
    DelegatedLaunch delegated_job;
    const DelegatedLaunch *delegation = delegated ? &delegated_job : nullptr;
    // Ordinary launches retain their strict legacy protocol unless the
    // authorized host explicitly requests the bound manager transaction.
    if (bound_requested && !manager_requested && control != 10 && control != 11 && control != 12)
        return 2;
    const bool bound_mode = delegated || control == 10 || control == 11 || control == 12 ||
        (!control && manager_requested && bound_requested);
    const bool require_competitor = control == 10 || control == 11 || control == 15;
    const wchar_t *directory = delegated ? L"C:\\swcompat-private-launch" : manager_requested
        ? L"C:\\swcompat-private-launch\\sldim" : L"C:\\swcompat-private-launch";
    const wchar_t *executable = delegated ? L"C:\\swcompat-private-launch\\setup.exe" : manager_requested
        ? L"C:\\swcompat-private-launch\\sldim\\sldim.exe" : L"C:\\swcompat-private-launch\\SolidworksSetup.exe";
    if (delegated && !delegated_job.prepare(L"C:\\swcompat-private-launch\\sldim\\sldim.exe")) return 2;
    DWORD attrs = GetFileAttributesW(executable);
    if (attrs == INVALID_FILE_ATTRIBUTES ||
        (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return 2;
    attrs = GetFileAttributesW(directory);
    if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY) ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) return 2;
    SECURITY_ATTRIBUTES security = {sizeof(security), nullptr, TRUE};
    HANDLE sink = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_EXISTING, 0, nullptr);
    if (sink == INVALID_HANDLE_VALUE) return 2;
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    if (!size || size > 65536) { CloseHandle(sink); return 2; }
    std::vector<unsigned char> storage(size);
    auto list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(list, 1, 0, &size)) {
        CloseHandle(sink);
        return 2;
    }
    if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            &sink, sizeof(sink), nullptr, nullptr)) {
        DeleteProcThreadAttributeList(list);
        CloseHandle(sink);
        return 2;
    }
    STARTUPINFOEXW startup = {};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = sink;
    startup.StartupInfo.hStdOutput = sink;
    startup.StartupInfo.hStdError = sink;
    startup.lpAttributeList = list;
    std::wstring command = L"\"" + std::wstring(executable) + L"\"";
    if (control == 1) command += L" --owner-capture-fixture";
    if (control == 2) command += L" --owner-child-fixture";
    if (control == 3) command += L" --owner-ambiguous-fixture";
    if (control == 4) command += L" --owner-headless-fixture";
    if (control == 5) command += L" --owner-exit-zero-fixture";
    if (control == 6) command += L" --owner-exit-loader-fixture";
    if (control == 7) command += L" --owner-late-fixture";
    if (control == 8) command += L" --owner-transient-secondary-fixture";
    if (control == 9 || control == 10) command += L" --owner-persistent-secondary-fixture";
    if (control == 11) command += L" --owner-persistent-secondary-long-fixture";
    if (control == 12) command += L" --owner-late-fixture";
    if (control == 13) command += L" --owner-delegated-fixture-root";
    if (control == 15) command += L" --owner-delegated-timeout-fixture-root";
    PROCESS_INFORMATION root = {};
    BOOL launched = CreateProcessW(executable, &command[0], nullptr, nullptr, TRUE,
        EXTENDED_STARTUPINFO_PRESENT | (delegated ? CREATE_SUSPENDED : 0), nullptr, directory, &startup.StartupInfo, &root);
    DeleteProcThreadAttributeList(list);
    CloseHandle(sink);
    if (!launched) {
        puts("SWCOMPAT_PRIVATE_ROOT=START_FAILED");
        return 1;
    }
    if (delegated) {
        HANDLE manager = nullptr;
        DWORD pid = 0;
        if (!delegated_job.attach(root, manager, pid)) {
            CloseHandle(root.hThread);
            puts("SWCOMPAT_PRIVATE_ROOT=START_FAILED");
            return 1;
        }
        root.hProcess = manager;
        root.dwProcessId = pid;
    }
    CloseHandle(root.hThread);
    puts("SWCOMPAT_PRIVATE_ROOT=STARTED");
    std::fflush(stdout);
    wchar_t census_flag[4] = {};
    // Explicit opt-in; the legacy protocol remains byte-for-byte unchanged.
    const bool census_requested = GetEnvironmentVariableW(L"SWCOMPAT_ROOT_MSAA_CENSUS",
        census_flag, 4) == 1 && census_flag[0] == L'1';
    wchar_t module_flag[4] = {};
    wchar_t virtual_flag[4] = {};
    wchar_t runtime_flag[4] = {};
    const bool runtime_requested = bound_mode &&
        GetEnvironmentVariableW(L"SWCOMPAT_ROOT_BROWSER_RUNTIME", runtime_flag, 4) == 1 && runtime_flag[0] == L'1';
    wchar_t arguments_flag[4] = {};
    const bool arguments_requested = runtime_requested &&
        GetEnvironmentVariableW(L"SWCOMPAT_ROOT_BROWSER_ARGUMENTS", arguments_flag, 4) == 1 && arguments_flag[0] == L'1';
    const bool virtual_requested = bound_mode && manager_requested && census_requested &&
        GetEnvironmentVariableW(L"SWCOMPAT_ROOT_VIRTUAL_CENSUS", virtual_flag, 4) == 1 &&
        virtual_flag[0] == L'1';
    wchar_t host_flag[4] = {};
    const bool host_requested = bound_mode &&
        GetEnvironmentVariableW(L"SWCOMPAT_ROOT_HOST_FAMILY", host_flag, 4) == 1 && host_flag[0] == L'1';
    const bool module_requested = (manager_requested || control == 11) && census_requested &&
        GetEnvironmentVariableW(L"SWCOMPAT_ROOT_MODULE_CENSUS", module_flag, 4) == 1 &&
        module_flag[0] == L'1';
    bool ok = false;
    DWORD root_wait_result = WAIT_FAILED;
    bool waited_for_root = false;
    const char *discovery = "NO_WINDOW";
    bool owner_sent = false;
    const ULONGLONG deadline = GetTickCount64() + (control && control != 14 ? 6000 : 60000);
    while (GetTickCount64() < deadline && WaitForSingleObject(root.hProcess, 0) == WAIT_TIMEOUT) {
        HeldChain before;
        if (!discover_root_window(root.hProcess, before, &discovery, delegation)) { Sleep(100); continue; }
        if ((control == 1 || control == 2) &&
            before.identity.count != static_cast<unsigned>(control)) break;
        LONG native = resolve_held_chain(before, delegation);
        if (!native) { discovery = "NATIVE_MAPPING"; break; }
        const char *initial_browser_window="UNAVAILABLE";
        const char *initial_hidden_reason="UNAVAILABLE";
        const char *initial_ancestor_location="UNAVAILABLE";
        // Sample before the native observer starts; retain evidence only if
        // the same held identity survives all existing capture fences.
        if (bound_mode && module_requested) {
            initial_browser_window=browser_host_window(root.hProcess,before.window,before.handles.back(),
                                                       L"msedgewebview2.exe",&initial_hidden_reason,&initial_ancestor_location);
            if (!recheck_retained_window(before,native,false,delegation)) break;
        }
        owner_sent = true;
        if (bound_mode)
            std::printf("SWCOMPAT_SYNTHETIC_HELD_WINDOW=%ld,%llu\n", native,
                        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(before.window)));
        else
            std::printf("SWCOMPAT_CHAIN_NATIVE_PID=%ld\n", native);
        std::fflush(stdout);
        char ack = 0;
        DWORD bytes = 0;
        if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), &ack, 1, &bytes, nullptr) ||
            bytes != 1 || ack != 'A') break;
        // Bound transactions retain the original HWND, even if a secondary
        // window appears. The host must verify exact native identity and fence.
        if (bound_mode) {
            if (!recheck_retained_window(before, native, require_competitor, delegation)) break;
            MsaaCensus census = {};
            MsaaVirtualCensus virtual_census;
            bool verified_browser_census = false;
            bool module_complete = false;
            unsigned modules = 0, host_flags = 0;
            const char *host_window = "UNAVAILABLE";
            BrowserStructure structure;
            const char *browser = "UNAVAILABLE";
            const char *browser_window = "UNAVAILABLE";
            const char *hidden_reason = "UNAVAILABLE";
            const char *ancestor_location = "UNAVAILABLE";
            const char *layout = "UNAVAILABLE";
            const char *runtime_file = "UNAVAILABLE";
            const char *arguments = "UNAVAILABLE";
            if (census_requested) {
                const DWORD owner = before.identity.nodes[before.identity.count - 1].pid;
                census = msaa_readonly_census(before.window, owner);
                if (module_requested && !census.complete && census.failure &&
                    !std::strcmp(census.failure,"OWNER_MISMATCH")) {
                    census=msaa_browser_census_retry(
                        [&]() { return msaa_readonly_verified_browser_census(root.hProcess, before.window,
                            before.handles.back(), L"msedgewebview2.exe",
                            virtual_requested ? &virtual_census : nullptr); },
                        [&]() { return recheck_retained_window(before, native, require_competitor, delegation); },
                        [](DWORD delay) { Sleep(delay); });
                    verified_browser_census=census.complete;
                    if (virtual_requested && !host_requested && verified_browser_census)
                        layout = browser_layout(root.hProcess, before.window, before.handles.back());
                    if (runtime_requested && verified_browser_census)
                        runtime_file = browser_runtime_file(root.hProcess);
                    if (arguments_requested && !std::strcmp(runtime_file, "SAME_INSTALLED_FILE"))
                        arguments = verified_browser_arguments(root.hProcess);
                }
                if (module_requested) {
                    modules = owner_module_families(owner, module_complete, &host_flags);
                    host_window = held_host_window_family(before.window);
                    if (host_requested && verified_browser_census) {
                        if (virtual_requested)
                            structure = browser_coherent_structure(root.hProcess, before.window,
                                                                 before.handles.back(), layout);
                        else structure = browser_structure(root.hProcess, before.window, before.handles.back());
                    }
                    browser = browser_descendant_snapshot(root.hProcess,L"msedgewebview2.exe");
                    browser_window = browser_host_window(root.hProcess,before.window,before.handles.back(),
                                                         L"msedgewebview2.exe",&hidden_reason,&ancestor_location);
                }
            }
            // Do not release evidence until the host fences the event stream
            // after the census, and the held chain is revalidated again.
            if (!recheck_retained_window(before, native, require_competitor, delegation)) break;
            puts("SWCOMPAT_SYNTHETIC_HELD_RECHECK=PASS");
            std::fflush(stdout);
            char final_ack = 0;
            DWORD final_bytes = 0;
            if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE), &final_ack, 1, &final_bytes, nullptr) ||
                final_bytes != 1 || final_ack != 'B') break;
            ok = recheck_retained_window(before, native, require_competitor, delegation);
            if (ok && census_requested) {
                if (census.complete) {
                    std::printf("SWCOMPAT_PRIVATE_CENSUS=%u,%u,%u,%u\n",
                        census.examined, census.mapped, census.pushbuttons, census.enabled);
                    if (verified_browser_census)
                        puts("SWCOMPAT_PRIVATE_CENSUS_SCOPE=VERIFIED_BROWSER_DESCENDANTS");
                } else {
                    puts("SWCOMPAT_PRIVATE_CENSUS=UNAVAILABLE");
                    std::printf("SWCOMPAT_PRIVATE_CENSUS_FAILURE=%s\n",census.failure);
                }
                if (virtual_requested) {
                    char virtual_packet[96] = {};
                    if (verified_browser_census && virtual_census.observed &&
                        msaa_virtual_format_packet(virtual_packet, sizeof(virtual_packet), virtual_census))
                        puts(virtual_packet);
                    else puts("SWCOMPAT_PRIVATE_VIRTUAL_CENSUS=UNAVAILABLE");
                    std::printf("SWCOMPAT_PRIVATE_BROWSER_LAYOUT=%s\n", layout);
                    std::printf("SWCOMPAT_PRIVATE_BROWSER_RUNTIME_FILE=%s\n", runtime_file);
                }
                if (module_requested) {
                    if (module_complete) std::printf("SWCOMPAT_PRIVATE_MODULES=%u,ROOT_BROWSER=%s,BROWSER_WINDOW=%s,HIDDEN_REASON=%s\n", modules,browser,browser_window,hidden_reason);
                    else std::printf("SWCOMPAT_PRIVATE_MODULES=UNAVAILABLE,ROOT_BROWSER=%s,BROWSER_WINDOW=%s,HIDDEN_REASON=%s\n",browser,browser_window,hidden_reason);
                    std::printf("SWCOMPAT_PRIVATE_INITIAL_BROWSER=%s,%s\n",initial_browser_window,initial_hidden_reason);
                    std::printf("SWCOMPAT_PRIVATE_BROWSER_ANCESTORS=%s,%s\n",initial_ancestor_location,ancestor_location);
                    if (host_requested) {
                        if (std::strcmp(host_window, held_host_window_family(before.window)))
                            host_window = "UNAVAILABLE";
                        const char *token = before.handles.empty() ? "UNAVAILABLE" :
                            host_token_elevation(before.handles.back());
                        if (module_complete)
                            std::printf("SWCOMPAT_PRIVATE_HOST_FAMILY=%u,WINDOW=%s,TOKEN=%s\n", host_flags, host_window, token);
                        else
                            std::printf("SWCOMPAT_PRIVATE_HOST_FAMILY=UNAVAILABLE,WINDOW=%s,TOKEN=%s\n", host_window, token);
                        print_browser_structure(structure);
                        if (arguments_requested)
                            std::printf("SWCOMPAT_PRIVATE_BROWSER_ARGUMENTS=%s\n", arguments);
                    }
                }
                std::fflush(stdout);
            }
            if (ok) {
                // Keep the launcher and the original held chain alive through
                // the final native fence. Recheck Win32 identity after the
                // host acknowledges that fence.
                root_wait_result = WaitForSingleObject(root.hProcess,
                    control && control != 11 && control != 14 && control != 15 ? 35000 : 15000);
                waited_for_root = true;
                if (root_wait_result == WAIT_TIMEOUT) {
                    puts("SWCOMPAT_SYNTHETIC_FINAL_HELD=READY");
                    std::fflush(stdout);
                    char final_fence_ack = 0;
                    DWORD final_fence_bytes = 0;
                    ok = ReadFile(GetStdHandle(STD_INPUT_HANDLE), &final_fence_ack, 1,
                                  &final_fence_bytes, nullptr) && final_fence_bytes == 1 &&
                         final_fence_ack == 'C' &&
                         recheck_retained_window(before, native, require_competitor, delegation);
                    if (ok && delegated) {
                        ok = delegated_job.handoff();
                        if (ok) {
                            puts("SWCOMPAT_PRIVATE_JOB_LEASE=HELD");
                            std::fflush(stdout);
                        }
                    }
                }
            }
            break;
        }
        HeldChain after;
        ok = discover_root_window(root.hProcess, after) &&
             same_held_window(before, after) && resolve_held_chain(after) == native;
        if (ok && census_requested) {
            const DWORD owner = after.identity.nodes[after.identity.count - 1].pid;
            const MsaaCensus census = msaa_readonly_census(after.window, owner);
            bool module_complete = false;
            unsigned modules = module_requested ? owner_module_families(owner, module_complete) : 0;
            HeldChain final_chain;
            ok = discover_root_window(root.hProcess, final_chain) &&
                 same_held_window(before, final_chain) &&
                 resolve_held_chain(final_chain) == native;
            if (ok) {
                if (census.complete)
                    std::printf("SWCOMPAT_PRIVATE_CENSUS=%u,%u,%u,%u\n",
                        census.examined, census.mapped, census.pushbuttons, census.enabled);
                else
                    puts("SWCOMPAT_PRIVATE_CENSUS=UNAVAILABLE");
                if (module_requested) {
                    if (module_complete) std::printf("SWCOMPAT_PRIVATE_MODULES=%u\n", modules);
                    else puts("SWCOMPAT_PRIVATE_MODULES=UNAVAILABLE");
                }
                std::fflush(stdout);
            }
        }
        break;
    }
    // Failure-only diagnostic packet; existing success protocol is unchanged.
    if (!ok && manager_requested &&
        (!control || control == 5 || control == 6 || control == 11 || control == 13 ||
         control == 14 || control == 15) && !owner_sent) {
        DWORD early_code = 0;
        const char *status = "RUNNING";
        if (WaitForSingleObject(root.hProcess, 0) == WAIT_OBJECT_0) {
            discovery = "ROOT_EXITED";
            status = "UNKNOWN";
            if (GetExitCodeProcess(root.hProcess, &early_code)) {
                switch (early_code) {
                    case 0: status = "ZERO"; break;
                    case 0xc0000135u: status = "DLL_NOT_FOUND"; break;
                    case 0xc000007bu: status = "INVALID_IMAGE"; break;
                    case 0xc0000142u: status = "DLL_INIT_FAILED"; break;
                    case 0xc0000005u: status = "ACCESS_VIOLATION"; break;
                    default: status = "OTHER_NONZERO"; break;
                }
            }
        }
        std::printf("SWCOMPAT_PRIVATE_DISCOVERY=%s,%s\n", discovery, status);
    }
    puts(ok ? "SWCOMPAT_PRIVATE_IDENTITY=PASS" : "SWCOMPAT_PRIVATE_IDENTITY=FAIL");
    std::fflush(stdout);
    // A successful observation is not an installation result. The host must
    // quiesce the disposable prefix, including detached children, after trial.
    DWORD code = 1;
    const DWORD waited = waited_for_root ? root_wait_result :
        WaitForSingleObject(root.hProcess, control && control != 11 && control != 14 && control != 15 ? 35000 : 15000);
    if (waited == WAIT_OBJECT_0 && GetExitCodeProcess(root.hProcess, &code))
        puts(code == 0 ? "SWCOMPAT_PRIVATE_ROOT_EXIT=ZERO" : "SWCOMPAT_PRIVATE_ROOT_EXIT=NONZERO");
    else if (waited == WAIT_TIMEOUT)
        puts("SWCOMPAT_PRIVATE_ROOT_EXIT=TIMEOUT");
    else
        puts("SWCOMPAT_PRIVATE_ROOT_EXIT=UNKNOWN");
    CloseHandle(root.hProcess);
    return ok && (control == 11 || control == 15 ? waited == WAIT_TIMEOUT :
        control && control != 14 ? waited == WAIT_OBJECT_0 && code == 0 :
        waited == WAIT_OBJECT_0 || waited == WAIT_TIMEOUT) ? 0 : 1;
}

static int delegated_fixture_root(bool timeout = false) {
    const wchar_t *path = L"C:\\swcompat-private-launch\\sldim\\sldim.exe";
    std::wstring command = L"\"" + std::wstring(path) + (timeout ?
        L"\" --owner-persistent-secondary-long-fixture" : L"\" --owner-late-fixture");
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child = {};
    if (!CreateProcessW(path, &command[0], nullptr, nullptr, FALSE, 0, nullptr,
                        nullptr, &startup, &child)) return 1;
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return 0;
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 2 && std::wcscmp(argv[1], L"--virtual-census-packet-fixture") == 0) {
        // Self-authored protocol controls only. No installer observations.
        MsaaVirtualCensus sample;
        char packet[96] = {};
        if (!msaa_virtual_format_packet(packet, sizeof(packet), sample)) return 1;
        puts(packet);
        sample.observed = true;
        sample.examined = 1;
        sample.pushbuttons = 1;
        sample.enabled = 1;
        if (!msaa_virtual_format_packet(packet, sizeof(packet), sample)) return 1;
        puts(packet);
        for (unsigned bit = 0; bit < 11; ++bit) {
            sample.bounded = true;
            sample.limits = 1u << bit;
            if (!msaa_virtual_format_packet(packet, sizeof(packet), sample)) return 1;
            puts(packet);
        }
        sample.limits = (1u << 11) - 1;
        if (!msaa_virtual_format_packet(packet, sizeof(packet), sample)) return 1;
        puts(packet);
        return 0;
    }
    if (argc == 2 && std::wcscmp(argv[1], L"--browser-runtime-file-self-test") == 0) {
        const bool ok = browser_runtime_file_self_test();
        puts(ok ? "SWCOMPAT_BROWSER_RUNTIME_FILE_SELF_TEST=PASS" : "SWCOMPAT_BROWSER_RUNTIME_FILE_SELF_TEST=FAIL");
        return ok ? 0 : 1;
    }
    if (argc == 2 && std::wcscmp(argv[1], L"--browser-layout-self-test") == 0) {
        const bool ok = browser_layout_self_test();
        puts(ok ? "SWCOMPAT_BROWSER_LAYOUT_SELF_TEST=PASS" : "SWCOMPAT_BROWSER_LAYOUT_SELF_TEST=FAIL");
        return ok ? 0 : 1;
    }
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-job-lease-fixture") == 0) {
        Sleep(60000);
        return 0;
    }
    if (argc >= 2 && std::wcscmp(argv[1], L"--owner-private-job-keeper") == 0)
        return delegated_job_keeper(argc, argv);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-delegated-timeout-fixture-root") == 0)
        return delegated_fixture_root(true);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-delegated-timeout") == 0)
        return private_root_launch(15);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-delegated-fixture-root") == 0)
        return delegated_fixture_root();
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-delegated-control") == 0)
        return private_root_launch(13);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-delegated") == 0)
        return private_root_launch(14);
    if (argc == 3 && std::wcscmp(argv[1],L"--browser-host-child-fixture")==0)
        return browser_host_child_fixture(argv[2]);
    if (argc == 2 && std::wcscmp(argv[1],L"--virtual-provider-self-test")==0) {
        const char *stage = virtual_provider_self_test();
        const bool ok = !std::strcmp(stage, "PASS");
        std::printf("SWCOMPAT_VIRTUAL_PROVIDER_CONTROL=%s\n", stage);
        puts(ok ? "SWCOMPAT_VIRTUAL_PROVIDER_SELF_TEST=PASS" : "SWCOMPAT_VIRTUAL_PROVIDER_SELF_TEST=FAIL");
        return ok ? 0 : 1;
    }
    if (argc == 2 && std::wcscmp(argv[1],L"--virtual-census-self-test")==0) {
        const char *stage = virtual_census_self_test();
        const bool ok = !std::strcmp(stage, "PASS");
        std::printf("SWCOMPAT_VIRTUAL_CENSUS_CONTROL=%s\n", stage);
        puts(ok ? "SWCOMPAT_VIRTUAL_CENSUS_SELF_TEST=PASS" : "SWCOMPAT_VIRTUAL_CENSUS_SELF_TEST=FAIL");
        return ok ? 0 : 1;
    }
    if (argc == 2 && std::wcscmp(argv[1], L"--browser-structure-self-test") == 0) {
        const bool ok = browser_structure_self_test();
        puts(ok ? "SWCOMPAT_BROWSER_STRUCTURE_SELF_TEST=PASS" : "SWCOMPAT_BROWSER_STRUCTURE_SELF_TEST=FAIL");
        return ok ? 0 : 1;
    }
    if (argc == 2 && std::wcscmp(argv[1], L"--host-token-self-test") == 0) {
        const bool ok = host_token_elevation_self_test();
        puts(ok ? "SWCOMPAT_HOST_TOKEN_SELF_TEST=PASS" : "SWCOMPAT_HOST_TOKEN_SELF_TEST=FAIL");
        return ok ? 0 : 1;
    }
    if (argc == 2 && std::wcscmp(argv[1], L"--host-family-self-test") == 0) {
        const bool ok = host_window_family_control();
        puts(ok ? "SWCOMPAT_HOST_FAMILY_SELF_TEST=PASS" : "SWCOMPAT_HOST_FAMILY_SELF_TEST=FAIL");
        return ok ? 0 : 1;
    }
    if (argc == 2 && std::wcscmp(argv[1],L"--browser-host-window-control")==0)
        return browser_host_window_control();
    if (argc == 2 && std::wcscmp(argv[1],L"--browser-descendant-control")==0)
        return browser_descendant_control();
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-late-fixture") == 0)
        return owner_capture_fixture(false, true);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-late") == 0)
        return private_root_launch(7);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-transient-secondary-fixture") == 0)
        return owner_capture_fixture(false, true, 1);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-persistent-secondary-long-fixture") == 0)
        return owner_capture_fixture(false, true, 2, true);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-persistent-secondary-fixture") == 0)
        return owner_capture_fixture(false, true, 2);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-transient-secondary") == 0)
        return private_root_launch(8);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-persistent-secondary") == 0)
        return private_root_launch(9);
    if (argc == 2 && (std::wcscmp(argv[1], L"--owner-private-staged-held-native-control") == 0 ||
                     std::wcscmp(argv[1], L"--owner-private-staged-held-native-timeout") == 0 ||
                     std::wcscmp(argv[1], L"--owner-private-staged-held-native-single") == 0)) {
        wchar_t flag[4] = {};
        if (GetEnvironmentVariableW(L"SWCOMPAT_SYNTHETIC_HWND_BINDING", flag, 4) != 1 ||
            flag[0] != L'1') return 2;
        return private_root_launch(std::wcscmp(argv[1], L"--owner-private-staged-held-native-timeout") == 0 ? 11 :
            std::wcscmp(argv[1], L"--owner-private-staged-held-native-single") == 0 ? 12 : 10);
    }
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-exit-zero-fixture") == 0) return 0;
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-exit-loader-fixture") == 0) {
        ExitProcess(0xc0000135u); // synthetic exit-code transport control only
        return 1;
    }
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-exit-zero") == 0)
        return private_root_launch(5);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-exit-loader") == 0)
        return private_root_launch(6);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-ambiguous-fixture") == 0)
        return owner_capture_fixture(true);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-headless-fixture") == 0) {
        Sleep(20000);
        return 0;
    }
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-ambiguous") == 0)
        return private_root_launch(3);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-headless") == 0)
        return private_root_launch(4);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-direct") == 0)
        return private_root_launch(1);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-nested") == 0)
        return private_root_launch(2);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-private-staged-launch") == 0)
        return private_root_launch(0);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-discovery-direct-control") == 0)
        return owner_discovery_fixture(false);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-discovery-nested-control") == 0)
        return owner_discovery_fixture(true);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-chain-server-control") == 0)
        return owner_chain_fixture();
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-child-server-control") == 0)
        return owner_child_fixture(true, true);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-child-win32-control") == 0)
        return owner_child_fixture(true);
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-child-fixture") == 0)
        return owner_child_fixture();
    if (argc == 2 && std::wcscmp(argv[1], L"--owner-capture-fixture") == 0)
        return owner_capture_fixture();
    if (argc == 2 && std::wcscmp(argv[1], L"--self-test") == 0) return self_test();
    if (argc != 1) return 2;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        puts("SWCOMPAT_SW_UI_PROBE=UNAVAILABLE");
        return 1;
    }
    std::vector<ProcessRow> processes;
    PROCESSENTRY32W row = {};
    row.dwSize = sizeof(row);
    if (Process32FirstW(snapshot, &row)) {
        do {
            processes.push_back({
                row.th32ProcessID, row.th32ParentProcessID,
                installer_name(row.szExeFile)
            });
            row.dwSize = sizeof(row);
        } while (Process32NextW(snapshot, &row) && processes.size() < 8192);
    }
    CloseHandle(snapshot);
    WindowCounts counts;
    for (const auto &p : processes)
        if (p.candidate) counts.candidate_ids.insert(p.pid);
    bool updated = true;
    for (int i = 0; updated && i < 8; ++i) {
        updated = false;
        for (const auto &p : processes) {
            if (counts.candidate_ids.count(p.parent) &&
                !counts.candidate_ids.count(p.pid)) {
                counts.candidate_ids.insert(p.pid);
                updated = true;
            }
        }
    }
    if (!EnumWindows(enumerate, reinterpret_cast<LPARAM>(&counts))) {
        puts("SWCOMPAT_SW_UI_PROBE=UNAVAILABLE");
        return 1;
    }
    const char *response = counts.candidate_visible == 0 ? "NO_CANDIDATE"
        : counts.responsive > 0 ? "RESPONSIVE" : "UNRESPONSIVE";
    const char *surface = counts.candidate_visible == 0 ? "NO_CANDIDATE"
        : counts.nonuniform > 0 ? "NONUNIFORM"
        : counts.uniform > 0 ? "UNIFORM" : "READBACK_FAILED";
    std::printf("SWCOMPAT_SW_UI_CANDIDATE_PROCESSES=%u\n",
        static_cast<unsigned>(counts.candidate_ids.size()));
    std::printf("SWCOMPAT_SW_UI_CANDIDATE_WINDOWS=%d\n", counts.candidate_visible);
    std::printf("SWCOMPAT_SW_UI_OWNED_WINDOWS=%d\n", counts.owned_visible);
    std::printf("SWCOMPAT_SW_UI_VISIBLE_LARGE_WINDOWS=%d\n", counts.visible_large);
    std::printf("SWCOMPAT_SW_UI_RESPONSIVENESS=%s\n", response);
    const char *direct = counts.candidate_visible == 0 ? "NO_CANDIDATE"
        : counts.direct_nonuniform > 0 ? "NONUNIFORM"
        : counts.direct_uniform > 0 ? "UNIFORM" : "READBACK_FAILED";
    const char *stage = counts.candidate_visible == 0 ? "NO_CANDIDATE"
        : counts.failed_readback > 0 ? failure_name(counts.first_failure) : "NONE";
    std::printf("SWCOMPAT_SW_UI_GDI_CLIENT=%s\n", surface);
    std::printf("SWCOMPAT_SW_UI_GDI_FAILURE_STAGE=%s\n", stage);
    std::printf("SWCOMPAT_SW_UI_DIRECT_GETPIXEL=%s\n", direct);
    const char *child_surface = counts.child_visible == 0 ? "NO_CHILD"
        : counts.child_gdi_nonuniform > 0 ? "NONUNIFORM"
        : counts.child_gdi_uniform > 0 ? "UNIFORM" : "READBACK_FAILED";
    std::printf("SWCOMPAT_SW_UI_PARENT_LAYERED=%d\n", counts.parent_layered);
    std::printf("SWCOMPAT_SW_UI_PARENT_NO_REDIRECTION=%d\n", counts.parent_no_redirection);
    std::printf("SWCOMPAT_SW_UI_CHILD_VISIBLE=%d\n", counts.child_visible);
    std::printf("SWCOMPAT_SW_UI_CHILD_LAYERED=%d\n", counts.child_layered);
    std::printf("SWCOMPAT_SW_UI_CHILD_NO_REDIRECTION=%d\n", counts.child_no_redirection);
    std::printf("SWCOMPAT_SW_UI_CHILD_GDI=%s\n", child_surface);
    puts("SWCOMPAT_SW_UI_PROBE=COMPLETE");
    return 0;
}
