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
// WIN32_LEAN_AND_MEAN excludes the COM declarations required by UIA's IDL headers.
#include <objbase.h>
#include <oleauto.h>
#include <UIAutomation.h>
#include <oleacc.h>
#include "msaa_readonly_census.h"
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>
#include <unordered_set>
#include <algorithm>
#include <cstdint>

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

static LRESULT CALLBACK test_wndproc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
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
    puts("SWCOMPAT_SW_UI_SELF_TEST=PASS");
    return 0;
}

// Self-authored native observer fixture only; never modifies vendor windows.
static int owner_capture_fixture(bool ambiguous = false) {
    WNDCLASSW wc = {};
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"SWCompatOwnerCaptureFixture";
    HWND hwnd = RegisterClassW(&wc) ? CreateWindowW(wc.lpszClassName,
        L"SWCOMPAT owner capture fixture", WS_OVERLAPPEDWINDOW,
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
    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);
    DWORD owner = 0;
    GetWindowThreadProcessId(hwnd, &owner);
    if (owner != GetCurrentProcessId()) { DestroyWindow(hwnd); return 1; }
    puts("SWCOMPAT_OWNER_FIXTURE=READY");
    std::fflush(stdout);
    const ULONGLONG deadline = GetTickCount64() + 20000;
    while (GetTickCount64() < deadline && IsWindow(hwnd)) {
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
    return 0;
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

static bool discover_root_window(HANDLE root, HeldChain &held) {
    ChainNode root_node = {};
    if (!read_chain_node(root, root_node) ||
        !child_parent_link(root_node.pid, GetCurrentProcessId())) return false;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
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
    if (!complete) return false;
    RootWindowDiscovery found;
    found.pids.insert(root_node.pid);
    // Reject trees deeper than the bounded identity packet, rather than
    // silently overlooking potentially competing windows.
    for (unsigned depth = 0; depth < 8; ++depth) {
        auto prior = found.pids;
        for (const auto &p : rows)
            if (prior.count(p.parent)) found.pids.insert(p.pid);
        if (found.pids.size() == prior.size()) break;
        if (depth == 7) return false;
    }
    if (!EnumWindows(find_root_window, reinterpret_cast<LPARAM>(&found)) ||
        found.count != 1 || !responds_to_null(found.hwnd)) return false;
    // Re-enumerate after the responsiveness call, which can pump startup
    // messages while a second window becomes visible.
    RootWindowDiscovery confirmed;
    confirmed.pids = found.pids;
    if (!EnumWindows(find_root_window, reinterpret_cast<LPARAM>(&confirmed)) ||
        confirmed.count != 1 || confirmed.hwnd != found.hwnd ||
        confirmed.owner != found.owner) return false;
    std::vector<DWORD> reverse_path;
    DWORD pid = found.owner;
    while (true) {
        if (reverse_path.size() == 8 || !pid ||
            std::find(reverse_path.begin(), reverse_path.end(), pid) != reverse_path.end())
            return false;
        reverse_path.push_back(pid);
        if (pid == root_node.pid) break;
        auto it = std::find_if(rows.begin(), rows.end(),
                               [pid](const ProcessRow &p) { return p.pid == pid; });
        if (it == rows.end() || !found.pids.count(it->parent)) return false;
        pid = it->parent;
    }
    std::reverse(reverse_path.begin(), reverse_path.end());
    for (DWORD id : reverse_path) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, id);
        if (!h) return false;
        held.handles.push_back(h);
        const unsigned index = held.identity.count;
        ChainNode &node = held.identity.nodes[index];
        if (!read_chain_node(h, node) || node.pid != id ||
            !child_parent_link(id, index ? held.identity.nodes[index-1].pid : GetCurrentProcessId()) ||
            (index && node.created < held.identity.nodes[index-1].created))
            return false;
        ++held.identity.count;
    }
    if (held.identity.nodes[0].pid != root_node.pid ||
        held.identity.nodes[0].created != root_node.created ||
        WaitForSingleObject(root, 0) != WAIT_TIMEOUT) return false;
    DWORD owner = 0;
    if (!GetWindowThreadProcessId(found.hwnd, &owner) ||
        owner != held.identity.nodes[held.identity.count-1].pid) return false;
    held.window = found.hwnd;
    return true;
}

static LONG resolve_held_chain(const HeldChain &held) {
    using Query = LONG (WINAPI *)(ULONG, PVOID, ULONG, PULONG);
    auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                        "NtQuerySystemInformation"));
    ChainIdentity value = held.identity;
    ULONG length = 0;
    if (!query || !value.count || value.count > 8 ||
        query(0x53574302u, &value, sizeof(value), &length) != 0 ||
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
static int private_root_launch(int control) {
    wchar_t enabled[4] = {};
    if (GetEnvironmentVariableW(L"SWCOMPAT_PRIVATE_ROOT_LAUNCH", enabled, 4) != 1 ||
        enabled[0] != L'1') return 2;
    const wchar_t *directory = L"C:\\swcompat-private-launch";
    const wchar_t *executable = L"C:\\swcompat-private-launch\\SolidworksSetup.exe";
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
    PROCESS_INFORMATION root = {};
    BOOL launched = CreateProcessW(executable, &command[0], nullptr, nullptr, TRUE,
        EXTENDED_STARTUPINFO_PRESENT, nullptr, directory, &startup.StartupInfo, &root);
    DeleteProcThreadAttributeList(list);
    CloseHandle(sink);
    if (!launched) {
        puts("SWCOMPAT_PRIVATE_ROOT=START_FAILED");
        return 1;
    }
    CloseHandle(root.hThread);
    puts("SWCOMPAT_PRIVATE_ROOT=STARTED");
    std::fflush(stdout);
    bool ok = false;
    const ULONGLONG deadline = GetTickCount64() + (control ? 6000 : 60000);
    while (GetTickCount64() < deadline && WaitForSingleObject(root.hProcess, 0) == WAIT_TIMEOUT) {
        HeldChain before;
        if (!discover_root_window(root.hProcess, before)) { Sleep(100); continue; }
        if ((control == 1 || control == 2) &&
            before.identity.count != static_cast<unsigned>(control)) break;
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
    puts(ok ? "SWCOMPAT_PRIVATE_IDENTITY=PASS" : "SWCOMPAT_PRIVATE_IDENTITY=FAIL");
    std::fflush(stdout);
    // A successful observation is not an installation result. The host must
    // quiesce the disposable prefix, including detached children, after trial.
    DWORD code = 1;
    const DWORD waited = WaitForSingleObject(root.hProcess, control ? 35000 : 15000);
    if (waited == WAIT_OBJECT_0 && GetExitCodeProcess(root.hProcess, &code))
        puts(code == 0 ? "SWCOMPAT_PRIVATE_ROOT_EXIT=ZERO" : "SWCOMPAT_PRIVATE_ROOT_EXIT=NONZERO");
    else if (waited == WAIT_TIMEOUT)
        puts("SWCOMPAT_PRIVATE_ROOT_EXIT=TIMEOUT");
    else
        puts("SWCOMPAT_PRIVATE_ROOT_EXIT=UNKNOWN");
    CloseHandle(root.hProcess);
    return ok && (control ? waited == WAIT_OBJECT_0 && code == 0 :
        waited == WAIT_OBJECT_0 || waited == WAIT_TIMEOUT) ? 0 : 1;
}


// Native input control: self-authored fixture only, no vendor window or action.
static HANDLE input_marker_file = INVALID_HANDLE_VALUE;
static bool input_marker_ok = true;
static void input_emit(const char *line) {
    if (input_marker_file == INVALID_HANDLE_VALUE) {
        if (puts(line) == EOF || std::fflush(stdout) != 0) input_marker_ok = false;
        return;
    }
    const std::string record = std::string(line) + "\n";
    DWORD written = 0;
    if (!WriteFile(input_marker_file, record.data(), static_cast<DWORD>(record.size()),
                   &written, nullptr) || written != record.size() ||
        !FlushFileBuffers(input_marker_file)) input_marker_ok = false;
}

static HWND input_button = nullptr;
static unsigned input_clicks = 0;
static unsigned button_down = 0, button_up = 0, parent_down = 0, parent_up = 0;
static unsigned nc_down = 0, nc_up = 0;
static WNDPROC original_button_proc = nullptr;
static LRESULT CALLBACK input_button_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_LBUTTONDOWN) ++button_down;
    if (msg == WM_LBUTTONUP) ++button_up;
    return CallWindowProcW(original_button_proc, hwnd, msg, wp, lp);
}
static LRESULT CALLBACK input_fixture_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_LBUTTONDOWN) ++parent_down;
    if (msg == WM_LBUTTONUP) ++parent_up;
    if (msg == WM_NCLBUTTONDOWN) ++nc_down;
    if (msg == WM_NCLBUTTONUP) ++nc_up;
    if (msg == WM_COMMAND && LOWORD(wp) == 101 && HIWORD(wp) == BN_CLICKED &&
        reinterpret_cast<HWND>(lp) == input_button && input_button &&
        GetParent(input_button) == hwnd) {
        ++input_clicks;
        if (input_clicks == 1) {
            input_emit("SWCOMPAT_INPUT_BUTTON=CLICKED");
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int native_input_fixture(bool local_control = false) {
    WNDCLASSW wc = {};
    wc.lpfnWndProc = input_fixture_proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"SWCompatNativeInputFixture";
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    HWND hwnd = RegisterClassW(&wc) ? CreateWindowW(wc.lpszClassName,
        L"SWCOMPAT native input fixture", WS_OVERLAPPEDWINDOW,
        100, 100, 360, 280, nullptr, nullptr, wc.hInstance, nullptr) : nullptr;
    if (!hwnd) return 1;
    RECT r = {};
    if (!GetClientRect(hwnd, &r)) { DestroyWindow(hwnd); return 1; }
    input_button = CreateWindowW(L"BUTTON", L"Synthetic click",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        (r.right-180)/2, (r.bottom-100)/2, 180, 100,
        hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(101)), wc.hInstance, nullptr);
    if (!input_button) { DestroyWindow(hwnd); return 1; }
    original_button_proc = reinterpret_cast<WNDPROC>(SetWindowLongPtrW(
        input_button, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(input_button_proc)));
    if (!original_button_proc) { DestroyWindow(hwnd); return 1; }
    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);
    SetForegroundWindow(hwnd);
    DWORD owner = 0;
    if (!GetWindowThreadProcessId(hwnd, &owner) || owner != GetCurrentProcessId()) {
        DestroyWindow(hwnd); return 1;
    }
    if (local_control) {
        // Local standard-button behavior, not a native input delivery claim.
        SendMessageW(input_button, BM_CLICK, 0, 0);
        const bool ok = input_clicks == 1 && input_marker_ok;
        DestroyWindow(hwnd);
        input_emit(ok ? "SWCOMPAT_INPUT_LOCAL=PASS" : "SWCOMPAT_INPUT_LOCAL=FAIL");
        return ok && input_marker_ok ? 0 : 1;
    }
    input_emit("SWCOMPAT_INPUT_FIXTURE=READY");
    if (!input_marker_ok) { DestroyWindow(hwnd); return 1; }
    const ULONGLONG deadline = GetTickCount64() + 20000;
    ULONGLONG clicked_at = 0;
    while (GetTickCount64() < deadline && IsWindow(hwnd)) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (input_clicks && !clicked_at) clicked_at = GetTickCount64();
        if (clicked_at && GetTickCount64() - clicked_at >= 1000) break;
        Sleep(10);
    }
    const bool ok = IsWindow(hwnd) && input_clicks == 1 && input_marker_ok;
    // Fixed presence categories only; no positions, handles, titles or key data.
    char summary[96] = {};
    std::snprintf(summary, sizeof(summary), "SWCOMPAT_INPUT_MESSAGES=B%u%u_P%u%u_N%u%u_F%u",
        unsigned(button_down != 0), unsigned(button_up != 0),
        unsigned(parent_down != 0), unsigned(parent_up != 0),
        unsigned(nc_down != 0), unsigned(nc_up != 0),
        unsigned(GetForegroundWindow() == hwnd));
    input_emit(summary);
    DestroyWindow(hwnd);
    input_emit(ok && input_marker_ok ? "SWCOMPAT_INPUT_FIXTURE=PASS" : "SWCOMPAT_INPUT_FIXTURE=FAIL");
    return ok && input_marker_ok ? 0 : 1;
}

static int native_input_file_fixture(bool local_control) {
    // Caller supplies a fresh disposable working directory, never a vendor path.
    // CREATE_NEW rejects stale results. Wine stdout is not this protocol.
    input_marker_file = CreateFileW(L"swcompat-native-input-markers.txt",
        GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (input_marker_file == INVALID_HANDLE_VALUE) return 1;
    const int result = native_input_fixture(local_control);
    const bool closed = CloseHandle(input_marker_file) != FALSE;
    input_marker_file = INVALID_HANDLE_VALUE;
    return closed && input_marker_ok ? result : 1;
}


static const char *synthetic_uia_invoke(HWND button, DWORD expected) {
    DWORD owner = 0;
    if (!button || !IsWindow(button) ||
        !GetWindowThreadProcessId(button, &owner) || owner != expected)
        return "OWNER_REJECTED";
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) return "COM_FAILED";
    IUIAutomation *automation = nullptr;
    IUIAutomationElement *element = nullptr;
    IUIAutomationInvokePattern *invoke = nullptr;
    const char *result = "AUTOMATION_FAILED";
    do {
        hr = CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER,
                              IID_PPV_ARGS(&automation));
        if (FAILED(hr) || !automation) break;
        result = "ELEMENT_FAILED";
        hr = automation->ElementFromHandle(button, &element);
        if (FAILED(hr) || !element) break;
        int pid = 0, type = 0;
        result = "ELEMENT_PID_QUERY_FAILED";
        if (FAILED(element->get_CurrentProcessId(&pid))) break;
        result = "ELEMENT_PID_MISMATCH";
        if (static_cast<DWORD>(pid) != expected) break;
        result = "ELEMENT_TYPE_QUERY_FAILED";
        if (FAILED(element->get_CurrentControlType(&type))) break;
        result = "ELEMENT_TYPE_MISMATCH";
        if (type != UIA_ButtonControlTypeId) break;
        result = "ELEMENT_ENABLED_FAILED";
        BOOL enabled = FALSE;
        if (FAILED(element->get_CurrentIsEnabled(&enabled)) || !enabled) break;
        result = "INVOKE_UNAVAILABLE";
        hr = element->GetCurrentPatternAs(UIA_InvokePatternId, IID_PPV_ARGS(&invoke));
        if (FAILED(hr) || !invoke) break;
        owner = 0;
        result = "OWNER_CHANGED";
        if (!GetWindowThreadProcessId(button, &owner) || owner != expected) break;
        result = SUCCEEDED(invoke->Invoke()) ? "INVOKED" : "INVOKE_FAILED";
    } while (false);
    if (invoke) invoke->Release();
    if (element) element->Release();
    if (automation) automation->Release();
    CoUninitialize();
    return result;
}

// Only create and inspect our own exact synthetic child. No arbitrary
// handles, text, targets, vendor windows, credentials or installer actions.

static const char *synthetic_msaa_invoke(HWND button, DWORD expected) {
    DWORD owner = 0;
    if (!button || !IsWindow(button) ||
        !GetWindowThreadProcessId(button, &owner) || owner != expected)
        return "OWNER_REJECTED";
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) return "COM_FAILED";
    IAccessible *acc = nullptr;
    VARIANT self, role, state;
    VariantInit(&self); VariantInit(&role); VariantInit(&state);
    V_VT(&self) = VT_I4; V_I4(&self) = CHILDID_SELF;
    BSTR action = nullptr;
    const char *result = "ACCESSIBLE_FAILED";
    do {
        hr = AccessibleObjectFromWindow(button, OBJID_CLIENT, IID_IAccessible,
                                        reinterpret_cast<void **>(&acc));
        if (FAILED(hr) || !acc) break;
        HWND resolved = nullptr;
        result = "ACCESSIBLE_WINDOW_MISMATCH";
        if (FAILED(WindowFromAccessibleObject(acc, &resolved)) || resolved != button) break;
        result = "ROLE_QUERY_FAILED";
        if (FAILED(acc->get_accRole(self, &role)) || V_VT(&role) != VT_I4) break;
        result = "ROLE_MISMATCH";
        if (V_I4(&role) != ROLE_SYSTEM_PUSHBUTTON) break;
        result = "STATE_REJECTED";
        if (FAILED(acc->get_accState(self, &state)) || V_VT(&state) != VT_I4 ||
            (V_I4(&state) & (STATE_SYSTEM_UNAVAILABLE | STATE_SYSTEM_INVISIBLE))) break;
        result = "DEFAULT_ACTION_UNAVAILABLE";
        if (acc->get_accDefaultAction(self, &action) != S_OK ||
            !action || !SysStringLen(action)) break;
        owner = 0;
        result = "OWNER_CHANGED";
        if (!GetWindowThreadProcessId(button, &owner) || owner != expected) break;
        result = acc->accDoDefaultAction(self) == S_OK ? "INVOKED" : "INVOKE_FAILED";
    } while (false);
    SysFreeString(action);
    VariantClear(&role); VariantClear(&state);
    if (acc) acc->Release();
    CoUninitialize();
    return result;
}

static int native_input_uia_control(bool msaa = false) {
    wchar_t executable[32768] = {};
    DWORD length = GetModuleFileNameW(nullptr, executable, 32768);
    if (!length || length >= 32768) return 2;
    std::wstring command = L"\"" + std::wstring(executable) +
        L"\" --native-input-file-fixture";
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child = {};
    if (!CreateProcessW(executable, &command[0], nullptr, nullptr, FALSE, 0,
                        nullptr, nullptr, &startup, &child)) return 2;
    CloseHandle(child.hThread);
    const char *state = "FIXTURE_NOT_READY";
    bool negative = false;
    const ULONGLONG deadline = GetTickCount64() + 8000;
    while (GetTickCount64() < deadline &&
           WaitForSingleObject(child.hProcess, 0) == WAIT_TIMEOUT) {
        ChildIdentity id = {child.dwProcessId};
        if (!EnumWindows(find_child_identity, reinterpret_cast<LPARAM>(&id)) ||
            id.count != 1 || !responds_to_null(id.hwnd)) { Sleep(50); continue; }
        HWND button = GetDlgItem(id.hwnd, 101);
        DWORD owner = 0;
        if (!button || GetParent(button) != id.hwnd ||
            !GetWindowThreadProcessId(button, &owner) || owner != child.dwProcessId ||
            !IsWindowVisible(button) || !IsWindowEnabled(button)) { Sleep(50); continue; }
        auto invoke = msaa ? synthetic_msaa_invoke : synthetic_uia_invoke;
        negative = std::string(invoke(button, GetCurrentProcessId())) == "OWNER_REJECTED";
        if (!negative) { state = "NEGATIVE_FAILED"; break; }
        state = invoke(button, child.dwProcessId);
        break;
    }
    std::printf("SWCOMPAT_%s_WRONG_OWNER=%s\n", msaa ? "MSAA" : "UIA", negative ? "REJECTED" : "NOT_VERIFIED");
    std::printf("SWCOMPAT_%s_RESULT=%s\n", msaa ? "MSAA" : "UIA", state);
    std::fflush(stdout);
    DWORD code = 2;
    const DWORD waited = WaitForSingleObject(child.hProcess, 25000);
    if (waited == WAIT_OBJECT_0) GetExitCodeProcess(child.hProcess, &code);
    else {
        TerminateProcess(child.hProcess, 2);
        WaitForSingleObject(child.hProcess, 5000);
    }
    CloseHandle(child.hProcess);
    if (negative && std::string(state) == "INVOKED" && code == 0) return 0;
    return 1;
}


/* Actual provider negative controls on our own windows, not the controller's
 * pre-invocation filters. No vendor targets, arbitrary handles or input text. */
static bool msaa_rejected_action(HWND hwnd, bool require_unsupported, bool wrong_child) {
    IAccessible *acc = nullptr;
    if (FAILED(AccessibleObjectFromWindow(hwnd, OBJID_CLIENT, IID_IAccessible,
            reinterpret_cast<void **>(&acc))) || !acc) return false;
    HWND mapped = nullptr;
    VARIANT id; VariantInit(&id);
    V_VT(&id) = VT_I4; V_I4(&id) = wrong_child ? 999 : CHILDID_SELF;
    const bool identity = SUCCEEDED(WindowFromAccessibleObject(acc, &mapped)) && mapped == hwnd;
    HRESULT action = identity ? acc->accDoDefaultAction(id) : S_OK;
    acc->Release();
    // An unsupported style may have its own implemented default action on
    // genuine Windows; only test that restriction on the patched Wine proxy.
    return identity && (require_unsupported ? action == E_NOTIMPL : FAILED(action));
}

static int msaa_negative_controls(bool patched_wine) {
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return 1;
    HWND parent = CreateWindowExW(0, L"STATIC", L"SWCOMPAT MSAA negative fixture",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 320, 240,
        nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    HWND button = parent ? CreateWindowExW(0, L"BUTTON", L"Self-authored",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 20, 20, 120, 40,
        parent, reinterpret_cast<HMENU>(101), GetModuleHandleW(nullptr), nullptr) : nullptr;
    HWND other = parent ? CreateWindowExW(0, L"BUTTON", L"Checkbox",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 20, 80, 120, 40,
        parent, reinterpret_cast<HMENU>(102), GetModuleHandleW(nullptr), nullptr) : nullptr;
    bool disabled = false, hidden = false, invalid = false, style = false;
    if (button && other) {
        EnableWindow(button, FALSE);
        disabled = msaa_rejected_action(button, false, false);
        EnableWindow(button, TRUE);
        ShowWindow(button, SW_HIDE);
        hidden = msaa_rejected_action(button, false, false);
        ShowWindow(button, SW_SHOW);
        invalid = msaa_rejected_action(button, false, true);
        if (patched_wine) {
            style = msaa_rejected_action(other, true, false) &&
                SendMessageW(other, BM_GETCHECK, 0, 0) == BST_UNCHECKED;
        }
    }
    if (parent) DestroyWindow(parent);
    CoUninitialize();
    std::printf("SWCOMPAT_MSAA_DISABLED=%s\n", disabled ? "REJECTED" : "FAIL");
    std::printf("SWCOMPAT_MSAA_HIDDEN=%s\n", hidden ? "REJECTED" : "FAIL");
    std::printf("SWCOMPAT_MSAA_INVALID_CHILD=%s\n", invalid ? "REJECTED" : "FAIL");
    if (patched_wine) std::printf("SWCOMPAT_MSAA_UNSUPPORTED_STYLE=%s\n", style ? "REJECTED" : "FAIL");
    return disabled && hidden && invalid && (!patched_wine || style) ? 0 : 1;
}


static int msaa_census_control() {
    wchar_t executable[32768] = {};
    DWORD length = GetModuleFileNameW(nullptr, executable, 32768);
    if (!length || length >= 32768) return 2;
    std::wstring command = L"\"" + std::wstring(executable) +
        L"\" --native-input-file-fixture";
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child = {};
    if (!CreateProcessW(executable, &command[0], nullptr, nullptr, FALSE, 0,
                        nullptr, nullptr, &startup, &child)) return 2;
    CloseHandle(child.hThread);
    bool ok = false, negative = false;
    const ULONGLONG deadline = GetTickCount64() + 8000;
    while (GetTickCount64() < deadline &&
           WaitForSingleObject(child.hProcess, 0) == WAIT_TIMEOUT) {
        ChildIdentity id = {child.dwProcessId};
        if (!EnumWindows(find_child_identity, reinterpret_cast<LPARAM>(&id)) ||
            id.count != 1 || !responds_to_null(id.hwnd)) { Sleep(50); continue; }
        HWND button = GetDlgItem(id.hwnd, 101);
        if (!button || !IsWindowVisible(button) || !IsWindowEnabled(button)) {
            Sleep(50); continue;
        }
        auto denied = msaa_readonly_census(id.hwnd, GetCurrentProcessId());
        negative = !denied.complete && !denied.examined && !denied.mapped &&
            !denied.pushbuttons && !denied.enabled;
        auto observed = msaa_readonly_census(id.hwnd, child.dwProcessId);
        ok = observed.complete && observed.examined == 2 &&
            observed.mapped >= 1 && observed.pushbuttons == 1 && observed.enabled == 1;
        break;
    }
    DWORD code = 2;
    if (WaitForSingleObject(child.hProcess, 25000) == WAIT_OBJECT_0)
        GetExitCodeProcess(child.hProcess, &code);
    else {
        TerminateProcess(child.hProcess, 2);
        WaitForSingleObject(child.hProcess, 5000);
    }
    CloseHandle(child.hProcess);
    std::printf("SWCOMPAT_CENSUS_WRONG_OWNER=%s\n", negative ? "REJECTED" : "FAIL");
    std::printf("SWCOMPAT_CENSUS_FIXTURE=%s\n", ok ? "PASS" : "FAIL");
    return negative && ok && code == 1 ? 0 : 1;
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 2 && std::wcscmp(argv[1], L"--native-input-msaa-census-control") == 0)
        return msaa_census_control();
    if (argc == 2 && std::wcscmp(argv[1], L"--native-input-msaa-negative-wine") == 0)
        return msaa_negative_controls(true);
    if (argc == 2 && std::wcscmp(argv[1], L"--native-input-msaa-control") == 0)
        return native_input_uia_control(true);
    if (argc == 2 && std::wcscmp(argv[1], L"--native-input-uia-control") == 0)
        return native_input_uia_control();
    if (argc == 2 && std::wcscmp(argv[1], L"--native-input-file-local-control") == 0)
        return native_input_file_fixture(true);
    if (argc == 2 && std::wcscmp(argv[1], L"--native-input-file-fixture") == 0)
        return native_input_file_fixture(false);
    if (argc == 2 && std::wcscmp(argv[1], L"--native-input-local-control") == 0)
        return native_input_fixture(true);
    if (argc == 2 && std::wcscmp(argv[1], L"--native-input-fixture") == 0)
        return native_input_fixture();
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
