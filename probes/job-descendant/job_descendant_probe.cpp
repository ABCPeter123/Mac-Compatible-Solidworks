// Self-authored Windows Job Object control. No vendor media or external targets.
// Tests whether a child remains attributable after its immediate launcher exits.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

static std::wstring self_image() {
    wchar_t path[32768] = {};
    DWORD n = GetModuleFileNameW(nullptr, path, 32768);
    return n && n < 32768 ? std::wstring(path, n) : std::wstring();
}

static bool spawn(const std::wstring &image, const wchar_t *args, DWORD flags,
                  PROCESS_INFORMATION &process) {
    if (image.empty()) return false;
    std::wstring cmd = L"\"" + image + L"\" " + args;
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    return CreateProcessW(image.c_str(), &cmd[0], nullptr, nullptr, FALSE, flags,
                          nullptr, nullptr, &startup, &process) != FALSE;
}

static bool same_live_image(HANDLE process, const std::wstring &expected) {
    if (WaitForSingleObject(process, 0) != WAIT_TIMEOUT) return false;
    wchar_t path[32768] = {};
    DWORD n = 32768;
    FILETIME created = {}, exited = {}, kernel = {}, user = {};
    return QueryFullProcessImageNameW(process, 0, path, &n) && n &&
        !_wcsicmp(path, expected.c_str()) &&
        GetProcessTimes(process, &created, &exited, &kernel, &user) &&
        (created.dwLowDateTime || created.dwHighDateTime) &&
        WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
}

static int fixture_root(const std::wstring &image, unsigned count) {
    if (count < 1 || count > 2) return 2;
    for (unsigned i = 0; i < count; ++i) {
        PROCESS_INFORMATION p = {};
        if (!spawn(image, L"--leaf", 0, p)) return 1;
        CloseHandle(p.hThread);
        CloseHandle(p.hProcess);
    }
    return 0;
}

struct JobProcessList {
    DWORD assigned;
    DWORD listed;
    ULONG_PTR ids[32];
};

static const char *run_control(const std::wstring &image, unsigned expected) {
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (!job) return "CREATE_JOB";
    const char *failure = nullptr;
    auto fail = [&failure](const char *reason) { if (!failure) failure = reason; };
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
        fail("LIMIT_CONFIG");
    PROCESS_INFORMATION decoy = {}, root = {};
    std::vector<HANDLE> leaves;
    if (!failure && !spawn(image, L"--leaf", 0, decoy)) fail("SPAWN_DECOY");
    if (!failure) {
        BOOL inside = TRUE;
        if (!IsProcessInJob(decoy.hProcess, job, &inside) || inside) fail("DECOY_MEMBERSHIP");
    }
    if (!failure && !spawn(image, expected == 1 ? L"--root-one" : L"--root-two",
                            CREATE_SUSPENDED, root)) fail("SPAWN_ROOT");
    if (!failure && !AssignProcessToJobObject(job, root.hProcess)) fail("ASSIGN_JOB");
    if (!failure && ResumeThread(root.hThread) == static_cast<DWORD>(-1)) fail("RESUME_ROOT");
    if (!failure) {
        DWORD code = 1;
        if (WaitForSingleObject(root.hProcess, 10000) != WAIT_OBJECT_0 ||
            !GetExitCodeProcess(root.hProcess, &code) || code != 0) fail("ROOT_EXIT");
    }
    const ULONGLONG deadline = GetTickCount64() + 8000;
    while (!failure && leaves.empty() && GetTickCount64() < deadline) {
        JobProcessList list = {};
        if (!QueryInformationJobObject(job, JobObjectBasicProcessIdList, &list, sizeof(list), nullptr) ||
            list.listed > 32 || list.assigned != list.listed) { fail("QUERY_LIST"); break; }
        std::vector<HANDLE> found;
        for (DWORD i = 0; !failure && i < list.listed; ++i) {
            if (list.ids[i] == root.dwProcessId) continue;
            if (!list.ids[i] || list.ids[i] > MAXDWORD || list.ids[i] == decoy.dwProcessId) {
                fail("LIST_MEMBERSHIP"); break;
            }
            HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE |
                                   PROCESS_TERMINATE, FALSE, static_cast<DWORD>(list.ids[i]));
            if (!p) { fail("LEAF_OPEN"); break; }
            BOOL inside = FALSE;
            if (!IsProcessInJob(p, job, &inside)) {
                CloseHandle(p); fail("LEAF_JOB_QUERY"); break;
            }
            if (!inside) { CloseHandle(p); fail("LEAF_NOT_IN_JOB"); break; }
            if (!same_live_image(p, image)) { CloseHandle(p); fail("IMAGE_IDENTITY"); break; }
            found.push_back(p);
        }
        if (found.size() > expected) fail("EXCESS_LEAVES");
        if (!failure && found.size() == expected) leaves.swap(found);
        for (HANDLE p : found) CloseHandle(p);
        if (leaves.empty() && !failure) Sleep(50);
    }
    if (leaves.size() != expected) fail("COUNT_TIMEOUT");
    CloseHandle(job);
    for (HANDLE p : leaves) {
        if (WaitForSingleObject(p, 5000) != WAIT_OBJECT_0) {
            fail("CLOSE_CLEANUP");
            TerminateProcess(p, 1);
            WaitForSingleObject(p, 2000);
        }
        CloseHandle(p);
    }
    if (root.hProcess) {
        if (WaitForSingleObject(root.hProcess, 0) == WAIT_TIMEOUT) {
            fail("ROOT_CLEANUP");
            TerminateProcess(root.hProcess, 1);
            WaitForSingleObject(root.hProcess, 2000);
        }
        CloseHandle(root.hProcess);
    }
    if (root.hThread) CloseHandle(root.hThread);
    if (decoy.hProcess) {
        if (!TerminateProcess(decoy.hProcess, 1) ||
            WaitForSingleObject(decoy.hProcess, 5000) != WAIT_OBJECT_0) fail("DECOY_CLEANUP");
        CloseHandle(decoy.hProcess);
    }
    if (decoy.hThread) CloseHandle(decoy.hThread);
    return failure;
}

int wmain(int argc, wchar_t **argv) {
    const std::wstring image = self_image();
    if (argc == 2 && !std::wcscmp(argv[1], L"--leaf")) { Sleep(60000); return 0; }
    if (argc == 2 && !std::wcscmp(argv[1], L"--root-one")) return fixture_root(image, 1);
    if (argc == 2 && !std::wcscmp(argv[1], L"--root-two")) return fixture_root(image, 2);
    if (argc != 1 || image.empty()) return 2;
    if (const char *failure = run_control(image, 1)) {
        std::printf("SWCOMPAT_JOB_FAILURE=%s\n", failure); return 1;
    }
    if (const char *failure = run_control(image, 2)) {
        std::printf("SWCOMPAT_JOB_FAILURE=%s\n", failure); return 1;
    }
    puts("SWCOMPAT_JOB_DELEGATED_CONTROL=PASS");
    puts("SWCOMPAT_JOB_AMBIGUITY_CONTROL=PASS");
    puts("SWCOMPAT_JOB_CLOSE_CLEANUP_CONTROL=PASS");
    return 0;
}
