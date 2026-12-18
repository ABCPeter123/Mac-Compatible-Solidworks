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
    std::wstring cmd = L"\\\"" + image + L"\\\" " + args;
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

static bool run_control(const std::wstring &image, unsigned expected) {
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (!job) return false;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    bool ok = SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                      &limits, sizeof(limits)) != FALSE;
    PROCESS_INFORMATION decoy = {}, root = {};
    std::vector<HANDLE> leaves;
    if (ok) ok = spawn(image, L"--leaf", 0, decoy);
    if (ok) {
        BOOL inside = TRUE;
        ok = IsProcessInJob(decoy.hProcess, job, &inside) && !inside;
    }
    if (ok) ok = spawn(image, expected == 1 ? L"--root-one" : L"--root-two",
                       CREATE_SUSPENDED, root);
    if (ok) ok = AssignProcessToJobObject(job, root.hProcess) != FALSE;
    if (ok) ok = ResumeThread(root.hThread) != static_cast<DWORD>(-1);
    if (ok) {
        DWORD code = 1;
        ok = WaitForSingleObject(root.hProcess, 10000) == WAIT_OBJECT_0 &&
             GetExitCodeProcess(root.hProcess, &code) && code == 0;
    }
    // Poll only this unnamed job. The exited root may briefly remain listed.
    const ULONGLONG deadline = GetTickCount64() + 8000;
    while (ok && leaves.empty() && GetTickCount64() < deadline) {
        JobProcessList list = {};
        if (!QueryInformationJobObject(job, JobObjectBasicProcessIdList,
                                        &list, sizeof(list), nullptr) ||
            list.listed > 32 || list.assigned != list.listed) {
            ok = false;
            break;
        }
        std::vector<HANDLE> found;
        bool valid = true;
        for (DWORD i = 0; i < list.listed; ++i) {
            if (list.ids[i] == root.dwProcessId) continue;
            if (!list.ids[i] || list.ids[i] > MAXDWORD || list.ids[i] == decoy.dwProcessId) {
                valid = false; break;
            }
            HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE |
                                   PROCESS_TERMINATE, FALSE, static_cast<DWORD>(list.ids[i]));
            BOOL inside = FALSE;
            if (!p || !IsProcessInJob(p, job, &inside) || !inside || !same_live_image(p, image)) {
                if (p) CloseHandle(p);
                valid = false; break;
            }
            found.push_back(p);
        }
        if (!valid || found.size() > expected) ok = false;
        if (ok && found.size() == expected) leaves.swap(found);
        for (HANDLE p : found) CloseHandle(p);
        if (leaves.empty() && ok) Sleep(50);
    }
    if (leaves.size() != expected) ok = false;
    // Closing the private job should terminate its still-live fixture leaves.
    CloseHandle(job);
    for (HANDLE p : leaves) {
        if (WaitForSingleObject(p, 5000) != WAIT_OBJECT_0) {
            ok = false;
            TerminateProcess(p, 1);
            WaitForSingleObject(p, 2000);
        }
        CloseHandle(p);
    }
    if (root.hProcess) {
        if (WaitForSingleObject(root.hProcess, 0) == WAIT_TIMEOUT) {
            ok = false;
            TerminateProcess(root.hProcess, 1);
            WaitForSingleObject(root.hProcess, 2000);
        }
        CloseHandle(root.hProcess);
    }
    if (root.hThread) CloseHandle(root.hThread);
    if (decoy.hProcess) {
        if (!TerminateProcess(decoy.hProcess, 1) ||
            WaitForSingleObject(decoy.hProcess, 5000) != WAIT_OBJECT_0) ok = false;
        CloseHandle(decoy.hProcess);
    }
    if (decoy.hThread) CloseHandle(decoy.hThread);
    return ok;
}

int wmain(int argc, wchar_t **argv) {
    const std::wstring image = self_image();
    if (argc == 2 && !std::wcscmp(argv[1], L"--leaf")) { Sleep(60000); return 0; }
    if (argc == 2 && !std::wcscmp(argv[1], L"--root-one")) return fixture_root(image, 1);
    if (argc == 2 && !std::wcscmp(argv[1], L"--root-two")) return fixture_root(image, 2);
    if (argc != 1 || image.empty()) return 2;
    if (!run_control(image, 1)) { puts("SWCOMPAT_JOB_DELEGATED_CONTROL=FAIL"); return 1; }
    if (!run_control(image, 2)) { puts("SWCOMPAT_JOB_AMBIGUITY_CONTROL=FAIL"); return 1; }
    puts("SWCOMPAT_JOB_DELEGATED_CONTROL=PASS");
    puts("SWCOMPAT_JOB_AMBIGUITY_CONTROL=PASS");
    puts("SWCOMPAT_JOB_CLOSE_CLEANUP_CONTROL=PASS");
    return 0;
}
