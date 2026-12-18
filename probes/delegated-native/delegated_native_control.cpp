// Self-authored job and native identity control. No vendor media is used.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <string>

struct Handle {
    HANDLE h = nullptr;
    Handle() = default;
    explicit Handle(HANDLE value) : h(value) {}
    ~Handle() { close(); }
    void close() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); h = nullptr; }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
};
struct Node { ULONGLONG created; DWORD pid, reserved; };
struct Chain { Node nodes[8]; DWORD count; LONG native_pid; };
struct Request { Chain chain; ULONGLONG job, root, terminal; };
static_assert(sizeof(Chain) == 136 && sizeof(Request) == 160, "Private ABI");
using Query = LONG (WINAPI *)(ULONG, PVOID, ULONG, PULONG);

static std::wstring self_path() {
    wchar_t path[32768] = {};
    DWORD n = GetModuleFileNameW(nullptr, path, 32768);
    return n && n < 32768 ? std::wstring(path, n) : std::wstring();
}
static bool spawn(const std::wstring &path, const wchar_t *arg, bool suspended,
                  PROCESS_INFORMATION &pi) {
    if (path.empty() || path.find(L'"') != std::wstring::npos) return false;
    std::wstring cmd = L"\"" + path + L"\" " + arg;
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    return CreateProcessW(path.c_str(), &cmd[0], nullptr, nullptr, FALSE,
        suspended ? CREATE_SUSPENDED : 0, nullptr, nullptr, &si, &pi) != FALSE;
}
static int fixture(const std::wstring &path, const wchar_t *next) {
    PROCESS_INFORMATION pi = {};
    if (!spawn(path, next, false, pi)) return 1;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
static bool node_for(HANDLE p, Node &node) {
    FILETIME created = {}, exited = {}, kernel = {}, user = {};
    if (WaitForSingleObject(p, 0) != WAIT_TIMEOUT ||
        !GetProcessTimes(p, &created, &exited, &kernel, &user)) return false;
    node = {(static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime,
            GetProcessId(p), 0};
    return node.pid && node.created;
}
static HANDLE find_child(HANDLE job, DWORD parent) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return nullptr;
    PROCESSENTRY32W row = {};
    row.dwSize = sizeof(row);
    HANDLE found = nullptr;
    unsigned scanned = 0;
    bool ambiguous = false;
    if (Process32FirstW(snapshot, &row)) {
        do {
            if (++scanned > 8192) { ambiguous = true; break; }
            if (row.th32ParentProcessID != parent) continue;
            HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE, FALSE, row.th32ProcessID);
            BOOL member = FALSE;
            if (!p) continue;
            if (!IsProcessInJob(p, job, &member) || !member ||
                WaitForSingleObject(p, 0) != WAIT_TIMEOUT) { CloseHandle(p); continue; }
            if (found) { CloseHandle(p); ambiguous = true; break; }
            found = p;
        } while (Process32NextW(snapshot, &row));
    }
    CloseHandle(snapshot);
    if (ambiguous && found) { CloseHandle(found); found = nullptr; }
    return found;
}
static ULONGLONG value(HANDLE h) { return static_cast<ULONGLONG>(reinterpret_cast<uintptr_t>(h)); }
static LONG query(Query fn, Request request, LONG &native, ULONG size = sizeof(Request)) {
    ULONG length = 0;
    LONG status = fn(0x53574303u, &request, size, &length);
    native = request.chain.native_pid;
    if (!status && (length != sizeof(Request) || native <= 1)) return static_cast<LONG>(0xC000003Eu);
    return status;
}
static int control(const std::wstring &path, bool native_control) {
    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job.h || !SetInformationJobObject(job.h, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
        return 1;
    PROCESS_INFORMATION pi = {};
    if (!spawn(path, L"--setup", true, pi)) return 2;
    Handle setup(pi.hProcess), thread(pi.hThread);
    if (!AssignProcessToJobObject(job.h, setup.h) || ResumeThread(thread.h) == static_cast<DWORD>(-1)) {
        TerminateProcess(setup.h, 1);
        return 3;
    }
    DWORD setup_code = 1;
    if (WaitForSingleObject(setup.h, 15000) != WAIT_OBJECT_0 ||
        !GetExitCodeProcess(setup.h, &setup_code) || setup_code) return 4;
    Handle manager, worker, leaf;
    ULONGLONG deadline = GetTickCount64() + 15000;
    while (GetTickCount64() < deadline) {
        if (!manager.h) manager.h = find_child(job.h, pi.dwProcessId);
        if (manager.h && !worker.h) worker.h = find_child(job.h, GetProcessId(manager.h));
        if (worker.h && !leaf.h) leaf.h = find_child(job.h, GetProcessId(worker.h));
        if (leaf.h) break;
        Sleep(50);
    }
    if (!manager.h || !worker.h || !leaf.h) return 5;
    PROCESS_INFORMATION other = {};
    if (!spawn(path, L"--leaf", false, other)) return 6;
    Handle decoy(other.hProcess), decoy_thread(other.hThread);
    struct DecoyGuard {
        HANDLE h;
        ~DecoyGuard() { TerminateProcess(h, 1); WaitForSingleObject(h, 5000); }
    } decoy_guard{decoy.h};
    Node m = {}, w = {}, l = {}, d = {};
    if (!node_for(manager.h, m) || !node_for(worker.h, w) || !node_for(leaf.h, l) ||
        !node_for(decoy.h, d)) return 7;
    BOOL in_job = FALSE;
    if (!IsProcessInJob(decoy.h, job.h, &in_job) || in_job) return 8;
    if (!native_control) {
        puts("SWCOMPAT_JOB_TREE=PASS");
    } else {
        auto fn = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
        if (!fn) return 9;
        Request base = {};
        base.chain.nodes[0] = m; base.chain.nodes[1] = w; base.chain.nodes[2] = l;
        base.chain.count = 3;
        base.job = value(job.h); base.root = value(manager.h); base.terminal = value(leaf.h);
        LONG mapped = 0;
        if (query(fn, base, mapped) != 0 || mapped <= 1) { puts("SWCOMPAT_JOB_MAP_FAILURE=CHAIN"); return 10; }
        LONG leaf_native = mapped, manager_native = 0, worker_native = 0;
        Request single = base;
        single.chain = {}; single.chain.nodes[0] = m; single.chain.count = 1; single.terminal = single.root;
        if (query(fn, single, manager_native) != 0) { puts("SWCOMPAT_JOB_MAP_FAILURE=ROOT"); return 11; }
        single.chain.nodes[0] = w; single.root = value(worker.h); single.terminal = single.root;
        if (query(fn, single, worker_native) != 0) { puts("SWCOMPAT_JOB_MAP_FAILURE=WORKER"); return 12; }
        Request bad = base;
        Handle wrong_job(CreateJobObjectW(nullptr, nullptr));
        if (!wrong_job.h) return 13;
        bad.job = value(wrong_job.h);
        if (!query(fn, bad, mapped)) { puts("SWCOMPAT_JOB_MAP_FAILURE=WRONG_JOB"); return 14; }
        bad = base; bad.terminal = value(decoy.h); bad.chain.nodes[2] = d;
        if (!query(fn, bad, mapped)) { puts("SWCOMPAT_JOB_MAP_FAILURE=DECOY"); return 15; }
        bad = base; ++bad.chain.nodes[1].created;
        if (!query(fn, bad, mapped)) { puts("SWCOMPAT_JOB_MAP_FAILURE=TIME"); return 16; }
        bad = base; bad.chain.nodes[1] = l; bad.chain.nodes[2] = {}; bad.chain.count = 2;
        if (!query(fn, bad, mapped)) { puts("SWCOMPAT_JOB_MAP_FAILURE=PARENT"); return 17; }
        bad = base; bad.chain.nodes[1] = m;
        if (!query(fn, bad, mapped) || !query(fn, base, mapped, sizeof(Request) - 1)) {
            puts("SWCOMPAT_JOB_MAP_FAILURE=INVALID"); return 18;
        }
        if (manager_native == worker_native || manager_native == leaf_native || worker_native == leaf_native) {
            puts("SWCOMPAT_JOB_MAP_FAILURE=DISTINCT"); return 19;
        }
        // The host checks these while the three held processes are live.
        std::printf("SWCOMPAT_NATIVE_IDS=%ld,%ld,%ld\n", static_cast<long>(manager_native),
                    static_cast<long>(worker_native), static_cast<long>(leaf_native));
        std::fflush(stdout);
        if (std::getchar() != 'g') return 20;
        puts("SWCOMPAT_JOB_MAP=PASS");
    }
    job.close();
    if (WaitForSingleObject(manager.h, 5000) != WAIT_OBJECT_0 ||
        WaitForSingleObject(worker.h, 5000) != WAIT_OBJECT_0 ||
        WaitForSingleObject(leaf.h, 5000) != WAIT_OBJECT_0) return 21;
    puts("SWCOMPAT_JOB_CLEANUP=PASS");
    return 0;
}
int wmain(int argc, wchar_t **argv) {
    if (argc != 2) return 2;
    const auto path = self_path();
    if (!std::wcscmp(argv[1], L"--setup")) return fixture(path, L"--manager");
    if (!std::wcscmp(argv[1], L"--manager")) { if (fixture(path, L"--worker")) return 1; Sleep(60000); return 0; }
    if (!std::wcscmp(argv[1], L"--worker")) { if (fixture(path, L"--leaf")) return 1; Sleep(60000); return 0; }
    if (!std::wcscmp(argv[1], L"--leaf")) { Sleep(60000); return 0; }
    if (!std::wcscmp(argv[1], L"--tree-control")) return control(path, false);
    if (!std::wcscmp(argv[1], L"--map-control")) return control(path, true);
    if (!std::wcscmp(argv[1], L"--map-disabled")) {
        auto fn = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
        Request empty = {};
        ULONG length = 123;
        if (!fn || static_cast<ULONG>(fn(0x53574303u, &empty, sizeof(empty), &length)) != 0xC0000022u || length)
            return 1;
        puts("SWCOMPAT_JOB_MAP_DISABLED=PASS"); return 0;
    }
    return 2;
}
