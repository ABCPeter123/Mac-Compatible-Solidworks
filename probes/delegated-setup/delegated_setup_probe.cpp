// Bounded, read-only observation of a private launch job.
// The only executable paths accepted for a real trial are fixed staged paths.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <array>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

using Digest = std::array<unsigned char, 32>;

static bool file_sha256(const std::wstring &path, Digest &out) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size = {};
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD object_size = 0, received = 0;
    std::vector<unsigned char> object;
    bool ok = GetFileSizeEx(file, &size) && size.QuadPart > 0 &&
        size.QuadPart <= 512LL * 1024 * 1024 &&
        BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0 &&
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_size),
                          sizeof(object_size), &received, 0) >= 0 &&
        received == sizeof(object_size) && object_size && object_size <= 65536;
    if (ok) {
        object.resize(object_size);
        ok = BCryptCreateHash(alg, &hash, object.data(), object_size, nullptr, 0, 0) >= 0;
    }
    unsigned char buffer[65536];
    while (ok) {
        DWORD count = 0;
        if (!ReadFile(file, buffer, sizeof(buffer), &count, nullptr)) { ok = false; break; }
        if (!count) break;
        if (BCryptHashData(hash, buffer, count, 0) < 0) ok = false;
    }
    if (ok) ok = BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0) >= 0;
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(file);
    return ok;
}

static std::wstring image_path(HANDLE process) {
    wchar_t path[32768] = {};
    DWORD size = 32768;
    if (!QueryFullProcessImageNameW(process, 0, path, &size) || !size || size >= 32768)
        return {};
    return std::wstring(path, size);
}
static std::wstring base_name(const std::wstring &path) {
    const auto i = path.find_last_of(L"\\/");
    return i == std::wstring::npos ? path : path.substr(i + 1);
}
// Used only to rule out unrelated job members when a live process does not
// expose its image path. A matching name never establishes identity.
static bool unrelated_process_name(HANDLE process, DWORD pid, const std::wstring &expected) {
    if (GetProcessId(process) != pid || WaitForSingleObject(process, 0) != WAIT_TIMEOUT) return false;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    bool unrelated = false;
    unsigned count = 0;
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (++count > 8192) break;
            if (entry.th32ProcessID == pid) {
                unrelated = _wcsicmp(entry.szExeFile, expected.c_str()) != 0;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return unrelated && WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
}
static std::wstring self_path() {
    wchar_t path[32768] = {};
    DWORD n = GetModuleFileNameW(nullptr, path, 32768);
    return n && n < 32768 ? std::wstring(path, n) : std::wstring();
}
static bool spawn(const std::wstring &path, const std::wstring &args, const wchar_t *cwd,
                  bool suspended, PROCESS_INFORMATION &pi) {
    if (path.empty() || path.find(L'"') != std::wstring::npos) return false;
    SECURITY_ATTRIBUTES sa = {sizeof(sa), nullptr, TRUE};
    HANDLE sink = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    if (sink == INVALID_HANDLE_VALUE) return false;
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<unsigned char> storage(size);
    auto list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    bool initialized = size && size <= 65536 &&
        InitializeProcThreadAttributeList(list, 1, 0, &size);
    bool ok = initialized && UpdateProcThreadAttribute(list, 0,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &sink, sizeof(sink), nullptr, nullptr);
    if (ok) {
        STARTUPINFOEXW startup = {};
        startup.StartupInfo.cb = sizeof(startup);
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = sink;
        startup.StartupInfo.hStdOutput = sink;
        startup.StartupInfo.hStdError = sink;
        startup.lpAttributeList = list;
        std::wstring command = L"\"" + path + L"\"" + (args.empty() ? L"" : L" " + args);
        ok = CreateProcessW(path.c_str(), &command[0], nullptr, nullptr, TRUE,
            EXTENDED_STARTUPINFO_PRESENT | (suspended ? CREATE_SUSPENDED : 0),
            nullptr, cwd, &startup.StartupInfo, &pi) != FALSE;
    }
    if (initialized) DeleteProcThreadAttributeList(list);
    CloseHandle(sink);
    return ok;
}

struct ProcessList {
    DWORD assigned;
    DWORD listed;
    ULONG_PTR ids[128];
};
struct Observation {
    const char *manager = "NOT_OBSERVED";
    const char *root_exit = "UNKNOWN";
    const char *cleanup = "UNVERIFIED";
    const char *failure = nullptr;
};

static Observation observe(const std::wstring &root_path, const std::wstring &root_args,
                           const std::wstring &expected_path, const wchar_t *cwd,
                           DWORD duration) {
    Observation out;
    Digest expected = {};
    if (!file_sha256(expected_path, expected)) { out.failure = "EXPECTED_HASH"; return out; }
    const std::wstring expected_name = base_name(expected_path);
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (!job) { out.failure = "CREATE_JOB"; return out; }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    PROCESS_INFORMATION root = {};
    std::vector<HANDLE> retained;
    std::vector<DWORD> retained_ids;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
        out.failure = "JOB_LIMIT";
    if (!out.failure && !spawn(root_path, root_args, cwd, true, root)) out.failure = "ROOT_START";
    if (!out.failure && !AssignProcessToJobObject(job, root.hProcess)) out.failure = "JOB_ASSIGN";
    if (!out.failure && ResumeThread(root.hThread) == static_cast<DWORD>(-1)) out.failure = "ROOT_RESUME";
    const ULONGLONG deadline = GetTickCount64() + duration;
    while (!out.failure && GetTickCount64() < deadline) {
        if (WaitForSingleObject(root.hProcess, 0) == WAIT_OBJECT_0) {
            DWORD code = 1;
            if (!GetExitCodeProcess(root.hProcess, &code)) { out.failure = "ROOT_STATUS"; break; }
            out.root_exit = code == 0 ? "ZERO" : "NONZERO";
        } else out.root_exit = "RUNNING";
        ProcessList list = {};
        if (!QueryInformationJobObject(job, JobObjectBasicProcessIdList, &list, sizeof(list), nullptr) ||
            list.listed > 128 || list.assigned != list.listed) {
            out.failure = "JOB_QUERY"; break;
        }
        for (DWORD i = 0; i < list.listed && !out.failure; ++i) {
            if (!list.ids[i] || list.ids[i] > MAXDWORD) { out.failure = "JOB_LIST"; break; }
            DWORD pid = static_cast<DWORD>(list.ids[i]);
            if (pid == root.dwProcessId) continue;
            bool seen = false;
            for (DWORD id : retained_ids) if (id == pid) seen = true;
            if (seen) continue;
            HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE, FALSE, pid);
            if (!process) {
                if (GetLastError() == ERROR_INVALID_PARAMETER) continue;
                out.failure = "PROCESS_OPEN"; break;
            }
            BOOL inside = FALSE;
            if (!IsProcessInJob(process, job, &inside) || !inside) {
                CloseHandle(process); out.failure = "PROCESS_MEMBERSHIP"; break;
            }
            std::wstring path = image_path(process);
            if (path.empty()) {
                bool ended = WaitForSingleObject(process, 0) == WAIT_OBJECT_0;
                bool unrelated = !ended && unrelated_process_name(process, pid, expected_name);
                CloseHandle(process);
                if (!ended && !unrelated) out.failure = "PROCESS_IMAGE";
                continue;
            }
            if (_wcsicmp(base_name(path).c_str(), expected_name.c_str())) { CloseHandle(process); continue; }
            Digest actual = {};
            if (!file_sha256(path, actual)) { CloseHandle(process); out.failure = "IMAGE_HASH"; break; }
            if (actual != expected || WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
                CloseHandle(process); continue;
            }
            retained.push_back(process);
            retained_ids.push_back(pid);
            out.manager = retained.size() == 1 ? "OBSERVED" : "AMBIGUOUS";
        }
        Sleep(100);
    }
    if (out.failure) out.manager = "UNAVAILABLE";
    CloseHandle(job);
    bool clean = true;
    for (HANDLE process : retained) {
        if (WaitForSingleObject(process, 5000) != WAIT_OBJECT_0) clean = false;
        CloseHandle(process);
    }
    if (root.hProcess) {
        if (WaitForSingleObject(root.hProcess, 5000) != WAIT_OBJECT_0) {
            clean = false;
            // The suspended root was created by this supervisor.
            TerminateProcess(root.hProcess, 1);
            WaitForSingleObject(root.hProcess, 2000);
        }
        CloseHandle(root.hProcess);
    }
    if (root.hThread) CloseHandle(root.hThread);
    out.cleanup = clean ? "HELD_PROCESSES_REAPED" : "UNVERIFIED";
    return out;
}

static int fixture_root(const std::wstring &self, unsigned count) {
    for (unsigned i = 0; i < count; ++i) {
        PROCESS_INFORMATION p = {};
        if (!spawn(self, L"--fixture-manager", nullptr, false, p)) return 1;
        CloseHandle(p.hThread);
        CloseHandle(p.hProcess);
    }
    return 0;
}
static bool self_test(const std::wstring &self) {
    PROCESS_INFORMATION decoy = {};
    if (!spawn(self, L"--fixture-manager", nullptr, false, decoy)) return false;
    Observation one = observe(self, L"--fixture-root-one", self, nullptr, 3500);
    Observation two = observe(self, L"--fixture-root-two", self, nullptr, 3500);
    bool decoy_ok = WaitForSingleObject(decoy.hProcess, 0) == WAIT_TIMEOUT;
    TerminateProcess(decoy.hProcess, 1);
    decoy_ok = decoy_ok && WaitForSingleObject(decoy.hProcess, 5000) == WAIT_OBJECT_0;
    CloseHandle(decoy.hProcess);
    CloseHandle(decoy.hThread);
    if (one.failure) std::printf("SWCOMPAT_DELEGATED_CONTROL_FAILURE=%s\n", one.failure);
    if (two.failure) std::printf("SWCOMPAT_DELEGATED_CONTROL_FAILURE=%s\n", two.failure);
    if (!one.failure && !two.failure) {
        std::printf("SWCOMPAT_DELEGATED_CONTROL_ONE=%s,%s,%s\n", one.manager, one.root_exit, one.cleanup);
        std::printf("SWCOMPAT_DELEGATED_CONTROL_TWO=%s,%s,%s\n", two.manager, two.root_exit, two.cleanup);
    }
    return decoy_ok && !one.failure && !two.failure &&
        !std::strcmp(one.manager, "OBSERVED") && !std::strcmp(two.manager, "AMBIGUOUS") &&
        !std::strcmp(one.root_exit, "ZERO") && !std::strcmp(two.root_exit, "ZERO") &&
        !std::strcmp(one.cleanup, "HELD_PROCESSES_REAPED") &&
        !std::strcmp(two.cleanup, "HELD_PROCESSES_REAPED");
}
int wmain(int argc, wchar_t **argv) {
    const std::wstring self = self_path();
    if (argc == 2 && !std::wcscmp(argv[1], L"--fixture-manager")) { Sleep(60000); return 0; }
    if (argc == 2 && !std::wcscmp(argv[1], L"--fixture-root-one")) return fixture_root(self, 1);
    if (argc == 2 && !std::wcscmp(argv[1], L"--fixture-root-two")) return fixture_root(self, 2);
    if (argc == 2 && !std::wcscmp(argv[1], L"--self-test")) {
        if (!self_test(self)) { puts("SWCOMPAT_DELEGATED_SETUP_CONTROL=FAIL"); return 1; }
        puts("SWCOMPAT_DELEGATED_SETUP_CONTROL=PASS"); return 0;
    }
    wchar_t enabled[8] = {}, actions[8] = {}, repo[128] = {}, ref[160] = {};
    if (argc != 2 || std::wcscmp(argv[1], L"--observe-staged-setup") ||
        GetEnvironmentVariableW(L"SWCOMPAT_PRIVATE_DELEGATED_OBSERVE", enabled, 8) != 1 ||
        enabled[0] != L'1' || GetEnvironmentVariableW(L"GITHUB_ACTIONS", actions, 8) != 4 ||
        std::wcscmp(actions, L"true") ||
        !GetEnvironmentVariableW(L"GITHUB_REPOSITORY", repo, 128) ||
        std::wcscmp(repo, L"ABCPeter123/Mac-Compatible-Solidworks") ||
        !GetEnvironmentVariableW(L"GITHUB_REF", ref, 160) ||
        std::wcscmp(ref, L"refs/heads/experiment/stage10-authentic-integrated")) return 2;
    Observation result = observe(L"C:\\swcompat-private-launch\\setup.exe", L"",
        L"C:\\swcompat-private-launch\\sldim\\sldim.exe", L"C:\\swcompat-private-launch", 20000);
    std::printf("SWCOMPAT_DELEGATED_MANAGER=%s\n", result.manager);
    std::printf("SWCOMPAT_DELEGATED_ROOT_EXIT=%s\n", result.root_exit);
    std::printf("SWCOMPAT_DELEGATED_HELD_CLEANUP=%s\n", result.cleanup);
    if (result.failure) std::printf("SWCOMPAT_DELEGATED_FAILURE=%s\n", result.failure);
    return result.failure || std::strcmp(result.cleanup, "HELD_PROCESSES_REAPED") ? 1 : 0;
}
