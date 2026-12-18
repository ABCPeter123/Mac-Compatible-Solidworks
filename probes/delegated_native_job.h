#pragma once
// Retain the exact staged manager in the setup job for the observation transaction.
#include <bcrypt.h>
#include <array>
#include <cstdint>
#include <cwchar>
#include <string>
#include <vector>

// A separate, bounded process retains the kill-on-close job while the
// launcher exits. It receives only the explicitly listed inherited handles.
struct JobLeaseHandle {
    HANDLE h = nullptr;
    JobLeaseHandle() = default;
    JobLeaseHandle(const JobLeaseHandle &) = delete;
    JobLeaseHandle &operator=(const JobLeaseHandle &) = delete;
    ~JobLeaseHandle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    void close() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); h = nullptr; }
};

static HANDLE job_lease_handle(const wchar_t *text) {
    if (!text || !*text) return nullptr;
    uintptr_t value = 0;
    for (const wchar_t *p = text; *p; ++p) {
        if (*p < L'0' || *p > L'9') return nullptr;
        const unsigned digit = static_cast<unsigned>(*p - L'0');
        if (value > (UINTPTR_MAX - digit) / 10) return nullptr;
        value = value * 10 + digit;
    }
    return value && value != UINTPTR_MAX ? reinterpret_cast<HANDLE>(value) : nullptr;
}

static DWORD WINAPI job_lease_watchdog(void *) {
    Sleep(90000);
    ExitProcess(1);
    return 1;
}

static int delegated_job_keeper(int argc, wchar_t **argv) {
    wchar_t enabled[4] = {}, launch[4] = {};
    if (argc != 6 ||
        GetEnvironmentVariableW(L"SWCOMPAT_PRIVATE_DELEGATED_BOUND", enabled, 4) != 1 || enabled[0] != L'1' ||
        GetEnvironmentVariableW(L"SWCOMPAT_PRIVATE_ROOT_LAUNCH", launch, 4) != 1 || launch[0] != L'1') return 2;
    HANDLE job = job_lease_handle(argv[2]), file = job_lease_handle(argv[3]);
    HANDLE control = job_lease_handle(argv[4]), ready = job_lease_handle(argv[5]);
    if (!job || !file || !control || !ready || job == file || job == control ||
        job == ready || file == control || file == ready || control == ready) return 2;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting = {};
    BY_HANDLE_FILE_INFORMATION file_info = {};
    if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &accounting, sizeof(accounting), nullptr) ||
        GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &file_info) ||
        GetFileType(control) != FILE_TYPE_PIPE || GetFileType(ready) != FILE_TYPE_PIPE) return 2;
    JobLeaseHandle watchdog;
    watchdog.h = CreateThread(nullptr, 0, job_lease_watchdog, nullptr, 0, nullptr);
    if (!watchdog.h) return 2;
    watchdog.close();
    DWORD count = 0;
    if (!WriteFile(ready, "K", 1, &count, nullptr) || count != 1) return 2;
    CloseHandle(ready);
    char release = 0;
    // EOF also releases the job if the host exits. The watchdog bounds a
    // stalled host or pipe. Closing the last job handle reaps the job.
    const BOOL received = ReadFile(control, &release, 1, &count, nullptr);
    CloseHandle(control);
    CloseHandle(job);
    CloseHandle(file);
    return received && count == 1 && release == 'D' ? 0 : 1;
}

static bool duplicate_job_lease_handle(HANDLE source, JobLeaseHandle &dest) {
    return source && source != INVALID_HANDLE_VALUE &&
        DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(), &dest.h, 0, TRUE, DUPLICATE_SAME_ACCESS);
}

static bool handoff_delegated_job(HANDLE job, HANDLE file, HANDLE control) {
    JobLeaseHandle job_copy, file_copy, control_copy, ready_read, ready_write, sink;
    SECURITY_ATTRIBUTES sa = {sizeof(sa), nullptr, TRUE};
    if (!duplicate_job_lease_handle(job, job_copy) || !duplicate_job_lease_handle(file, file_copy) ||
        !duplicate_job_lease_handle(control, control_copy) ||
        !CreatePipe(&ready_read.h, &ready_write.h, &sa, 0) ||
        !SetHandleInformation(ready_read.h, HANDLE_FLAG_INHERIT, 0)) return false;
    sink.h = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (sink.h == INVALID_HANDLE_VALUE) return false;
    wchar_t executable[32768] = {};
    DWORD size = GetModuleFileNameW(nullptr, executable, 32768);
    if (!size || size >= 32768 || std::wcschr(executable, L'"')) return false;
    auto number = [](HANDLE h) { return std::to_wstring(reinterpret_cast<uintptr_t>(h)); };
    std::wstring command = L"\"" + std::wstring(executable) + L"\" --owner-private-job-keeper " +
        number(job_copy.h) + L" " + number(file_copy.h) + L" " + number(control_copy.h) + L" " + number(ready_write.h);
    SIZE_T bytes = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
    if (!bytes) return false;
    std::vector<unsigned char> storage(bytes);
    auto list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(list, 1, 0, &bytes)) return false;
    HANDLE handles[] = {job_copy.h, file_copy.h, control_copy.h, ready_write.h, sink.h};
    bool configured = UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        handles, sizeof(handles), nullptr, nullptr) != FALSE;
    STARTUPINFOEXW startup = {};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = startup.StartupInfo.hStdOutput = startup.StartupInfo.hStdError = sink.h;
    startup.lpAttributeList = list;
    PROCESS_INFORMATION child = {};
    BOOL created = configured && CreateProcessW(executable, &command[0], nullptr, nullptr, TRUE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, nullptr, nullptr, &startup.StartupInfo, &child);
    DeleteProcThreadAttributeList(list);
    if (!created) return false;
    CloseHandle(child.hThread);
    ready_write.close();
    bool acknowledged = false;
    const ULONGLONG deadline = GetTickCount64() + 10000;
    while (GetTickCount64() < deadline && WaitForSingleObject(child.hProcess, 0) == WAIT_TIMEOUT) {
        DWORD available = 0, count = 0;
        if (!PeekNamedPipe(ready_read.h, nullptr, 0, nullptr, &available, nullptr)) break;
        if (available) {
            char response = 0;
            acknowledged = ReadFile(ready_read.h, &response, 1, &count, nullptr) && count == 1 && response == 'K';
            break;
        }
        Sleep(10);
    }
    if (!acknowledged) {
        TerminateProcess(child.hProcess, 1);
        WaitForSingleObject(child.hProcess, 5000);
    }
    CloseHandle(child.hProcess);
    return acknowledged;
}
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

// Self-authored process and job only. The keeper must preserve the job
// after the launcher closes its handle and reap it when released.
static bool delegated_job_lease_self_test() {
    JobLeaseHandle job, file, control_read, control_write, child_process, child_thread;
    job.h = CreateJobObjectW(nullptr, nullptr);
    if (!job.h) return false;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job.h, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
        !CreatePipe(&control_read.h, &control_write.h, nullptr, 0)) return false;
    wchar_t executable[32768] = {};
    DWORD size = GetModuleFileNameW(nullptr, executable, 32768);
    if (!size || size >= 32768 || std::wcschr(executable, L'"')) return false;
    file.h = CreateFileW(executable, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file.h == INVALID_HANDLE_VALUE) return false;
    std::wstring command = L"\"" + std::wstring(executable) + L"\" --owner-job-lease-fixture";
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child = {};
    if (!CreateProcessW(executable, &command[0], nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &child)) return false;
    child_process.h = child.hProcess;
    child_thread.h = child.hThread;
    if (!AssignProcessToJobObject(job.h, child_process.h) || ResumeThread(child_thread.h) == static_cast<DWORD>(-1)) {
        TerminateProcess(child_process.h, 1);
        WaitForSingleObject(child_process.h, 5000);
        return false;
    }
    const BOOL scope = SetEnvironmentVariableW(L"SWCOMPAT_PRIVATE_DELEGATED_BOUND", L"1") &&
                       SetEnvironmentVariableW(L"SWCOMPAT_PRIVATE_ROOT_LAUNCH", L"1");
    const bool handed = scope && handoff_delegated_job(job.h, file.h, control_read.h);
    SetEnvironmentVariableW(L"SWCOMPAT_PRIVATE_DELEGATED_BOUND", nullptr);
    SetEnvironmentVariableW(L"SWCOMPAT_PRIVATE_ROOT_LAUNCH", nullptr);
    if (!handed) return false;
    job.close();
    const bool retained = WaitForSingleObject(child_process.h, 1000) == WAIT_TIMEOUT;
    DWORD written = 0;
    const bool released = WriteFile(control_write.h, "D", 1, &written, nullptr) && written == 1;
    control_write.close();
    return retained && released && WaitForSingleObject(child_process.h, 5000) == WAIT_OBJECT_0;
}

struct DelegatedLaunch {
    HANDLE job = nullptr, setup = nullptr, locked_file = nullptr;
    bool handed_off = false;
    Digest expected = {};
    std::wstring expected_name;
    ~DelegatedLaunch() {
        if (job) CloseHandle(job);
        if (setup) { if (!handed_off) WaitForSingleObject(setup, 5000); CloseHandle(setup); }
        if (locked_file) CloseHandle(locked_file);
    }
    DelegatedLaunch() = default;
    DelegatedLaunch(const DelegatedLaunch &) = delete;
    DelegatedLaunch &operator=(const DelegatedLaunch &) = delete;
    bool handoff() {
        if (handed_off || !job || !locked_file || !handoff_delegated_job(job, locked_file, GetStdHandle(STD_INPUT_HANDLE))) return false;
        handed_off = true;
        return true;
    }
    bool prepare(const wchar_t *path) {
        expected_name = base_name(path);
        locked_file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL, nullptr);
        if (locked_file == INVALID_HANDLE_VALUE) { locked_file = nullptr; return false; }
        if (!file_sha256(path, expected)) return false;
        job = CreateJobObjectW(nullptr, nullptr);
        if (!job) return false;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        return SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) != FALSE;
    }
    // Return -1 for an incomplete or ambiguous census, 0 for no match, 1 for one.
    int scan(HANDLE &match) const {
        match = nullptr;
        struct List { DWORD assigned, listed; ULONG_PTR ids[128]; } list = {};
        if (!QueryInformationJobObject(job, JobObjectBasicProcessIdList, &list, sizeof(list), nullptr) ||
            list.listed > 128 || list.assigned != list.listed) return -1;
        for (DWORD i = 0; i < list.listed; ++i) {
            if (!list.ids[i] || list.ids[i] > MAXDWORD) goto invalid;
            DWORD pid = static_cast<DWORD>(list.ids[i]);
            HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION | SYNCHRONIZE, FALSE, pid);
            if (!p) {
                if (GetLastError() == ERROR_INVALID_PARAMETER) continue;
                goto invalid;
            }
            if (WaitForSingleObject(p, 0) != WAIT_TIMEOUT || GetProcessId(p) != pid) {
                CloseHandle(p); continue;
            }
            std::wstring path = image_path(p);
            if (path.empty()) {
                bool unrelated = unrelated_process_name(p, pid, expected_name);
                CloseHandle(p);
                if (unrelated) continue;
                goto invalid;
            }
            if (_wcsicmp(base_name(path).c_str(), expected_name.c_str())) { CloseHandle(p); continue; }
            Digest actual = {};
            bool hashed = file_sha256(path, actual);
            bool live = WaitForSingleObject(p, 0) == WAIT_TIMEOUT;
            if (!hashed && live) { CloseHandle(p); goto invalid; }
            if (!hashed || !live || actual != expected) { CloseHandle(p); continue; }
            BOOL member = FALSE;
            if (!IsProcessInJob(p, job, &member) || !member || match) {
                CloseHandle(p); goto invalid;
            }
            match = p;
        }
        return match ? 1 : 0;
    invalid:
        if (match) CloseHandle(match);
        match = nullptr;
        return -1;
    }
    bool attach(PROCESS_INFORMATION &initial, HANDLE &manager, DWORD &pid) {
        setup = initial.hProcess;
        if (!AssignProcessToJobObject(job, setup) || ResumeThread(initial.hThread) == static_cast<DWORD>(-1)) {
            TerminateProcess(setup, 1); WaitForSingleObject(setup, 5000); return false;
        }
        const ULONGLONG end = GetTickCount64() + 30000;
        while (GetTickCount64() < end) {
            HANDLE found = nullptr;
            int state = scan(found);
            if (state < 0) return false;
            if (state == 1) { manager = found; pid = GetProcessId(found); return pid != 0; }
            Sleep(100);
        }
        return false;
    }
    bool verify(HANDLE held) const {
        if (!held || WaitForSingleObject(held, 0) != WAIT_TIMEOUT) return false;
        HANDLE found = nullptr;
        if (scan(found) != 1) return false;
        FILETIME a = {}, b = {}, exit = {}, kernel = {}, user = {};
        bool same = GetProcessId(found) == GetProcessId(held) &&
            GetProcessTimes(found, &a, &exit, &kernel, &user) &&
            GetProcessTimes(held, &b, &exit, &kernel, &user) &&
            CompareFileTime(&a, &b) == 0 && WaitForSingleObject(held, 0) == WAIT_TIMEOUT;
        CloseHandle(found);
        return same;
    }
};
