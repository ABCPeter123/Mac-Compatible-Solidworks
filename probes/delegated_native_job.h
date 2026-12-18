#pragma once
// Retain the exact staged manager in the setup job for the observation transaction.
#include <bcrypt.h>
#include <array>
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

struct DelegatedLaunch {
    HANDLE job = nullptr, setup = nullptr, locked_file = nullptr;
    Digest expected = {};
    std::wstring expected_name;
    ~DelegatedLaunch() {
        if (job) CloseHandle(job);
        if (setup) { WaitForSingleObject(setup, 5000); CloseHandle(setup); }
        if (locked_file) CloseHandle(locked_file);
    }
    DelegatedLaunch() = default;
    DelegatedLaunch(const DelegatedLaunch &) = delete;
    DelegatedLaunch &operator=(const DelegatedLaunch &) = delete;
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
