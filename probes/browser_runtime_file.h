#pragma once
// Compare live browser image file IDs with files in the standard installed
// WebView2 locations. This is a point-in-time file comparison, not a signature
// check or proof of the bytes mapped into a running process.
struct BrowserFileId {
    DWORD volume, high, low;
};

static bool browser_file_id(const wchar_t *path, BrowserFileId &id) {
    HANDLE file = CreateFileW(path, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info = {};
    const bool ok = GetFileInformationByHandle(file, &info) &&
        (info.nFileIndexHigh || info.nFileIndexLow) &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
    CloseHandle(file);
    if (ok) id = {info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow};
    return ok;
}

static bool browser_same_file(const BrowserFileId &a, const BrowserFileId &b) {
    return a.volume == b.volume && a.high == b.high && a.low == b.low;
}

static bool browser_process_file(HANDLE process, BrowserFileId &id) {
    wchar_t path[32768] = {};
    DWORD size = 32768;
    return QueryFullProcessImageNameW(process, 0, path, &size) &&
        size > 0 && size < 32768 && browser_file_id(path, id);
}

static bool browser_version_directory(const wchar_t *name) {
    unsigned parts = 1, digits = 0, length = 0;
    for (const wchar_t *p = name; *p; ++p) {
        if (++length > 64) return false;
        if (*p >= L'0' && *p <= L'9') { ++digits; continue; }
        if (*p != L'.' || !digits || ++parts > 4) return false;
        digits = 0;
    }
    return parts == 4 && digits != 0;
}

static bool browser_installed_files(std::vector<BrowserFileId> &files) {
    const wchar_t *roots[] = {
        L"C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application",
        L"C:\\Program Files\\Microsoft\\EdgeWebView\\Application"
    };
    unsigned entries = 0;
    for (const wchar_t *root : roots) {
        const std::wstring pattern = std::wstring(root) + L"\\*";
        WIN32_FIND_DATAW item = {};
        HANDLE search = FindFirstFileW(pattern.c_str(), &item);
        if (search == INVALID_HANDLE_VALUE) {
            const DWORD error = GetLastError();
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) continue;
            return false;
        }
        bool complete = true;
        do {
            if (++entries > 128) { complete = false; break; }
            if (!(item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                (item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                !browser_version_directory(item.cFileName)) continue;
            const std::wstring path = std::wstring(root) + L"\\" + item.cFileName + L"\\msedgewebview2.exe";
            BrowserFileId id = {};
            if (!browser_file_id(path.c_str(), id)) { complete = false; break; }
            if (std::none_of(files.begin(), files.end(), [&](const BrowserFileId &f) {
                    return browser_same_file(f, id); })) {
                if (files.size() >= 16) { complete = false; break; }
                files.push_back(id);
            }
        } while (FindNextFileW(search, &item));
        if (complete && GetLastError() != ERROR_NO_MORE_FILES) complete = false;
        FindClose(search);
        if (!complete) return false;
    }
    return true;
}

static const char *browser_runtime_file(HANDLE root) {
    ChainNode anchor = {};
    if (!read_chain_node(root, anchor)) return "UNAVAILABLE";
    std::vector<BrowserFileId> installed;
    if (!browser_installed_files(installed) || installed.empty()) return "REFERENCE_UNAVAILABLE";
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return "UNAVAILABLE";
    PROCESSENTRY32W item = {};
    item.dwSize = sizeof(item);
    std::vector<DWORD> candidates;
    bool complete = Process32FirstW(snapshot, &item) != FALSE;
    unsigned count = 0;
    if (complete) {
        do {
            if (++count > 8192) { complete = false; break; }
            if (!_wcsicmp(item.szExeFile, L"msedgewebview2.exe")) {
                if (candidates.size() >= 64) { complete = false; break; }
                candidates.push_back(item.th32ProcessID);
            }
        } while (Process32NextW(snapshot, &item));
        if (complete && GetLastError() != ERROR_NO_MORE_FILES) complete = false;
    }
    CloseHandle(snapshot);
    if (!complete) return "UNAVAILABLE";
    bool matched = false, other = false;
    const ULONGLONG deadline = GetTickCount64() + 3000;
    for (DWORD pid : candidates) {
        if (GetTickCount64() >= deadline) return "UNAVAILABLE";
        const char *scope = browser_descendant_snapshot(root, L"msedgewebview2.exe", pid);
        if (!std::strcmp(scope, "NOT_OBSERVED")) continue;
        if (std::strcmp(scope, "OBSERVED")) return "UNAVAILABLE";
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
        if (!process) return "UNAVAILABLE";
        ChainNode before = {}, after = {};
        BrowserFileId image = {};
        const bool valid = read_chain_node(process, before) && before.pid == pid &&
            browser_process_file(process, image) && read_chain_node(process, after) &&
            after.pid == before.pid && after.created == before.created &&
            !std::strcmp(browser_descendant_snapshot(root, L"msedgewebview2.exe", pid), "OBSERVED");
        CloseHandle(process);
        if (!valid) return "UNAVAILABLE";
        const bool same = std::any_of(installed.begin(), installed.end(),
            [&](const BrowserFileId &f) { return browser_same_file(f, image); });
        matched |= same; other |= !same;
    }
    ChainNode final_root = {};
    if (!read_chain_node(root, final_root) || final_root.pid != anchor.pid ||
        final_root.created != anchor.created) return "UNAVAILABLE";
    return matched && other ? "MIXED" : matched ? "SAME_INSTALLED_FILE" :
           other ? "OTHER_FILE" : "NOT_OBSERVED";
}

static bool browser_runtime_file_self_test() {
    wchar_t self[32768] = {}, other[32768] = {};
    const DWORD a = GetModuleFileNameW(nullptr, self, 32768);
    const DWORD b = GetModuleFileNameW(GetModuleHandleW(L"kernel32.dll"), other, 32768);
    BrowserFileId process = {}, same = {}, different = {};
    return a && a < 32768 && b && b < 32768 &&
        browser_process_file(GetCurrentProcess(), process) && browser_file_id(self, same) &&
        browser_file_id(other, different) && browser_same_file(process, same) &&
        !browser_same_file(process, different) && browser_version_directory(L"123.0.1.2") &&
        !browser_version_directory(L"123.0.1") && !browser_version_directory(L"..");
}
