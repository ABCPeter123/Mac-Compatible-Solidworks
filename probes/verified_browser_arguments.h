#pragma once
// Read only fixed switches from an installed, ancestry-verified browser.
// File IDs are a point-in-time disk comparison. No process memory or command
// lines leave this helper, and no additional privileges are enabled.
static const char *verified_browser_arguments(HANDLE root) {
    ChainNode anchor = {};
    std::vector<BrowserFileId> installed;
    if (!read_chain_node(root, anchor) || !browser_installed_files(installed) || installed.empty())
        return "UNAVAILABLE";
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
    const ULONGLONG deadline = GetTickCount64() + 3000;
    bool found = false, mixed = false;
    unsigned first = 0;
    for (DWORD pid : candidates) {
        if (GetTickCount64() >= deadline) return "UNAVAILABLE";
        const char *scope = browser_descendant_snapshot(root, L"msedgewebview2.exe", pid);
        if (!std::strcmp(scope, "NOT_OBSERVED")) continue;
        if (std::strcmp(scope, "OBSERVED")) return "UNAVAILABLE";
        HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, pid);
        if (!process) return "UNAVAILABLE";
        ChainNode before = {}, after = {};
        BrowserFileId image = {};
        const bool bound = read_chain_node(process, before) && before.pid == pid &&
            browser_process_file(process, image) &&
            !std::strcmp(browser_descendant_snapshot(root, L"msedgewebview2.exe", pid), "OBSERVED");
        const bool same = bound && std::any_of(installed.begin(), installed.end(),
            [&](const BrowserFileId &f) { return browser_same_file(f, image); });
        if (!bound || !same) {
            CloseHandle(process);
            return bound ? "OTHER_FILE" : "UNAVAILABLE";
        }
        BrowserArgumentEvidence evidence = inspect_browser_arguments(process);
        BrowserFileId after_image = {};
        const bool stable = read_chain_node(process, after) && after.pid == before.pid &&
            after.created == before.created && browser_process_file(process, after_image) &&
            browser_same_file(image, after_image) &&
            !std::strcmp(browser_descendant_snapshot(root, L"msedgewebview2.exe", pid), "OBSERVED");
        CloseHandle(process);
        if (!stable || !evidence.complete) return "UNAVAILABLE";
        if (evidence.subprocess) continue;
        if (!found) { found = true; first = evidence.switches; }
        else if (first != evidence.switches) mixed = true;
    }
    ChainNode final_root = {};
    if (!read_chain_node(root, final_root) || final_root.pid != anchor.pid ||
        final_root.created != anchor.created) return "UNAVAILABLE";
    if (!found) return "NOT_OBSERVED";
    if (mixed) return "MIXED";
    return first == 15 ? "ALL_PRESENT" : first == 0 ? "NONE_PRESENT" : "PARTIAL";
}
