#pragma once
// Fixed, per-application WebView2 policy for a disposable Wine diagnostic.
// This helper cannot change native Windows policy or accept arbitrary flags.
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <cwchar>

static int webview2_policy_registry(int argc, char **argv) {
    const char *status = "INVALID";
    if (argc != 5) {
        std::puts("SWCOMPAT_WV2_POLICY_REGISTRY=INVALID");
        return 1;
    }
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll || !GetProcAddress(ntdll, "wine_get_version")) {
        std::puts("SWCOMPAT_WV2_POLICY_REGISTRY=NON_WINE");
        return 1;
    }
    const wchar_t *name = nullptr, *value = nullptr;
    if (!std::strcmp(argv[3], "control-base")) {
        name = L"webview2_render_probe.exe"; value = L"--enable-automation";
    } else if (!std::strcmp(argv[3], "control-test")) {
        name = L"webview2_render_probe.exe";
        value = L"--enable-automation --disable-accelerated-2d-canvas";
    } else if (!std::strcmp(argv[3], "installer")) {
        name = L"sldim.exe";
        value = L"--disable-accelerated-2d-canvas --disable-background-timer-throttling "
                L"--disable-renderer-backgrounding --disable-backgrounding-occluded-windows";
    }
    REGSAM view = 0;
    if (!std::strcmp(argv[4], "32")) view = KEY_WOW64_32KEY;
    else if (!std::strcmp(argv[4], "64")) view = KEY_WOW64_64KEY;
    if (!name || !view) {
        std::puts("SWCOMPAT_WV2_POLICY_REGISTRY=INVALID");
        return 1;
    }
    const wchar_t *path = L"Software\\Policies\\Microsoft\\Edge\\WebView2\\AdditionalBrowserArguments";
    const bool query = !std::strcmp(argv[2], "status");
    const bool set = !std::strcmp(argv[2], "set");
    const bool remove = !std::strcmp(argv[2], "remove");
    const bool verify = !std::strcmp(argv[2], "verify");
    if (!query && !set && !remove && !verify) {
        std::puts("SWCOMPAT_WV2_POLICY_REGISTRY=INVALID");
        return 1;
    }
    HKEY key = nullptr;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_QUERY_VALUE | KEY_SET_VALUE | view, &key);
    if (rc == ERROR_FILE_NOT_FOUND && set) {
        rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, nullptr, 0,
                             KEY_QUERY_VALUE | KEY_SET_VALUE | view, nullptr, &key, nullptr);
    }
    if (rc == ERROR_FILE_NOT_FOUND && query) status = "ABSENT";
    else if (rc == ERROR_FILE_NOT_FOUND && verify) status = "MISSING";
    else if (rc != ERROR_SUCCESS) status = "ACCESS_FAILED";
    else {
        DWORD type = 0, bytes = 0;
        rc = RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes);
        if (rc == ERROR_FILE_NOT_FOUND) {
            if (query) status = "ABSENT";
            else if (verify || remove) status = "MISSING";
            else {
                const DWORD size = static_cast<DWORD>((std::wcslen(value) + 1) * sizeof(wchar_t));
                status = RegSetValueExW(key, name, 0, REG_SZ,
                    reinterpret_cast<const BYTE *>(value), size) == ERROR_SUCCESS ? "SET" : "WRITE_FAILED";
            }
        } else if (rc != ERROR_SUCCESS) status = "READ_FAILED";
        else if (query || set) status = "PRESENT";
        else {
            wchar_t data[512] = {};
            DWORD capacity = sizeof(data);
            const DWORD expected = static_cast<DWORD>((std::wcslen(value) + 1) * sizeof(wchar_t));
            rc = RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE *>(data), &capacity);
            if (rc != ERROR_SUCCESS || type != REG_SZ || capacity != expected ||
                std::memcmp(data, value, expected) != 0) status = "MISMATCH";
            else if (verify) status = "MATCH";
            else status = RegDeleteValueW(key, name) == ERROR_SUCCESS ? "REMOVED" : "REMOVE_FAILED";
        }
        RegCloseKey(key);
    }
    std::printf("SWCOMPAT_WV2_POLICY_REGISTRY=%s\n", status);
    return (!std::strcmp(status, "ABSENT") || !std::strcmp(status, "PRESENT") ||
            !std::strcmp(status, "SET") || !std::strcmp(status, "MATCH") ||
            !std::strcmp(status, "REMOVED")) ? 0 : 1;
}
