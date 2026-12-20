#pragma once
// Inspect only fixed rendering switches in the command line of a caller-verified
// process. Never return, print or persist the command line. No privileges are
// enabled and an inaccessible or unsupported process remains unverified.
#if defined(_WIN64)
#include <windows.h>
#include <winternl.h>
#include <shellapi.h>
#include <cstddef>
#include <cstdint>
#include <cwchar>
#include <vector>

struct BrowserArgumentEvidence {
    bool complete = false;
    bool subprocess = false;
    unsigned switches = 0;
};

static bool read_browser_field(HANDLE process, uintptr_t address, void *out, SIZE_T size) {
    if (!address || !out || !size || address > UINTPTR_MAX - size) return false;
    SIZE_T copied = 0;
    return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), out, size, &copied) &&
           copied == size;
}

struct BrowserRemoteString32 {
    USHORT length, maximum;
    uint32_t buffer;
};
static_assert(sizeof(BrowserRemoteString32) == 8, "Unexpected 32-bit string layout");

struct BrowserCommandBuffer {
    std::vector<wchar_t> data;
    ~BrowserCommandBuffer() {
        if (!data.empty()) SecureZeroMemory(data.data(), data.size() * sizeof(wchar_t));
    }
};

static BrowserArgumentEvidence inspect_browser_arguments(HANDLE process) {
    BrowserArgumentEvidence result = {};
    using QueryProcess = LONG (NTAPI *)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto query = ntdll ? reinterpret_cast<QueryProcess>(
        GetProcAddress(ntdll, "NtQueryInformationProcess")) : nullptr;
    if (!query || !process || WaitForSingleObject(process, 0) != WAIT_TIMEOUT) return result;

    ULONG_PTR wow_peb = 0;
    if (query(process, static_cast<PROCESSINFOCLASS>(26), &wow_peb, sizeof(wow_peb), nullptr) < 0)
        return result;
    uintptr_t address = 0;
    USHORT length = 0, maximum = 0;
    if (wow_peb) {
        // PEB32.ProcessParameters and RTL_USER_PROCESS_PARAMETERS32.CommandLine.
        uint32_t parameters = 0;
        BrowserRemoteString32 command = {};
        if (!read_browser_field(process, wow_peb + 0x10, &parameters, sizeof(parameters)) ||
            !parameters || !read_browser_field(process, static_cast<uintptr_t>(parameters) + 0x40,
                                               &command, sizeof(command))) return result;
        address = command.buffer;
        length = command.length;
        maximum = command.maximum;
    } else {
        PROCESS_BASIC_INFORMATION basic = {};
        PVOID parameters = nullptr;
        UNICODE_STRING command = {};
        if (query(process, ProcessBasicInformation, &basic, sizeof(basic), nullptr) < 0 ||
            !basic.PebBaseAddress ||
            !read_browser_field(process, reinterpret_cast<uintptr_t>(basic.PebBaseAddress) +
                offsetof(PEB, ProcessParameters), &parameters, sizeof(parameters)) ||
            !parameters || !read_browser_field(process, reinterpret_cast<uintptr_t>(parameters) +
                offsetof(RTL_USER_PROCESS_PARAMETERS, CommandLine), &command, sizeof(command)))
            return result;
        address = reinterpret_cast<uintptr_t>(command.Buffer);
        length = command.Length;
        maximum = command.MaximumLength;
    }
    if (!address || !length || (length & 1) || length > maximum || length > 65532) return result;
    BrowserCommandBuffer command;
    command.data.resize(length / sizeof(wchar_t) + 1, L'\0');
    if (!read_browser_field(process, address, command.data.data(), length) ||
        std::wmemchr(command.data.data(), L'\0', length / sizeof(wchar_t))) return result;
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(command.data.data(), &argc);
    if (!argv || argc < 1) return result;
    const wchar_t *fixed[] = {
        L"--disable-accelerated-2d-canvas",
        L"--disable-background-timer-throttling",
        L"--disable-renderer-backgrounding",
        L"--disable-backgrounding-occluded-windows"
    };
    if (argc <= 4096) {
        for (int i = 1; i < argc; ++i) {
            if (!std::wcscmp(argv[i], L"--type") || !std::wcsncmp(argv[i], L"--type=", 7))
                result.subprocess = true;
            for (unsigned j = 0; j < 4; ++j)
                if (!std::wcscmp(argv[i], fixed[j])) result.switches |= 1u << j;
        }
    }
    for (int i = 0; i < argc; ++i) SecureZeroMemory(argv[i], std::wcslen(argv[i]) * sizeof(wchar_t));
    LocalFree(argv);
    if (WaitForSingleObject(process, 0) != WAIT_TIMEOUT) return {};
    result.complete = true;
    return result;
}
#endif
