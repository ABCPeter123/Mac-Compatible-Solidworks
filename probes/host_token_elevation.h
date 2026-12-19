#pragma once
// Read the elevation state of an already verified process. No token is modified.
#include <windows.h>
#include <cstring>

#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif

static const char *host_token_elevation(HANDLE process) {
    if (!process) return "UNAVAILABLE";
    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) return "UNAVAILABLE";
    TOKEN_ELEVATION elevation = {};
    DWORD size = 0;
    const BOOL ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size);
    CloseHandle(token);
    if (!ok || size != sizeof(elevation) || elevation.TokenIsElevated > 1) return "UNAVAILABLE";
    return elevation.TokenIsElevated ? "ELEVATED" : "NOT_ELEVATED";
}

static bool host_token_elevation_self_test() {
    return std::strcmp(host_token_elevation(nullptr), "UNAVAILABLE") == 0 &&
           std::strcmp(host_token_elevation(GetCurrentProcess()), "UNAVAILABLE") != 0;
}
