// Self-authored local resources for the synthetic WebView2 origin control.
// No vendor files, network requests or security settings are involved.
#pragma once
#include <windows.h>
#include <string>
#include <cstring>
#include <initializer_list>

class SyntheticLocalAssets {
    std::wstring directory;
    bool owned = false;
    bool write_file(const wchar_t *name, const char *content) {
        std::wstring path = directory + L"\\" + name;
        HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                  CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) return false;
        DWORD written = 0, size = static_cast<DWORD>(std::strlen(content));
        bool ok = WriteFile(file, content, size, &written, nullptr) && written == size;
        CloseHandle(file);
        return ok;
    }
public:
    ~SyntheticLocalAssets() {
        if (!owned) return;
        for (const wchar_t *name : {L"page.html", L"style.css", L"script.js"}) {
            std::wstring path = directory + L"\\" + name;
            DeleteFileW(path.c_str());
        }
        RemoveDirectoryW(directory.c_str());
    }
    bool create() {
        wchar_t temp[MAX_PATH + 1] = {};
        DWORD size = GetTempPathW(MAX_PATH, temp);
        if (!size || size >= MAX_PATH) return false;
        directory = temp;
        directory += L"swcompat-webview2-assets-" + std::to_wstring(GetCurrentProcessId());
        if (!CreateDirectoryW(directory.c_str(), nullptr)) return false;
        owned = true;
        return write_file(L"page.html",
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<link rel='stylesheet' href='style.css'></head><body>"
            "<div id='swcompat-marker'>render-test</div><script src='script.js'></script></body></html>") &&
            write_file(L"style.css",
            "html,body{margin:0;width:100%;height:100%;background:rgb(19,83,147)}"
            "#swcompat-marker{position:absolute;left:25%;top:25%;width:50%;height:50%;"
            "background:rgb(29,205,91)}") &&
            write_file(L"script.js", "document.documentElement.dataset.swcompat='ready';");
    }
    const wchar_t *folder() const { return directory.c_str(); }
    bool file_url(std::wstring &url) const {
        HMODULE shell = LoadLibraryW(L"shlwapi.dll");
        if (!shell) return false;
        using Convert = HRESULT (WINAPI *)(LPCWSTR, LPWSTR, DWORD *, DWORD);
        auto convert = reinterpret_cast<Convert>(GetProcAddress(shell, "UrlCreateFromPathW"));
        wchar_t buffer[2048] = {};
        DWORD length = 2048;
        std::wstring path = directory + L"\\page.html";
        HRESULT hr = convert ? convert(path.c_str(), buffer, &length, 0) : E_FAIL;
        FreeLibrary(shell);
        if (FAILED(hr)) return false;
        url = buffer;
        return true;
    }
};
