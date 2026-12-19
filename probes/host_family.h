#pragma once
// Bounded, case-insensitive hints from module basenames and window classes.
// These hints do not establish which WebView2 controller an application uses.
#include <cwchar>

inline wchar_t host_ascii_lower(wchar_t c) {
    return c >= L'A' && c <= L'Z' ? c + (L'a' - L'A') : c;
}

inline bool host_name_equals(const wchar_t *s, const wchar_t *name) {
    if (!s || !name) return false;
    while (*s && *name && host_ascii_lower(*s) == host_ascii_lower(*name)) { ++s; ++name; }
    return !*s && !*name;
}

inline bool host_name_starts(const wchar_t *s, const wchar_t *prefix) {
    if (!s || !prefix) return false;
    while (*prefix && *s && host_ascii_lower(*s) == host_ascii_lower(*prefix)) { ++s; ++prefix; }
    return !*prefix;
}

// Independent bits preserve mixed hosts and avoid treating absence as proof.
inline unsigned host_module_family(const wchar_t *name) {
    if (host_name_equals(name,L"clr.dll") || host_name_equals(name,L"mscorwks.dll")) return 1;
    if (host_name_equals(name,L"wpfgfx_v0400.dll") || host_name_equals(name,L"PresentationNative_v0400.dll") ||
        host_name_equals(name,L"PresentationFramework.dll") || host_name_equals(name,L"PresentationCore.dll") ||
        host_name_equals(name,L"PresentationFramework.ni.dll") || host_name_equals(name,L"PresentationCore.ni.dll")) return 2;
    if (host_name_equals(name,L"System.Windows.Forms.dll") || host_name_equals(name,L"System.Windows.Forms.ni.dll")) return 4;
    if (host_name_equals(name,L"Microsoft.Web.WebView2.Wpf.dll")) return 8;
    if (host_name_equals(name,L"Microsoft.Web.WebView2.WinForms.dll")) return 16;
    if (host_name_equals(name,L"Qt5Core.dll") || host_name_equals(name,L"Qt6Core.dll")) return 32;
    if (host_name_equals(name,L"mfc140u.dll") || host_name_equals(name,L"mfc140.dll") ||
        host_name_equals(name,L"mfc120u.dll") || host_name_equals(name,L"mfc120.dll") ||
        host_name_equals(name,L"mfc110u.dll") || host_name_equals(name,L"mfc110.dll") ||
        host_name_equals(name,L"mfc100u.dll") || host_name_equals(name,L"mfc100.dll")) return 64;
    return 0;
}

inline const char *host_window_family(const wchar_t *name) {
    if (!name || !*name) return "UNAVAILABLE";
    if (host_name_starts(name,L"HwndWrapper[")) return "WPF";
    if (host_name_starts(name,L"WindowsForms10.")) return "WINFORMS";
    if (host_name_starts(name,L"Qt5") || host_name_starts(name,L"Qt6")) return "QT";
    if (host_name_starts(name,L"Afx:") || host_name_starts(name,L"AfxWnd")) return "MFC";
    return "OTHER";
}

inline bool host_family_self_test() {
    struct ModuleCase { const wchar_t *name; unsigned expected; };
    const ModuleCase modules[] = {
        {L"CLR.DLL",1}, {L"mscorwks.dll",1}, {L"wpfgfx_v0400.dll",2},
        {L"PresentationCore.ni.dll",2}, {L"System.Windows.Forms.dll",4},
        {L"Microsoft.Web.WebView2.Wpf.dll",8}, {L"Microsoft.Web.WebView2.WinForms.dll",16},
        {L"Qt6Core.dll",32}, {L"mfc140u.dll",64}, {L"notclr.dll",0},
        {L"clr.dll.backup",0}, {L"WebView2Loader.dll",0}, {nullptr,0}
    };
    for (const auto &entry : modules) if (host_module_family(entry.name) != entry.expected) return false;
    struct WindowCase { const wchar_t *name; const char *expected; };
    const WindowCase windows[] = {
        {L"HwndWrapper[fixture]","WPF"}, {L"windowsforms10.fixture","WINFORMS"},
        {L"Qt6QWindowIcon","QT"}, {L"Afx:fixture","MFC"}, {L"Chrome_WidgetWin_0","OTHER"},
        {L"HwndWrapper","OTHER"}, {nullptr,"UNAVAILABLE"}, {L"","UNAVAILABLE"}
    };
    for (const auto &entry : windows) {
        const char *actual = host_window_family(entry.name);
        const char *expected = entry.expected;
        while (*actual && *actual == *expected) { ++actual; ++expected; }
        if (*actual || *expected) return false;
    }
    return true;
}
