#pragma once
// Shared by the synthetic MFC browser probe and its window-only self-test.
// Include afxwin.h before this header.
struct SwcompatMfcHost {
    CFrameWnd *frame = nullptr;
    CWnd child;
    HWND window = nullptr;
    HWND parent = nullptr;

    const char *create_frame() {
        frame = new CFrameWnd;
        if (!frame->Create(nullptr, L"WebView2 local synthetic render",
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CRect(0, 0, 640, 480)))
            return "FRAME";
        window = frame->GetSafeHwnd();
        return window ? nullptr : "FRAME";
    }

    const char *create_child() {
        RECT client = {};
        if (!GetClientRect(window, &client)) return "CLIENT";
        LPCTSTR name = AfxRegisterWndClass(CS_HREDRAW | CS_VREDRAW);
        if (!name || !child.CreateEx(0, name, L"",
                WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
                client, frame, 1001)) return "CHILD";
        parent = child.GetSafeHwnd();
        wchar_t a[128] = {}, b[128] = {};
        if (!parent || !GetClassNameW(window, a, 128) || !GetClassNameW(parent, b, 128) ||
                std::wcsncmp(a, L"Afx:", 4) || std::wcsncmp(b, L"Afx:", 4))
            return "CLASS";
        return nullptr;
    }

    void close() {
        if (window && IsWindow(window)) DestroyWindow(window);
        window = parent = nullptr;
        frame = nullptr;
    }
};
