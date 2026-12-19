#pragma once
// Shared by the synthetic MFC browser probe and its window-only self-test.
// Include afxwin.h before this header.
struct SwcompatMfcHost {
    CFrameWnd *frame = nullptr;
    CWnd child;
#ifdef SWCOMPAT_NESTED_HOST
    CWnd middle;
#endif
    HWND window = nullptr;
    HWND parent = nullptr;

    const char *create_frame() {
        LPCTSTR name = AfxRegisterWndClass(CS_HREDRAW | CS_VREDRAW);
        if (!name) return "FRAME_CLASS";
        frame = new CFrameWnd;
        if (!frame->Create(name, L"WebView2 local synthetic render",
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CRect(0, 0, 640, 480)))
            return "FRAME";
        window = frame->GetSafeHwnd();
        return window ? nullptr : "FRAME";
    }

    const char *create_child() {
        RECT client = {};
        if (!GetClientRect(window, &client)) return "CLIENT";
        LPCTSTR name = AfxRegisterWndClass(CS_HREDRAW | CS_VREDRAW);
        if (!name) return "CHILD";
        CWnd *container = frame;
#ifdef SWCOMPAT_NESTED_HOST
        DWORD extended = 0;
#ifdef SWCOMPAT_TRANSPARENT_HOST
        extended = WS_EX_TRANSPARENT;
#endif
        if (!middle.CreateEx(extended, name, L"",
                WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
                client, frame, 1002) || !GetClientRect(middle.GetSafeHwnd(), &client)) return "CHILD";
        container = &middle;
#endif
        if (!child.CreateEx(0, name, L"",
                WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
                client, container, 1001)) return "CHILD";
        parent = child.GetSafeHwnd();
        wchar_t a[128] = {}, b[128] = {};
        if (!parent || !GetClassNameW(window, a, 128) || !GetClassNameW(parent, b, 128))
            return "CLASS_READ";
        if (std::wcsncmp(a, L"Afx:", 4)) return "FRAME_CLASS";
        if (std::wcsncmp(b, L"Afx:", 4)) return "CHILD_CLASS";
        return nullptr;
    }

    void close() {
        if (window && IsWindow(window)) DestroyWindow(window);
        window = parent = nullptr;
        frame = nullptr;
    }
};
