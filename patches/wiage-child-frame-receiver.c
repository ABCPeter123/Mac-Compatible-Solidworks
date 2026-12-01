/* Root owner-side transfer. A sender may request a frame only for a
 * visible descendant of this root. No global or arbitrary root drawing.
 * Duplicate a section with normal PROCESS_DUP_HANDLE / SECTION_MAP_READ
 * checks. The copied header and bounds are untrusted; do not dereference
 * sender addresses or close handles in the sender's process. */
static BOOL swcompat_child_ancestry(HWND child, HWND root, DWORD child_pid, DWORD root_pid)
{
    HWND parent = child;
    unsigned int depth;
    for (depth = 0; depth < 8; ++depth)
    {
        DWORD pid = 0;
        parent = NtUserGetAncestor(parent, GA_PARENT);
        if (!parent) return FALSE;
        if (parent == root) return TRUE;
        if (!NtUserGetWindowThread(parent, &pid) ||
                (pid != child_pid && pid != root_pid) || !NtUserIsWindowVisible(parent)) return FALSE;
    }
    return FALSE;
}

static LRESULT swcompat_receive_child_frame(HWND root, HWND child, HANDLE remote)
{
    struct swcompat_child_frame frame;
    DWORD root_pid = 0, child_pid = 0;
    CLIENT_ID id;
    OBJECT_ATTRIBUTES attr;
    SECTION_BASIC_INFORMATION basic;
    HANDLE process = NULL, section = NULL;
    void *view = NULL, *bits = NULL;
    SIZE_T view_size = 0, bytes, max_size;
    RECT rect;
    UINT dpi;
    DWORD current_pid;
    BITMAPINFO info = {0};
    HDC src = NULL, dst = NULL;
    HBITMAP bitmap = NULL;
    HGDIOBJ previous = NULL;
    BLENDFUNCTION blend = {AC_SRC_OVER, 0, 255, AC_SRC_ALPHA};
    DWORD packed_blend;
    BOOL ok = FALSE;
    struct macdrv_win_data *data;
    if (!root || !child || root == child || !remote ||
            NtUserGetWindowThread(root, &root_pid) != GetCurrentThreadId() ||
            root_pid != GetCurrentProcessId() ||
            !NtUserGetWindowThread(child, &child_pid) || !child_pid || child_pid == root_pid ||
            NtUserGetAncestor(child, GA_ROOT) != root ||
            !swcompat_child_ancestry(child, root, child_pid, root_pid) ||
            !NtUserIsWindowVisible(child) || !NtUserIsWindowVisible(root)) return 0;
    if (!(data = get_win_data(root))) return 0;
    ok = data->cocoa_window != NULL;
    release_win_data(data);
    if (!ok) return 0;
    ok = FALSE;
    InitializeObjectAttributes(&attr, NULL, 0, NULL, NULL);
    id.UniqueProcess = ULongToHandle(child_pid);
    id.UniqueThread = NULL;
    if (NtOpenProcess(&process, PROCESS_DUP_HANDLE, &attr, &id)) goto done;
    if (NtDuplicateObject(process, remote, GetCurrentProcess(), &section,
            SECTION_QUERY | SECTION_MAP_READ, 0, 0)) goto done;
    max_size = sizeof(frame) + (SIZE_T)SWCOMPAT_CHILD_FRAME_LIMIT * SWCOMPAT_CHILD_FRAME_LIMIT * 4;
    if (NtQuerySection(section, SectionBasicInformation, &basic, sizeof(basic), NULL) ||
            basic.Size.QuadPart < sizeof(frame) ||
            basic.Size.QuadPart > max_size + 65536 || (basic.Attributes & SEC_IMAGE)) goto done;
    if (NtMapViewOfSection(section, GetCurrentProcess(), &view, 0, 0, NULL,
            &view_size, ViewUnmap, 0, PAGE_READONLY)) goto done;
    if (view_size < sizeof(frame)) goto done;
    memcpy(&frame, view, sizeof(frame));
    if (frame.magic != SWCOMPAT_CHILD_FRAME_MAGIC || frame.child != HandleToUlong(child) ||
            frame.root != HandleToUlong(root) || frame.producer != child_pid ||
            !frame.width || !frame.height || frame.x > frame.client_width || frame.y > frame.client_height ||
            frame.width > frame.client_width - frame.x || frame.height > frame.client_height - frame.y ||
            frame.client_width > SWCOMPAT_CHILD_FRAME_LIMIT || frame.client_height > SWCOMPAT_CHILD_FRAME_LIMIT) goto done;
    bytes = (SIZE_T)frame.width * frame.height * 4;
    if (bytes > view_size - sizeof(frame)) goto done;
    dpi = NtUserGetDpiForWindow(child);
    if (!dpi || !NtUserGetClientRect(child, &rect, dpi) || rect.left || rect.top ||
            rect.right != frame.client_width || rect.bottom != frame.client_height) goto done;
    info.bmiHeader.biSize = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth = frame.width;
    info.bmiHeader.biHeight = -(LONG)frame.height;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    if (!(src = NtGdiCreateCompatibleDC(NULL))) goto done;
    bitmap = NtGdiCreateDIBSection(src, NULL, 0, &info, DIB_RGB_COLORS, 0, 0, 0, &bits);
    if (!bitmap || !bits) goto done;
    previous = NtGdiSelectBitmap(src, bitmap);
    if (!previous || previous == HGDI_ERROR) goto done;
    memcpy(bits, (const BYTE *)view + sizeof(frame), bytes);
    /* Revalidate immediately before drawing. The server computes the
     * child's visible region, origin and clipping, while the actual root
     * backing surface now belongs to this process. Never use a root DC. */
    if (!NtUserGetWindowThread(child, &current_pid) || current_pid != child_pid ||
            NtUserGetAncestor(child, GA_ROOT) != root ||
            !swcompat_child_ancestry(child, root, child_pid, root_pid) ||
            !NtUserIsWindowVisible(child) || NtUserGetDpiForWindow(child) != dpi ||
            !NtUserGetClientRect(child, &rect, dpi) ||
            rect.left || rect.top || rect.right != frame.client_width || rect.bottom != frame.client_height) goto done;
    dst = NtUserGetDCEx(child, NULL, DCX_CACHE | DCX_USESTYLE | DCX_CLIPSIBLINGS | DCX_CLIPCHILDREN);
    if (!dst) goto done;
    memcpy(&packed_blend, &blend, sizeof(packed_blend));
    ok = NtGdiAlphaBlend(dst, frame.x, frame.y, frame.width, frame.height, src, 0, 0,
            frame.width, frame.height, packed_blend, 0);
    if (ok) NtGdiFlush();
done:
    if (dst) NtUserReleaseDC(child, dst);
    if (src && previous && previous != HGDI_ERROR) NtGdiSelectBitmap(src, previous);
    if (bitmap) NtGdiDeleteObjectApp(bitmap);
    if (src) NtGdiDeleteObjectApp(src);
    if (view) NtUnmapViewOfSection(GetCurrentProcess(), view);
    if (section) NtClose(section);
    if (process) NtClose(process);
    return ok ? SWCOMPAT_CHILD_FRAME_MAGIC : 0;
}

