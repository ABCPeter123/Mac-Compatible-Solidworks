/* Root owner-side transfer. A sender may request a frame only for a
 * visible descendant of this root. No global or arbitrary root drawing.
 * The patched server supplies a local read-only section handle, never a
 * remote handle. The dispatch path owns the local handle; this driver
 * only borrows it. The copied header and bounds remain untrusted. */
/* Dedicated warning channel: off unless explicitly requested by a synthetic
 * diagnostic. Emit each fixed outcome at most once per process. */
WINE_DECLARE_DEBUG_CHANNEL(swcompatframe);
enum swcompat_receive_stage
{
    SWCOMPAT_RECV_ROUTE,
    SWCOMPAT_RECV_ROOT_DATA,
    SWCOMPAT_RECV_ROOT_SURFACE,
    SWCOMPAT_RECV_SECTION_QUERY,
    SWCOMPAT_RECV_SECTION_MAP,
    SWCOMPAT_RECV_SECTION_SIZE,
    SWCOMPAT_RECV_HEADER,
    SWCOMPAT_RECV_BOUNDS,
    SWCOMPAT_RECV_GEOMETRY,
    SWCOMPAT_RECV_SOURCE_DC,
    SWCOMPAT_RECV_BITMAP,
    SWCOMPAT_RECV_SELECT,
    SWCOMPAT_RECV_REVALIDATE,
    SWCOMPAT_RECV_DEST_DC,
    SWCOMPAT_RECV_CLIP,
    SWCOMPAT_RECV_BLEND,
    SWCOMPAT_RECV_RETURN_OK,
    SWCOMPAT_RECV_ENTER
};
static void swcompat_receive_evidence(enum swcompat_receive_stage stage)
{
    static unsigned int seen;
    static const char *const names[] =
    {
        "CHILD_RECV_ROUTE",
        "CHILD_RECV_ROOT_DATA",
        "CHILD_RECV_ROOT_SURFACE",
        "CHILD_RECV_SECTION_QUERY",
        "CHILD_RECV_SECTION_MAP",
        "CHILD_RECV_SECTION_SIZE",
        "CHILD_RECV_HEADER",
        "CHILD_RECV_BOUNDS",
        "CHILD_RECV_GEOMETRY",
        "CHILD_RECV_SOURCE_DC",
        "CHILD_RECV_BITMAP",
        "CHILD_RECV_SELECT",
        "CHILD_RECV_REVALIDATE",
        "CHILD_RECV_DEST_DC",
        "CHILD_RECV_CLIP",
        "CHILD_RECV_BLEND",
        "CHILD_RECV_RETURN_OK",
        "CHILD_RECV_ENTER"
    };
    if (!WARN_ON(swcompatframe)) return;
    if (!(__atomic_fetch_or(&seen, 1u << stage, __ATOMIC_RELAXED) & (1u << stage)))
        WARN_(swcompatframe)("SWCOMPAT_DCOMP_API=%s.\n", names[stage]);
}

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
                !NtUserIsWindowVisible(parent)) return FALSE;
    }
    return FALSE;
}

static LRESULT swcompat_receive_child_frame(HWND root, HWND child, HANDLE section)
{
    struct swcompat_child_frame frame;
    DWORD root_pid = 0, child_pid = 0;
    SECTION_BASIC_INFORMATION basic;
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
    enum swcompat_receive_stage stage = SWCOMPAT_RECV_ROUTE;
    struct macdrv_win_data *data;
    swcompat_receive_evidence(SWCOMPAT_RECV_ENTER);
    if (!root || !child || root == child || !section ||
            NtUserGetWindowThread(root, &root_pid) != GetCurrentThreadId() ||
            root_pid != GetCurrentProcessId() ||
            !NtUserGetWindowThread(child, &child_pid) || !child_pid || child_pid == root_pid ||
            NtUserGetAncestor(child, GA_ROOT) != root ||
            !swcompat_child_ancestry(child, root, child_pid, root_pid) ||
            !NtUserIsWindowVisible(child) || !NtUserIsWindowVisible(root)) goto done;
    stage = SWCOMPAT_RECV_ROOT_DATA;
    if (!(data = get_win_data(root))) goto done;
    stage = SWCOMPAT_RECV_ROOT_SURFACE;
    ok = data->cocoa_window != NULL;
    release_win_data(data);
    if (!ok) goto done;
    ok = FALSE;
    max_size = sizeof(frame) + (SIZE_T)SWCOMPAT_CHILD_FRAME_LIMIT * SWCOMPAT_CHILD_FRAME_LIMIT * 4;
    stage = SWCOMPAT_RECV_SECTION_QUERY;
    if (NtQuerySection(section, SectionBasicInformation, &basic, sizeof(basic), NULL) ||
            basic.Size.QuadPart < sizeof(frame) ||
            basic.Size.QuadPart > max_size + 65536 || (basic.Attributes & SEC_IMAGE)) goto done;
    stage = SWCOMPAT_RECV_SECTION_MAP;
    if (NtMapViewOfSection(section, GetCurrentProcess(), &view, 0, 0, NULL,
            &view_size, ViewUnmap, 0, PAGE_READONLY)) goto done;
    stage = SWCOMPAT_RECV_SECTION_SIZE;
    if (view_size < sizeof(frame)) goto done;
    memcpy(&frame, view, sizeof(frame));
    stage = SWCOMPAT_RECV_HEADER;
    if (frame.magic != SWCOMPAT_CHILD_FRAME_MAGIC || frame.child != HandleToUlong(child) ||
            frame.root != HandleToUlong(root) || frame.producer != child_pid ||
            !frame.width || !frame.height || frame.width > frame.client_width || frame.height > frame.client_height ||
            frame.client_width > SWCOMPAT_CHILD_FRAME_LIMIT || frame.client_height > SWCOMPAT_CHILD_FRAME_LIMIT) goto done;
    stage = SWCOMPAT_RECV_BOUNDS;
    bytes = (SIZE_T)frame.width * frame.height * 4;
    if (bytes > view_size - sizeof(frame)) goto done;
    stage = SWCOMPAT_RECV_GEOMETRY;
    dpi = NtUserGetDpiForWindow(child);
    if (!dpi || !NtUserGetClientRect(child, &rect, dpi) || rect.left || rect.top ||
            rect.right != frame.client_width || rect.bottom != frame.client_height) goto done;
    info.bmiHeader.biSize = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth = frame.width;
    info.bmiHeader.biHeight = -(LONG)frame.height;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    stage = SWCOMPAT_RECV_SOURCE_DC;
    if (!(src = NtGdiCreateCompatibleDC(NULL))) goto done;
    stage = SWCOMPAT_RECV_BITMAP;
    bitmap = NtGdiCreateDIBSection(src, NULL, 0, &info, DIB_RGB_COLORS, 0, 0, 0, &bits);
    if (!bitmap || !bits) goto done;
    stage = SWCOMPAT_RECV_SELECT;
    previous = NtGdiSelectBitmap(src, bitmap);
    if (!previous || previous == HGDI_ERROR) goto done;
    memcpy(bits, (const BYTE *)view + sizeof(frame), bytes);
    /* Revalidate immediately before drawing. The server computes the
     * child's visible region, origin and clipping, while the actual root
     * backing surface now belongs to this process. Never use a root DC. */
    stage = SWCOMPAT_RECV_REVALIDATE;
    if (!NtUserGetWindowThread(child, &current_pid) || current_pid != child_pid ||
            NtUserGetAncestor(child, GA_ROOT) != root ||
            !swcompat_child_ancestry(child, root, child_pid, root_pid) ||
            !NtUserIsWindowVisible(child) || NtUserGetDpiForWindow(child) != dpi ||
            !NtUserGetClientRect(child, &rect, dpi) ||
            rect.left || rect.top || rect.right != frame.client_width || rect.bottom != frame.client_height) goto done;
    stage = SWCOMPAT_RECV_DEST_DC;
    dst = NtUserGetDCEx(child, NULL, DCX_CACHE | DCX_USESTYLE | DCX_CLIPSIBLINGS | DCX_CLIPCHILDREN);
    if (!dst) goto done;
    stage = SWCOMPAT_RECV_CLIP;
    {
        RECT clip;
        INT kind = NtGdiGetAppClipBox(dst, &clip);
        if (kind == ERROR || kind == NULLREGION ||
            clip.right <= 0 || clip.bottom <= 0 ||
            clip.left >= (LONG)frame.width || clip.top >= (LONG)frame.height ||
            clip.right <= clip.left || clip.bottom <= clip.top) goto done;
    }
    memcpy(&packed_blend, &blend, sizeof(packed_blend));
    stage = SWCOMPAT_RECV_BLEND;
    ok = NtGdiAlphaBlend(dst, 0, 0, frame.width, frame.height, src, 0, 0,
            frame.width, frame.height, packed_blend, 0);
    if (ok)
    {
        NtGdiFlush();
        stage = SWCOMPAT_RECV_RETURN_OK;
    }
done:
    if (dst) NtUserReleaseDC(child, dst);
    if (src && previous && previous != HGDI_ERROR) NtGdiSelectBitmap(src, previous);
    if (bitmap) NtGdiDeleteObjectApp(bitmap);
    if (src) NtGdiDeleteObjectApp(src);
    if (view) NtUnmapViewOfSection(GetCurrentProcess(), view);
    swcompat_receive_evidence(stage);
    return ok ? SWCOMPAT_CHILD_FRAME_MAGIC : 0;
}

