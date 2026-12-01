/* Transfer only a visible descendant owned by this process. The
 * receiving root owner resolves its own clipped child DC. It never paints
 * the root DC directly. The kernel section is read-only in the receiver. */
/* Bound ancestry and restrict intermediate ownership to either endpoint.
 * No unrelated process may participate in the experimental route. */
static BOOL swcompat_child_ancestry(HWND child, HWND root, DWORD child_pid, DWORD root_pid)
{
    HWND parent = child;
    unsigned int depth;
    for (depth = 0; depth < 8; ++depth)
    {
        DWORD pid = 0;
        parent = GetAncestor(parent, GA_PARENT);
        if (!parent) { SWCOMPAT_API("CHILD_ANCESTOR_MISSING"); return FALSE; }
        if (parent == root) return TRUE;
        if (!GetWindowThreadProcessId(parent, &pid))
        { SWCOMPAT_API("CHILD_ANCESTOR_MISSING"); return FALSE; }
        if (pid != child_pid && pid != root_pid)
        { SWCOMPAT_API("CHILD_THIRD_PROCESS"); return FALSE; }
        if (!IsWindowVisible(parent))
        { SWCOMPAT_API("CHILD_ANCESTOR_HIDDEN"); return FALSE; }
    }
    SWCOMPAT_API("CHILD_DEPTH_LIMIT");
    return FALSE;
}

/* Normalize the copied pixel bytes, not the mapped GPU resource.
 * GDI expects BGRA premultiplied alpha; IGNORE is opaque by contract. */
static void swcompat_copy_bgra_row(BYTE *dst, const BYTE *src, UINT width, DXGI_FORMAT format, BOOL opaque)
{
    UINT x;
    if (format == DXGI_FORMAT_B8G8R8A8_UNORM && !opaque)
    {
        memcpy(dst, src, (SIZE_T)width * 4);
        return;
    }
    for (x = 0; x < width; ++x, dst += 4, src += 4)
    {
        dst[0] = src[format == DXGI_FORMAT_R8G8B8A8_UNORM ? 2 : 0];
        dst[1] = src[1];
        dst[2] = src[format == DXGI_FORMAT_R8G8B8A8_UNORM ? 0 : 2];
        dst[3] = opaque ? 255 : src[3];
    }
}

static BOOL swcompat_send_child_frame(HWND child, HWND root, const D3D11_TEXTURE2D_DESC *desc,
        const D3D11_MAPPED_SUBRESOURCE *map, BOOL opaque, UINT x, UINT dy)
{
    struct swcompat_child_frame *frame;
    HANDLE section;
    SIZE_T row, total;
    DWORD child_pid = 0, root_pid = 0;
    DWORD_PTR reply = 0;
    UINT y;
    BOOL ok;
    RECT rect;
    if (!child || !root || child == root || GetAncestor(child, GA_ROOT) != root)
    {
        SWCOMPAT_API("CHILD_ROOT_MISMATCH");
        SWCOMPAT_API("CHILD_ROUTE_REJECTED");
        return FALSE;
    }
    if (!IsWindowVisible(child))
    {
        SWCOMPAT_API("CHILD_TARGET_HIDDEN");
        SWCOMPAT_API("CHILD_ROUTE_REJECTED");
        return FALSE;
    }
    if (!GetWindowThreadProcessId(child, &child_pid) || child_pid != GetCurrentProcessId() ||
            !GetWindowThreadProcessId(root, &root_pid) || root_pid == child_pid)
    {
        SWCOMPAT_API("CHILD_OWNER_MISMATCH");
        SWCOMPAT_API("CHILD_ROUTE_REJECTED");
        return FALSE;
    }
    if (!swcompat_child_ancestry(child, root, child_pid, root_pid))
    {
        SWCOMPAT_API("CHILD_ROUTE_REJECTED");
        return FALSE;
    }
    if (!GetClientRect(child, &rect) || rect.left || rect.top || rect.right <= 0 || rect.bottom <= 0 ||
            !desc->Width || !desc->Height || desc->Width > SWCOMPAT_CHILD_FRAME_LIMIT ||
            desc->Height > SWCOMPAT_CHILD_FRAME_LIMIT ||
            x > (UINT)rect.right || dy > (UINT)rect.bottom ||
            desc->Width > (UINT)rect.right - x || desc->Height > (UINT)rect.bottom - dy ||
            rect.right > SWCOMPAT_CHILD_FRAME_LIMIT || rect.bottom > SWCOMPAT_CHILD_FRAME_LIMIT)
    {
        SWCOMPAT_API("CHILD_GEOMETRY_REJECTED");
        return FALSE;
    }
    if (desc->Width != (UINT)rect.right || desc->Height != (UINT)rect.bottom)
        SWCOMPAT_API("CHILD_SUBSIZE_FRAME");
    row = (SIZE_T)desc->Width * 4;
    if (!map->pData || map->RowPitch < row) return FALSE;
    total = sizeof(*frame) + row * desc->Height;
    section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)total, NULL);
    if (!section) { SWCOMPAT_API("CHILD_SECTION_FAILED"); return FALSE; }
    frame = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, total);
    if (!frame) { SWCOMPAT_API("CHILD_SECTION_FAILED"); CloseHandle(section); return FALSE; }
    frame->magic = SWCOMPAT_CHILD_FRAME_MAGIC;
    frame->child = HandleToUlong(child);
    frame->root = HandleToUlong(root);
    frame->producer = child_pid;
    frame->width = desc->Width;
    frame->height = desc->Height;
    frame->client_width = rect.right;
    frame->client_height = rect.bottom;
    frame->x = x;
    frame->y = dy;
    for (y = 0; y < desc->Height; ++y)
        swcompat_copy_bgra_row((BYTE *)(frame + 1) + y * row, (const BYTE *)map->pData + (SIZE_T)y * map->RowPitch, desc->Width, desc->Format, opaque);
    UnmapViewOfFile(frame);
    /* The receiver duplicates its own read-only handle using normal process
     * access checks. Never close a remote handle on timeout. No raw pointers
     * or mapping names are sent. Keep the section alive through the reply. */
    ok = SendMessageTimeoutW(root, SWCOMPAT_CHILD_FRAME_MESSAGE, (WPARAM)child, (LPARAM)section,
            SMTO_ABORTIFHUNG | SMTO_BLOCK, 100, &reply) && reply == SWCOMPAT_CHILD_FRAME_MAGIC;
    CloseHandle(section);
    if (!ok) SWCOMPAT_API("CHILD_RECEIVER_FAILED");
    WARN("SWCOMPAT foreign child transfer %s.\n", ok ? "PASS" : "FAIL");
    return ok;
}

