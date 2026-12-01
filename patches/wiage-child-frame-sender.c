/* Transfer only a visible descendant owned by this process. The
 * receiving root owner resolves its own clipped child DC. It never paints
 * the root DC directly. The kernel section is read-only in the receiver. */
/* Client-side preflight only. The patched server authenticates producer,
 * receiver, actual ancestry and section before delivery. */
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
            SWCOMPAT_API("CHILD_THIRD_PROCESS");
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

static HANDLE swcompat_prepare_child_frame(HWND child, HWND root, const D3D11_TEXTURE2D_DESC *desc,
        const D3D11_MAPPED_SUBRESOURCE *map, BOOL opaque)
{
    struct swcompat_child_frame *frame;
    HANDLE section;
    SIZE_T row, total;
    DWORD child_pid = 0, root_pid = 0;
    UINT y;
    RECT rect;
    if (!child || !root || child == root || GetAncestor(child, GA_ROOT) != root)
    {
        SWCOMPAT_API("CHILD_ROOT_MISMATCH");
        SWCOMPAT_API("CHILD_ROUTE_REJECTED");
        return NULL;
    }
    if (!IsWindowVisible(child))
    {
        SWCOMPAT_API("CHILD_TARGET_HIDDEN");
        SWCOMPAT_API("CHILD_ROUTE_REJECTED");
        return NULL;
    }
    if (!GetWindowThreadProcessId(child, &child_pid) || child_pid != GetCurrentProcessId() ||
            !GetWindowThreadProcessId(root, &root_pid) || root_pid == child_pid)
    {
        SWCOMPAT_API("CHILD_OWNER_MISMATCH");
        SWCOMPAT_API("CHILD_ROUTE_REJECTED");
        return NULL;
    }
    if (!swcompat_child_ancestry(child, root, child_pid, root_pid))
    {
        SWCOMPAT_API("CHILD_ROUTE_REJECTED");
        return NULL;
    }
    if (!GetClientRect(child, &rect) || rect.left || rect.top || rect.right <= 0 || rect.bottom <= 0 ||
            !desc->Width || !desc->Height || desc->Width > SWCOMPAT_CHILD_FRAME_LIMIT ||
            desc->Height > SWCOMPAT_CHILD_FRAME_LIMIT ||
            desc->Width > (UINT)rect.right || desc->Height > (UINT)rect.bottom ||
            rect.right > SWCOMPAT_CHILD_FRAME_LIMIT || rect.bottom > SWCOMPAT_CHILD_FRAME_LIMIT)
    {
        SWCOMPAT_API("CHILD_GEOMETRY_REJECTED");
        return NULL;
    }
    if (desc->Width != (UINT)rect.right || desc->Height != (UINT)rect.bottom)
        SWCOMPAT_API("CHILD_SUBSIZE_FRAME");
    row = (SIZE_T)desc->Width * 4;
    if (!map->pData || map->RowPitch < row) return NULL;
    total = sizeof(*frame) + row * desc->Height;
    section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)total, NULL);
    if (!section) { SWCOMPAT_API("CHILD_SECTION_FAILED"); return NULL; }
    frame = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, total);
    if (!frame) { SWCOMPAT_API("CHILD_SECTION_FAILED"); CloseHandle(section); return NULL; }
    frame->magic = SWCOMPAT_CHILD_FRAME_MAGIC;
    frame->child = HandleToUlong(child);
    frame->root = HandleToUlong(root);
    frame->producer = child_pid;
    frame->width = desc->Width;
    frame->height = desc->Height;
    frame->client_width = rect.right;
    frame->client_height = rect.bottom;
    for (y = 0; y < desc->Height; ++y)
        swcompat_copy_bgra_row((BYTE *)(frame + 1) + y * row, (const BYTE *)map->pData + (SIZE_T)y * map->RowPitch, desc->Width, desc->Format, opaque);
    UnmapViewOfFile(frame);
    return section;
}

/* The section contains an independent CPU copy. The caller can release
 * the explicit D3D lock before waiting on the authenticated recipient. */
static BOOL swcompat_deliver_child_frame(HWND child, HWND root, HANDLE section)
{
    DWORD_PTR reply = 0;
    BOOL sent, ok;
    DWORD error;
    if (!section) return FALSE;
    /* The server retains the actual section and issues a read-only local
     * handle on dequeue. The sender never opens the receiver process. */
    SetLastError(ERROR_SUCCESS);
    sent = SendMessageTimeoutW(root, SWCOMPAT_CHILD_FRAME_MESSAGE, (WPARAM)child, (LPARAM)section,
            SMTO_ABORTIFHUNG | SMTO_BLOCK, 100, &reply) != 0;
    error = GetLastError();
    ok = sent && reply == SWCOMPAT_CHILD_FRAME_MAGIC;
    CloseHandle(section);
    if (!sent)
    {
        if (error == ERROR_TIMEOUT) SWCOMPAT_API("CHILD_DELIVERY_TIMEOUT");
        else if (error == ERROR_ACCESS_DENIED) SWCOMPAT_API("CHILD_DELIVERY_DENIED");
        else SWCOMPAT_API("CHILD_DELIVERY_FAILED");
    }
    else if (!ok) SWCOMPAT_API("CHILD_DELIVERY_UNACKNOWLEDGED");
    if (!ok) SWCOMPAT_API("CHILD_RECEIVER_FAILED");
    WARN("SWCOMPAT foreign child transfer %s.\n", ok ? "PASS" : "FAIL");
    return ok;
}

