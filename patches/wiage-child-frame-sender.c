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
        if (!parent) return FALSE;
        if (parent == root) return TRUE;
        if (!GetWindowThreadProcessId(parent, &pid) ||
                (pid != child_pid && pid != root_pid) || !IsWindowVisible(parent)) return FALSE;
    }
    return FALSE;
}

static BOOL swcompat_send_child_frame(HWND child, HWND root, const D3D11_TEXTURE2D_DESC *desc,
        const D3D11_MAPPED_SUBRESOURCE *map)
{
    struct swcompat_child_frame *frame;
    HANDLE section;
    SIZE_T row, total;
    DWORD child_pid = 0, root_pid = 0;
    DWORD_PTR reply = 0;
    UINT y;
    BOOL ok;
    RECT rect;
    if (!child || !root || child == root ||
            GetAncestor(child, GA_ROOT) != root || !IsWindowVisible(child) ||
            !GetWindowThreadProcessId(child, &child_pid) || child_pid != GetCurrentProcessId() ||
            !GetWindowThreadProcessId(root, &root_pid) || root_pid == child_pid ||
            !swcompat_child_ancestry(child, root, child_pid, root_pid) ||
            !GetClientRect(child, &rect) || rect.left || rect.top ||
            desc->Width != (UINT)rect.right || desc->Height != (UINT)rect.bottom ||
            !desc->Width || !desc->Height || desc->Width > SWCOMPAT_CHILD_FRAME_LIMIT ||
            desc->Height > SWCOMPAT_CHILD_FRAME_LIMIT) return FALSE;
    row = (SIZE_T)desc->Width * 4;
    if (!map->pData || map->RowPitch < row) return FALSE;
    total = sizeof(*frame) + row * desc->Height;
    section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)total, NULL);
    if (!section) return FALSE;
    frame = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, total);
    if (!frame) { CloseHandle(section); return FALSE; }
    frame->magic = SWCOMPAT_CHILD_FRAME_MAGIC;
    frame->child = HandleToUlong(child);
    frame->root = HandleToUlong(root);
    frame->producer = child_pid;
    frame->width = desc->Width;
    frame->height = desc->Height;
    for (y = 0; y < desc->Height; ++y)
        memcpy((BYTE *)(frame + 1) + y * row, (const BYTE *)map->pData + (SIZE_T)y * map->RowPitch, row);
    UnmapViewOfFile(frame);
    /* The receiver duplicates its own read-only handle using normal process
     * access checks. Never close a remote handle on timeout. No raw pointers
     * or mapping names are sent. Keep the section alive through the reply. */
    ok = SendMessageTimeoutW(root, SWCOMPAT_CHILD_FRAME_MESSAGE, (WPARAM)child, (LPARAM)section,
            SMTO_ABORTIFHUNG | SMTO_BLOCK, 100, &reply) && reply == SWCOMPAT_CHILD_FRAME_MAGIC;
    CloseHandle(section);
    WARN("SWCOMPAT foreign child transfer %s.\n", ok ? "PASS" : "FAIL");
    return ok;
}

