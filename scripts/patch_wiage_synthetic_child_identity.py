"""Synthetic-only exact Wiage process identity query. Never deploy this module."""
from pathlib import Path
import sys

ANCHOR = "/******************************************************************************\n *              NtQuerySystemInformation  (NTDLL.@)\n */"
FUNCTION = r'''
/* Synthetic fixture only, compiled into a disposable engine. The caller can
 * resolve only a direct Win32 child with an exact server creation timestamp.
 * No enumeration or unrelated process data is returned to the PE caller. */
struct swcompat_child_identity
{
    UINT64 created;
    ULONG child, parent;
    INT native_pid;
    ULONG reserved;
};
C_ASSERT(sizeof(struct swcompat_child_identity) == 24);

static NTSTATUS swcompat_child_native_pid(void *info, ULONG size, ULONG *ret_size)
{
    struct swcompat_child_identity *request = info;
    unsigned int count = 0, used = 0, pos = 0, i, matches = 0;
    int native_pid = -1;
    NTSTATUS status;
    const unsigned int capacity = 1024 * 1024;
    char *buffer;
    const char *opt = getenv("SWCOMPAT_SYNTHETIC_PID_MAP");
    if (ret_size) *ret_size = 0;
    if (!opt || strcmp(opt, "1")) return STATUS_ACCESS_DENIED;
    if (!request || size != sizeof(*request)) return STATUS_INFO_LENGTH_MISMATCH;
    if (request->reserved || request->native_pid || !request->child ||
        !request->created || request->child == request->parent ||
        request->parent != HandleToULong(NtCurrentTeb()->ClientId.UniqueProcess))
        return STATUS_INVALID_PARAMETER;
    if (!(buffer = malloc(capacity))) return STATUS_NO_MEMORY;
    SERVER_START_REQ(list_processes)
    {
        wine_server_set_reply(req, buffer, capacity);
        status = wine_server_call(req);
        count = reply->process_count;
        used = reply->info_size;
    }
    SERVER_END_REQ;
    if (status) { free(buffer); return status; }
    if (used > capacity || count > 8192) goto invalid;
    for (i = 0; i < count; ++i)
    {
        const struct process_info *row;
        pos = (pos + 7) & ~7u;
        if (pos > used || used - pos < sizeof(*row)) goto invalid;
        row = (const struct process_info *)(buffer + pos);
        pos += sizeof(*row);
        if (row->name_len > used - pos || row->thread_count < 0) goto invalid;
        pos += row->name_len;
        pos = (pos + 7) & ~7u;
        if (pos > used || (unsigned int)row->thread_count >
            (used - pos) / sizeof(struct thread_info)) goto invalid;
        pos += row->thread_count * sizeof(struct thread_info);
        if (row->pid == request->child && row->parent_pid == request->parent &&
            (UINT64)row->start_time == request->created && row->unix_pid > 1)
        {
            native_pid = row->unix_pid;
            ++matches;
        }
    }
    if (matches != 1 || pos != used) goto invalid;
    free(buffer);
    request->native_pid = native_pid;
    if (ret_size) *ret_size = sizeof(*request);
    return STATUS_SUCCESS;
invalid:
    free(buffer);
    return STATUS_INVALID_PARAMETER;
}

/* Separate synthetic-only chain control. Exact identities are supplied by
 * held Win32 process handles, not by names or native process ancestry. */
struct swcompat_chain_node
{
    UINT64 created;
    ULONG pid, reserved;
};
struct swcompat_chain_identity
{
    struct swcompat_chain_node nodes[8];
    ULONG count;
    INT native_pid;
};
C_ASSERT(sizeof(struct swcompat_chain_identity) == 136);

static NTSTATUS swcompat_chain_native_pid(void *info, ULONG size, ULONG *ret_size)
{
    struct swcompat_chain_identity *request = info;
    unsigned int count = 0, used = 0, pos = 0, i, j, matches[8] = {0};
    unsigned int caller = HandleToULong(NtCurrentTeb()->ClientId.UniqueProcess);
    int native_pid = -1;
    NTSTATUS status;
    const unsigned int capacity = 1024 * 1024;
    char *buffer;
    const char *opt = getenv("SWCOMPAT_SYNTHETIC_PID_MAP");
    if (ret_size) *ret_size = 0;
    if (!opt || strcmp(opt, "1")) return STATUS_ACCESS_DENIED;
    if (!request || size != sizeof(*request)) return STATUS_INFO_LENGTH_MISMATCH;
    if (request->count < 1 || request->count > 8 || request->native_pid)
        return STATUS_INVALID_PARAMETER;
    for (i = 0; i < 8; ++i)
    {
        const struct swcompat_chain_node *node = &request->nodes[i];
        if (node->reserved) return STATUS_INVALID_PARAMETER;
        if (i >= request->count)
        {
            if (node->pid || node->created) return STATUS_INVALID_PARAMETER;
            continue;
        }
        if (!node->pid || !node->created || node->pid == caller ||
            (i && node->created < request->nodes[i-1].created))
            return STATUS_INVALID_PARAMETER;
        for (j = 0; j < i; ++j)
            if (node->pid == request->nodes[j].pid) return STATUS_INVALID_PARAMETER;
    }
    if (!(buffer = malloc(capacity))) return STATUS_NO_MEMORY;
    SERVER_START_REQ(list_processes)
    {
        wine_server_set_reply(req, buffer, capacity);
        status = wine_server_call(req);
        count = reply->process_count;
        used = reply->info_size;
    }
    SERVER_END_REQ;
    if (status) { free(buffer); return status; }
    status = STATUS_DATA_ERROR;
    if (used > capacity || count > 8192) goto invalid;
    for (i = 0; i < count; ++i)
    {
        const struct process_info *row;
        pos = (pos + 7) & ~7u;
        if (pos > used || used - pos < sizeof(*row)) goto invalid;
        row = (const struct process_info *)(buffer + pos);
        pos += sizeof(*row);
        if (row->name_len > used - pos || row->thread_count < 0) goto invalid;
        pos += row->name_len;
        pos = (pos + 7) & ~7u;
        if (pos > used || (unsigned int)row->thread_count >
            (used - pos) / sizeof(struct thread_info)) goto invalid;
        pos += row->thread_count * sizeof(struct thread_info);
        for (j = 0; j < request->count; ++j)
        {
            const struct swcompat_chain_node *node = &request->nodes[j];
            if (row->pid != node->pid) continue;
            if (++matches[j] != 1) goto invalid;
            if (row->parent_pid != (j ? request->nodes[j-1].pid : caller))
            { status = STATUS_OBJECT_TYPE_MISMATCH; goto invalid; }
            if ((UINT64)row->start_time != node->created)
            { status = STATUS_REVISION_MISMATCH; goto invalid; }
            if (row->unix_pid <= 1 || !row->thread_count)
            { status = STATUS_PROCESS_IS_TERMINATING; goto invalid; }
            if (j == request->count - 1) native_pid = row->unix_pid;
        }
    }
    if (pos != used) goto invalid;
    status = STATUS_NOT_FOUND;
    for (j = 0; j < request->count; ++j)
        if (matches[j] != 1) goto invalid;
    if (native_pid <= 1) goto invalid;
    free(buffer);
    request->native_pid = native_pid;
    if (ret_size) *ret_size = sizeof(*request);
    return STATUS_SUCCESS;
invalid:
    free(buffer);
    return status;
}

'''
def patch(source: Path) -> None:
    p = source / "dlls/ntdll/unix/system.c"
    text = p.read_text()
    if text.count(ANCHOR) != 1:
        raise ValueError("Unexpected pinned query declaration")
    text = text.replace(ANCHOR, FUNCTION + ANCHOR)
    anchor = '    TRACE( "(0x%08x,%p,0x%08x,%p)\\n", class, info, size, ret_size );\n\n    switch (class)'
    if text.count(anchor) != 1:
        raise ValueError("Unexpected pinned query entry")
    text = text.replace(anchor, '    if ((unsigned int)class == 0x53574301u)\n        return swcompat_child_native_pid(info, size, ret_size);\n    if ((unsigned int)class == 0x53574302u)\n        return swcompat_chain_native_pid(info, size, ret_size);\n\n' + anchor)
    p.write_text(text)

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Expected exact disposable source directory")
    patch(Path(sys.argv[1]))
