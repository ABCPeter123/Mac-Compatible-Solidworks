"""Add a narrowly scoped job-backed native PID query to the pinned private Wiage build.

Requires patch_wiage_synthetic_child_identity first. The caller must hold the
job and both endpoint process handles. No general process enumeration is exposed.
"""
from pathlib import Path
import sys

FUNCTION = r'''
struct swcompat_job_chain_identity
{
    struct swcompat_chain_identity chain;
    UINT64 job_handle, root_handle, terminal_handle;
};
C_ASSERT(sizeof(struct swcompat_job_chain_identity) == 160);

static NTSTATUS swcompat_job_endpoint(UINT64 process_handle, UINT64 job_handle,
                                     const struct swcompat_chain_node *node)
{
    NTSTATUS status;
    ULONG pid;
    UINT64 created;
    HANDLE process = (HANDLE)(ULONG_PTR)process_handle;
    HANDLE job = (HANDLE)(ULONG_PTR)job_handle;
    if (!process_handle || !job_handle || process_handle > 0xffffffffu ||
        job_handle > 0xffffffffu) return STATUS_INVALID_HANDLE;
    SERVER_START_REQ(process_in_job)
    {
        req->process_handle = wine_server_obj_handle(process);
        req->job_handle = wine_server_obj_handle(job);
        status = wine_server_call(req);
    }
    SERVER_END_REQ;
    if (status != STATUS_PROCESS_IN_JOB) return STATUS_ACCESS_DENIED;
    SERVER_START_REQ(get_process_info)
    {
        req->handle = wine_server_obj_handle(process);
        status = wine_server_call(req);
        if (!status) { pid = reply->pid; created = reply->start_time; }
    }
    SERVER_END_REQ;
    if (status) return status;
    if (pid != node->pid || created != node->created) return STATUS_REVISION_MISMATCH;
    return STATUS_SUCCESS;
}

static NTSTATUS swcompat_job_chain_native_pid(void *info, ULONG size, ULONG *ret_size)
{
    struct swcompat_job_chain_identity *request = info;
    struct swcompat_chain_identity *chain;
    unsigned int count = 0, used = 0, pos = 0, i, j, matches[8] = {0};
    unsigned int caller = HandleToULong(NtCurrentTeb()->ClientId.UniqueProcess);
    int native_pid = -1;
    NTSTATUS status;
    const unsigned int capacity = 1024 * 1024;
    char *buffer;
    const char *opt = getenv("SWCOMPAT_DELEGATED_PID_MAP");
    if (ret_size) *ret_size = 0;
    if (!opt || strcmp(opt, "1")) return STATUS_ACCESS_DENIED;
    if (!request || size != sizeof(*request)) return STATUS_INFO_LENGTH_MISMATCH;
    chain = &request->chain;
    if (chain->count < 1 || chain->count > 8 || chain->native_pid)
        return STATUS_INVALID_PARAMETER;
    for (i = 0; i < 8; ++i)
    {
        const struct swcompat_chain_node *node = &chain->nodes[i];
        if (node->reserved) return STATUS_INVALID_PARAMETER;
        if (i >= chain->count)
        {
            if (node->pid || node->created) return STATUS_INVALID_PARAMETER;
            continue;
        }
        if (!node->pid || !node->created || node->pid == caller ||
            (i && node->created < chain->nodes[i-1].created))
            return STATUS_INVALID_PARAMETER;
        for (j = 0; j < i; ++j)
            if (node->pid == chain->nodes[j].pid) return STATUS_INVALID_PARAMETER;
    }
    /* The private caller must hold both endpoint handles and the same job.
     * Server-side checks bind each handle to its exact PID and creation time. */
    status = swcompat_job_endpoint(request->root_handle, request->job_handle, &chain->nodes[0]);
    if (status) return status;
    status = swcompat_job_endpoint(request->terminal_handle, request->job_handle,
                                   &chain->nodes[chain->count - 1]);
    if (status) return status;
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
        for (j = 0; j < chain->count; ++j)
        {
            const struct swcompat_chain_node *node = &chain->nodes[j];
            if (row->pid != node->pid) continue;
            if (++matches[j] != 1) goto invalid;
            if (j && row->parent_pid != chain->nodes[j-1].pid)
            { status = STATUS_OBJECT_TYPE_MISMATCH; goto invalid; }
            if ((UINT64)row->start_time != node->created)
            { status = STATUS_REVISION_MISMATCH; goto invalid; }
            if (row->unix_pid <= 1 || !row->thread_count)
            { status = STATUS_PROCESS_IS_TERMINATING; goto invalid; }
            if (j == chain->count - 1) native_pid = row->unix_pid;
        }
    }
    if (pos != used) goto invalid;
    status = STATUS_NOT_FOUND;
    for (j = 0; j < chain->count; ++j) if (matches[j] != 1) goto invalid;
    if (native_pid <= 1) goto invalid;
    free(buffer);
    chain->native_pid = native_pid;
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
    anchor = "/******************************************************************************\n *              NtQuerySystemInformation  (NTDLL.@)\n */"
    entry = "    if ((unsigned int)class == 0x53574302u)\n        return swcompat_chain_native_pid(info, size, ret_size);\n"
    if text.count(anchor) != 1 or text.count(entry) != 1 or "swcompat_job_chain_native_pid" in text:
        raise ValueError("Unexpected pinned identity source")
    text = text.replace(anchor, FUNCTION + anchor)
    text = text.replace(entry, entry + "    if ((unsigned int)class == 0x53574303u)\n        return swcompat_job_chain_native_pid(info, size, ret_size);\n")
    p.write_text(text)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Expected exact disposable source directory")
    patch(Path(sys.argv[1]))
