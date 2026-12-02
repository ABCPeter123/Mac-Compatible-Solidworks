"""Source-pinned server-side authorization for experimental child frame delivery.

No protocol layout changes. The existing synchronous message result retains
the producer's section object until dequeue, then the server issues a
read-only handle in the authenticated root owner's handle table.
"""
from pathlib import Path
import sys
from scripts.patch_wiage_dcomp_surface import once

def main(root):
    source = Path(root)
    root = source / "server"
    p = root / "user.h"
    p.write_text(once(p.read_text(), "extern struct thread *get_window_thread( user_handle_t handle );",
        """extern struct thread *get_window_thread( user_handle_t handle );
extern int swcompat_frame_route( user_handle_t child, user_handle_t root,
                                struct process *producer, struct thread *receiver );
extern struct object *swcompat_get_frame_section( struct process *process, obj_handle_t handle );"""))
    p = root / "window.c"
    p.write_text(once(p.read_text(), "struct thread *get_window_thread( user_handle_t handle )",
        """/* The server, not the sender's claimed PID, authenticates both endpoints.
 * Intermediate owners may differ; each actual parent must be visible,
 * linked and on the same desktop. No arbitrary root or desktop painting. */
int swcompat_frame_route( user_handle_t child, user_handle_t root,
                         struct process *producer, struct thread *receiver )
{
    struct window *win = get_user_object( child, NTUSER_OBJ_WINDOW );
    struct window *top = get_user_object( root, NTUSER_OBJ_WINDOW );
    unsigned int depth;
    if (!win || !top || win == top || win->handle != child || top->handle != root ||
        !win->thread || win->thread->process != producer || top->thread != receiver ||
        receiver->process == producer || win->desktop != top->desktop ||
        !top->parent || top->parent->parent || !(top->style & WS_VISIBLE) ||
        (top->style & WS_MINIMIZE) || !top->is_linked) return 0;
    for (depth = 0; win && depth < 8; ++depth, win = win->parent)
    {
        if (win == top) return 1;
        if (!win->thread || win->desktop != top->desktop || !win->is_linked ||
            !(win->style & WS_VISIBLE) || (win->style & WS_MINIMIZE)) return 0;
    }
    return 0;
}

struct thread *get_window_thread( user_handle_t handle )"""))
    p = root / "mapping.c"
    p.write_text(once(p.read_text(), "/* open a new file for the file descriptor backing the view */",
        """/* Return a retained, bounded anonymous non-image section. The producer
 * must already possess read/query rights. No receiver process is opened. */
struct object *swcompat_get_frame_section( struct process *process, obj_handle_t handle )
{
    struct mapping *mapping = get_mapping_obj( process, handle, SECTION_QUERY | SECTION_MAP_READ );
    if (!mapping) return NULL;
    if ((mapping->flags & (SEC_IMAGE | SEC_FILE)) || mapping->size < 32 ||
        mapping->size > 32 + 4096ULL * 4096 * 4 + 65536)
    {
        release_object( mapping );
        set_error( STATUS_INVALID_PARAMETER );
        return NULL;
    }
    return &mapping->obj;
}

/* open a new file for the file descriptor backing the view */"""))
    p = root / "queue.c"
    s = p.read_text()
    s = once(s, "struct message_result\n{", """#define SWCOMPAT_CHILD_FRAME_MESSAGE 0x80001004u

struct message_result
{
    struct object *frame_section;        /* owned until result cleanup */
    struct process *frame_producer;     /* actual sending process, retained */""")
    s = once(s, "    if (result->timeout) remove_timeout_user( result->timeout );",
        """    if (result->frame_section) release_object( result->frame_section );
    if (result->frame_producer) release_object( result->frame_producer );
    if (result->timeout) remove_timeout_user( result->timeout );""")
    s = once(s, "        result->msg          = msg;",
        """        result->frame_section = NULL;
        result->frame_producer = NULL;
        result->msg          = msg;""")
    start = s.index("static void receive_message(")
    end = s.index("\n}", start)
    receive = s[start:end]
    receive = once(receive, "    reply->lparam = msg->lparam;\n    reply->x      = msg->x;",
        """    reply->lparam = msg->lparam;
    if (msg->msg == SWCOMPAT_CHILD_FRAME_MESSAGE)
    {
        /* Allocate only on actual dequeue, not on submission. If the message
         * times out before dequeue, the result destructor owns all cleanup.
         * Never send the producer's numeric handle to the receiving process. */
        reply->lparam = 0;
        if (result && result->frame_section && result->frame_producer &&
            !result->replied && swcompat_frame_route( (user_handle_t)msg->wparam,
                msg->win, result->frame_producer, current ))
        {
            reply->lparam = alloc_handle_no_access_check( current->process, result->frame_section,
                                                         SECTION_QUERY | SECTION_MAP_READ, 0 );
            /* Allocation failure is delivered as a null handle. */
            if (!reply->lparam) set_error( 0 );
        }
    }
    reply->x      = msg->x;""")
    s = s[:start] + receive + s[end:]
    s = once(s, "    struct thread *thread = NULL;\n\n    if (!(thread = get_thread_from_id( req->id ))) return;",
        """    struct thread *thread = NULL;
    struct object *frame_section = NULL;

    if (!(thread = get_thread_from_id( req->id ))) return;""")
    s = once(s, "    if ((msg = mem_alloc( sizeof(*msg) )))\n    {\n        msg->type      = req->type;",
        """    if (req->msg == SWCOMPAT_CHILD_FRAME_MESSAGE)
    {
        if (req->type != MSG_OTHER_PROCESS || get_req_data_size() ||
            !swcompat_frame_route( (user_handle_t)req->wparam, req->win, current->process, thread ))
        {
            set_error( STATUS_ACCESS_DENIED );
            release_object( thread );
            return;
        }
        if (!(frame_section = swcompat_get_frame_section( current->process, (obj_handle_t)req->lparam )))
        {
            release_object( thread );
            return;
        }
    }

    if ((msg = mem_alloc( sizeof(*msg) )))
    {
        msg->type      = req->type;""")
    s = once(s, "            /* fall through */\n        case MSG_NOTIFY:\n            list_add_tail( &recv_queue->msg_list[SEND_MESSAGE], &msg->entry );",
        """            if (frame_section)
            {
                msg->result->frame_section = frame_section;
                msg->result->frame_producer = grab_object( current->process );
                frame_section = NULL;
            }
            /* fall through */
        case MSG_NOTIFY:
            list_add_tail( &recv_queue->msg_list[SEND_MESSAGE], &msg->entry );""")
    # Locate exact handler boundary rather than changing unrelated handlers.
    start = s.index("DECL_HANDLER(send_message)")
    end = s.index("\n}", start)
    block = s[start:end]
    if "if (frame_section) release_object( frame_section );" not in block:
        i = block.rindex("    release_object( thread );")
        block = block[:i] + "    if (frame_section) release_object( frame_section );\n" + block[i:]
        s = s[:start] + block + s[end:]
    p.write_text(s)
    # Treat local section handles as borrowed only for the authenticated
    # server-received synchronous message. All other internal dispatch
    # paths must ignore this message without interpreting its arguments.
    p = source / "dlls/win32u/message.c"
    s = p.read_text()
    s = once(s, "WINE_DECLARE_DEBUG_CHANNEL(relay);",
             "WINE_DECLARE_DEBUG_CHANNEL(relay);\nWINE_DECLARE_DEBUG_CHANNEL(swcompatframe);")
    s = once(s, "static LRESULT handle_internal_message( HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam )\n{",
        """#define SWCOMPAT_CHILD_FRAME_MESSAGE 0x80001004u
#define SWCOMPAT_CHILD_FRAME_MAGIC 0x53434632u

/* The authenticated receiver has finished blending and releasing its DC.
 * NtGdiFlush is a no-op in this pinned build; publish dirty bounds of the
 * actual local top-level surface, as the normal idle flush would.
 * Take a reference under the window lock, then flush outside that lock.
 * Do not invalidate or manufacture dirty pixels, and do not touch any
 * other window or foreign surface. */
static void swcompat_flush_root_surface( HWND hwnd )
{
    static unsigned int seen;
    struct window_surface *surface = NULL;
    WND *win = get_win_ptr( hwnd );

    if (win && win != WND_DESKTOP && win != WND_OTHER_PROCESS)
    {
        if ((surface = win->surface)) window_surface_add_ref( surface );
        release_win_ptr( win );
    }
    if (surface && surface != &dummy_surface)
    {
        window_surface_flush( surface );
        if (WARN_ON(swcompatframe) && !(__atomic_fetch_or(&seen, 1u, __ATOMIC_RELAXED) & 1u))
            WARN_(swcompatframe)("SWCOMPAT_DCOMP_API=CHILD_ROOT_SURFACE_FLUSH_CALLED.\\n");
    }
    else if (WARN_ON(swcompatframe) && !(__atomic_fetch_or(&seen, 2u, __ATOMIC_RELAXED) & 2u))
        WARN_(swcompatframe)("SWCOMPAT_DCOMP_API=CHILD_ROOT_SURFACE_MISSING.\\n");
    if (surface) window_surface_release( surface );
}

static LRESULT handle_internal_message( HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam )
{
    if (msg == SWCOMPAT_CHILD_FRAME_MESSAGE) return 0;""")
    s = once(s, "        case MSG_OTHER_PROCESS:\n            info.flags = ISMEX_SEND;\n            /* unpack_message may have to reallocate */",
        """        case MSG_OTHER_PROCESS:
            info.flags = ISMEX_SEND;
            if (info.msg.message == SWCOMPAT_CHILD_FRAME_MESSAGE)
            {
                /* The server allocated this handle only after authenticating
                 * the real sender and route at dequeue. Bypass general
                 * user-message unpacking and dispatch; driver borrows the
                 * handle only for this call, even on malformed content. */
                HANDLE section = (HANDLE)info.msg.lParam;
                result = 0;
                info.prev = thread_info->receive_info;
                thread_info->receive_info = &info;
                if (section)
                {
                    if (is_current_thread_window( info.msg.hwnd ))
                        result = user_driver->pWindowMessage( info.msg.hwnd, info.msg.message,
                                                              info.msg.wParam, info.msg.lParam );
                    NtClose( section );
                    if (result == SWCOMPAT_CHILD_FRAME_MAGIC && is_current_thread_window( info.msg.hwnd ))
                        swcompat_flush_root_surface( info.msg.hwnd );
                }
                if (thread_info->receive_info == &info)
                    reply_winproc_result( result, info.msg.hwnd, info.msg.message,
                                          info.msg.wParam, info.msg.lParam );
                continue;
            }
            /* unpack_message may have to reallocate */""")
    p.write_text(s)

if __name__ == "__main__":
    main(sys.argv[1])
