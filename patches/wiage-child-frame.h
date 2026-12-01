/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Pinned Wiage internal message. No pointers cross the process boundary. */
#define SWCOMPAT_CHILD_FRAME_MESSAGE 0x80001004u
#define SWCOMPAT_CHILD_FRAME_MAGIC 0x53434633u
#define SWCOMPAT_CHILD_FRAME_LIMIT 4096u
struct swcompat_child_frame
{
    DWORD magic, child, root, producer, width, height, client_width, client_height, x, y;
};
