"""Synthetic-only peer-bound native window mapping events for pinned Wiage."""
from pathlib import Path
import sys

ORDER = """        [window orderBelow:prev
                   orAbove:next
                  activate:activate];
"""
DESTROY = """        window.closing = TRUE;
        [window doOrderOut];
"""
DECL = "/***********************************************************************\n *              macdrv_destroy_cocoa_window\n"
HELPER = r"""
/* Explicit synthetic disposable-launch opt-in only. Never read titles.
 * Copy fixed sequenced events on the Cocoa main thread; a bounded serial
 * worker keeps the peer connection alive until acknowledgement. */
struct swcompat_binding_packet
{
    struct sockaddr_un addr;
    char record[96];
    int len;
};

static dispatch_queue_t swcompat_binding_queue;
static dispatch_source_t swcompat_binding_timer;
static unsigned int swcompat_binding_submitted;
/* Worker-owned sticky failure: a subsequent fence must never attest to
 * a queue with an unsuccessful exchange. */
static int swcompat_binding_failed;
static void swcompat_binding_enqueue(const char *event, uint64_t hwnd, uint32_t native);

static void swcompat_binding_send(struct swcompat_binding_packet packet)
{
    int fd, one = 1, ok = 0;
    struct timeval timeout = {8, 0};
    char ack[18] = {0};
    uint64_t nonce = 0;
    size_t offset = 0;
    if (swcompat_binding_failed) return;
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) goto done;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) == -1 ||
        fcntl(fd, F_SETFL, O_NONBLOCK) == -1 ||
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) goto done;
    if (connect(fd, (struct sockaddr *)&packet.addr, sizeof(packet.addr)))
    {
        struct pollfd waitfd = {fd, POLLOUT, 0};
        int error = 0;
        socklen_t size = sizeof(error);
        if (errno != EINPROGRESS || poll(&waitfd, 1, 2000) != 1 ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || error) goto done;
    }
    if (fcntl(fd, F_SETFL, 0) == -1) goto done;
    if (send(fd, packet.record, packet.len, 0) != packet.len) goto done;
    /* A plus sixteen lowercase hex digits. Zero means no challenge. */
    while (offset < 17)
    {
        ssize_t count = recv(fd, ack + offset, 17 - offset, 0);
        if (count <= 0) goto done;
        offset += count;
    }
    if (ack[0] != 'A') goto done;
    for (unsigned int i = 1; i < 17; ++i)
        if (!((ack[i] >= '0' && ack[i] <= '9') || (ack[i] >= 'a' && ack[i] <= 'f'))) goto done;
    nonce = strtoull(ack + 1, NULL, 16);
    ok = 1;
done:
    if (fd >= 0) close(fd);
    if (!ok)
    {
        swcompat_binding_failed = 1;
        fputs("SWCOMPAT_SYNTHETIC_BINDING_TRANSPORT_FAILED\n", stderr);
    }
    else if (nonce)
    {
        /* Enqueue on the Cocoa main queue only AFTER receiving the challenge.
         * All preceding main-queue events enter the same serial worker. */
        dispatch_async(dispatch_get_main_queue(), ^{
            swcompat_binding_enqueue("FENCE", nonce, 0);
        });
    }
}

static void swcompat_binding_enqueue(const char *event, uint64_t hwnd, uint32_t native)
{
    const char *path = getenv("SWCOMPAT_SYNTHETIC_BINDING_SOCKET");
    struct swcompat_binding_packet packet = {0};
    if (!path || strlen(path) >= sizeof(packet.addr.sun_path) ||
        swcompat_binding_submitted >= 128)
    {
        /* No further valid fence can be queued after the event bound. */
        swcompat_binding_submitted = 128;
        return;
    }
    packet.addr.sun_family = AF_UNIX;
    memcpy(packet.addr.sun_path, path, strlen(path) + 1);
    packet.addr.sun_len = sizeof(packet.addr);
    packet.len = snprintf(packet.record, sizeof(packet.record), "%u,%s,%llu,%lu\n",
        ++swcompat_binding_submitted, event, (unsigned long long)hwnd, (unsigned long)native);
    if (packet.len <= 0 || packet.len >= sizeof(packet.record))
    {
        swcompat_binding_submitted = 128;
        return;
    }
    dispatch_async(swcompat_binding_queue, ^{ swcompat_binding_send(packet); });
}

static void swcompat_binding_event(WineWindow *window, const char *event)
{
    const char *enabled = getenv("SWCOMPAT_SYNTHETIC_HWND_BINDING");
    const char *title_free = getenv("SWCOMPAT_SYNTHETIC_TITLE_FREE");
    const char *path = getenv("SWCOMPAT_SYNTHETIC_BINDING_SOCKET");
    static dispatch_once_t once;
    if (!enabled || strcmp(enabled, "1") || !title_free || strcmp(title_free, "1") ||
        !path || !window.hwnd || window.windowNumber <= 0 ||
        (uint64_t)window.windowNumber > UINT32_MAX)
        return;
    dispatch_once(&once, ^{
        swcompat_binding_queue = dispatch_queue_create("swcompat.synthetic.binding", DISPATCH_QUEUE_SERIAL);
        swcompat_binding_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
            dispatch_get_main_queue());
        dispatch_source_set_timer(swcompat_binding_timer,
            dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
            2 * NSEC_PER_SEC, NSEC_PER_MSEC * 100);
        dispatch_source_set_event_handler(swcompat_binding_timer, ^{
            swcompat_binding_enqueue("TICK", 0, 0);
        });
        dispatch_resume(swcompat_binding_timer);
    });
    swcompat_binding_enqueue(event, (uint64_t)(uintptr_t)window.hwnd, (uint32_t)window.windowNumber);
}

"""

def patch(source: Path) -> None:
    path = source / "dlls/winemac.drv/cocoa_window.m"
    s = path.read_text()
    anchors = (ORDER, DESTROY, DECL, "#include <dlfcn.h>")
    if any(s.count(anchor) != 1 for anchor in anchors):
        raise ValueError("Unexpected pinned window implementation")
    s = s.replace("#include <dlfcn.h>", "#include <dlfcn.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <stdint.h>\n#include <string.h>\n#include <unistd.h>\n#include <fcntl.h>\n#include <sys/socket.h>\n#include <sys/un.h>\n#include <sys/time.h>\n#include <poll.h>\n#include <errno.h>\n#include <dispatch/dispatch.h>")
    s = s.replace(DECL, HELPER + DECL)
    s = s.replace(ORDER, ORDER + '        swcompat_binding_event(window, "ADD");\n')
    s = s.replace(DESTROY, '        swcompat_binding_event(window, "REMOVE");\n' + DESTROY)
    path.write_text(s)

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Expected disposable source directory")
    patch(Path(sys.argv[1]))
