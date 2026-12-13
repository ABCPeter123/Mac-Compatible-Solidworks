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
/* Copy fixed event data on the Cocoa main thread. A bounded serial worker
 * keeps the peer connection alive until the receiver acknowledges it. */
struct swcompat_binding_packet
{
    struct sockaddr_un addr;
    char record[96];
    int len;
};

static void swcompat_binding_send(struct swcompat_binding_packet packet)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0), one = 1, ok = 0;
    struct timeval timeout = {8, 0};
    char ack = 0;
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
    /* Do not disconnect until peer identity and the frame have been read. */
    if (recv(fd, &ack, 1, 0) != 1 || ack != 'A') goto done;
    ok = 1;
done:
    if (fd >= 0) close(fd);
    if (!ok) fputs("SWCOMPAT_SYNTHETIC_BINDING_TRANSPORT_FAILED\n", stderr);
}

static void swcompat_binding_event(WineWindow *window, const char *event)
{
    const char *enabled = getenv("SWCOMPAT_SYNTHETIC_HWND_BINDING");
    const char *path = getenv("SWCOMPAT_SYNTHETIC_BINDING_SOCKET");
    struct swcompat_binding_packet packet = {0};
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    static unsigned int submitted;
    if (!enabled || strcmp(enabled, "1") || !path ||
        strlen(path) >= sizeof(packet.addr.sun_path) || !window.hwnd ||
        window.windowNumber <= 0 || (uint64_t)window.windowNumber > UINT32_MAX ||
        !([window.title isEqualToString:@"SWCOMPAT mapping fixture A"] ||
          [window.title isEqualToString:@"SWCOMPAT mapping fixture B"] ||
          [window.title isEqualToString:@"SWCOMPAT owner capture fixture"] ||
          [window.title isEqualToString:@"SWCOMPAT secondary late fixture"]))
        return;
    if (submitted >= 128)
    {
        fputs("SWCOMPAT_SYNTHETIC_BINDING_TRANSPORT_FAILED\n", stderr);
        return;
    }
    packet.addr.sun_family = AF_UNIX;
    memcpy(packet.addr.sun_path, path, strlen(path) + 1);
    packet.addr.sun_len = sizeof(packet.addr);
    packet.len = snprintf(packet.record, sizeof(packet.record), "%s,%llu,%lu\n", event,
        (unsigned long long)(uintptr_t)window.hwnd, (unsigned long)window.windowNumber);
    if (packet.len <= 0 || packet.len >= sizeof(packet.record)) return;
    ++submitted;
    dispatch_once(&once, ^{ queue = dispatch_queue_create("swcompat.synthetic.binding", DISPATCH_QUEUE_SERIAL); });
    dispatch_async(queue, ^{ swcompat_binding_send(packet); });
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
