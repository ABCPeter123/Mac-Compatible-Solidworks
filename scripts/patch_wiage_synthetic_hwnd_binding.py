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
/* Main-thread-only, synthetic fixture instrumentation. The private socket
 * endpoint is created by the host. No blocking I/O on the Cocoa main thread,
 * no vendor titles or content, and no changes to ordinary window behavior. */
static void swcompat_binding_event(WineWindow *window, const char *event)
{
    const char *enabled = getenv("SWCOMPAT_SYNTHETIC_HWND_BINDING");
    const char *path = getenv("SWCOMPAT_SYNTHETIC_BINDING_SOCKET");
    struct sockaddr_un addr = {0};
    char record[96];
    int fd, len;
    if (!enabled || strcmp(enabled, "1") || !path ||
        strlen(path) >= sizeof(addr.sun_path) || !window.hwnd ||
        window.windowNumber <= 0 || (uint64_t)window.windowNumber > UINT32_MAX ||
        !([window.title isEqualToString:@"SWCOMPAT mapping fixture A"] ||
          [window.title isEqualToString:@"SWCOMPAT mapping fixture B"]))
        return;
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1);
    addr.sun_len = sizeof(addr);
    len = snprintf(record, sizeof(record), "%s,%llu,%lu\n", event,
        (unsigned long long)(uintptr_t)window.hwnd, (unsigned long)window.windowNumber);
    if (len <= 0 || len >= sizeof(record)) return;
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return;
    int one = 1;
    if (fcntl(fd, F_SETFL, O_NONBLOCK) != -1 &&
        fcntl(fd, F_SETFD, FD_CLOEXEC) != -1 &&
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) == 0 &&
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0)
        (void)send(fd, record, len, 0);
    close(fd);
}

"""

def patch(source: Path) -> None:
    path = source / "dlls/winemac.drv/cocoa_window.m"
    s = path.read_text()
    anchors = (ORDER, DESTROY, DECL, "#include <dlfcn.h>")
    if any(s.count(anchor) != 1 for anchor in anchors):
        raise ValueError("Unexpected pinned window implementation")
    s = s.replace("#include <dlfcn.h>", "#include <dlfcn.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <stdint.h>\n#include <string.h>\n#include <unistd.h>\n#include <fcntl.h>\n#include <sys/socket.h>\n#include <sys/un.h>")
    s = s.replace(DECL, HELPER + DECL)
    s = s.replace(ORDER, ORDER + '        swcompat_binding_event(window, "ADD");\n')
    s = s.replace(DESTROY, '        swcompat_binding_event(window, "REMOVE");\n' + DESTROY)
    path.write_text(s)

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Expected disposable source directory")
    patch(Path(sys.argv[1]))
