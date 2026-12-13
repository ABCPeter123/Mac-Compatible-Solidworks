"""Synthetic-only native window binding diagnostic for exact pinned Wiage."""
from pathlib import Path
import sys

ANCHOR = """        [window orderBelow:prev
                   orAbove:next
                  activate:activate];
"""
ADDITION = r"""        /* Only the two self-authored fixture windows are eligible. Never
         * enable this diagnostic for private or vendor applications. */
        const char *binding = getenv("SWCOMPAT_SYNTHETIC_HWND_BINDING");
        if (binding && !strcmp(binding, "1") && window.windowNumber > 0 &&
            (uint64_t)window.windowNumber <= UINT32_MAX && window.hwnd &&
            ([window.title isEqualToString:@"SWCOMPAT mapping fixture A"] ||
             [window.title isEqualToString:@"SWCOMPAT mapping fixture B"]))
        {
            fprintf(stderr, "SWCOMPAT_SYNTHETIC_HWND_BINDING=%lu,%llu,%lu\n",
                    (unsigned long)getpid(), (unsigned long long)(uintptr_t)window.hwnd,
                    (unsigned long)window.windowNumber);
            fflush(stderr);
        }
"""

def patch(source: Path) -> None:
    path = source / "dlls/winemac.drv/cocoa_window.m"
    source_text = path.read_text()
    if source_text.count(ANCHOR) != 1 or source_text.count("#include <dlfcn.h>") != 1:
        raise ValueError("Unexpected pinned window order implementation")
    source_text = source_text.replace("#include <dlfcn.h>", "#include <dlfcn.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <stdint.h>\n#include <string.h>\n#include <unistd.h>")
    path.write_text(source_text.replace(ANCHOR, ANCHOR + ADDITION))

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Expected disposable source directory")
    patch(Path(sys.argv[1]))
