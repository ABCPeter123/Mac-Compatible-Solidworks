"""Read only the requested execution level in fixed installer manifests.

Windows loads each file as a data resource, without executing its entry point.
No manifest text, paths, signatures or other resource contents are reported.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import xml.etree.ElementTree as ET

MAX_MANIFEST = 256 * 1024
LEVELS = {"asInvoker": "AS_INVOKER", "highestAvailable": "HIGHEST_AVAILABLE",
          "requireAdministrator": "REQUIRE_ADMINISTRATOR"}


def parse_manifest(data: bytes) -> dict:
    result = {"status": "UNAVAILABLE", "level": "UNKNOWN", "ui_access": "UNKNOWN"}
    if not 0 < len(data) <= MAX_MANIFEST:
        return result
    try:
        root = ET.fromstring(data)
    except (ET.ParseError, ValueError):
        return result
    nodes = [node for node in root.iter()
             if node.tag.rsplit("}", 1)[-1] == "requestedExecutionLevel"]
    if not nodes:
        return {"status": "OBSERVED", "level": "NOT_DECLARED", "ui_access": "NOT_DECLARED"}
    if len(nodes) != 1:
        return result
    level = LEVELS.get(nodes[0].get("level"))
    access = {"true": "TRUE", "false": "FALSE"}.get(nodes[0].get("uiAccess", "").casefold())
    if not level or not access:
        return result
    return {"status": "OBSERVED", "level": level, "ui_access": access}


def manifest_for(path: Path) -> dict:
    unavailable = {"status": "UNAVAILABLE", "level": "UNKNOWN", "ui_access": "UNKNOWN"}
    if os.name != "nt" or path.is_symlink() or not path.is_file():
        return unavailable
    from ctypes import wintypes as w
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LoadLibraryExW.argtypes = [w.LPCWSTR, w.HANDLE, w.DWORD]
    kernel.LoadLibraryExW.restype = w.HMODULE
    kernel.FindResourceW.argtypes = [w.HMODULE, ctypes.c_void_p, ctypes.c_void_p]
    kernel.FindResourceW.restype = w.HANDLE
    kernel.SizeofResource.argtypes = [w.HMODULE, w.HANDLE]
    kernel.SizeofResource.restype = w.DWORD
    kernel.LoadResource.argtypes = [w.HMODULE, w.HANDLE]
    kernel.LoadResource.restype = w.HANDLE
    kernel.LockResource.argtypes = [w.HANDLE]
    kernel.LockResource.restype = ctypes.c_void_p
    kernel.FreeLibrary.argtypes = [w.HMODULE]
    kernel.FreeLibrary.restype = w.BOOL
    module = kernel.LoadLibraryExW(str(path), None, 0x00000002 | 0x00000020)
    if not module:
        return unavailable
    try:
        # Executable manifest resource ID 1, RT_MANIFEST 24.
        resource = kernel.FindResourceW(module, ctypes.c_void_p(1), ctypes.c_void_p(24))
        if not resource:
            if ctypes.get_last_error() in {1812, 1813, 1814, 1815}:
                return {"status": "OBSERVED", "level": "NO_MANIFEST", "ui_access": "NOT_DECLARED"}
            return unavailable
        size = kernel.SizeofResource(module, resource)
        if not 0 < size <= MAX_MANIFEST:
            return unavailable
        loaded = kernel.LoadResource(module, resource)
        address = kernel.LockResource(loaded) if loaded else None
        return parse_manifest(ctypes.string_at(address, size)) if address else unavailable
    finally:
        kernel.FreeLibrary(module)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--media", required=True, type=Path)
    parser.add_argument("--staged", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = {"schema": 1, "bootstrapper": manifest_for(args.media),
                  "setup": manifest_for(args.staged / "setup.exe"),
                  "manager": manifest_for(args.staged / "sldim/sldim.exe")}
        print(json.dumps(report, sort_keys=True))
        return 0
    except Exception:
        print("SWCOMPAT_MANIFEST_AUDIT=UNAVAILABLE")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
