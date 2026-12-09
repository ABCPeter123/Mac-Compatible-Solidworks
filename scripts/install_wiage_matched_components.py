"""Install only matched self-built components into a disposable engine.

Prepare and hash-check every replacement before changing any original.
Roll back ordinary Python/IO failures; this is not crash/power-loss atomic.
The caller must first stop the private Wine session.
"""
import hashlib
import os
from pathlib import Path
import shutil
import tempfile


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").digest()


def install_set(entries):
    """Entries: (source, destination, allowed_root, allow_missing_or_link).

    Preserve successful originals under .swcompat-original for inspection.
    A prefix DLL link is replaced as a directory entry, never followed.
    """
    plans = []
    seen = set()
    for source, dest, root, optional in entries:
        source, dest, root = map(Path, (source, dest, root))
        root = root.resolve(strict=True)
        if not dest.parent.resolve(strict=True).is_relative_to(root):
            raise ValueError("Destination outside disposable root")
        dest = dest.parent.resolve(strict=True) / dest.name
        backup = dest.with_name(dest.name + ".swcompat-original")
        if dest in seen or backup in seen or backup.exists() or backup.is_symlink():
            raise ValueError("Duplicate destination or existing backup")
        seen.update((dest, backup))
        exists = dest.exists() or dest.is_symlink()
        if source.is_symlink() or not source.is_file() or not source.stat().st_size:
            raise ValueError("Invalid source component")
        if exists and not (dest.is_file() or (optional and dest.is_symlink())):
            raise ValueError("Invalid original component")
        if not optional and (not exists or dest.is_symlink()):
            raise ValueError("Required original component missing or linked")
        if source.resolve() == dest or source.resolve() == backup:
            raise ValueError("Source aliases replacement")
        plans.append((source, dest, backup, exists))

    staged = []
    moved = []
    installed = []
    try:
        for source, dest, backup, exists in plans:
            fd, name = tempfile.mkstemp(prefix=".swcompat-stage-", dir=dest.parent)
            os.close(fd)
            stage = Path(name)
            staged.append((stage, dest, backup, exists))
            shutil.copy2(source, stage)
            if digest(source) != digest(stage):
                raise ValueError("Staged component digest mismatch")
        for stage, dest, backup, exists in staged:
            if exists:
                os.replace(dest, backup)
                moved.append((dest, backup))
            os.replace(stage, dest)
            installed.append(dest)
    except BaseException:
        # Do not silently mask a failed restoration or erase a backup.
        for dest in reversed(installed):
            dest.unlink(missing_ok=True)
        for dest, backup in reversed(moved):
            os.replace(backup, dest)
        raise
    finally:
        for stage, *_ in staged:
            stage.unlink(missing_ok=True)


def main():
    from scripts.netfx481_trial import validate_prefix
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    build = root / "wiage-dxmt-build"
    engine = root / "msxml3-wine-build" / "wiage"
    if engine.is_symlink() or not engine.resolve(strict=True).is_relative_to(root):
        raise ValueError("Unsafe disposable engine")
    entries = []
    if os.environ.get("SWCOMPAT_BUILD_CHILD_TRANSFER") == "1":
        entries.extend([
            (build / "server/wineserver", engine / "bin/wineserver", engine, False),
            (build / "dlls/win32u/win32u.so", engine / "lib/wine/x86_64-unix/win32u.so", engine, False),
        ])
    if os.environ.get("SWCOMPAT_BUILD_ROOT_IDENTITY") == "1":
        if (os.environ.get("SWCOMPAT_BUILD_CHILD_TRANSFER") != "1"
                or os.environ.get("SWCOMPAT_BUILD_DCOMP_SURFACE") != "1"):
            raise ValueError("Root identity requires the matched server and graphics set")
        entries.append((build / "dlls/ntdll/ntdll.so",
                        engine / "lib/wine/x86_64-unix/ntdll.so", engine, False))
    entries.append((build / "dlls/winemac.drv/winemac.so",
                    engine / "lib/wine/x86_64-unix/winemac.so", engine, False))
    if os.environ.get("SWCOMPAT_BUILD_DCOMP_SURFACE") == "1":
        source = build / "dlls/dcomp/x86_64-windows/dcomp.dll"
        entries.append((source, engine / "lib/wine/x86_64-windows/dcomp.dll", engine, False))
        prefix = root / "netfx40-msxml3-prefix"
        if prefix.exists() or prefix.is_symlink():
            validate_prefix(prefix)
            entries.append((source, prefix / "drive_c/windows/system32/dcomp.dll", prefix, True))
    if os.environ.get("SWCOMPAT_BUILD_MSAA_CENSUS") == "1":
        if os.environ.get("SWCOMPAT_BUILD_ROOT_IDENTITY") != "1":
            raise ValueError("MSAA census requires matched root identity")
        prefix = root / "netfx40-msxml3-prefix"
        validate_prefix(prefix)
        source = build / "dlls/oleacc/x86_64-windows/oleacc.dll"
        data = source.read_bytes()
        offset = int.from_bytes(data[60:64], "little")
        if data[:2] != b"MZ" or data[offset:offset+6] != b"PE\0\0\x64\x86":
            raise ValueError("Invalid rebuilt MSAA x64 PE")
        entries.extend([
            (source, engine / "lib/wine/x86_64-windows/oleacc.dll", engine, False),
            (source, prefix / "drive_c/windows/system32/oleacc.dll", prefix, False),
        ])
    install_set(entries)
    print("Matched disposable Wine component installation: PASS")


if __name__ == "__main__":
    main()
