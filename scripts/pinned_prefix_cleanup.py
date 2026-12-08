"""Verify quiescence for the exact pinned Wiage POSIX server.

Pinned f72bc6d server/main.c returns 1 from -k when no lock owner is
signalled, including the already-stopped case. -w alone discards the
fcntl return value. Require both bounded wait and an independent check of
the actual one-byte POSIX lock plus absence of the server socket. Never
apply this to a generic Wine installation or persistent user prefix.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess

from scripts.netfx481_trial import validate_prefix


def _private_directory(fd, uid):
    st = os.fstat(fd)
    return stat.S_ISDIR(st.st_mode) and st.st_uid == uid and not st.st_mode & 0o077


def _verify_lock(prefix: Path, base: Path) -> bool:
    """No creation, deletion, path traversal or signals. Reject any ambiguity."""
    import fcntl
    from contextlib import ExitStack
    uid = os.getuid()
    identity = prefix.stat()
    key = f"server-{identity.st_dev:x}-{identity.st_ino:x}"
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        with ExitStack() as stack:
            def open_fd(name, flags, **kwargs):
                fd = os.open(name, flags, **kwargs)
                stack.callback(os.close, fd)
                return fd
            root = open_fd(base, flags)
            server = open_fd(key, flags, dir_fd=root)
            if not (_private_directory(root, uid) and _private_directory(server, uid)):
                return False
            lock = open_fd("lock", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=server)
            st = os.fstat(lock)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid
                    or st.st_nlink != 1 or st.st_mode & 0o077):
                return False
            # Same range/type as server/request.c acquire_lock().
            fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 0, os.SEEK_SET)
            # Also reject a socket-only server or stale socket. Do not unlink.
            try:
                os.stat("socket", dir_fd=server, follow_symlinks=False)
                return False
            except FileNotFoundError:
                pass
            # Confirm the objects still designate the same prefix and lock.
            def same(a, b):
                return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
            return (same(identity, prefix.stat())
                    and same(os.fstat(root), base.lstat())
                    and same(os.fstat(server), os.stat(key, dir_fd=root, follow_symlinks=False))
                    and same(st, os.stat("lock", dir_fd=server, follow_symlinks=False)))
    except (OSError, ValueError):
        return False


def quiesce_pinned_prefix(wine: Path, prefix: Path) -> bool:
    return _quiesce(wine, prefix, installer_marker=True)


def quiesce_pinned_clr_prefix(wine: Path, prefix: Path) -> bool:
    """Same pinned Wine proof before the later SOLIDWORKS marker exists."""
    return _quiesce(wine, prefix, installer_marker=False)


def _quiesce(wine: Path, prefix: Path, *, installer_marker: bool) -> bool:
    if os.name == "nt" or not os.environ.get("RUNNER_TEMP"):
        return False
    try:
        runner = Path(os.environ["RUNNER_TEMP"])
        if runner.is_symlink():
            return False
        runner = runner.resolve(strict=True)
        expected = runner / "netfx40-msxml3-prefix"
        expected_wine = runner / "msxml3-wine-build/wiage/bin/wine"
        if prefix != expected or wine != expected_wine:
            return False
        validate_prefix(prefix)
        if any((prefix / name).is_symlink() for name in (
            ".swcompat-netfx481-disposable", ".swcompat-solidworks-installer-disposable",
            "drive_c", "system.reg")):
            return False
        if installer_marker and not (prefix / ".swcompat-solidworks-installer-disposable").is_file():
            return False
        server = wine.with_name("wineserver")
        if (wine.is_symlink() or not wine.is_file() or server.is_symlink()
                or not server.is_file() or not os.access(server, os.X_OK)
                or not server.resolve(strict=True).is_relative_to(wine.resolve(strict=True).parent.parent)):
            return False
        env = os.environ.copy()
        for name in tuple(env):
            if name.startswith("SWCOMPAT_") and (name.endswith("_URL") or name.endswith("_SHA256")):
                env.pop(name)
        env.pop("WINEDLLOVERRIDES", None)
        env.update(WINEPREFIX=str(prefix), WINEARCH="win64", WINEDEBUG="-all")
        def command(arg):
            return subprocess.run([str(server), arg], cwd=prefix, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=18, check=False).returncode
        killed = command("-k")
        if killed not in (0, 1):
            return False
        if command("-w") != 0:
            return False
        # -k=1 is not proof of absence; independently verify exact lock/socket.
        return _verify_lock(prefix, Path(f"/tmp/.wine-{os.getuid()}"))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False
