"""Prepare a fixed private root in an already authorized disposable prefix.

This helper does not launch media. The caller must preserve the independent
Windows Authenticode and SHA-256 gates before invoking it.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat

from scripts.solidworks_bootstrap_trial import validate_prefix, verify_media, SENTINEL

STAGED_DIRECTORY = "swcompat-private-launch"
STAGED_FILENAME = "SolidworksSetup.exe"


def stage_private_root(prefix: Path, media: Path, sha256: str, *,
                       agree_disposable_prefix: bool,
                       agree_native_observation: bool) -> Path:
    if os.name == "nt" or not (agree_disposable_prefix and agree_native_observation):
        raise ValueError("Explicit disposable-prefix and observation agreement required")
    validate_prefix(prefix)
    if prefix.is_symlink() or (prefix / SENTINEL).is_symlink():
        raise ValueError("Regular marked prefix required")
    drive = prefix / "drive_c"
    if drive.is_symlink() or not drive.is_dir():
        raise ValueError("Regular prefix drive required")
    verify_media(media, sha256)
    directory = drive / STAGED_DIRECTORY
    directory.mkdir(mode=0o700)  # exclusive: refuse stale media or symlink
    staged = directory / STAGED_FILENAME
    try:
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as dst, media.open("rb") as src:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
        verify_media(staged, sha256)
        if not stat.S_ISREG(staged.lstat().st_mode):
            raise ValueError("Staged media is not regular")
        return staged
    except BaseException:
        staged.unlink(missing_ok=True)
        directory.rmdir()
        raise
