"""Read only the fixed synthetic native-input fixture protocol from a fresh file.

No Wine stdout, native PID, title, path, or raw unexpected bytes are emitted.
The caller owns the private temporary directory and the fixture process.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import time

NAME = "swcompat-native-input-markers.txt"
MAX_BYTES = 256
FIXED = frozenset({
    b"SWCOMPAT_INPUT_FIXTURE=READY", b"SWCOMPAT_INPUT_BUTTON=CLICKED",
    b"SWCOMPAT_INPUT_FIXTURE=PASS", b"SWCOMPAT_INPUT_FIXTURE=FAIL",
    b"SWCOMPAT_INPUT_LOCAL=PASS", b"SWCOMPAT_INPUT_LOCAL=FAIL",
})
SUMMARY = re.compile(rb"SWCOMPAT_INPUT_MESSAGES=B[01]{2}_P[01]{2}_N[01]{2}_F[01]")


def snapshot(path: Path) -> tuple[tuple[bytes, ...], bool]:
    if path.name != NAME:
        raise ValueError("Unexpected marker filename")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return (), False
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.getuid() or info.st_size > MAX_BYTES):
            raise ValueError("Invalid marker file")
        data = os.read(fd, MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("Oversized marker file")
        current = path.lstat()
        if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
            raise ValueError("Marker file changed")
    finally:
        os.close(fd)
    records = data.split(b"\n")
    partial = records.pop()
    lines = tuple(records)
    if any(line not in FIXED and not SUMMARY.fullmatch(line) for line in lines):
        raise ValueError("Unexpected marker record")
    if len(lines) > 4 or len(partial) >= 96:
        raise ValueError("Invalid marker length")
    return lines, not partial


class Reader:
    def __init__(self, path: Path):
        self.path = path
        self.seen: tuple[bytes, ...] = ()

    def read(self, deadline: float) -> bytes:
        while time.monotonic() < deadline:
            lines, _ = snapshot(self.path)
            if lines[:len(self.seen)] != self.seen:
                raise ValueError("Marker sequence changed")
            if len(lines) > len(self.seen):
                self.seen += (lines[len(self.seen)],)
                return self.seen[-1]
            time.sleep(0.05)
        raise TimeoutError("Synthetic marker deadline")

    def finish(self) -> None:
        lines, complete = snapshot(self.path)
        if not complete or lines != self.seen:
            raise ValueError("Unexpected trailing marker output")
