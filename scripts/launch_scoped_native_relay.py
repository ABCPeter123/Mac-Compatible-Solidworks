"""Private local transport for a held, launch-scoped Win32 identity transaction.

Only the trusted self-authored launcher may supply a native owner PID. The
launcher must revalidate its held process chain and exact HWND after capture.
This module is not wired to licensed media and does not authorize execution.
"""
from __future__ import annotations

import os
import re
import select
import subprocess
import time
from pathlib import Path

OBSERVATIONS = frozenset({
    "INTERIOR_VARIATION", "NO_INTERIOR_VARIATION", "NO_DIRECT_OWNER_WINDOW",
    "AMBIGUOUS", "INVALID_GEOMETRY", "PERMISSION_UNAVAILABLE", "CAPTURE_FAILED",
    "INCONCLUSIVE_ALPHA", "OWNER_CHANGED",
})


def read_line(fd: int, deadline: float) -> bytes:
    """Unbuffered bounded read; no private content in exceptions."""
    value = bytearray()
    while len(value) < 128:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise TimeoutError("Private identity deadline")
        ch = os.read(fd, 1)
        if not ch:
            raise ValueError("Private identity transport closed")
        if ch == b"\n":
            return bytes(value).removesuffix(b"\r")
        value.extend(ch)
    raise ValueError("Private identity transport oversized")


def parse_owner(line: bytes) -> int:
    match = re.fullmatch(rb"SWCOMPAT_CHAIN_NATIVE_PID=([1-9][0-9]{0,9})", line)
    if not match:
        raise ValueError("Invalid identity packet")
    pid = int(match[1])
    if not 1 < pid <= 2147483647:
        raise ValueError("Invalid owner")
    return pid


def parse_observation(data: bytes) -> str:
    if len(data) > 128:
        raise ValueError("Invalid observation packet")
    match = re.fullmatch(rb"SWCOMPAT_OWNER_CAPTURE=([A-Z_]+)\r?\n?", data)
    if not match:
        raise ValueError("Invalid observation packet")
    state = match[1].decode("ascii")
    if state not in OBSERVATIONS:
        raise ValueError("Unknown observation state")
    return state


def observe(process: subprocess.Popen, observer: Path, env: dict,
            *, timeout: float = 45) -> str:
    """Consume a single identity transaction, without logging identifiers.

    The caller owns launch and termination. On failure this function closes
    the acknowledgement pipe, so the launcher cannot mistake failure for ACK.
    No observation is returned unless its Win32 lifetime recheck succeeds.
    """
    if not 0 < timeout <= 60:
        raise ValueError("Invalid observation deadline")
    if process.stdin is None or process.stdout is None:
        raise ValueError("Private pipes required")
    deadline = time.monotonic() + timeout
    try:
        fd = process.stdout.fileno()
        if process.poll() is not None:
            return "PROCESS_EXITED"
        if read_line(fd, deadline) != b"SWCOMPAT_OWNER_FIXTURE=READY":
            return "UNEXPECTED_OUTPUT"
        pid = parse_owner(read_line(fd, deadline))
        if process.poll() is not None:
            return "PROCESS_EXITED"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "OBSERVER_TIMEOUT"
        result = subprocess.run(
            [str(observer)], input=f"{pid}\n".encode("ascii"),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=env, timeout=min(8, remaining), check=False,
        )
        if result.returncode:
            return "CAPTURE_FAILED"
        state = parse_observation(result.stdout)
        if process.poll() is not None:
            return "PROCESS_EXITED"
        if time.monotonic() >= deadline:
            return "OBSERVER_TIMEOUT"
        process.stdin.write(b"A")
        process.stdin.flush()
        process.stdin.close()
        if read_line(fd, deadline) != b"SWCOMPAT_CHAIN_WIN32_LIFETIME=PASS":
            return "IDENTITY_RECHECK_FAILED"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "OBSERVER_TIMEOUT"
        if process.wait(timeout=remaining):
            return "IDENTITY_RECHECK_FAILED"
        # No extra or duplicated packet, including arbitrary trailing output.
        if not select.select([fd], [], [], 0)[0] or os.read(fd, 1):
            return "UNEXPECTED_OUTPUT"
        return state
    except (TimeoutError, subprocess.TimeoutExpired):
        return "OBSERVER_TIMEOUT"
    except (ValueError, OSError):
        return "UNEXPECTED_OUTPUT"
    finally:
        if not process.stdin.closed:
            process.stdin.close()
