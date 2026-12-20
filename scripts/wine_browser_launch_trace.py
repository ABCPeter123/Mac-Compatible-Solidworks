"""Bounded, in-memory classification of Wine browser process creation.

No raw trace lines, command lines, paths or PIDs are written to disk or returned.
Only an exact parent and a successful process creation can establish evidence.
"""
from __future__ import annotations

import re
import subprocess
import threading

CREATE = re.compile(rb"^([0-9a-fA-F]+):([0-9a-fA-F]+):trace:process:CreateProcessInternalW app ")
START = re.compile(rb"^([0-9a-fA-F]+):([0-9a-fA-F]+):trace:process:CreateProcessInternalW started process pid ")
FLAG = b"--disable-accelerated-2d-canvas"
MAX_LINE = 8192
MAX_EVENTS = 64


class Trace:
    def __init__(self):
        self.pending = {}
        self.events = []
        self.overflow = False

    def feed(self, line):
        create = CREATE.match(line)
        if create:
            key = (int(create[1], 16), int(create[2], 16))
            self.pending.pop(key, None)
            low = line.lower()
            if b"msedgewebview2.exe" in low and b"--type=" not in low:
                if len(self.pending) >= MAX_EVENTS:
                    self.overflow = True
                else:
                    self.pending[key] = FLAG in low
            return
        start = START.match(line)
        if start:
            key = (int(start[1], 16), int(start[2], 16))
            if key in self.pending:
                flag = self.pending.pop(key)
                if len(self.events) >= MAX_EVENTS:
                    self.overflow = True
                else:
                    self.events.append((key[0], flag))

    def result(self, owner):
        if not owner or self.overflow:
            return "UNVERIFIED"
        flags = [flag for parent, flag in self.events if parent == owner]
        if any(flags):
            return "FLAG_AT_PROCESS_CREATION"
        return "FLAG_NOT_VISIBLE" if flags else "NO_MATCHING_SPAWN"


def synthetic_probe(wine, probe, env, cleanup):
    """Run only the self-authored synthetic probe. Discard all raw output."""
    trace = Trace()
    markers = []
    failed = []
    process_env = {**env, "WINEDEBUG": "-all,trace+process,+pid,+tid"}
    try:
        process = subprocess.Popen([str(wine), str(probe), "--policy-self-test"], env=process_env,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError:
        raise ValueError("POLICY_TRACE_PROCESS") from None

    def drain(stream, is_trace):
        try:
            while True:
                line = stream.readline(MAX_LINE + 1)
                if not line:
                    break
                if len(line) > MAX_LINE:
                    while line and not line.endswith(b"\n"):
                        line = stream.readline(MAX_LINE + 1)
                    continue
                if is_trace:
                    trace.feed(line)
                elif (line.startswith((b"SWCOMPAT_WV2_POLICY_TOKEN=",
                                       b"SWCOMPAT_WV2_POLICY_ARGUMENT=",
                                       b"SWCOMPAT_WV2_POLICY_PROCESS_ID=",
                                       b"SWCOMPAT_WV2_RENDER_STAGE=")) and len(markers) < 16):
                    markers.append(line.strip())
        except (OSError, ValueError):
            failed.append(True)
        finally:
            stream.close()

    readers = [threading.Thread(target=drain, args=(process.stdout, False), daemon=True),
               threading.Thread(target=drain, args=(process.stderr, True), daemon=True)]
    for reader in readers:
        reader.start()
    try:
        code = process.wait(timeout=100)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        code = 124
    cleaned = cleanup()
    for reader in readers:
        reader.join(timeout=3)
    if not cleaned or any(reader.is_alive() for reader in readers) or failed:
        return code, markers, "UNVERIFIED"
    ids = [m.removeprefix(b"SWCOMPAT_WV2_POLICY_PROCESS_ID=") for m in markers
           if m.startswith(b"SWCOMPAT_WV2_POLICY_PROCESS_ID=")]
    owner = int(ids[0], 16) if len(ids) == 1 and re.fullmatch(rb"[0-9a-fA-F]{1,8}", ids[0]) else None
    return code, markers, trace.result(owner)
