"""Synthetic-only local identity relay; never log challenge data or raw output."""
from __future__ import annotations

import argparse
import hashlib
import os
import queue
import re
import secrets
import select
import signal
import subprocess
import threading
import time
from pathlib import Path

MARKERS = {
    "SWCOMPAT_FOREIGN_GDI_CLIENT": {"NONUNIFORM", "UNIFORM", "READBACK_FAILED"},
    "SWCOMPAT_FOREIGN_GDI_DIRECT": {"NONUNIFORM", "UNIFORM", "READBACK_FAILED"},
    "SWCOMPAT_FOREIGN_GDI_STAGE": {
        "NONE", "CLIENT_RECT_FAILED", "CLIENT_TOO_SMALL", "SOURCE_DC_FAILED",
        "MEMORY_DC_FAILED", "DIB_CREATE_FAILED", "BITMAP_SELECT_FAILED", "STRETCH_BLT_FAILED",
    },
    "SWCOMPAT_FOREIGN_GDI_OWN_REFERENCE": {"PASS"},
    "SWCOMPAT_FOREIGN_GDI_RESULT": {"COMPLETE"},
}


def observe(observer: Path, nonce: str, digest: str, expected: str, *, owner: int | None = None) -> None:
    mode = "--foreign-identity-control" if owner is None else "--foreign-owner-control"
    challenge = f"{nonce}:{digest}" if owner is None else f"{nonce}:{digest}:{owner}"
    run = subprocess.run(
        [str(observer), mode],
        input=(challenge + "\n").encode("ascii"), stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=12, check=False,
    )
    if run.returncode or len(run.stdout) > 8192:
        raise ValueError("Native observer failed")
    lines = run.stdout.decode("ascii", errors="strict").splitlines()
    terminals = [line for line in lines if line.startswith("SWCOMPAT_NATIVE_WINDOW=")]
    if terminals != [f"SWCOMPAT_NATIVE_WINDOW={expected}"]:
        raise ValueError("Unexpected native identity observation")
    if expected != "MATCH" and any(line in {
        "SWCOMPAT_CAPTURE_STAGE=CAPTURE_REQUEST", "SWCOMPAT_CAPTURE_STAGE=PIXEL_READBACK"
    } for line in lines):
        raise ValueError("Rejected identity requested pixels")


def run_control(wine: Path, probe: Path, observer: Path) -> None:
    nonce = secrets.token_hex(16)
    expected_digest = hashlib.sha256(
        (nonce + "|SWCOMPAT foreign GDI control").encode("utf-16-le")
    ).hexdigest()
    proc = subprocess.Popen(
        [str(wine), str(probe), "--foreign-identity-control", nonce],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    events: queue.Queue[bytes | None] = queue.Queue(maxsize=32)

    def reader() -> None:
        assert proc.stdout is not None
        try:
            while line := proc.stdout.readline(512):
                events.put(line)
        finally:
            events.put(None)

    threading.Thread(target=reader, daemon=True).start()
    seen: dict[str, str] = {}
    accepted = False
    deadline = time.monotonic() + 75
    try:
        while True:
            line = events.get(timeout=max(0.01, deadline - time.monotonic()))
            if line is None:
                break
            key, sep, value = line.decode("ascii", errors="strict").strip().partition("=")
            if not sep:
                raise ValueError("Unexpected synthetic output")
            if key == "SWCOMPAT_SYNTHETIC_IDENTITY":
                if accepted or not re.fullmatch(r"[0-9a-f]{64}", value) or value != expected_digest:
                    raise ValueError("Invalid Win32 identity")
                wrong = ("0" if value[0] != "0" else "1") + value[1:]
                observe(observer, nonce, wrong, "IDENTITY_MISMATCH")
                observe(observer, nonce, value, "MATCH")
                accepted = True
            elif key in MARKERS and value in MARKERS[key] and key not in seen:
                seen[key] = value
            else:
                raise ValueError("Unexpected synthetic marker")
        if proc.wait(timeout=5) != 0 or not accepted or set(seen) != set(MARKERS):
            raise ValueError("Synthetic identity transaction incomplete")
        for key, value in seen.items():
            print(f"{key}={value}")
        print("SWCOMPAT_NATIVE_IDENTITY_WRONG_DIGEST=REJECTED")
        print("SWCOMPAT_NATIVE_IDENTITY_CORRECT_DIGEST=MATCH")
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
            except ProcessLookupError:
                pass


def run_owner_control(wine: Path, probe: Path, observer: Path) -> None:
    nonce = secrets.token_hex(16)
    digest = hashlib.sha256(
        (nonce + "|SWCOMPAT foreign GDI control").encode("utf-16-le")
    ).hexdigest()
    proc = subprocess.Popen(
        [str(wine), str(probe), "--native-owner-fixture", nonce],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        assert proc.stdout is not None
        if not select.select([proc.stdout], [], [], 25)[0]:
            raise ValueError("Owner fixture readiness timed out")
        ready = proc.stdout.readline(256)
        if ready.strip() != f"SWCOMPAT_SYNTHETIC_IDENTITY={digest}".encode("ascii") or proc.poll() is not None:
            raise ValueError("Owner fixture did not establish Win32 identity")
        # Our Python process is live and distinct from the launched Wine process.
        # Require rejection of that unrelated native owner before any pixel request.
        observe(observer, nonce, digest, "OWNER_MISMATCH", owner=os.getpid())
        print("SWCOMPAT_NATIVE_OWNER_WRONG_PID=REJECTED", flush=True)
        observe(observer, nonce, digest, "MATCH", owner=proc.pid)
        if proc.poll() is not None:
            raise ValueError("Launched process exited during observation")
        print("SWCOMPAT_NATIVE_OWNER_LAUNCH_PID=MATCH", flush=True)
        rest, _ = proc.communicate(timeout=40)
        if proc.returncode != 0 or rest.strip() != b"SWCOMPAT_NATIVE_OWNER_FIXTURE=COMPLETE":
            raise ValueError("Owner fixture did not complete")
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
            except ProcessLookupError:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("wine", "probe", "observer"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--owner-control", action="store_true")
    args = parser.parse_args()
    try:
        run_control(args.wine.resolve(), args.probe.resolve(), args.observer.resolve())
        if args.owner_control:
            run_owner_control(args.wine.resolve(), args.probe.resolve(), args.observer.resolve())
            print("SWCOMPAT_NATIVE_OWNER_RESULT=PASS")
    except (OSError, ValueError, subprocess.SubprocessError, queue.Empty):
        print("SWCOMPAT_NATIVE_IDENTITY_RESULT=FAIL")
        return 1
    print("SWCOMPAT_NATIVE_IDENTITY_RESULT=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
