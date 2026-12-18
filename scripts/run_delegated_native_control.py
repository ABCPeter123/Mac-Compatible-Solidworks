"""Run the private native mapping control and check host process liveness."""
import os
from pathlib import Path
import re
import selectors
import subprocess
import time


def main():
    wine = os.environ["SWCOMPAT_WINE"]
    probe = str(Path("build/delegated_native_control.exe").resolve(strict=True))
    base = os.environ.copy()
    base.pop("SWCOMPAT_DELEGATED_PID_MAP", None)
    disabled = subprocess.run([wine, probe, "--map-disabled"], env=base, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=45)
    if disabled.returncode or b"SWCOMPAT_JOB_MAP_DISABLED=PASS" not in disabled.stdout.splitlines():
        raise SystemExit("Disabled mapping control failed")
    print("SWCOMPAT_JOB_MAP_DISABLED=PASS", flush=True)
    env = dict(base, SWCOMPAT_DELEGATED_PID_MAP="1")
    proc = subprocess.Popen([wine, probe, "--map-control"], env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    try:
        end = time.monotonic() + 45
        data = b""
        match = None
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while time.monotonic() < end and len(data) < 8192:
                if not selector.select(max(0, end - time.monotonic())):
                    break
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                data += chunk
                match = re.search(rb"(?m)^SWCOMPAT_NATIVE_IDS=(\d+),(\d+),(\d+)\r?$", data)
                if match:
                    break
        if not match:
            # Only fixed categories may leave the runner.
            failure = re.search(rb"SWCOMPAT_JOB_MAP_FAILURE=([A-Z_]+)", data)
            label = failure.group(1).decode("ascii") if failure else "NO_RESPONSE"
            raise SystemExit("Native mapping control failed: " + label)
        ids = [int(x) for x in match.groups()]
        if len(set(ids)) != 3 or any(pid <= 1 for pid in ids):
            raise SystemExit("Invalid native identities")
        for pid in ids:
            os.kill(pid, 0)
            check = subprocess.run(["ps", "-p", str(pid), "-o", "comm="],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
            if check.returncode or not re.search(rb"wine|delegated_native_control", check.stdout, re.I):
                raise SystemExit("Native process oracle failed")
        print("SWCOMPAT_NATIVE_LIVENESS=PASS", flush=True)
        rest, _ = proc.communicate(input=b"go\n", timeout=20)
        lines = (data + rest).splitlines()
        if proc.returncode or b"SWCOMPAT_JOB_MAP=PASS" not in lines or b"SWCOMPAT_JOB_CLEANUP=PASS" not in lines:
            raise SystemExit("Native mapping or job cleanup failed")
        print("SWCOMPAT_JOB_MAP=PASS")
        print("SWCOMPAT_JOB_CLEANUP=PASS")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


if __name__ == "__main__":
    main()
