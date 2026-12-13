"""Compare two self-authored HWNDs to independent native window IDs."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

PAIR = re.compile(rb"SWCOMPAT_SYNTHETIC_HWND_PAIR=([1-9][0-9]{0,19}),([1-9][0-9]{0,19})\r?\n")
ROW = re.compile(rb"SWCOMPAT_SYNTHETIC_HWND_BINDING=([1-9][0-9]{0,9}),([1-9][0-9]{0,19}),([1-9][0-9]{0,9})")
ORACLE = re.compile(rb"([1-9][0-9]{0,9}),([1-9][0-9]{0,9}),([1-9][0-9]{0,9})\n")

def matches(pair, oracle, driver):
    a, b = pair
    pid, first, second = oracle
    if a == b or first == second or pid <= 1:
        return False
    # Reject conflicting IDs for either specific HWND; duplicate identical
    # driver observations are normal after repeated window ordering.
    found = {a: set(), b: set()}
    for owner, hwnd, native in driver:
        if owner == pid and hwnd in found:
            found[hwnd].add(native)
    return found == {a: {first}, b: {second}}

def bounded_read(path):
    if path.stat().st_size > 65536:
        raise ValueError("Synthetic output exceeds bound")
    with path.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("Synthetic output exceeds bound")
    return data

def oracle():
    result = subprocess.run([str(Path("build/synthetic_hwnd_binding_oracle").resolve())],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
    if result.returncode == 4:
        return None
    m = ORACLE.fullmatch(result.stdout)
    if result.returncode or not m:
        raise ValueError("Independent synthetic oracle failed")
    return tuple(map(int, m.groups()))

def main():
    if (os.environ.get("GITHUB_REPOSITORY") != "ABCPeter123/Mac-Compatible-Solidworks"
            or os.environ.get("GITHUB_REF") != "refs/heads/experiment/stage10-native-hwnd-binding"):
        raise ValueError("Synthetic-only scope required")
    if oracle() is not None:
        raise ValueError("Synthetic fixture already visible")
    env = dict(os.environ, SWCOMPAT_SYNTHETIC_HWND_BINDING="1")
    with tempfile.TemporaryDirectory() as tmp:
        out, err = Path(tmp)/"out", Path(tmp)/"err"
        with out.open("wb") as stdout, err.open("wb") as stderr:
            p = subprocess.Popen([os.environ["SWCOMPAT_WINE"],
                str(Path("build/synthetic_hwnd_binding.exe").resolve())],
                env=env, stdout=stdout, stderr=stderr, start_new_session=True)
            try:
                deadline = time.monotonic() + 15
                accepted = False
                while time.monotonic() < deadline and p.poll() is None:
                    packet = PAIR.fullmatch(bounded_read(out))
                    native = oracle() if packet else None
                    if packet and native:
                        pair = tuple(map(int, packet.groups()))
                        rows = [tuple(map(int, m.groups())) for line in bounded_read(err).splitlines()
                                if (m := ROW.fullmatch(line))]
                        if matches(pair, native, rows):
                            if matches(pair, (native[0], native[2], native[1]), rows):
                                raise ValueError("Swapped identity was accepted")
                            if oracle() != native or p.poll() is not None:
                                raise ValueError("Synthetic native identity changed")
                            accepted = True
                            break
                    time.sleep(.25)
                if not accepted or p.wait(timeout=25) or oracle() is not None:
                    raise ValueError("Synthetic binding or lifecycle not verified")
                print("SWCOMPAT_SYNTHETIC_HWND_NATIVE_BINDING=PASS")
                print("SWCOMPAT_SYNTHETIC_HWND_SWAPPED_IDS=REJECTED")
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)

if __name__ == "__main__":
    main()
