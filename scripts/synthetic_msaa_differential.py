"""Public self-authored MSAA differential; no vendor media or targets."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from scripts.pinned_prefix_cleanup import _verify_lock
from scripts.synthetic_input_markers import NAME, snapshot

def quiesce(wine, prefix):
    for arg, permitted in (("-k", {0, 1}), ("-w", {0})):
        result = subprocess.run([str(wine.with_name("wineserver")), arg],
            env=dict(os.environ, WINEPREFIX=str(prefix)), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=18)
        if result.returncode not in permitted:
            raise ValueError("Synthetic session shutdown failed")
    if not _verify_lock(prefix, Path(f"/tmp/.wine-{os.getuid()}")):
        raise ValueError("Synthetic session lock proof failed")

def case(wine, prefix, fixture, api, label):
    allowed = {
        "OWNER_REJECTED", "COM_FAILED", "AUTOMATION_FAILED", "ELEMENT_FAILED",
        "ELEMENT_PID_QUERY_FAILED", "ELEMENT_PID_MISMATCH", "ELEMENT_TYPE_QUERY_FAILED",
        "ELEMENT_TYPE_MISMATCH", "ELEMENT_ENABLED_FAILED", "INVOKE_UNAVAILABLE",
        "OWNER_CHANGED", "INVOKE_FAILED", "INVOKED", "FIXTURE_NOT_READY",
        "NEGATIVE_FAILED", "ACCESSIBLE_FAILED", "ACCESSIBLE_WINDOW_MISMATCH",
        "ROLE_QUERY_FAILED", "ROLE_MISMATCH", "STATE_REJECTED",
        "DEFAULT_ACTION_UNAVAILABLE",
    }
    try:
        with tempfile.TemporaryDirectory(dir=prefix/"drive_c") as directory:
            result = subprocess.run([str(wine), str(fixture), f"--native-input-{api.lower()}-control"],
                cwd=directory, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=45)
            records = result.stdout.splitlines()
            expected_owner = f"SWCOMPAT_{api}_WRONG_OWNER=REJECTED".encode()
            prefix_record = f"SWCOMPAT_{api}_RESULT=".encode()
            if (len(records) != 2 or records[0] != expected_owner or
                not records[1].startswith(prefix_record) or
                records[1][len(prefix_record):].decode("ascii") not in allowed):
                raise ValueError("Unexpected synthetic controller protocol")
            state = records[1][len(prefix_record):].decode("ascii")
            lines, complete = snapshot(Path(directory)/NAME)
            print(f"{label} SWCOMPAT_{api}_WRONG_OWNER=REJECTED", flush=True)
            print(f"{label} SWCOMPAT_{api}_RESULT={state}", flush=True)
            if (not complete or not lines or lines[0] != b"SWCOMPAT_INPUT_FIXTURE=READY"):
                raise ValueError("Incomplete synthetic child protocol")
            if (result.returncode == 0 and state == "INVOKED" and len(lines) == 4
                and lines[1] == b"SWCOMPAT_INPUT_BUTTON=CLICKED"
                and re.fullmatch(rb"SWCOMPAT_INPUT_MESSAGES=B[01]{2}_P[01]{2}_N[01]{2}_F[01]", lines[2])
                and lines[3] == b"SWCOMPAT_INPUT_FIXTURE=PASS"):
                print(f"{label} SWCOMPAT_{api}_ACTION=PASS", flush=True)
                return True
            if (result.returncode == 1 and len(lines) == 3
                and re.fullmatch(rb"SWCOMPAT_INPUT_MESSAGES=B[01]{2}_P[01]{2}_N[01]{2}_F[01]", lines[1])
                and lines[2] == b"SWCOMPAT_INPUT_FIXTURE=FAIL"):
                print(f"{label} SWCOMPAT_{api}_ACTION=FAIL", flush=True)
                return False
            raise ValueError("Inconsistent semantic action evidence")
    finally:
        quiesce(wine, prefix)

def install(root, wine, prefix):
    source = root/"oleacc-build/dlls/oleacc/x86_64-windows/oleacc.dll"
    targets = [wine.parent.parent/"lib/wine/x86_64-windows/oleacc.dll",
               prefix/"drive_c/windows/system32/oleacc.dll"]
    quiesce(wine, prefix)
    if source.is_symlink() or not source.is_file():
        raise ValueError("Missing rebuilt oleacc")
    data = source.read_bytes()
    offset = int.from_bytes(data[60:64], "little")
    if data[:2] != b"MZ" or data[offset:offset+6] != b"PE\0\0\x64\x86":
        raise ValueError("Unexpected rebuilt PE architecture")
    for target in targets:
        if target.is_symlink() or not target.is_file() or target.with_suffix(".dll.swcompat-original").exists():
            raise ValueError("Unexpected target or existing backup")
    for target in targets:
        backup = target.with_suffix(".dll.swcompat-original")
        shutil.copy2(target, backup)
        stage = target.with_suffix(".dll.swcompat-new")
        with stage.open("xb") as f:
            f.write(data)
        os.replace(stage, target)
        if target.read_bytes() != data:
            raise ValueError("Rebuilt oleacc bytes mismatch")
    print("SWCOMPAT_OLEACC_MATCHED_BYTES=PASS", flush=True)


def negative_controls(wine, prefix, fixture):
    try:
        with tempfile.TemporaryDirectory(dir=prefix/"drive_c") as directory:
            result = subprocess.run([str(wine), str(fixture), "--native-input-msaa-negative-wine"],
                cwd=directory, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=30)
            expected = [b"SWCOMPAT_MSAA_"+name+b"=REJECTED" for name in (
                b"DISABLED", b"HIDDEN", b"INVALID_CHILD", b"UNSUPPORTED_STYLE")]
            lines = result.stdout.splitlines()
            for line in lines:
                if re.fullmatch(rb"SWCOMPAT_MSAA_(DISABLED|HIDDEN|INVALID_CHILD|UNSUPPORTED_STYLE)=(REJECTED|FAIL)", line):
                    print(line.decode("ascii"), flush=True)
            if result.returncode or lines != expected:
                raise ValueError("Actual patched provider negative controls failed")
    finally:
        quiesce(wine, prefix)


def census(wine, prefix, fixture):
    try:
        with tempfile.TemporaryDirectory(dir=prefix/"drive_c") as directory:
            result = subprocess.run([str(wine), str(fixture), "--native-input-msaa-census-control"],
                cwd=directory, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=45)
            lines, complete = snapshot(Path(directory)/NAME)
            expected = [b"SWCOMPAT_CENSUS_WRONG_OWNER=REJECTED", b"SWCOMPAT_CENSUS_FIXTURE=PASS"]
            if (result.returncode or result.stdout.splitlines() != expected or not complete
                or len(lines) != 3 or lines[0] != b"SWCOMPAT_INPUT_FIXTURE=READY"
                or not re.fullmatch(rb"SWCOMPAT_INPUT_MESSAGES=B00_P00_N00_F[01]", lines[1])
                or lines[2] != b"SWCOMPAT_INPUT_FIXTURE=FAIL"):
                raise ValueError("Read-only cross-process census or absence-of-action proof failed")
            for line in expected:
                print(line.decode("ascii"), flush=True)
            print("SWCOMPAT_CENSUS_NO_ACTION=PASS", flush=True)
    finally:
        quiesce(wine, prefix)

def main():
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    wine = root/"owner-wine/wiage/bin/wine"
    prefix = root/"netfx40-msxml3-prefix"
    fixture = Path("build/solidworks_installer_ui_probe.exe").resolve(strict=True)
    if (os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("GITHUB_REPOSITORY") != "ABCPeter123/Mac-Compatible-Solidworks"
        or os.environ.get("GITHUB_REF") != "refs/heads/experiment/stage10-msaa-readonly-census"
        or Path(os.environ["SWCOMPAT_WINE"]).resolve() != wine.resolve()
        or Path(os.environ["WINEPREFIX"]).resolve() != prefix
        or prefix.is_symlink() or not (prefix/".swcompat-netfx481-disposable").is_file()
        or (prefix/".swcompat-netfx481-disposable").is_symlink()):
        raise ValueError("Synthetic differential scope rejected")
    if sys.argv[1:] == ["baseline"]:
        case(wine, prefix, fixture, "UIA", "BASELINE")
        if case(wine, prefix, fixture, "MSAA", "BASELINE"):
            raise ValueError("Baseline MSAA already works; patch not justified")
    elif sys.argv[1:] == ["install-and-test"]:
        install(root, wine, prefix)
        if not case(wine, prefix, fixture, "MSAA", "PATCHED"):
            raise ValueError("Patched MSAA action not established")
        negative_controls(wine, prefix, fixture)
        census(wine, prefix, fixture)
        case(wine, prefix, fixture, "UIA", "PATCHED")
    else:
        raise ValueError("Unexpected differential mode")

if __name__ == "__main__":
    main()
