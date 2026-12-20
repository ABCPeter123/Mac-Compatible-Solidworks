"""Verify bounded argument observation on self-authored fixtures in the pinned prefix."""
import os
from pathlib import Path
import subprocess
import sys

from scripts.pinned_prefix_cleanup import quiesce_pinned_prefix
from scripts.webview2_policy_trial import checked_inputs

MARKERS = tuple(
    f"SWCOMPAT_BROWSER_ARGUMENT_CONTROL_{view}_{case}=PASS".encode("ascii")
    for view in ("64", "32") for case in ("BASE", "FLAGS", "SUBPROCESS")
)


def control_passed(code, output):
    if code or len(output) > 65536:
        return False
    lines = output.splitlines()
    actual = [line for line in lines if line.startswith(b"SWCOMPAT_BROWSER_ARGUMENT_CONTROL_")]
    return sorted(actual) == sorted(MARKERS)


def main():
    try:
        wine, prefix, _, env = checked_inputs(os.environ, sys.platform)
        fixtures = (Path("build/browser_arguments_control.exe"),
                    Path("build/webview-x86/browser_arguments_control.exe"))
        if any(p.is_symlink() or not p.is_file() or p.resolve().is_relative_to(prefix) for p in fixtures):
            raise ValueError("ARGUMENT_CONTROL_FIXTURE")
        if not quiesce_pinned_prefix(wine, prefix):
            raise ValueError("ARGUMENT_CONTROL_CLEANUP")
        try:
            result = subprocess.run([str(wine), str(fixtures[0].resolve()), "--self-test"], env=env,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=60, check=False)
            passed = control_passed(result.returncode, result.stdout)
        finally:
            if not quiesce_pinned_prefix(wine, prefix):
                raise ValueError("ARGUMENT_CONTROL_CLEANUP")
        if not passed:
            raise ValueError("ARGUMENT_CONTROL_RESULT")
        with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as output:
            output.write("SWCOMPAT_BROWSER_ARGUMENT_CONTROL=PASS\n")
        print("SWCOMPAT_WINE_BROWSER_ARGUMENT_CONTROL=PASS")
        return 0
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        print("SWCOMPAT_WINE_BROWSER_ARGUMENT_CONTROL=UNVERIFIED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
