"""Observe delegation by the authenticated original setup in scoped CI.

This diagnostic never enters credentials, accepts terms or claims installation.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

from scripts.solidworks_matched_root_trial import (
    preflight, root_launch_environment, require_component, phase, TrialFailure,
    _terminate_private_setup_wineserver,
)
from scripts.solidworks_bootstrap_trial import verify_media
from scripts.solidworks_manager_extraction import extract, verified_root_setup, verified_manager_engine

FAILURES = {
    "EXPECTED_HASH", "CREATE_JOB", "JOB_LIMIT", "ROOT_START", "JOB_ASSIGN",
    "ROOT_RESUME", "ROOT_STATUS", "JOB_QUERY", "JOB_LIST", "PROCESS_OPEN",
    "PROCESS_MEMBERSHIP", "PROCESS_IMAGE", "IMAGE_HASH",
}


def parse_observation(raw: bytes, exit_code: int) -> dict:
    if len(raw) > 1024:
        raise ValueError("Invalid diagnostic")
    lines = raw.decode("ascii", errors="strict").splitlines()
    fields = {}
    allowed = {
        "SWCOMPAT_DELEGATED_MANAGER": ("OBSERVED", "AMBIGUOUS", "NOT_OBSERVED", "UNAVAILABLE"),
        "SWCOMPAT_DELEGATED_ROOT_EXIT": ("ZERO", "NONZERO", "RUNNING", "UNKNOWN"),
        "SWCOMPAT_DELEGATED_HELD_CLEANUP": ("HELD_PROCESSES_REAPED", "UNVERIFIED"),
        "SWCOMPAT_DELEGATED_FAILURE": FAILURES,
    }
    for line in lines:
        key, sep, value = line.partition("=")
        if not sep or key not in allowed or key in fields or value not in allowed[key]:
            raise ValueError("Invalid diagnostic")
        fields[key] = value
    required = set(allowed) - {"SWCOMPAT_DELEGATED_FAILURE"}
    if not required.issubset(fields) or exit_code not in (0, 1):
        raise ValueError("Invalid diagnostic")
    if (exit_code == 1) != ("SWCOMPAT_DELEGATED_FAILURE" in fields or
                            fields["SWCOMPAT_DELEGATED_HELD_CLEANUP"] != "HELD_PROCESSES_REAPED"):
        raise ValueError("Invalid diagnostic")
    if ("SWCOMPAT_DELEGATED_FAILURE" in fields) != (fields["SWCOMPAT_DELEGATED_MANAGER"] == "UNAVAILABLE"):
        raise ValueError("Invalid diagnostic")
    return {
        "manager": fields["SWCOMPAT_DELEGATED_MANAGER"],
        "root_exit": fields["SWCOMPAT_DELEGATED_ROOT_EXIT"],
        "held_cleanup": fields["SWCOMPAT_DELEGATED_HELD_CLEANUP"],
        "failure": fields.get("SWCOMPAT_DELEGATED_FAILURE"),
    }


def run(env):
    prefix, wine, _, _ = preflight(env)
    probe = Path("build/delegated_setup_probe.exe")
    with phase("DELEGATED_PROBE"):
        require_component(probe, env.get("SWCOMPAT_DELEGATED_PROBE_SHA256"))
    with phase("MEDIA_VERIFY"):
        verify_media(Path("build/SolidworksSetup.exe"), env["SWCOMPAT_INSTALLER_SHA256"])
    with phase("PRE_LAUNCH_CLEANUP"):
        if not _terminate_private_setup_wineserver(wine, prefix):
            raise ValueError("Prefix quiescence unverified")
    directory = prefix / "drive_c/swcompat-private-launch"
    staged = None
    result = None
    try:
        with phase("MANAGER_EXTRACTION"):
            extraction = extract(Path("build/SolidworksSetup.exe"),
                                 env["SWCOMPAT_INSTALLER_SHA256"], directory)
        with phase("MANAGER_DIGEST"):
            setup, _ = verified_root_setup(directory, extraction, env["SWCOMPAT_MANAGER_SHA256"])
            staged, _ = verified_manager_engine(directory, extraction, env["SWCOMPAT_SLDIM_SHA256"])
        launch_env = root_launch_environment(env, prefix)
        for key in tuple(launch_env):
            if key.startswith("SWCOMPAT_") and (key.endswith("_SHA256") or key.endswith("_URL")
                                                or key.endswith("_OUTCOME")):
                launch_env.pop(key, None)
        launch_env["SWCOMPAT_PRIVATE_DELEGATED_OBSERVE"] = "1"
        with phase("DELEGATED_OBSERVE"):
            process = subprocess.run([str(wine), str(probe.resolve()), "--observe-staged-setup"],
                cwd=prefix, env=launch_env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=60, start_new_session=True, check=False)
            result = parse_observation(process.stdout, process.returncode)
        with phase("POST_LAUNCH_DIGEST"):
            verified_root_setup(directory, extraction, env["SWCOMPAT_MANAGER_SHA256"])
            verified_manager_engine(directory, extraction, env["SWCOMPAT_SLDIM_SHA256"])
    finally:
        with phase("POST_LAUNCH_CLEANUP"):
            clean = _terminate_private_setup_wineserver(wine, prefix)
            if not clean:
                raise ValueError("Prefix quiescence unverified")
        if staged is not None:
            staged.unlink(missing_ok=True)
            try:
                staged.parent.rmdir()
            except OSError:
                pass
    result.update(schema=1, diagnostic="DELEGATED_SETUP_JOB",
                  prefix_cleanup="PREFIX_REAPED", media_verification="WINDOWS_AND_CROSS_HOST_SHA256",
                  full_installation="NOT_VERIFIED", activation="NOT_ATTEMPTED",
                  cad_launch="NOT_TESTED", solidworks_compatibility="NOT_DEMONSTRATED")
    return result


def main():
    try:
        result = run(os.environ)
        Path("build/solidworks-delegated-setup.json").write_text(
            json.dumps(result, indent=2) + "\n", encoding="ascii")
        print(json.dumps(result, sort_keys=True))
        return 0 if (result["manager"] == "OBSERVED" and
                     result["held_cleanup"] == "HELD_PROCESSES_REAPED") else 1
    except TrialFailure as exc:
        print("SWCOMPAT_DELEGATED_TRIAL_FAILURE=" + exc.stage)
        return 1
    except (OSError, ValueError, KeyError):
        print("SWCOMPAT_DELEGATED_TRIAL_FAILURE=VALIDATION")
        return 1


if __name__ == "__main__":
    sys.exit(main())
