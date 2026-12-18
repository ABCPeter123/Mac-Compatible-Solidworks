"""Public synthetic-only root identity control in the matched runtime.

No vendor input, no arbitrary paths from command-line arguments, no secrets.
The enclosing workflow requires the complete signed Microsoft runtime gates.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess

from scripts.solidworks_bootstrap_trial import MIN_SIZE, SENTINEL, launch_environment
from scripts.solidworks_private_root_stage import stage_private_root
from scripts.private_root_native_relay import observe_and_finish
from scripts.netfx481_trial import validate_prefix
from scripts.pinned_prefix_cleanup import quiesce_pinned_clr_prefix, quiesce_pinned_prefix

BOUND_PUBLIC = "refs/heads/experiment/stage10-bound-matched-integration"
AUTHENTIC = "refs/heads/experiment/stage10-authentic-integrated"

def bound_controls(wine,prefix,fixture,observer,env):
    from scripts.launch_native_window_binding import binding_session
    from scripts.held_native_window_binding import FixtureBinding, oracle
    base_env={**env,"SWCOMPAT_ROOT_MSAA_CENSUS":"1","SWCOMPAT_ROOT_MANAGER":"1"}
    for key in ("SWCOMPAT_ROOT_BOUND_WINDOW","SWCOMPAT_SYNTHETIC_HWND_BINDING",
                "SWCOMPAT_SYNTHETIC_TITLE_FREE","SWCOMPAT_SYNTHETIC_BINDING_SOCKET",
                "SWCOMPAT_SYNTHETIC_BOUND_CAPTURE","SWCOMPAT_SYNTHETIC_BOUND_REQUIRE_COMPETITOR",
                "SWCOMPAT_ROOT_MODULE_CENSUS"):
        base_env.pop(key,None)
    cases = [
        ("--owner-private-staged-held-native-control","PERSISTENT",False,False),
        ("--owner-private-staged-held-native-timeout","TIMEOUT",True,False),
        ("--owner-private-staged-held-native-single","SINGLE",False,True)]
    if env.get("SWCOMPAT_ROOT_DELEGATED_BOUND") == "1":
        cases.append(("--owner-private-staged-delegated-control","DELEGATED",False,True))
        cases.append(("--owner-private-staged-delegated-timeout","DELEGATED_TIMEOUT",True,False))
    for mode,name,timeout_root,single in cases:
        if oracle(base_env) is not None or not quiesce_pinned_prefix(wine,prefix):
            raise SystemExit("Bound pre-control scope failed")
        selected={**base_env}
        if name in {"DELEGATED","DELEGATED_TIMEOUT"}:
            selected["SWCOMPAT_DELEGATED_PID_MAP"]="1"
        if name == "DELEGATED_TIMEOUT":
            selected["SWCOMPAT_PRIVATE_DELEGATED_BOUND"]="1"
        if timeout_root:
            selected["SWCOMPAT_ROOT_MODULE_CENSUS"]="1"
        with binding_session(selected,observer) as (scoped,adapter):
            binding=FixtureBinding(adapter,selected,timeout_root,single)
            p=subprocess.Popen([str(wine),str(fixture),mode],cwd=prefix,env=scoped,
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                start_new_session=True,bufsize=0)
            result=observe_and_finish(p,observer,wine,prefix,scoped,timeout=90,
                cleanup_fn=quiesce_pinned_prefix,require_census=True,manager_diagnostics=True,
                require_modules=timeout_root,late_capture=True,binding=binding)
            expected={"root_started":True,"identity":"PASS","native_window_binding":"VERIFIED",
                      "observation":"INTERIOR_VARIATION","initial_observation":"INTERIOR_VARIATION",
                      "late_observation":"INTERIOR_VARIATION","sample_geometry":"FRAME_CHANGED",
                      "late_uniqueness":"BOUND_WINDOW","root_exit":"TIMEOUT" if timeout_root else "ZERO",
                      "cleanup":"PREFIX_REAPED","census":{"examined":2,"mapped":2,"pushbuttons":1,"enabled":1}}
            if name == "DELEGATED_TIMEOUT":
                expected["native_job_lease"]="HELD_THROUGH_FINAL_CHECK"
            print("SWCOMPAT_MATCHED_BOUND_"+name+" "+str(result),flush=True)
            if (any(result.get(k)!=v for k,v in expected.items()) or adapter.errors or
                (timeout_root and (result.get("owner_module_families",{}).get("status")!="OBSERVED" or
                 result.get("owner_module_families",{}).get("live_root_browser_descendant")!="NOT_OBSERVED" or
                  result.get("owner_module_families",{}).get("browser_host_window")!="NOT_OBSERVED" or
                  result.get("owner_module_families",{}).get("browser_hidden_reason")!="NOT_APPLICABLE" or
                  result.get("owner_module_families",{}).get("initial_browser_host_window")!="NOT_OBSERVED" or
                  result.get("owner_module_families",{}).get("initial_browser_hidden_reason")!="NOT_APPLICABLE" or
                  result.get("owner_module_families",{}).get("initial_browser_ancestor_location")!="NOT_APPLICABLE" or
                  result.get("owner_module_families",{}).get("browser_ancestor_location")!="NOT_APPLICABLE")) or
                oracle(selected) is not None):
                raise SystemExit("Matched bound root control failed")
            print("SWCOMPAT_MATCHED_BOUND_"+name+"=PASS",flush=True)



def prepare_control_prefix(wine, prefix):
    # Before the installer marker exists, prove the canonical CLR prefix
    # quiescent using the pinned server lock and socket, not -k alone.
    validate_prefix(prefix)
    marker = prefix / SENTINEL
    if marker.is_symlink():
        raise SystemExit("Invalid disposable marker")
    if not quiesce_pinned_clr_prefix(wine, prefix):
        raise SystemExit("Pre-control prefix quiescence unverified")
    marker.touch(exist_ok=True)


def main():
    scope = (os.environ.get("GITHUB_EVENT_NAME"), os.environ.get("GITHUB_REF"))
    if (os.environ.get("GITHUB_REPOSITORY") != "ABCPeter123/Mac-Compatible-Solidworks" or
            scope not in {
                ("push", BOUND_PUBLIC),
                ("push", "refs/heads/experiment/stage10-delegated-window-binding"),
                ("push", "refs/heads/experiment/stage10-matched-root-integration"),
                ("push", "refs/heads/experiment/stage10-matched-msaa-integration"),
                ("push", "refs/heads/experiment/stage10-authentic-integrated"),
                ("workflow_dispatch", "refs/heads/experiment/stage10-authentic-integrated"),
            }):
        raise SystemExit("Matched synthetic root control scope rejected")
    census_requested = scope[1] in {
        "refs/heads/experiment/stage10-delegated-window-binding",
        BOUND_PUBLIC,
        "refs/heads/experiment/stage10-matched-msaa-integration",
        "refs/heads/experiment/stage10-authentic-integrated",
    }
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    prefix = root / "netfx40-msxml3-prefix"
    wine = Path(os.environ["SWCOMPAT_WINE"])
    prepare_control_prefix(wine, prefix)
    observer = Path("build/installer_owner_capture").resolve(strict=True)
    locator = Path("build/synthetic_child_owner").resolve(strict=True)
    fixture = Path("build/solidworks_installer_ui_probe.exe").resolve(strict=True)
    media = Path("build/synthetic-matched-staged-media.exe")
    env = launch_environment(os.environ, prefix, "matched-native-dxmt")
    env.update(SWCOMPAT_SYNTHETIC_PID_MAP="1", SWCOMPAT_PRIVATE_ROOT_LAUNCH="1")
    env.pop("SWCOMPAT_ROOT_MSAA_CENSUS", None)
    env.pop("SWCOMPAT_ROOT_MANAGER", None)
    env.pop("SWCOMPAT_ROOT_MODULE_CENSUS", None)
    for key in ("SWCOMPAT_ROOT_BOUND_WINDOW","SWCOMPAT_SYNTHETIC_HWND_BINDING",
                "SWCOMPAT_SYNTHETIC_TITLE_FREE","SWCOMPAT_SYNTHETIC_BINDING_SOCKET",
                "SWCOMPAT_SYNTHETIC_BOUND_CAPTURE","SWCOMPAT_SYNTHETIC_BOUND_REQUIRE_COMPETITOR"):
        env.pop(key,None)
    manager_requested = scope[1] in {AUTHENTIC, BOUND_PUBLIC, "refs/heads/experiment/stage10-delegated-window-binding"}
    if manager_requested:
        env["SWCOMPAT_ROOT_MANAGER"] = "1"
    if census_requested:
        env["SWCOMPAT_ROOT_MSAA_CENSUS"] = "1"
        env["WINEDLLOVERRIDES"] = env.get("WINEDLLOVERRIDES", "").strip(";") + ";oleacc=b"

    def locate():
        result = subprocess.run([str(locator)], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=5)
        if result.returncode == 4:
            return None
        if result.returncode or not re.fullmatch(rb"[0-9]{1,10}\n", result.stdout):
            raise ValueError("Synthetic native identity unavailable")
        return int(result.stdout)

    staged = None
    setup = None
    try:
        data = fixture.read_bytes()
        with media.open("xb") as stream:
            stream.write(data + bytes(max(0, MIN_SIZE - len(data))))
        staged = stage_private_root(prefix, media, hashlib.sha256(media.read_bytes()).hexdigest(),
            agree_disposable_prefix=True, agree_native_observation=True)
        if manager_requested:
            manager = staged.parent / "sldim/sldim.exe"
            manager.parent.mkdir()
            staged.rename(manager)
            staged = manager
            if env.get("SWCOMPAT_ROOT_DELEGATED_BOUND") == "1":
                setup = manager.parent.parent / "setup.exe"
                with setup.open("xb") as stream:
                    stream.write(data)
        for mode, name in (("--owner-private-staged-direct", "DIRECT"),
                           ("--owner-private-staged-nested", "NESTED")):
            if locate() is not None:
                raise SystemExit("Synthetic title already present")
            p = subprocess.Popen([str(wine), str(fixture), mode], env=env, cwd=prefix,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                start_new_session=True, bufsize=0)
            result = observe_and_finish(p, observer, wine, prefix, env, timeout=65,
                                        synthetic_oracle=locate, require_census=census_requested,
                                        cleanup_fn=quiesce_pinned_prefix)
            print(result, flush=True)
            if census_requested:
                if result.pop("census", None) != {"examined": 2, "mapped": 2, "pushbuttons": 1, "enabled": 1}:
                    raise SystemExit("Matched held census failed")
                print("SWCOMPAT_MATCHED_CENSUS_" + name + "=PASS", flush=True)
            if result != {"root_started": True, "identity": "PASS",
                          "observation": "INTERIOR_VARIATION", "root_exit": "ZERO",
                          "cleanup": "PREFIX_REAPED"} or locate() is not None:
                raise SystemExit("Matched root identity control failed")
            print("SWCOMPAT_MATCHED_ROOT_" + name + "=PASS", flush=True)
        if manager_requested:
            delayed_env = {**env, "SWCOMPAT_ROOT_MODULE_CENSUS": "1"}
            p = subprocess.Popen([str(wine), str(fixture), "--owner-private-staged-late"],
                env=delayed_env, cwd=prefix, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, start_new_session=True, bufsize=0)
            result = observe_and_finish(p, observer, wine, prefix, delayed_env, timeout=85,
                synthetic_oracle=locate, require_census=True, cleanup_fn=quiesce_pinned_prefix,
                late_capture=True, require_modules=True)
            if (result.get("identity") != "PASS" or result.get("cleanup") != "PREFIX_REAPED"
                    or result.get("root_exit") != "ZERO"
                    or result.get("initial_observation") != "INTERIOR_VARIATION"
                    or result.get("late_observation") != "INTERIOR_VARIATION"
                    or result.get("sample_geometry") != "FRAME_CHANGED"
                    or result.get("late_uniqueness") != "UNAMBIGUOUS"
                    or result.get("census") != {"examined":2,"mapped":2,"pushbuttons":1,"enabled":1}
                    or result.get("owner_module_families",{}).get("status") not in {"OBSERVED","UNAVAILABLE"}
                    or locate() is not None):
                raise SystemExit("Matched late native observation control failed")
            print("SWCOMPAT_MATCHED_LATE_CAPTURE=PASS", flush=True)
            for mode, transient in (
                ("--owner-private-staged-transient-secondary", True),
                ("--owner-private-staged-persistent-secondary", False),
            ):
                if locate() is not None:
                    raise SystemExit("Synthetic title already present")
                p = subprocess.Popen([str(wine), str(fixture), mode],
                    env=delayed_env, cwd=prefix, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, start_new_session=True, bufsize=0)
                result = observe_and_finish(p, observer, wine, prefix, delayed_env, timeout=85,
                    synthetic_oracle=locate, require_census=True, cleanup_fn=quiesce_pinned_prefix,
                    late_capture=True, require_modules=True)
                if transient:
                    if (result.get("identity") != "PASS" or result.get("cleanup") != "PREFIX_REAPED"
                            or result.get("root_exit") != "ZERO"
                            or result.get("initial_observation") != "INTERIOR_VARIATION"
                            or result.get("late_observation") != "INTERIOR_VARIATION"
                            or result.get("sample_geometry") != "FRAME_CHANGED"
                            or result.get("late_uniqueness") != "RECOVERED_UNIQUENESS"
                            or result.get("census") != {"examined":2,"mapped":2,"pushbuttons":1,"enabled":1}
                            or result.get("owner_module_families",{}).get("status") not in {"OBSERVED","UNAVAILABLE"}):
                        raise SystemExit("Transient secondary window control failed")
                    print("SWCOMPAT_MATCHED_TRANSIENT_SECONDARY=PASS", flush=True)
                else:
                    if result != {"root_started":True,"identity":"NOT_VERIFIED",
                                  "observation":"LATE_ORIGINAL_WINDOW_AMBIGUOUS",
                                  "root_exit":"UNKNOWN","cleanup":"PREFIX_REAPED"}:
                        raise SystemExit("Persistent secondary window control failed")
                    print("SWCOMPAT_MATCHED_PERSISTENT_SECONDARY=REJECTED", flush=True)
                if locate() is not None:
                    raise SystemExit("Synthetic owner cleanup failed")
        if manager_requested:
            for mode, early, root_exit in (
                ("--owner-private-staged-exit-zero", "ZERO", "ZERO"),
                ("--owner-private-staged-exit-loader", "DLL_NOT_FOUND", "NONZERO"),
            ):
                p = subprocess.Popen([str(wine), str(fixture), mode], env=env, cwd=prefix,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    start_new_session=True, bufsize=0)
                result = observe_and_finish(p, observer, wine, prefix, env, timeout=65,
                    require_census=True, manager_diagnostics=True,
                    cleanup_fn=quiesce_pinned_prefix)
                if result != {"root_started": True, "identity": "NOT_VERIFIED",
                              "observation": "IDENTITY_DISCOVERY_FAILED", "root_exit": root_exit,
                              "cleanup": "PREFIX_REAPED", "discovery_reason": "ROOT_EXITED",
                              "early_exit": early}:
                    raise SystemExit("Manager early exit transport control failed")
                print("SWCOMPAT_MANAGER_EXIT_CONTROL_" + early + "=PASS", flush=True)
        if scope[1] in {BOUND_PUBLIC,AUTHENTIC,"refs/heads/experiment/stage10-delegated-window-binding"}:
            bound_controls(wine,prefix,fixture,observer,env)
    finally:
        if setup is not None:
            setup.unlink(missing_ok=True)
        if staged is not None:
            staged.unlink()
            staged.parent.rmdir()
            if manager_requested:
                staged.parent.parent.rmdir()
        media.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
