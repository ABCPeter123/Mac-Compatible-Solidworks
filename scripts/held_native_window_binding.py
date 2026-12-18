"""Synthetic held-chain binding control. No vendor input or arbitrary target."""
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import struct
import sys
import subprocess
import tempfile
import threading
import time

from scripts.private_root_native_relay import observe_and_finish
from scripts.synthetic_hwnd_binding_control import apply_events, ORACLE, bounded_read

HELD = re.compile(rb"SWCOMPAT_SYNTHETIC_HELD_WINDOW=([1-9][0-9]{0,9}),([1-9][0-9]{0,19})")
CAPTURE = b"SWCOMPAT_OWNER_LATE_CAPTURE=INTERIOR_VARIATION,INTERIOR_VARIATION,FRAME_CHANGED,BOUND_WINDOW"

SEQUENCED = re.compile(rb"([1-9][0-9]{0,2}),(ADD|REMOVE|TICK|FENCE),(0|[1-9][0-9]{0,19}),(0|[1-9][0-9]{0,9})\n")

def parse_event(data):
    match = SEQUENCED.fullmatch(data)
    if not match:
        raise ValueError("Malformed sequenced window event")
    seq,kind,hwnd,native = match.groups()
    seq,hwnd,native = int(seq),int(hwnd),int(native)
    if seq > 128 or hwnd > 2**64-1 or native > 2**32-1:
        raise ValueError("Sequenced event out of range")
    if ((kind in (b"ADD",b"REMOVE") and (not hwnd or not native)) or
        (kind == b"TICK" and (hwnd or native)) or
        (kind == b"FENCE" and (not hwnd or native))):
        raise ValueError("Invalid event fields")
    return seq,kind,hwnd,native

def receive_sequence(listener, challenge):
    try:
        conn,_ = listener.accept()
    except socket.timeout:
        return None
    with conn:
        conn.settimeout(2)
        pid = struct.unpack("i",conn.getsockopt(0,2,4))[0]
        if pid <= 1:
            raise ValueError("Invalid peer")
        data = bytearray()
        while len(data) < 96:
            char = conn.recv(1)
            if not char:
                raise ValueError("Truncated event")
            data.extend(char)
            if char == b"\n":
                break
        event = parse_event(data)
        nonce = challenge(pid,event[1])
        conn.sendall(f"A{nonce:016x}".encode("ascii"))
        if conn.recv(1) != b"":
            raise ValueError("Trailing event data")
        return pid,*event

def peer_events(events, pid):
    selected = []
    expected = 1
    for peer,seq,kind,hwnd,native in events:
        if peer != pid:
            continue
        if seq != expected:
            raise ValueError("Missing, repeated or reordered peer event")
        expected += 1
        if kind in (b"ADD",b"REMOVE"):
            selected.append((peer,kind,hwnd,native))
    return selected

def fence_events(events, pid, nonce, after):
    """Return only the authenticated complete prefix through a fresh fence."""
    peer_events(events,pid)
    matches = [i for i,(p,seq,k,h,n) in enumerate(events)
               if p==pid and k==b"FENCE" and h==nonce and n==0 and seq>after]
    if not matches:
        return None
    if len(matches)!=1:
        raise ValueError("Repeated fence")
    return peer_events(events[:matches[0]+1],pid)

def bound_id(events, pid, hwnd):
    # Never accept reuse after destruction, even if the same number reappears.
    if any(p == pid and h == hwnd and kind == b"REMOVE" for p,kind,h,_ in events):
        raise ValueError("Held window was destroyed")
    return apply_events(events,pid,(hwnd,)).get(hwnd)

def oracle(env):
    result = subprocess.run([str(Path("build/synthetic_hwnd_binding_oracle").resolve())],
        env={**env,"SWCOMPAT_SYNTHETIC_HELD_ORACLE":"1"},
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5)
    if result.returncode == 4:
        return None
    packet = ORACLE.fullmatch(result.stdout)
    if result.returncode or not packet:
        raise ValueError("Held synthetic oracle failed")
    return tuple(map(int,packet.groups()))

class FixtureBinding:
    """Independent synthetic oracle around the actual launch adapter."""
    def __init__(self, adapter, env, timeout_root=False, single=False):
        self.adapter,self.env=adapter,env
        self.timeout_root,self.single=timeout_root,single
    @property
    def failure_reason(self):
        return self.adapter.failure_reason
    def prepare_finish(self,pid,hwnd,native,deadline):
        return self.adapter.prepare_finish(pid,hwnd,native,deadline)
    def resolve(self,pid,hwnd,deadline):
        native=self.adapter.resolve(pid,hwnd,deadline)
        if native and oracle(self.env)==(pid,native,0):
            print("SWCOMPAT_HELD_INITIAL_BINDING=PASS",flush=True)
            return native
        return None
    def revalidate(self,pid,hwnd,native,deadline):
        late=oracle(self.env)
        if late is None or late[:2]!=(pid,native) or (bool(late[2])==self.single):
            return False
        selected=peer_events(self.adapter.events[:],pid)
        handles=tuple({h for _,_,h,_ in selected})
        live=apply_events(selected,pid,handles)
        expected={native} if self.single else {native,late[2]}
        if len(live)!=len(expected) or set(live.values())!=expected:
            return False
        if not self.adapter.revalidate(pid,hwnd,native,deadline) or oracle(self.env)!=late:
            return False
        print("SWCOMPAT_HELD_LIVE_EVENT_FENCE=PASS",flush=True)
        print("SWCOMPAT_HELD_WRONG_OR_MISSING_FENCE=REJECTED",flush=True)
        return True
    def finish(self,pid,hwnd,native,root_exit,deadline):
        if root_exit!=("TIMEOUT" if self.timeout_root else "ZERO"):
            return False
        if not self.adapter.finish(pid,hwnd,native,root_exit,deadline):
            return False
        current=oracle(self.env)
        if self.timeout_root:
            return current is not None and current[:2]==(pid,native) and current[2]!=0
        return current is None

def evidence_mismatches(report, expected):
    """Only return fixed field names, never arbitrary report values."""
    return tuple(k for k,v in expected.items() if report.get(k)!=v)

def report_fixture_evidence(report, expected):
    # These are already sanitized categories and bounded counts from the
    # shared relay. Do not dump arbitrary subprocess output or identifiers.
    mismatches=evidence_mismatches(report,expected)
    for field in mismatches:
        print("SWCOMPAT_BOUND_RELAY_MISMATCH="+field.upper(),flush=True)
    census=report.get("census")
    if census is None:
        print("SWCOMPAT_BOUND_RELAY_CENSUS=UNAVAILABLE",flush=True)
    elif all(type(census.get(k)) is int and 0<=census[k]<=64
             for k in ("examined","mapped","pushbuttons","enabled")):
        print("SWCOMPAT_BOUND_RELAY_CENSUS="+",".join(str(census[k]) for k in
              ("examined","mapped","pushbuttons","enabled")),flush=True)
    for key in ("observation","initial_observation","sample_geometry","late_uniqueness","root_exit","cleanup"):
        allowed={"INTERIOR_VARIATION","NO_INTERIOR_VARIATION","INCONCLUSIVE_ALPHA","CAPTURE_FAILED",
                 "INVALID_GEOMETRY","SAME_FRAME","FRAME_CHANGED","BOUND_WINDOW","ZERO","TIMEOUT",
                 "NONZERO","UNKNOWN","PREFIX_REAPED","UNVERIFIED"}
        if report.get(key) in allowed:
            print("SWCOMPAT_BOUND_RELAY_"+key.upper()+"="+report[key],flush=True)
    return not mismatches

def main():
    if (os.environ.get("GITHUB_REPOSITORY") != "ABCPeter123/Mac-Compatible-Solidworks" or
        os.environ.get("GITHUB_REF") != "refs/heads/experiment/stage10-bound-authentic-adapter"):
        raise ValueError("Synthetic scope rejected")
    if sys.argv[1:] not in ([],["--timeout-root"],["--single-window"]):
        raise ValueError("Unknown synthetic control")
    timeout_root=sys.argv[1:]==["--timeout-root"]
    single=sys.argv[1:]==["--single-window"]
    prefix = Path(os.environ["WINEPREFIX"])
    expected=Path(os.environ["RUNNER_TEMP"]).resolve()/"synthetic-hwnd-prefix"
    if prefix.is_symlink() or prefix.resolve(strict=True)!=expected:
        raise ValueError("Unexpected disposable prefix")
    prefix=expected
    from scripts.solidworks_bootstrap_trial import SENTINEL
    marker=prefix/SENTINEL
    with marker.open("x") as stream:
        stream.write("self-authored bound relay control\n")
    fixture = Path("build/solidworks_installer_ui_probe.exe").resolve(strict=True)
    stage=prefix/"drive_c"/"swcompat-private-launch"
    stage.mkdir()
    shutil.copyfile(fixture,stage/"SolidworksSetup.exe")
    wine=Path(os.environ["SWCOMPAT_WINE"])
    try:
        # Exact matched provider is mandatory, even for synthetic launches.
        built=Path(os.environ["RUNNER_TEMP"])/"binding-obj/dlls/oleacc/x86_64-windows/oleacc.dll"
        targets=(wine.parent.parent/"lib/wine/x86_64-windows/oleacc.dll",
                 prefix/"drive_c/windows/system32/oleacc.dll")
        if built.is_symlink() or not built.is_file():
            raise ValueError("Matched accessibility provider missing")
        data=built.read_bytes()
        offset=int.from_bytes(data[60:64],"little")
        if data[:2]!=b"MZ" or data[offset:offset+6]!=b"PE\0\0\x64\x86":
            raise ValueError("Matched accessibility provider architecture invalid")
        for target in targets:
            backup=target.with_suffix(".dll.swcompat-original")
            if (target.is_symlink() or not target.is_file() or target.read_bytes()!=data or
                backup.is_symlink() or not backup.is_file() or backup.read_bytes()==data):
                raise ValueError("Matched accessibility provider bytes invalid")
        print("SWCOMPAT_BOUND_RELAY_MATCHED_OLEACC=PASS",flush=True)
        from scripts.launch_native_window_binding import binding_session
        observer=Path("build/installer_owner_capture").resolve()
        env={**os.environ,"SWCOMPAT_SYNTHETIC_PID_MAP":"1",
             "SWCOMPAT_PRIVATE_ROOT_LAUNCH":"1","SWCOMPAT_ROOT_MSAA_CENSUS":"1"}
        env.pop("SWCOMPAT_ROOT_MANAGER",None)
        env.pop("SWCOMPAT_ROOT_MODULE_CENSUS",None)
        if timeout_root:
            env["SWCOMPAT_ROOT_MODULE_CENSUS"]="1"
        if oracle(env) is not None:
            raise ValueError("Synthetic window already visible")
        with binding_session(env,observer) as (scoped,adapter):
            def cleanup(exact_wine,exact_prefix):
                if exact_wine!=wine or exact_prefix!=expected or marker.is_symlink() or not marker.is_file():
                    return False
                server=wine.with_name("wineserver")
                for arg in ("-k","-w"):
                    result=subprocess.run([str(server),arg],env={**os.environ,"WINEPREFIX":str(expected)},
                        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=18)
                    if result.returncode:
                        return False
                return oracle(env) is None
            binding=FixtureBinding(adapter,env,timeout_root,single)
            mode=("--owner-private-staged-held-native-timeout" if timeout_root else
                  "--owner-private-staged-held-native-single" if single else
                  "--owner-private-staged-held-native-control")
            p=None
            try:
                with tempfile.TemporaryFile() as stderr:
                    p=subprocess.Popen([str(wine),str(fixture),mode],
                        env=scoped,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr,
                        start_new_session=True,bufsize=0)
                    report=observe_and_finish(p,observer,wine,prefix,scoped,
                        timeout=90,late_capture=True,require_census=True,require_modules=timeout_root,
                        binding=binding,cleanup_fn=cleanup)
                    if report.get("identity")!="PASS" or report.get("native_window_binding")!="VERIFIED":
                        print("SWCOMPAT_BOUND_RELAY_REJECT="+report["observation"],flush=True)
                        raise ValueError("Bound relay identity failed")
                    expected_report={"observation":"INTERIOR_VARIATION","initial_observation":"INTERIOR_VARIATION",
                        "sample_geometry":"FRAME_CHANGED","late_uniqueness":"BOUND_WINDOW",
                        "root_exit":"TIMEOUT" if timeout_root else "ZERO","cleanup":"PREFIX_REAPED",
                        "census":{"examined":2,"mapped":2,"pushbuttons":1,"enabled":1}}
                    if not report_fixture_evidence(report,expected_report):
                        raise ValueError("Bound relay evidence incomplete")
                    if timeout_root:
                        modules=report.get("owner_module_families")
                        if not modules or modules.get("status")!="OBSERVED":
                            raise ValueError("Bound module snapshot not observed")
                        print("SWCOMPAT_BOUND_RELAY_MODULE_CENSUS=OBSERVED",flush=True)
                    stderr.seek(0)
                    errors=stderr.read(65537)
                    if len(errors)>65536 or adapter.errors or b"SWCOMPAT_SYNTHETIC_BINDING_TRANSPORT_FAILED" in errors:
                        raise ValueError("Bound relay transport failed")
                    print("SWCOMPAT_BOUND_RELAY_CAPTURE_CENSUS_CLEANUP=PASS",flush=True)
                    if timeout_root:
                        print("SWCOMPAT_BOUND_RELAY_TIMEOUT_ROOT_CLEANUP=PASS",flush=True)
                    if single:
                        print("SWCOMPAT_BOUND_RELAY_SINGLE_WINDOW=PASS",flush=True)
            finally:
                if p is not None and p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)
    finally:
        (stage/"SolidworksSetup.exe").unlink()
        stage.rmdir()
        marker.unlink()

if __name__=="__main__":
    main()
