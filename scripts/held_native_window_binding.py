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
    """Launch-local source of identity, never returns arbitrary window choices."""
    def __init__(self, events, errors, pending, lock, env, timeout_root=False):
        self.events, self.errors, self.pending, self.lock, self.env = events,errors,pending,lock,env
        self.identity = None
        self.timeout_root = timeout_root
    def resolve(self,pid,hwnd,deadline):
        deadline=min(deadline,time.monotonic()+8)
        while time.monotonic()<deadline and not self.errors:
            native=bound_id(peer_events(self.events[:],pid),pid,hwnd)
            if native and oracle(self.env)==(pid,native,0):
                self.identity=(pid,hwnd,native)
                print("SWCOMPAT_HELD_INITIAL_BINDING=PASS",flush=True)
                return native
            time.sleep(.05)
        return None
    def revalidate(self,pid,hwnd,native,deadline):
        if self.errors or self.identity!=(pid,hwnd,native):
            return False
        late=oracle(self.env)
        selected=peer_events(self.events[:],pid)
        if (bound_id(selected,pid,hwnd)!=native or late is None or
            late[:2]!=(pid,native) or not late[2] or late[2]==native):
            return False
        handles=tuple({h for _,_,h,_ in selected})
        live=apply_events(selected,pid,handles)
        if len(live)!=2 or set(live.values())!={native,late[2]}:
            return False
        after=max(seq for p,seq,k,h,n in self.events[:] if p==pid)
        nonce=secrets.randbits(64) or 1
        with self.lock:
            self.pending.update(pid=pid,nonce=nonce,sent=False)
        deadline=min(deadline,time.monotonic()+8)
        while time.monotonic()<deadline and not self.errors:
            snapshot=self.events[:]
            fenced=fence_events(snapshot,pid,nonce,after)
            if fenced is not None:
                if bound_id(fenced,pid,hwnd)!=native or oracle(self.env)!=late:
                    return False
                if bound_id(peer_events(self.events[:],pid),pid,hwnd)!=native:
                    return False
                i=next(i for i,e in enumerate(snapshot) if e[0]==pid and e[2]==b"FENCE" and e[3]==nonce)
                if fence_events(snapshot,pid,nonce^1,after) is not None or fence_events(snapshot[:i],pid,nonce,after) is not None:
                    return False
                print("SWCOMPAT_HELD_LIVE_EVENT_FENCE=PASS",flush=True)
                print("SWCOMPAT_HELD_WRONG_OR_MISSING_FENCE=REJECTED",flush=True)
                return not self.errors
            time.sleep(.05)
        return False
    def finish(self,pid,hwnd,native):
        selected=peer_events(self.events[:],pid)
        if self.errors or self.identity!=(pid,hwnd,native):
            return False
        if self.timeout_root:
            current=oracle(self.env)
            return (current is not None and current[:2]==(pid,native) and
                    current[2]!=0 and bound_id(selected,pid,hwnd)==native)
        return oracle(self.env) is None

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
        os.environ.get("GITHUB_REF") != "refs/heads/experiment/stage10-bound-relay-matched-msaa"):
        raise ValueError("Synthetic scope rejected")
    if sys.argv[1:] not in ([],["--timeout-root"]):
        raise ValueError("Unknown synthetic control")
    timeout_root=bool(sys.argv[1:])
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
        with tempfile.TemporaryDirectory(prefix="swheld-",dir="/tmp") as tmp:
            path=str(Path(tmp)/"sock")
            err=Path(tmp)/"err"
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener, err.open("wb") as stderr:
                listener.bind(path)
                listener.listen(16)
                listener.settimeout(.1)
                events,errors=[],[]
                stop=threading.Event()
                lock=threading.Lock()
                pending={"pid":None,"nonce":0,"sent":False}
                def challenge(pid,kind):
                    with lock:
                        if pid==pending["pid"] and kind==b"TICK" and pending["nonce"] and not pending["sent"]:
                            pending["sent"]=True
                            return pending["nonce"]
                    return 0
                def collect():
                    try:
                        while not stop.is_set():
                            event=receive_sequence(listener,challenge)
                            if event is not None:
                                events.append(event)
                                if len(events)>=1024:
                                    raise ValueError("Event bound exceeded")
                    except Exception:
                        errors.append(True)
                env={**os.environ,"SWCOMPAT_SYNTHETIC_HWND_BINDING":"1",
                     "SWCOMPAT_SYNTHETIC_BINDING_SOCKET":path,"SWCOMPAT_SYNTHETIC_PID_MAP":"1",
                     "SWCOMPAT_PRIVATE_ROOT_LAUNCH":"1","SWCOMPAT_SYNTHETIC_TITLE_FREE":"1",
                     "SWCOMPAT_ROOT_MSAA_CENSUS":"1"}
                env.pop("SWCOMPAT_ROOT_MANAGER",None)
                env.pop("SWCOMPAT_ROOT_MODULE_CENSUS",None)
                if timeout_root:
                    env["SWCOMPAT_ROOT_MODULE_CENSUS"]="1"
                if oracle(env) is not None:
                    raise ValueError("Synthetic window already visible")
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
                binding=FixtureBinding(events,errors,pending,lock,env,timeout_root)
                worker=threading.Thread(target=collect,daemon=True)
                worker.start()
                p=None
                try:
                    p=subprocess.Popen([str(wine),str(fixture),
                        "--owner-private-staged-held-native-timeout" if timeout_root else "--owner-private-staged-held-native-control"],
                        env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr,
                        start_new_session=True,bufsize=0)
                    report=observe_and_finish(p,Path("build/installer_owner_capture").resolve(),wine,prefix,env,
                        timeout=90,late_capture=True,require_census=True,require_modules=timeout_root,
                        binding=binding,cleanup_fn=cleanup)
                    if report.get("identity")!="PASS" or report.get("native_window_binding")!="VERIFIED":
                        print("SWCOMPAT_BOUND_RELAY_REJECT="+report["observation"],flush=True)
                        raise ValueError("Bound relay identity failed")
                    expected_report={"observation":"INTERIOR_VARIATION","initial_observation":"INTERIOR_VARIATION",
                        "sample_geometry":"FRAME_CHANGED","late_uniqueness":"BOUND_WINDOW","root_exit":"TIMEOUT" if timeout_root else "ZERO",
                        "cleanup":"PREFIX_REAPED","census":{"examined":2,"mapped":2,"pushbuttons":1,"enabled":1}}
                    if not report_fixture_evidence(report,expected_report):
                        raise ValueError("Bound relay evidence incomplete")
                    if timeout_root:
                        modules=report.get("owner_module_families")
                        if not modules or modules.get("status")!="OBSERVED":
                            print("SWCOMPAT_BOUND_RELAY_MODULE_CENSUS=UNAVAILABLE",flush=True)
                            raise ValueError("Bound module snapshot not observed")
                        print("SWCOMPAT_BOUND_RELAY_MODULE_CENSUS=OBSERVED",flush=True)
                    if errors or b"SWCOMPAT_SYNTHETIC_BINDING_TRANSPORT_FAILED" in bounded_read(err):
                        raise ValueError("Bound relay transport failed")
                    print("SWCOMPAT_BOUND_RELAY_CAPTURE_CENSUS_CLEANUP=PASS",flush=True)
                    if timeout_root:
                        print("SWCOMPAT_BOUND_RELAY_TIMEOUT_ROOT_CLEANUP=PASS",flush=True)
                finally:
                    if p is not None and p.poll() is None:
                        p.kill()
                        p.wait(timeout=5)
                    stop.set()
                    worker.join(timeout=3)
    finally:
        (stage/"SolidworksSetup.exe").unlink()
        stage.rmdir()
        marker.unlink()

if __name__=="__main__":
    main()
