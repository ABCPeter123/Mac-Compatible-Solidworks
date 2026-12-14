"""Synthetic held-chain binding control. No vendor input or arbitrary target."""
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time

from scripts.private_root_native_relay import read_line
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

def main():
    if (os.environ.get("GITHUB_REPOSITORY") != "ABCPeter123/Mac-Compatible-Solidworks" or
        os.environ.get("GITHUB_REF") != "refs/heads/experiment/stage10-native-binding-fence"):
        raise ValueError("Synthetic scope rejected")
    prefix = Path(os.environ["WINEPREFIX"]).resolve(strict=True)
    if prefix != Path(os.environ["RUNNER_TEMP"]).resolve()/"synthetic-hwnd-prefix":
        raise ValueError("Unexpected disposable prefix")
    fixture = Path("build/solidworks_installer_ui_probe.exe").resolve(strict=True)
    stage = prefix/"drive_c"/"swcompat-private-launch"
    stage.mkdir()
    shutil.copyfile(fixture,stage/"SolidworksSetup.exe")
    with tempfile.TemporaryDirectory(prefix="swheld-",dir="/tmp") as tmp:
        path = str(Path(tmp)/"sock")
        err = Path(tmp)/"err"
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener, err.open("wb") as stderr:
            listener.bind(path)
            listener.listen(16)
            listener.settimeout(.1)
            events, errors = [], []
            stop = threading.Event()
            challenge_lock = threading.Lock()
            pending = {"pid":None,"nonce":0,"sent":False}
            def challenge(pid,kind):
                with challenge_lock:
                    if (pid==pending["pid"] and kind==b"TICK" and
                            pending["nonce"] and not pending["sent"]):
                        pending["sent"]=True
                        return pending["nonce"]
                return 0
            def collect():
                try:
                    while not stop.is_set():
                        event = receive_sequence(listener,challenge)
                        if event is not None:
                            events.append(event)
                            if len(events) >= 1024:
                                raise ValueError("Event bound exceeded")
                except Exception:
                    errors.append(True)
            worker = threading.Thread(target=collect,daemon=True)
            env = {**os.environ,"SWCOMPAT_SYNTHETIC_HWND_BINDING":"1",
                   "SWCOMPAT_SYNTHETIC_BINDING_SOCKET":path,"SWCOMPAT_SYNTHETIC_PID_MAP":"1",
                   "SWCOMPAT_PRIVATE_ROOT_LAUNCH":"1","SWCOMPAT_SYNTHETIC_TITLE_FREE":"1"}
            for key in ("SWCOMPAT_ROOT_MANAGER","SWCOMPAT_ROOT_MSAA_CENSUS","SWCOMPAT_ROOT_MODULE_CENSUS"):
                env.pop(key,None)
            if oracle(env) is not None:
                raise ValueError("Synthetic window already visible")
            worker.start()
            p = None
            try:
                p = subprocess.Popen([os.environ["SWCOMPAT_WINE"],str(fixture),
                    "--owner-private-staged-held-native-control"],env=env,
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr,
                    start_new_session=True,bufsize=0)
                fd = p.stdout.fileno()
                deadline = time.monotonic()+12
                if read_line(fd,deadline) != b"SWCOMPAT_PRIVATE_ROOT=STARTED":
                    raise ValueError("Held fixture launch failed")
                match = HELD.fullmatch(read_line(fd,deadline))
                if not match:
                    raise ValueError("Held identity missing")
                pid,hwnd = map(int,match.groups())
                if not 1 < pid <= 2147483647 or not 0 < hwnd <= 2**64-1 or pid == p.pid:
                    raise ValueError("Held identity invalid")
                while time.monotonic()<deadline and p.poll() is None and not errors:
                    native = bound_id(peer_events(events[:],pid),pid,hwnd)
                    initial = oracle(env)
                    if native and initial == (pid,native,0):
                        break
                    time.sleep(.1)
                else:
                    raise ValueError("Held initial binding failed")
                print("SWCOMPAT_HELD_INITIAL_BINDING=PASS",flush=True)
                result = subprocess.run([str(Path("build/installer_owner_capture").resolve())],
                    input=f"{pid},{native}\n".encode(),stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,timeout=32,env={**env,
                    "SWCOMPAT_OWNER_LATE_CAPTURE":"1","SWCOMPAT_SYNTHETIC_BOUND_CAPTURE":"1"})
                if result.returncode or result.stdout.strip() != CAPTURE:
                    raise ValueError("Bound native pixel control failed")
                late = oracle(env)
                if (errors or p.poll() is not None or bound_id(peer_events(events[:],pid),pid,hwnd)!=native
                        or late is None or late[:2]!=(pid,native) or not late[2] or late[2]==native):
                    raise ValueError("Held late binding failed")
                # Require the competing ID to correspond to a separate live
                # HWND reported by the very same kernel-authenticated peer.
                selected = peer_events(events[:],pid)
                all_handles = tuple({h for peer,kind,h,n in selected})
                live = apply_events(selected,pid,all_handles)
                if len(live)!=2 or set(live.values())!={native,late[2]}:
                    raise ValueError("Competing native window was not bound")
                print("SWCOMPAT_HELD_PERSISTENT_COMPETITOR_CAPTURE=PASS",flush=True)
                p.stdin.write(b"A")
                p.stdin.flush()
                deadline = time.monotonic()+5
                if read_line(fd,deadline)!=b"SWCOMPAT_SYNTHETIC_HELD_RECHECK=PASS":
                    raise ValueError("First held Win32 recheck failed")
                if (errors or p.poll() is not None or oracle(env)!=late or
                        bound_id(peer_events(events[:],pid),pid,hwnd)!=native):
                    raise ValueError("Final native binding changed")
                # Issue an unpredictable challenge only after the first
                # Win32 recheck and independent native observation. The next
                # authenticated TICK carries it back to the driver.
                after = max(seq for peer,seq,kind,h,n in events[:] if peer==pid)
                nonce = secrets.randbits(64) or 1
                with challenge_lock:
                    pending.update(pid=pid,nonce=nonce,sent=False)
                fence_deadline = time.monotonic()+8
                while time.monotonic()<fence_deadline and not errors and p.poll() is None:
                    snapshot=events[:]
                    fenced=fence_events(snapshot,pid,nonce,after)
                    if fenced is not None:
                        if bound_id(fenced,pid,hwnd)!=native or oracle(env)!=late:
                            raise ValueError("Fenced window identity changed")
                        if bound_id(peer_events(events[:],pid),pid,hwnd)!=native:
                            raise ValueError("Post-fence mapping changed")
                        # Demonstrate that stale or absent fences cannot pass
                        # even on the actual successful live event sequence.
                        if fence_events(snapshot,pid,nonce^1,after) is not None:
                            raise ValueError("Wrong challenge accepted")
                        fence_index=next(i for i,e in enumerate(snapshot)
                            if e[0]==pid and e[2]==b"FENCE" and e[3]==nonce)
                        if fence_events(snapshot[:fence_index],pid,nonce,after) is not None:
                            raise ValueError("Missing fence accepted")
                        break
                    time.sleep(.05)
                else:
                    raise ValueError("Fresh authenticated event fence not verified")
                print("SWCOMPAT_HELD_LIVE_EVENT_FENCE=PASS",flush=True)
                print("SWCOMPAT_HELD_WRONG_OR_MISSING_FENCE=REJECTED",flush=True)
                print("SWCOMPAT_TITLE_FREE_BIDIRECTIONAL_RECHECK=PASS",flush=True)
                p.stdin.write(b"B")
                p.stdin.flush()
                p.stdin.close()
                deadline = time.monotonic()+38
                if read_line(fd,deadline)!=b"SWCOMPAT_PRIVATE_IDENTITY=PASS":
                    raise ValueError("Held Win32 recheck failed")
                if read_line(fd,deadline)!=b"SWCOMPAT_PRIVATE_ROOT_EXIT=ZERO" or p.wait(timeout=5):
                    raise ValueError("Held fixture did not exit cleanly")
                if errors or b"SWCOMPAT_SYNTHETIC_BINDING_TRANSPORT_FAILED" in bounded_read(err):
                    raise ValueError("Held transport failed")
                if oracle(env) is not None:
                    raise ValueError("Held native fixture still visible")
                # Sequence validation through every event received, including
                # teardown. A final missing event is not ruled out by a gap check.
                peer_events(events[:],pid)
                print("SWCOMPAT_TITLE_FREE_SEQUENCED_BINDING=PASS",flush=True)
                print("SWCOMPAT_HELD_NATIVE_WINDOW_BINDING=PASS",flush=True)
            finally:
                if p is not None and p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)
                stop.set()
                worker.join(timeout=3)
    (stage/"SolidworksSetup.exe").unlink()
    stage.rmdir()

if __name__=="__main__":
    main()
