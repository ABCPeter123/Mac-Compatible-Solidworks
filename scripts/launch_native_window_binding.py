"""Launch-scoped title-free native identity adapter.

Only a held launcher packet selects the PID/HWND. The private socket receives
kernel-peer-authenticated events; the native observer classifies an exact ID.
No application title, screenshot, process identifier or raw event is logged.
The enclosing authorized trial owns media verification and prefix cleanup.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time

from scripts.held_native_window_binding import receive_sequence, peer_events, fence_events, bound_id
from scripts.synthetic_hwnd_binding_control import apply_events

def visibility(observer,env,pid,native,deadline):
    if type(pid) is not int or type(native) is not int or not 1<pid<=2147483647 or not 0<native<=2**32-1:
        return "MISMATCH"
    remaining=deadline-time.monotonic()
    if remaining<=0:
        return "MISMATCH"
    result=subprocess.run([str(observer),"--binding-visibility"],
        input=f"{pid},{native}\n".encode("ascii"),stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,env={**env,"SWCOMPAT_SYNTHETIC_BOUND_CAPTURE":"1"},
        timeout=min(5,remaining),check=False)
    if result.returncode:
        return "MISMATCH"
    states={b"SWCOMPAT_BINDING_VISIBILITY=VISIBLE\n":"VISIBLE",
            b"SWCOMPAT_BINDING_VISIBILITY=ABSENT\n":"ABSENT",
            b"SWCOMPAT_BINDING_VISIBILITY=MISMATCH\n":"MISMATCH"}
    return states.get(result.stdout,"MISMATCH")

def exact_mapping(selected,pid,hwnd):
    native=bound_id(selected,pid,hwnd)
    if native is None:
        return None
    handles=tuple({h for p,k,h,n in selected if p==pid})
    live=apply_events(selected,pid,handles)
    if [h for h,n in live.items() if n==native]!=[hwnd]:
        raise ValueError("Native identity collision")
    return native

class LaunchBinding:
    def __init__(self,events,errors,pending,lock,env,observer):
        self.events,self.errors,self.pending,self.lock=events,errors,pending,lock
        self.env,self.observer=env,observer
        self.identity=None
        self.final_fenced=None
        self.failure_reason="UNCLASSIFIED"

    def fail(self,reason):
        self.failure_reason=reason
        return False

    def state(self,pid,native,deadline):
        return visibility(self.observer,self.env,pid,native,deadline)

    def fence(self,pid,hwnd,native,deadline):
        if self.errors:
            return self.fail("COLLECTOR_ERROR")
        if exact_mapping(peer_events(self.events[:],pid),pid,hwnd)!=native:
            return self.fail("MAPPING_CHANGED")
        after=max(seq for p,seq,k,h,n in self.events[:] if p==pid)
        nonce=secrets.randbits(64) or 1
        with self.lock:
            self.pending.update(pid=pid,nonce=nonce,sent=False)
        deadline=min(deadline,time.monotonic()+8)
        while time.monotonic()<deadline and not self.errors:
            snapshot=self.events[:]
            fenced=fence_events(snapshot,pid,nonce,after)
            if fenced is not None:
                if exact_mapping(fenced,pid,hwnd)!=native:
                    return self.fail("FENCE_MAPPING_CHANGED")
                if self.state(pid,native,deadline)!="VISIBLE":
                    return self.fail("FENCE_VISIBILITY_MISMATCH")
                if self.errors:
                    return self.fail("COLLECTOR_ERROR")
                if exact_mapping(peer_events(self.events[:],pid),pid,hwnd)!=native:
                    return self.fail("MAPPING_CHANGED")
                i=next(i for i,e in enumerate(snapshot) if e[0]==pid and e[2]==b"FENCE" and e[3]==nonce)
                if fence_events(snapshot,pid,nonce^1,after) is not None or fence_events(snapshot[:i],pid,nonce,after) is not None:
                    return self.fail("FENCE_INVALID")
                self.failure_reason="UNCLASSIFIED"
                return True
            time.sleep(.05)
        return self.fail("COLLECTOR_ERROR" if self.errors else "FENCE_TIMEOUT")

    def resolve(self,pid,hwnd,deadline):
        if self.identity is not None:
            raise ValueError("Binding already consumed")
        deadline=min(deadline,time.monotonic()+10)
        self.failure_reason="UNCLASSIFIED"
        while time.monotonic()<deadline and not self.errors:
            selected=peer_events(self.events[:],pid)
            native=exact_mapping(selected,pid,hwnd)
            if native:
                state=self.state(pid,native,deadline)
                if state=="VISIBLE":
                    if not self.fence(pid,hwnd,native,deadline):
                        return None
                    self.identity=(pid,hwnd,native)
                    return native
                self.failure_reason=("NATIVE_NOT_VISIBLE" if state=="ABSENT"
                                     else "NATIVE_VISIBILITY_MISMATCH")
            else:
                self.failure_reason=("NO_HELD_HWND_MAPPING" if selected
                                     else "NO_PEER_WINDOW_EVENT")
            time.sleep(.05)
        if self.errors:
            self.fail("COLLECTOR_ERROR")
        return None

    def revalidate(self,pid,hwnd,native,deadline):
        if self.identity!=(pid,hwnd,native):
            return self.fail("IDENTITY_MISMATCH")
        return self.fence(pid,hwnd,native,deadline)

    def prepare_finish(self,pid,hwnd,native,deadline):
        self.final_fenced=None
        if self.identity!=(pid,hwnd,native):
            return self.fail("IDENTITY_MISMATCH")
        if not self.fence(pid,hwnd,native,deadline):
            return False
        self.final_fenced=(pid,hwnd,native)
        return True

    def finish(self,pid,hwnd,native,root_exit,deadline):
        if self.errors:
            return self.fail("COLLECTOR_ERROR")
        if self.identity!=(pid,hwnd,native):
            return self.fail("IDENTITY_MISMATCH")
        peer_events(self.events[:],pid)
        if root_exit=="TIMEOUT":
            # The final challenge ran while the launcher retained the chain.
            # After its exit, require the same authenticated mapping and a
            # fresh native visibility check without depending on a new tick.
            if self.final_fenced!=(pid,hwnd,native):
                return self.fail("FINAL_FENCE_MISSING")
            if exact_mapping(peer_events(self.events[:],pid),pid,hwnd)!=native:
                return self.fail("MAPPING_CHANGED")
            if self.state(pid,native,deadline)!="VISIBLE":
                return self.fail("FINAL_WINDOW_NOT_VISIBLE")
            if self.errors:
                return self.fail("COLLECTOR_ERROR")
            self.failure_reason="UNCLASSIFIED"
            return True
        if root_exit=="ZERO":
            state=self.state(pid,native,deadline)
            if self.errors:
                return self.fail("COLLECTOR_ERROR")
            if state=="ABSENT":
                self.failure_reason="UNCLASSIFIED"
                return True
            return self.fail("WINDOW_STILL_VISIBLE" if state=="VISIBLE" else "FINISH_VISIBILITY_MISMATCH")
        return self.fail("ROOT_EXIT_NOT_ACCEPTED")

@contextmanager
def binding_session(env,observer):
    # Private temporary directory is unique to one trusted launch. The
    # caller must already have verified the canonical prefix and media.
    with tempfile.TemporaryDirectory(prefix="swbound-",dir="/tmp") as tmp:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
            path=str(Path(tmp)/"sock")
            listener.bind(path)
            os.chmod(path,0o600)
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
            scoped={**env,"SWCOMPAT_SYNTHETIC_HWND_BINDING":"1",
                    "SWCOMPAT_SYNTHETIC_TITLE_FREE":"1","SWCOMPAT_SYNTHETIC_BINDING_SOCKET":path,
                    "SWCOMPAT_ROOT_BOUND_WINDOW":"1","SWCOMPAT_SYNTHETIC_BOUND_REQUIRE_COMPETITOR":"0"}
            worker=threading.Thread(target=collect,daemon=True)
            worker.start()
            try:
                yield scoped,LaunchBinding(events,errors,pending,lock,scoped,observer)
            finally:
                stop.set()
                worker.join(timeout=3)
                if worker.is_alive():
                    raise ValueError("Binding collector shutdown incomplete")
