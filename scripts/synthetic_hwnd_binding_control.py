"""Compare two self-authored HWNDs to independent native window IDs."""
import os
from pathlib import Path
import re
import subprocess
import socket
import struct
import tempfile
import time
import threading

FIXTURE_FAILURE = re.compile(rb"SWCOMPAT_SYNTHETIC_FIXTURE_FAIL=(CLASS|CREATE|READER_START|DESTROY_B|DESTROY_A|READ|COMMAND|DEADLINE|READER_JOIN|FINAL_STATE)")

PAIR = re.compile(rb"SWCOMPAT_SYNTHETIC_HWND_PAIR=([1-9][0-9]{0,19}),([1-9][0-9]{0,19})\r?\n")
ROW = re.compile(rb"SWCOMPAT_SYNTHETIC_HWND_BINDING=([1-9][0-9]{0,9}),([1-9][0-9]{0,19}),([1-9][0-9]{0,9})")
ORACLE = re.compile(rb"([1-9][0-9]{0,9}),([1-9][0-9]{0,9}),(0|[1-9][0-9]{0,9})\n")
EVENT = re.compile(rb"(ADD|REMOVE),([1-9][0-9]{0,19}),([1-9][0-9]{0,9})\n")

# Darwin sys/un.h: SOL_LOCAL = 0, LOCAL_PEERPID = 2.
def receive_frame(conn):
    data = bytearray()
    while len(data) < 96:
        chunk = conn.recv(1)
        if not chunk:
            raise ValueError("Truncated synthetic peer event")
        data.extend(chunk)
        if chunk == b"\n":
            break
    match = EVENT.fullmatch(data)
    if not match:
        raise ValueError("Invalid synthetic peer event")
    kind, hwnd, native = match.groups()
    hwnd, native = int(hwnd), int(native)
    if hwnd > 2**64-1 or native > 2**32-1:
        raise ValueError("Synthetic event out of range")
    conn.sendall(b"A")
    if conn.recv(1) != b"":
        raise ValueError("Trailing synthetic peer data")
    return kind, hwnd, native

def receive(listener):
    try:
        conn, _ = listener.accept()
    except socket.timeout:
        return None
    with conn:
        conn.settimeout(2)
        # A connected-client timeout is a protocol failure, not an idle
        # listener. Obtain kernel identity before sending the acknowledgement.
        try:
            pid = struct.unpack("i", conn.getsockopt(0, 2, 4))[0]
            if pid <= 1:
                raise ValueError("Invalid synthetic peer PID")
            return (pid, *receive_frame(conn))
        except OSError as exc:
            raise ValueError("Connected synthetic peer exchange failed") from exc

def apply_events(events, pid, pair):
    live = {}
    for peer, kind, hwnd, native in events:
        if peer != pid or hwnd not in pair:
            continue
        if kind == b"ADD":
            if hwnd in live and live[hwnd] != native:
                raise ValueError("Conflicting live mapping")
            live[hwnd] = native
        elif kind == b"REMOVE":
            if live.get(hwnd) != native:
                raise ValueError("Unmatched removal")
            del live[hwnd]
        else:
            raise ValueError("Unknown event")
    return live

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

def pair_failure_category(*, exited, output, errors, native, events):
    # Only fixed categories from self-authored fixtures; never print raw IDs.
    failures = [m[1].decode("ascii") for line in errors.splitlines()
                if (m := FIXTURE_FAILURE.fullmatch(line))]
    if failures:
        return "FIXTURE_" + failures[0]
    if b"SWCOMPAT_SYNTHETIC_BINDING_TRANSPORT_FAILED" in errors:
        return "DRIVER_TRANSPORT"
    if exited:
        return "FIXTURE_EXITED"
    if not PAIR.fullmatch(output):
        return "PAIR_PACKET_MISSING"
    if native is None or not native[2]:
        return "NATIVE_PAIR_MISSING"
    if not events:
        return "NO_PEER_EVENTS"
    if not any(event[0] == native[0] for event in events):
        return "PEER_PID_MISMATCH"
    return "WINDOW_PAIR_MISMATCH"

def main():
    if (os.environ.get("GITHUB_REPOSITORY") != "ABCPeter123/Mac-Compatible-Solidworks"
            or os.environ.get("GITHUB_REF") != "refs/heads/experiment/stage10-native-hwnd-fixture-lifetime"):
        raise ValueError("Synthetic-only scope required")
    if oracle() is not None:
        raise ValueError("Synthetic fixture already visible")
    with tempfile.TemporaryDirectory(prefix="swcb-", dir="/tmp") as tmp:
        path = str(Path(tmp)/"sock")
        out, err = Path(tmp)/"out", Path(tmp)/"err"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener, \
             out.open("wb") as stdout, err.open("wb") as stderr:
            listener.bind(path)
            listener.listen(16)
            listener.settimeout(.1)
            env = dict(os.environ, SWCOMPAT_SYNTHETIC_HWND_BINDING="1",
                       SWCOMPAT_SYNTHETIC_BINDING_SOCKET=path)
            p = subprocess.Popen([os.environ["SWCOMPAT_WINE"],
                str(Path("build/synthetic_hwnd_binding.exe").resolve())],
                env=env, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr,
                start_new_session=True)
            events = []
            def drain():
                while len(events) < 128:
                    event = receive(listener)
                    if event is None:
                        return
                    events.append(event)
                raise ValueError("Synthetic event limit exceeded")
            try:
                deadline = time.monotonic() + 15
                pair = native = None
                while time.monotonic() < deadline and p.poll() is None:
                    drain()
                    packet = PAIR.fullmatch(bounded_read(out))
                    native = oracle() if packet else None
                    if packet and native and native[2]:
                        pair = tuple(map(int, packet.groups()))
                        if (pair[0] != pair[1] and native[1] != native[2]
                                and apply_events(events, native[0], pair) == dict(zip(pair, native[1:]))):
                            break
                    time.sleep(.1)
                else:
                    category = pair_failure_category(exited=p.poll() is not None,
                        output=bounded_read(out), errors=bounded_read(err),
                        native=native, events=events)
                    print("SWCOMPAT_SYNTHETIC_PAIR_REJECT=" + category, flush=True)
                    raise ValueError("Peer-bound pair not verified")
                pid, first, second = native
                print("SWCOMPAT_SYNTHETIC_INITIAL_PAIR=PASS", flush=True)
                # A different local process (the host) presents a forged
                # removal for B; kernel peer PID must prevent it affecting state.
                forged_ack = []
                def forge():
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as wrong:
                        wrong.settimeout(5)
                        wrong.connect(path)
                        wrong.sendall(f"REMOVE,{pair[1]},{second}\n".encode())
                        forged_ack.append(wrong.recv(1))
                sender = threading.Thread(target=forge, daemon=True)
                sender.start()
                try:
                    deadline = time.monotonic() + 5
                    while sender.is_alive() and time.monotonic() < deadline:
                        drain()
                finally:
                    sender.join(timeout=5)
                drain()
                if (forged_ack != [b"A"] or
                        (os.getpid(), b"REMOVE", pair[1], second) not in events or
                        apply_events(events, pid, pair) != {pair[0]:first,pair[1]:second}):
                    raise ValueError("Wrong peer rejection not demonstrated")
                if oracle() != native or p.poll() is not None:
                    raise ValueError("Initial native identity changed")
                print("SWCOMPAT_SYNTHETIC_WRONG_PEER_CONTROL=PASS", flush=True)
                p.stdin.write(b"D")
                p.stdin.flush()
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and p.poll() is None:
                    drain()
                    if oracle() == (pid, first, 0) and apply_events(events,pid,pair) == {pair[0]:first}:
                        break
                    time.sleep(.1)
                else:
                    raise ValueError("Destroyed HWND was not invalidated")
                print("SWCOMPAT_SYNTHETIC_FIRST_REMOVAL=PASS", flush=True)
                p.stdin.write(b"E")
                p.stdin.flush()
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline and p.poll() is None:
                    drain()
                    if oracle() is None and not apply_events(events,pid,pair):
                        break
                    time.sleep(.1)
                else:
                    raise ValueError("Final HWND removal not verified while peer alive")
                print("SWCOMPAT_SYNTHETIC_FINAL_REMOVAL=PASS", flush=True)
                p.stdin.write(b"Q")
                p.stdin.flush()
                p.stdin.close()
                if p.wait(timeout=8) or oracle() is not None:
                    raise ValueError("Synthetic lifecycle failed")
                drain()
                if (apply_events(events,pid,pair) or
                        b"SWCOMPAT_SYNTHETIC_BINDING_TRANSPORT_FAILED" in bounded_read(err)):
                    raise ValueError("Incomplete synthetic mapping transport")
                print("SWCOMPAT_SYNTHETIC_HWND_PEER_BINDING=PASS")
                print("SWCOMPAT_SYNTHETIC_HWND_WRONG_PEER=REJECTED")
                print("SWCOMPAT_SYNTHETIC_HWND_DESTROYED=INVALIDATED")
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)
                if p.stdin is not None and not p.stdin.closed:
                    p.stdin.close()

if __name__ == "__main__":
    main()
