"""Private local transport for a held, launch-scoped Win32 identity transaction.

Only the trusted self-authored launcher may supply a native owner PID. The
launcher must revalidate its held process chain and exact HWND after capture.
This candidate is not wired to licensed media and does not authorize execution.
"""
from __future__ import annotations

import os
import re
import select
import subprocess
import time
from pathlib import Path

OBSERVATIONS = frozenset({
    "INTERIOR_VARIATION", "NO_INTERIOR_VARIATION", "NO_DIRECT_OWNER_WINDOW",
    "AMBIGUOUS", "INVALID_GEOMETRY", "PERMISSION_UNAVAILABLE", "CAPTURE_FAILED",
    "INCONCLUSIVE_ALPHA", "OWNER_CHANGED", "INVALID",
    "INITIAL_OWNER_MISSING", "INITIAL_OWNER_AMBIGUOUS", "INITIAL_WINDOW_CHANGED",
    "INITIAL_FRAME_UNSTABLE", "LATE_OWNER_MISSING", "LATE_OWNER_AMBIGUOUS",
    "LATE_WINDOW_CHANGED", "LATE_FRAME_UNSTABLE",
    "LATE_ORIGINAL_WINDOW_MISSING", "LATE_ORIGINAL_WINDOW_AMBIGUOUS",
})


MAX_PRIVATE_PACKET_BYTES = 224


def read_line(fd: int, deadline: float) -> bytes:
    """Unbuffered bounded read; no private content in exceptions."""
    value = bytearray()
    while len(value) < MAX_PRIVATE_PACKET_BYTES:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise TimeoutError("Private identity deadline")
        ch = os.read(fd, 1)
        if not ch:
            raise ValueError("Private identity transport closed")
        if ch == b"\n":
            return bytes(value).removesuffix(b"\r")
        value.extend(ch)
    raise ValueError("Private identity transport exceeds bounded packet size")


def parse_owner(line: bytes) -> int:
    match = re.fullmatch(rb"SWCOMPAT_CHAIN_NATIVE_PID=([1-9][0-9]{0,9})", line)
    if not match:
        raise ValueError("Invalid identity packet")
    pid = int(match[1])
    if not 1 < pid <= 2147483647:
        raise ValueError("Invalid owner")
    return pid


def parse_held_window(line: bytes):
    match = re.fullmatch(rb"SWCOMPAT_SYNTHETIC_HELD_WINDOW=([1-9][0-9]{0,9}),([1-9][0-9]{0,19})", line)
    if not match:
        raise ValueError("Invalid held window packet")
    pid, hwnd = map(int, match.groups())
    if not 1 < pid <= 2147483647 or not 0 < hwnd <= 2**64-1:
        raise ValueError("Invalid held window identity")
    return pid, hwnd

def parse_observation(data: bytes) -> str:
    if len(data) > 128:
        raise ValueError("Invalid observation packet")
    match = re.fullmatch(rb"SWCOMPAT_OWNER_CAPTURE=([A-Z_]+)\r?\n?", data)
    if not match:
        raise ValueError("Invalid observation packet")
    state = match[1].decode("ascii")
    if state not in OBSERVATIONS:
        raise ValueError("Unknown observation state")
    return state



def parse_late_observation(data: bytes, *, bound=False):
    if len(data) > 128:
        raise ValueError("Invalid late observation packet")
    match = re.fullmatch(rb"SWCOMPAT_OWNER_LATE_CAPTURE=([A-Z_]+),([A-Z_]+),(SAME_FRAME|FRAME_CHANGED),(UNAMBIGUOUS|RECOVERED_UNIQUENESS|BOUND_WINDOW)\r?\n?", data)
    if not match:
        raise ValueError("Invalid late observation packet")
    if (match[4] == b"BOUND_WINDOW") != bound:
        raise ValueError("Unexpected bound capture mode")
    states = [x.decode("ascii") for x in match.groups()[:2]]
    if any(x not in {"INTERIOR_VARIATION", "NO_INTERIOR_VARIATION", "INCONCLUSIVE_ALPHA",
                     "CAPTURE_FAILED", "INVALID_GEOMETRY"} for x in states):
        raise ValueError("Invalid late observation state")
    return states, match[3].decode("ascii"), match[4].decode("ascii")


def parse_dense_observation(data: bytes):
    if len(data) > 384:
        raise ValueError("Invalid density packet")
    lines = data.splitlines(keepends=True)
    if len(lines) != 3:
        raise ValueError("Incomplete density packet")
    samples, geometry, uniqueness = parse_late_observation(lines[0], bound=True)
    states = rb"UNIFORM|SPARSE|DISTRIBUTED|INCONCLUSIVE_ALPHA|INVALID_GEOMETRY"
    match = re.fullmatch(rb"SWCOMPAT_OWNER_DENSITY=(" + states + rb"),(" + states + rb")\r?\n?", lines[1])
    if not match:
        raise ValueError("Invalid density state")
    spatial_states = rb"NO_EDGES|LOCALIZED|MULTI_REGION|INCONCLUSIVE_ALPHA|INVALID_GEOMETRY"
    spatial = re.fullmatch(rb"SWCOMPAT_OWNER_SPATIAL=(" + spatial_states + rb"),(" + spatial_states + rb")\r?\n?", lines[2])
    if not spatial:
        raise ValueError("Invalid spatial state")
    return (samples, geometry, uniqueness, [x.decode("ascii") for x in match.groups()],
            [x.decode("ascii") for x in spatial.groups()])


def parse_browser_layout(packet: bytes) -> str:
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_BROWSER_LAYOUT=(NO_VISIBLE|OUTSIDE|SMALL|PARTIAL|LARGE|UNAVAILABLE)", packet)
    if not match:
        raise ValueError("Invalid browser layout packet")
    return match[1].decode("ascii")


def parse_browser_runtime_file(packet: bytes) -> str:
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_BROWSER_RUNTIME_FILE=(SAME_INSTALLED_FILE|OTHER_FILE|MIXED|NOT_OBSERVED|REFERENCE_UNAVAILABLE|UNAVAILABLE)", packet)
    if not match:
        raise ValueError("Invalid browser runtime file packet")
    return match[1].decode("ascii")


def parse_browser_arguments(packet: bytes) -> str:
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_BROWSER_ARGUMENTS=(ALL_PRESENT|NONE_PRESENT|PARTIAL|MIXED|NOT_OBSERVED|OTHER_FILE|UNAVAILABLE)", packet)
    if not match:
        raise ValueError("Invalid browser arguments packet")
    return match[1].decode("ascii")


def parse_census(packet: bytes):
    if packet == b"SWCOMPAT_PRIVATE_CENSUS=UNAVAILABLE":
        return None
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_CENSUS=(0|[1-9][0-9]?),(0|[1-9][0-9]?),(0|[1-9][0-9]?),(0|[1-9][0-9]?)", packet)
    if not match:
        raise ValueError("Invalid census packet")
    examined, mapped, pushbuttons, enabled = map(int, match.groups())
    if not 1 <= examined <= 64 or not 0 <= enabled <= pushbuttons <= mapped <= examined:
        raise ValueError("Invalid census counts")
    return {"examined": examined, "mapped": mapped,
            "pushbuttons": pushbuttons, "enabled": enabled}

VIRTUAL_LIMITS = ("TIME", "ITEMS", "DEPTH", "CHILD_COUNT", "ENUMERATION", "MAPPING", "ROLE_STATE",
                  "PROVIDER", "INTERFACE", "NO_WINDOW", "OUTSIDE_SCOPE")


def parse_virtual_census(packet: bytes):
    if packet == b"SWCOMPAT_PRIVATE_VIRTUAL_CENSUS=UNAVAILABLE":
        return None
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_VIRTUAL_CENSUS=(OBSERVED|BOUNDED),(0|[1-9][0-9]?),(0|[1-9][0-9]?),(0|[1-9][0-9]?),(0|[1-9][0-9]{0,3})", packet)
    if not match:
        raise ValueError("Invalid virtual census")
    examined, buttons, enabled, limits = map(int, match.groups()[1:])
    status = match[1].decode("ascii")
    if not 0 <= enabled <= buttons <= examined <= 64 or limits > 2047:
        raise ValueError("Invalid virtual census counts")
    if (status == "OBSERVED") != (limits == 0):
        raise ValueError("Invalid virtual census limits")
    return {"status": status, "examined": examined, "pushbuttons": buttons, "enabled": enabled,
            "limits": [name for bit, name in enumerate(VIRTUAL_LIMITS) if limits & (1 << bit)]}

def parse_census_failure(packet: bytes) -> str:
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_CENSUS_FAILURE=(ROOT_INVALID|WINDOW_LIMIT|WINDOW_CHANGED|OWNER_MISMATCH|COM_INIT_FAILED|TREE_CHANGED|NO_FOREIGN_CHILD|PROCESS_CHANGED|WINDOW_SET_CHANGED|ANCESTRY_CHANGED)", packet)
    if not match:
        raise ValueError("Invalid census failure category")
    return match[1].decode("ascii")


def parse_modules(packet: bytes):
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_MODULES=(UNAVAILABLE|0|[1-9][0-9]?)(?:,ROOT_BROWSER=(OBSERVED|NOT_OBSERVED|UNAVAILABLE)(?:,BROWSER_WINDOW=(VISIBLE_CLASS|HIDDEN_CLASS|NOT_OBSERVED|UNAVAILABLE)(?:,HIDDEN_REASON=(SELF_STYLE_UNSET|ANCESTOR_VISIBILITY|MIXED|NOT_APPLICABLE|UNAVAILABLE))?)?)?", packet)
    if not match or (match[1] != b"UNAVAILABLE" and int(match[1]) > 31):
        raise ValueError("Invalid module family packet")
    if match[1] == b"UNAVAILABLE":
        result = {"status": "UNAVAILABLE"}
    else:
        mask = int(match[1])
        result = {"status": "OBSERVED", **{name: bool(mask & (1 << i))
            for i, name in enumerate(("webview2_loader", "cef", "legacy_html",
                                      "directcomposition", "direct3d"))}}
    if match[2]:
        result["live_root_browser_descendant"] = match[2].decode("ascii")
    if match[3]:
        result["browser_host_window"] = match[3].decode("ascii")
    if match[4]:
        allowed = {
            b"HIDDEN_CLASS": {b"SELF_STYLE_UNSET", b"ANCESTOR_VISIBILITY", b"MIXED", b"UNAVAILABLE"},
            b"VISIBLE_CLASS": {b"NOT_APPLICABLE"},
            b"NOT_OBSERVED": {b"NOT_APPLICABLE"},
            b"UNAVAILABLE": {b"UNAVAILABLE"},
        }
        if match[4] not in allowed[match[3]]:
            raise ValueError("Inconsistent browser visibility packet")
        result["browser_hidden_reason"] = match[4].decode("ascii")
    return result


def parse_host_family(packet: bytes) -> dict:
    match = re.fullmatch(
        rb"SWCOMPAT_PRIVATE_HOST_FAMILY=(UNAVAILABLE|0|[1-9][0-9]{0,2}),WINDOW=(WPF|WINFORMS|QT|MFC|OTHER|UNAVAILABLE),TOKEN=(ELEVATED|NOT_ELEVATED|UNAVAILABLE)",
        packet)
    if not match or (match[1] != b"UNAVAILABLE" and int(match[1]) > 127):
        raise ValueError("Invalid host family packet")
    result = {"window_class": match[2].decode("ascii"), "token_elevation": match[3].decode("ascii")}
    if match[1] == b"UNAVAILABLE":
        result["module_status"] = "UNAVAILABLE"
    else:
        mask = int(match[1])
        result["module_status"] = "OBSERVED"
        result["modules"] = {name: bool(mask & (1 << i)) for i, name in enumerate(
            ("clr", "wpf", "winforms", "webview2_wpf", "webview2_winforms", "qt", "mfc"))}
    return result


def parse_browser_structure(packet: bytes) -> dict:
    arch = rb"(X86|X64|ARM64|OTHER|UNAVAILABLE)"
    if packet == b"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=UNAVAILABLE":
        return {"status": "UNAVAILABLE"}
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=NOT_OBSERVED,ARCH=" + arch, packet)
    if match:
        return {"status": "NOT_OBSERVED", "architecture": match[1].decode("ascii")}
    number = rb"(0|[1-9][0-9]?)"
    coverage = rb"(NO_VISIBLE|OUTSIDE|SMALL|PARTIAL|LARGE|UNAVAILABLE)"
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_BROWSER_STRUCTURE=OBSERVED,COUNT=" + number +
        rb",SAME=" + number + rb",MIN=" + number + rb",MAX=" + number +
        rb",STYLE=" + number + rb",WIDGETS=" + number + rb",ARCH=" + arch +
        rb",WIDGET_LAYOUT=" + coverage +
        rb",WIDGET_OCCLUSION=(CLEAR|PARTIAL|COVERED|UNAVAILABLE)" +
        rb",WIDGET_OCCLUDER=(NONE|BOUND_CHILD|OUTSIDE_BOUND|MIXED|UNAVAILABLE)" +
        rb",WIDGET_HITS=(0|[1-9])/(0|[1-9])/(0|[1-9])", packet)
    if not match:
        raise ValueError("Invalid browser structure packet")
    count, same, low, high, styles, widgets = map(int, match.groups()[:6])
    widget_layout = match[8].decode("ascii")
    widget_occlusion = match[9].decode("ascii")
    widget_occluder = match[10].decode("ascii")
    target_hits, bound_hits, outside_hits = map(int, match.groups()[10:13])
    sampled = widget_occlusion != "UNAVAILABLE"
    hits_valid = (target_hits + bound_hits + outside_hits == 9) if sampled else not (target_hits or bound_hits or outside_hits)
    if widget_occluder == "NONE":
        scope_valid = bound_hits == 0 and outside_hits == 0
    elif widget_occluder == "BOUND_CHILD":
        scope_valid = bound_hits > 0 and outside_hits == 0
    elif widget_occluder == "OUTSIDE_BOUND":
        scope_valid = bound_hits == 0 and outside_hits > 0
    elif widget_occluder == "MIXED":
        scope_valid = bound_hits > 0 and outside_hits > 0
    else:
        scope_valid = not sampled
    if widget_occlusion == "CLEAR":
        state_valid = target_hits == 9
    elif widget_occlusion == "PARTIAL":
        state_valid = 1 <= target_hits <= 8
    elif widget_occlusion == "COVERED":
        state_valid = target_hits == 0
    else:
        state_valid = not (target_hits or bound_hits or outside_hits)
    if not (1 <= count <= 16 and same <= count and 1 <= low <= high <= 32 and
            styles <= 31 and widgets <= count and hits_valid and scope_valid and state_valid and
            (widget_layout == "UNAVAILABLE" or (widget_layout == "NO_VISIBLE") == (widgets == 0)) and
            (widget_occlusion == "UNAVAILABLE") == (widget_occluder == "UNAVAILABLE") and
            (widget_occlusion == "CLEAR") == (widget_occluder == "NONE") and
            (widgets > 0 or widget_occlusion == "UNAVAILABLE")):
        raise ValueError("Invalid browser structure bounds")
    return {"status": "OBSERVED", "count": count, "same_owner": same, "min_depth": low,
            "max_depth": high, "ancestor_styles": styles, "render_widgets": widgets,
            "architecture": match[7].decode("ascii"), "widget_layout": widget_layout,
            "widget_occlusion": widget_occlusion, "widget_occluder": widget_occluder,
            "widget_hits": {"target": target_hits, "bound_child": bound_hits, "outside": outside_hits}}


def parse_initial_browser(packet: bytes) -> dict:
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_INITIAL_BROWSER=(VISIBLE_CLASS|HIDDEN_CLASS|NOT_OBSERVED|UNAVAILABLE),(SELF_STYLE_UNSET|ANCESTOR_VISIBILITY|MIXED|NOT_APPLICABLE|UNAVAILABLE)", packet)
    if not match:
        raise ValueError("Invalid initial browser packet")
    # Reuse the exact late-sample consistency rules.
    parsed = parse_modules(b"SWCOMPAT_PRIVATE_MODULES=UNAVAILABLE,ROOT_BROWSER=UNAVAILABLE,BROWSER_WINDOW=" +
                           match[1] + b",HIDDEN_REASON=" + match[2])
    return {"initial_browser_host_window": parsed["browser_host_window"],
            "initial_browser_hidden_reason": parsed["browser_hidden_reason"]}


def parse_browser_ancestors(packet: bytes, modules: dict) -> dict:
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_BROWSER_ANCESTORS=(BOUND_ROOT|INTERMEDIATE|BOUND_AND_INTERMEDIATE|NOT_APPLICABLE|UNAVAILABLE),(BOUND_ROOT|INTERMEDIATE|BOUND_AND_INTERMEDIATE|NOT_APPLICABLE|UNAVAILABLE)", packet)
    if not match:
        raise ValueError("Invalid browser ancestor packet")
    allowed = {
        "SELF_STYLE_UNSET": {"NOT_APPLICABLE"},
        "NOT_APPLICABLE": {"NOT_APPLICABLE"},
        "UNAVAILABLE": {"UNAVAILABLE"},
        "ANCESTOR_VISIBILITY": {"BOUND_ROOT", "INTERMEDIATE", "BOUND_AND_INTERMEDIATE", "UNAVAILABLE"},
        "MIXED": {"BOUND_ROOT", "INTERMEDIATE", "BOUND_AND_INTERMEDIATE", "UNAVAILABLE"},
    }
    result = {}
    for prefix, value in zip(("initial_", ""), match.groups()):
        location = value.decode("ascii")
        if location not in allowed.get(modules.get(prefix + "browser_hidden_reason"), set()):
            raise ValueError("Inconsistent browser ancestor packet")
        result[prefix + "browser_ancestor_location"] = location
    return result


ROOT_EXITS = frozenset({"ZERO", "NONZERO", "TIMEOUT", "UNKNOWN"})
DISCOVERY_REASONS = frozenset({"ROOT_LINK", "SNAPSHOT", "CHAIN_DEPTH", "WINDOW_ENUM",
    "NO_WINDOW", "AMBIGUOUS_WINDOW", "UNRESPONSIVE_WINDOW", "CHAIN_RECHECK",
    "NATIVE_MAPPING", "ROOT_EXITED"})
EARLY_EXITS = frozenset({"ZERO", "DLL_NOT_FOUND", "INVALID_IMAGE", "DLL_INIT_FAILED",
    "ACCESS_VIOLATION", "OTHER_NONZERO", "UNKNOWN"})

def parse_discovery(packet):
    match = re.fullmatch(rb"SWCOMPAT_PRIVATE_DISCOVERY=([A-Z_]+),([A-Z_]+)", packet)
    if not match:
        raise ValueError("Invalid discovery packet")
    reason, status = (x.decode("ascii") for x in match.groups())
    if reason not in DISCOVERY_REASONS or (
            status not in EARLY_EXITS if reason == "ROOT_EXITED" else status != "RUNNING"):
        raise ValueError("Invalid discovery category")
    return reason, status


# Only fixed categories can enter a private trial report. Never include IDs,
# titles, socket data, paths, or subprocess output.
BINDING_FAILURE_REASONS = frozenset({
    "UNCLASSIFIED", "COLLECTOR_ERROR", "MAPPING_CHANGED", "FENCE_MAPPING_CHANGED",
    "FENCE_VISIBILITY_MISMATCH", "FENCE_INVALID", "FENCE_TIMEOUT",
    "NATIVE_NOT_VISIBLE", "NATIVE_VISIBILITY_MISMATCH", "NO_HELD_HWND_MAPPING",
    "NO_PEER_WINDOW_EVENT", "IDENTITY_MISMATCH", "WINDOW_STILL_VISIBLE",
    "FINISH_VISIBILITY_MISMATCH", "ROOT_EXIT_NOT_ACCEPTED",
    "FINAL_FENCE_MISSING", "FINAL_WINDOW_NOT_VISIBLE",
})

def observe(process: subprocess.Popen, observer: Path, env: dict,
            *, timeout: float = 90, synthetic_oracle=None, require_census=False, manager_diagnostics=False, late_capture=False, require_modules=False, binding=None, density_diagnostic=False, require_virtual_census=False, require_host_family=False, require_browser_arguments=False) -> dict:
    """Consume a staged-root transaction. No PID or raw output is returned."""
    if not 0 < timeout <= 120:
        raise ValueError("Invalid observation deadline")
    if binding is not None and not late_capture:
        raise ValueError("Bound capture requires late observation")
    if require_host_family and (binding is None or not require_modules or not late_capture):
        raise ValueError("Host family evidence requires a bound module observation")
    if require_browser_arguments and not (require_host_family and require_virtual_census):
        raise ValueError("Browser arguments require bound host and virtual evidence")
    if density_diagnostic and (binding is None or not late_capture):
        raise ValueError("Density diagnostics require bound late observation")
    if require_modules and not require_census:
        raise ValueError("Module census requires held accessibility census")
    if require_virtual_census and (binding is None or not require_census):
        raise ValueError("Virtual census requires bound accessibility census")
    if process.stdin is None or process.stdout is None:
        raise ValueError("Private pipes required")
    deadline = time.monotonic() + timeout
    report = {"root_started": False, "identity": "NOT_VERIFIED",
              "observation": "NOT_VERIFIED", "root_exit": "UNKNOWN"}
    def failure(state):
        report["observation"] = state
        return report
    def binding_failure(phase):
        reason = getattr(binding, "failure_reason", "UNCLASSIFIED")
        report["native_binding_phase"] = phase
        report["native_binding_failure"] = (reason if type(reason) is str and reason in BINDING_FAILURE_REASONS
                                            else "UNCLASSIFIED")
        return failure("NATIVE_BINDING_FAILED")
    try:
        fd = process.stdout.fileno()
        if process.poll() is not None:
            return failure("PROCESS_EXITED")
        first = read_line(fd, deadline)
        if first == b"SWCOMPAT_PRIVATE_ROOT=START_FAILED":
            return failure("START_FAILED")
        if first != b"SWCOMPAT_PRIVATE_ROOT=STARTED":
            return failure("UNEXPECTED_OUTPUT")
        report["root_started"] = True
        packet = read_line(fd, deadline)
        if manager_diagnostics and packet.startswith(b"SWCOMPAT_PRIVATE_DISCOVERY="):
            reason, early = parse_discovery(packet)
            if read_line(fd, deadline) != b"SWCOMPAT_PRIVATE_IDENTITY=FAIL":
                return failure("UNEXPECTED_OUTPUT")
            match = re.fullmatch(rb"SWCOMPAT_PRIVATE_ROOT_EXIT=([A-Z]+)", read_line(fd, deadline))
            if not match or match[1].decode("ascii") not in ROOT_EXITS:
                return failure("UNEXPECTED_OUTPUT")
            root_exit = match[1].decode("ascii")
            if early == "ZERO" and root_exit != "ZERO":
                return failure("UNEXPECTED_OUTPUT")
            if early in EARLY_EXITS - {"ZERO", "UNKNOWN"} and root_exit != "NONZERO":
                return failure("UNEXPECTED_OUTPUT")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or process.wait(timeout=remaining) != 1:
                return failure("UNEXPECTED_OUTPUT")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0] or os.read(fd, 1):
                return failure("UNEXPECTED_OUTPUT")
            report.update(discovery_reason=reason, early_exit=early, root_exit=root_exit)
            return failure("IDENTITY_DISCOVERY_FAILED")
        if packet == b"SWCOMPAT_PRIVATE_IDENTITY=FAIL":
            return failure("IDENTITY_DISCOVERY_FAILED")
        hwnd = native = None
        if binding is None:
            pid = parse_owner(packet)
        else:
            pid, hwnd = parse_held_window(packet)
        if pid == process.pid or process.poll() is not None:
            return failure("INVALID_OWNER")
        if synthetic_oracle is not None and synthetic_oracle() != pid:
            return failure("ORACLE_MISMATCH")
        if binding is not None:
            native = binding.resolve(pid, hwnd, deadline)
            if type(native) is not int or not 0 < native <= 2**32-1:
                return binding_failure("RESOLVE")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return failure("OBSERVER_TIMEOUT")
        observer_env = {**env, "SWCOMPAT_OWNER_LATE_CAPTURE": "1" if late_capture else "0",
                        "SWCOMPAT_SYNTHETIC_BOUND_CAPTURE": "1" if binding is not None else "0",
                        "SWCOMPAT_OWNER_DENSE_DIAGNOSTIC": "1" if density_diagnostic else "0"}
        result = subprocess.run(
            [str(observer)], input=(f"{pid},{native}\n" if binding is not None else f"{pid}\n").encode("ascii"),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=observer_env,
            timeout=min(38 if late_capture else 8, remaining), check=False,
        )
        if result.returncode:
            return failure("CAPTURE_FAILED")
        samples = densities = spatial = None
        if late_capture:
            if result.stdout.startswith(b"SWCOMPAT_OWNER_CAPTURE="):
                # Identity or capture failure cannot become a late success.
                failure_state = parse_observation(result.stdout)
                if failure_state in {"INTERIOR_VARIATION", "NO_INTERIOR_VARIATION"}:
                    return failure("UNEXPECTED_OUTPUT")
                return failure(failure_state)
            if density_diagnostic:
                samples, geometry, uniqueness, densities, spatial = parse_dense_observation(result.stdout)
            else:
                samples, geometry, uniqueness = parse_late_observation(result.stdout, bound=binding is not None)
            state = samples[-1]
        else:
            state = parse_observation(result.stdout)
        if synthetic_oracle is not None and synthetic_oracle() != pid:
            return failure("ORACLE_MISMATCH")
        if process.poll() is not None:
            return failure("PROCESS_EXITED")
        if time.monotonic() >= deadline:
            return failure("OBSERVER_TIMEOUT")
        process.stdin.write(b"A")
        process.stdin.flush()
        if binding is not None:
            if read_line(fd, deadline) != b"SWCOMPAT_SYNTHETIC_HELD_RECHECK=PASS":
                return failure("IDENTITY_RECHECK_FAILED")
            if not binding.revalidate(pid, hwnd, native, deadline):
                return binding_failure("REVALIDATE")
            if process.poll() is not None:
                return failure("PROCESS_EXITED")
            process.stdin.write(b"B")
            process.stdin.flush()
        if binding is None:
            process.stdin.close()
        packet = read_line(fd, deadline)
        # The launcher emits no census or modules when its held HWND/chain
        # recheck fails. Recognize that exact negative packet before parsing
        # optional evidence, without accepting any unbound observations.
        if packet == b"SWCOMPAT_PRIVATE_IDENTITY=FAIL":
            return failure("IDENTITY_RECHECK_FAILED")
        census = None
        census_failure = None
        census_scope = None
        virtual_census = None
        browser_layout = None
        browser_runtime_file = None
        browser_arguments = None
        host_family = None
        structure = None
        modules = None
        if require_census:
            census = parse_census(packet)
            packet = read_line(fd, deadline)
            if binding is not None and packet.startswith(b"SWCOMPAT_PRIVATE_CENSUS_SCOPE="):
                if census is None or packet != b"SWCOMPAT_PRIVATE_CENSUS_SCOPE=VERIFIED_BROWSER_DESCENDANTS":
                    return failure("UNEXPECTED_OUTPUT")
                census_scope = "VERIFIED_BROWSER_DESCENDANTS"
                packet = read_line(fd, deadline)
            if binding is not None and packet.startswith(b"SWCOMPAT_PRIVATE_CENSUS_FAILURE="):
                if census is not None:
                    return failure("UNEXPECTED_OUTPUT")
                census_failure = parse_census_failure(packet)
                packet = read_line(fd, deadline)
        if require_virtual_census:
            virtual_census = parse_virtual_census(packet)
            if virtual_census is not None and census_scope != "VERIFIED_BROWSER_DESCENDANTS":
                return failure("UNEXPECTED_OUTPUT")
            packet = read_line(fd, deadline)
            browser_layout = parse_browser_layout(packet)
            if browser_layout != "UNAVAILABLE" and census_scope != "VERIFIED_BROWSER_DESCENDANTS":
                return failure("UNEXPECTED_OUTPUT")
            packet = read_line(fd, deadline)
            browser_runtime_file = parse_browser_runtime_file(packet)
            if browser_runtime_file != "UNAVAILABLE" and census_scope != "VERIFIED_BROWSER_DESCENDANTS":
                return failure("UNEXPECTED_OUTPUT")
            packet = read_line(fd, deadline)
        if require_modules:
            modules = parse_modules(packet)
            packet = read_line(fd, deadline)
            if binding is not None and packet.startswith(b"SWCOMPAT_PRIVATE_INITIAL_BROWSER="):
                if not {"browser_host_window", "browser_hidden_reason"}.issubset(modules):
                    return failure("UNEXPECTED_OUTPUT")
                modules.update(parse_initial_browser(packet))
                packet = read_line(fd, deadline)
                if packet.startswith(b"SWCOMPAT_PRIVATE_BROWSER_ANCESTORS="):
                    modules.update(parse_browser_ancestors(packet, modules))
                    packet = read_line(fd, deadline)
        if require_host_family:
            host_family = parse_host_family(packet)
            packet = read_line(fd, deadline)
            structure = parse_browser_structure(packet)
            if require_virtual_census and (
                    (structure["status"] == "OBSERVED" and browser_layout == "NO_VISIBLE") or
                    (structure["status"] == "NOT_OBSERVED" and browser_layout not in {"NO_VISIBLE", "UNAVAILABLE"})):
                return failure("UNEXPECTED_OUTPUT")
            packet = read_line(fd, deadline)
        if require_browser_arguments:
            browser_arguments = parse_browser_arguments(packet)
            if browser_arguments != "UNAVAILABLE" and (census_scope != "VERIFIED_BROWSER_DESCENDANTS" or
                    browser_runtime_file != "SAME_INSTALLED_FILE"):
                return failure("UNEXPECTED_OUTPUT")
            packet = read_line(fd, deadline)
        final_held = False
        job_lease = False
        if packet == b"SWCOMPAT_SYNTHETIC_FINAL_HELD=READY":
            if binding is None:
                return failure("UNEXPECTED_OUTPUT")
            if not binding.prepare_finish(pid, hwnd, native, deadline):
                return binding_failure("PREPARE_FINISH")
            if process.poll() is not None:
                return failure("PROCESS_EXITED")
            process.stdin.write(b"C")
            process.stdin.flush()
            final_held = True
            packet = read_line(fd, deadline)
            if env.get("SWCOMPAT_PRIVATE_DELEGATED_BOUND") == "1":
                if packet != b"SWCOMPAT_PRIVATE_JOB_LEASE=HELD":
                    return failure("IDENTITY_RECHECK_FAILED")
                job_lease = True
                packet = read_line(fd, deadline)
        if not job_lease and not process.stdin.closed:
            process.stdin.close()
        if packet != b"SWCOMPAT_PRIVATE_IDENTITY=PASS":
            return failure("IDENTITY_RECHECK_FAILED")
        packet = read_line(fd, deadline)
        match = re.fullmatch(rb"SWCOMPAT_PRIVATE_ROOT_EXIT=([A-Z]+)", packet)
        if not match or match[1].decode("ascii") not in ROOT_EXITS:
            return failure("UNEXPECTED_OUTPUT")
        root_exit = match[1].decode("ascii")
        if binding is not None and final_held != (root_exit == "TIMEOUT"):
            return failure("UNEXPECTED_OUTPUT")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return failure("OBSERVER_TIMEOUT")
        if process.wait(timeout=remaining):
            return failure("IDENTITY_RECHECK_FAILED")
        def output_closed():
            remaining = deadline - time.monotonic()
            return remaining > 0 and bool(select.select([fd], [], [], remaining)[0]) and not os.read(fd, 1)
        if not job_lease and not output_closed():
            return failure("UNEXPECTED_OUTPUT")
        if binding is not None and not binding.finish(pid, hwnd, native, root_exit, deadline):
            return binding_failure("FINISH")
        if job_lease:
            # The keeper retains the job until the native visibility check
            # completes. Closing stdin on any failure also releases it.
            process.stdin.write(b"D")
            process.stdin.flush()
            process.stdin.close()
            if not output_closed():
                return failure("UNEXPECTED_OUTPUT")
            report["native_job_lease"] = "HELD_THROUGH_FINAL_CHECK"
        report.update(identity="PASS", observation=state, root_exit=root_exit)
        if binding is not None:
            report["native_window_binding"] = "VERIFIED"
        if samples is not None:
            report["initial_observation"], report["late_observation"] = samples
            report["sample_geometry"] = geometry
            report["late_uniqueness"] = uniqueness
        if densities is not None:
            report["native_pixel_density"] = densities
            report["native_spatial_variation"] = spatial
        if require_census:
            report["census"] = census
            if census_scope is not None:
                report["census_scope"] = census_scope
            if census_failure is not None:
                report["census_failure"] = census_failure
        if require_virtual_census:
            report["virtual_accessibility_census"] = virtual_census
            report["native_browser_layout"] = browser_layout
            report["native_browser_runtime_file"] = browser_runtime_file
        if require_browser_arguments:
            report["native_browser_arguments"] = browser_arguments
        if require_host_family:
            report["native_host_family"] = host_family
            report["native_browser_structure"] = structure
        if require_modules:
            report["owner_module_families"] = modules
        return report
    except (TimeoutError, subprocess.TimeoutExpired):
        return failure("OBSERVER_TIMEOUT")
    except (ValueError, OSError):
        return failure("UNEXPECTED_OUTPUT")
    finally:
        if not process.stdin.closed:
            process.stdin.close()


def finish_disposable_trial(process: subprocess.Popen, wine: Path, prefix: Path,
                            *, cleanup_fn=None) -> bool:
    """Quiesce the exact marked CI Wine server even if the root exited.

    The established cleanup routine refuses noncanonical prefixes. Never
    substitute an unrestricted kill command or claim cleanup from Popen alone.
    """
    from scripts.netfx40_legacy import _terminate_private_setup_wineserver
    from scripts.solidworks_bootstrap_trial import validate_prefix
    try:
        validate_prefix(prefix)
        if (prefix / ".swcompat-solidworks-installer-disposable").is_symlink():
            return False
        if process.stdin is not None and not process.stdin.closed:
            process.stdin.close()
        clean = (cleanup_fn or _terminate_private_setup_wineserver)(wine, prefix)
        if process.poll() is None:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                # Only the launcher started with start_new_session=True.
                process.kill()
                process.wait(timeout=5)
        return clean and process.poll() is not None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False
    finally:
        if process.stdout is not None:
            process.stdout.close()


def observe_and_finish(process: subprocess.Popen, observer: Path, wine: Path,
                       prefix: Path, env: dict, *, timeout: float = 90,
                       synthetic_oracle=None, cleanup_fn=None, require_census=False, manager_diagnostics=False, late_capture=False, require_modules=False, binding=None, density_diagnostic=False, require_virtual_census=False, require_host_family=False, require_browser_arguments=False) -> dict:
    """Return only sanitized evidence and require prefix shutdown for success."""
    report = None
    try:
        report = observe(process, observer, env, timeout=timeout,
                         synthetic_oracle=synthetic_oracle, require_census=require_census,
                         manager_diagnostics=manager_diagnostics, late_capture=late_capture,
                         require_modules=require_modules, binding=binding, density_diagnostic=density_diagnostic,
                         require_virtual_census=require_virtual_census, require_host_family=require_host_family,
                         require_browser_arguments=require_browser_arguments)
    finally:
        quiesced = (finish_disposable_trial(process, wine, prefix) if cleanup_fn is None else
                    finish_disposable_trial(process, wine, prefix, cleanup_fn=cleanup_fn))
    report["cleanup"] = "PREFIX_REAPED" if quiesced else "UNVERIFIED"
    if not quiesced:
        report["identity"] = "NOT_VERIFIED"
        report["observation"] = "CLEANUP_FAILED"
        report.pop("census", None)
        report.pop("census_scope", None)
        report.pop("census_failure", None)
        report.pop("discovery_reason", None)
        report.pop("early_exit", None)
        report.pop("initial_observation", None)
        report.pop("late_observation", None)
        report.pop("sample_geometry", None)
        report.pop("late_uniqueness", None)
        report.pop("native_pixel_density", None)
        report.pop("native_spatial_variation", None)
        report.pop("virtual_accessibility_census", None)
        report.pop("native_browser_layout", None)
        report.pop("native_browser_runtime_file", None)
        report.pop("native_browser_arguments", None)
        report.pop("native_host_family", None)
        report.pop("native_browser_structure", None)
        report.pop("owner_module_families", None)
        report.pop("native_window_binding", None)
        report.pop("native_binding_phase", None)
        report.pop("native_binding_failure", None)
        report.pop("native_job_lease", None)
        report["root_exit"] = "UNKNOWN"
    return report
