"""Classify new Installation Manager summary logs in a disposable Wine prefix.

Never return filenames or log text. The caller snapshots metadata before launch
and reads only new or changed, regular SummaryIMLog files after prefix cleanup.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat

MAX_ENTRIES = 8192
MAX_DIRECTORY_ENTRIES = 512
MAX_PROFILES = 16
MAX_VERSIONS = 16
MAX_LOGS = 16
READ_LIMIT = 128 * 1024
SUMMARY = re.compile(r"summaryimlog.*[.]txt", re.IGNORECASE)
ERROR = re.compile(r"\b(?:error|fatal|failed|failure|exception|unable|cannot|missing)\b|not found|could not", re.IGNORECASE)
BROWSER = re.compile(r"webview\s*2|webview2|edge webview", re.IGNORECASE)
INIT = re.compile(r"initializ|creat|environment|controller", re.IGNORECASE)
NAV = re.compile(r"navigat|https?://|file://", re.IGNORECASE)
ASSET = re.compile(r"\.(?:html?|js|css)\b", re.IGNORECASE)
MISSING = re.compile(r"not found|missing|cannot find|could not find|0x8007000[23]", re.IGNORECASE)
CODES = {
    "0x80070002": "FILE_OR_PATH_MISSING",
    "0x80070003": "FILE_OR_PATH_MISSING",
    "0x80070005": "ACCESS_DENIED",
    "0x8007007e": "MODULE_MISSING",
    "0x80040154": "CLASS_NOT_REGISTERED",
    "0x80004005": "GENERIC_FAILURE",
}
CODE = re.compile(r"\b0x[0-9a-f]{8}\b", re.IGNORECASE)
NETWORK_CODES = {
    "err_file_not_found": "BROWSER_FILE_NOT_FOUND",
    "err_access_denied": "BROWSER_ACCESS_DENIED",
    "err_connection_refused": "BROWSER_CONNECTION_FAILURE",
    "err_connection_reset": "BROWSER_CONNECTION_FAILURE",
    "err_timed_out": "BROWSER_CONNECTION_FAILURE",
    "err_name_not_resolved": "BROWSER_NAME_RESOLUTION_FAILURE",
    "err_cert_authority_invalid": "BROWSER_CERTIFICATE_FAILURE",
    "err_cert_common_name_invalid": "BROWSER_CERTIFICATE_FAILURE",
}
NETWORK_CODE = re.compile(r"\berr_[a-z_]+\b", re.IGNORECASE)
SCRIPT = re.compile(r"javascript|script|\.js\b", re.IGNORECASE)


def stamp(st):
    # Windows path and handle stat can disagree on ctime after a rewrite.
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)

def reparse(st):
    return bool(getattr(st, "st_file_attributes", 0) & 0x400)


def ordinary_directory(entry):
    st = entry.stat(follow_symlinks=False)
    return stat.S_ISDIR(st.st_mode) and not reparse(st)


@dataclass
class Snapshot:
    files: dict
    complete: bool


def snapshot(prefix: Path, *, details=False) -> Snapshot:
    """Inspect documented summary or detail directories without following links."""
    files = {}
    complete = True
    remaining = MAX_ENTRIES

    def entries(directory):
        nonlocal complete, remaining
        try:
            try:
                st = os.lstat(directory)
            except FileNotFoundError:
                return []
            if not stat.S_ISDIR(st.st_mode) or reparse(st):
                complete = False
                return []
            result = []
            with os.scandir(directory) as scan:
                for entry in scan:
                    if remaining <= 0 or len(result) >= MAX_DIRECTORY_ENTRIES:
                        complete = False
                        break
                    remaining -= 1
                    result.append(entry)
            return result
        except OSError:
            complete = False
            return []

    def child(directory, name):
        nonlocal complete
        matches = [e for e in entries(directory) if e.name.casefold() == name.casefold()]
        if len(matches) > 1:
            complete = False
            return None
        if not matches:
            return None
        try:
            if ordinary_directory(matches[0]):
                return Path(matches[0].path)
        except OSError:
            complete = False
        return None

    def dirs(directory, limit):
        nonlocal complete
        result = []
        for entry in entries(directory):
            try:
                if ordinary_directory(entry):
                    result.append(Path(entry.path))
            except OSError:
                complete = False
            if len(result) > limit:
                complete = False
                return []
        return result

    try:
        roots = (os.lstat(prefix), os.lstat(prefix / "drive_c"))
    except OSError:
        return Snapshot({}, False)
    if any(not stat.S_ISDIR(st.st_mode) or reparse(st) for st in roots):
        return Snapshot({}, False)
    users = child(prefix / "drive_c", "users")
    if not users:
        return Snapshot({}, complete)
    for profile in dirs(users, MAX_PROFILES):
        if profile.name.casefold() in {"public", "default", "default user", "all users"}:
            continue
        current = profile
        for part in ("AppData", "Roaming", "SOLIDWORKS", "Installation Logs"):
            current = child(current, part)
            if current is None:
                break
        if current is None:
            continue
        for version in dirs(current, MAX_VERSIONS):
            directory = child(version, "Other Logs") if details else version
            if directory is None:
                continue
            for entry in entries(directory):
                matches = (entry.name.casefold().endswith((".txt", ".log")) if details
                           else bool(SUMMARY.fullmatch(entry.name)))
                if not matches:
                    continue
                try:
                    # DirEntry.stat omits file identity on Windows. Use
                    # os.stat so its identity can be compared with fstat.
                    st = os.stat(entry.path, follow_symlinks=False)
                    if not stat.S_ISREG(st.st_mode) or reparse(st):
                        continue
                    if len(files) >= MAX_LOGS:
                        complete = False
                        return Snapshot(files, complete)
                    files[Path(entry.path)] = stamp(st)
                except OSError:
                    complete = False
    return Snapshot(files, complete)


def encoding_for(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    sample = data[:256]
    even, odd = sample[::2].count(b"\x00"), sample[1::2].count(b"\x00")
    if max(even, odd) > 20 and abs(even - odd) > 20:
        return "utf-16-be" if even > odd else "utf-16-le"
    return "utf-8-sig"


def classify(data: bytes) -> set[str]:
    text = data.decode(encoding_for(data), errors="replace")
    found = set()
    for line in text.splitlines():
        lower = line.lower()
        if BROWSER.search(line):
            found.add("BROWSER_REFERENCE")
        if ASSET.search(line):
            found.add("WEB_ASSET_REFERENCE")
        for code in CODE.findall(lower):
            if code in CODES:
                found.add(CODES[code])
        for code in NETWORK_CODE.findall(lower):
            if code in NETWORK_CODES:
                found.add(NETWORK_CODES[code])
        if not ERROR.search(line) and not MISSING.search(line):
            continue
        found.add("ERROR_INDICATOR")
        if BROWSER.search(line) and INIT.search(line):
            found.add("BROWSER_INITIALIZATION_INDICATOR")
        if BROWSER.search(line) and NAV.search(line):
            found.add("BROWSER_NAVIGATION_INDICATOR")
        if ASSET.search(line) and MISSING.search(line):
            found.add("WEB_ASSET_MISSING_INDICATOR")
        if SCRIPT.search(line):
            found.add("SCRIPT_ERROR_INDICATOR")
    return found


def inspect_new(before: Snapshot, after: Snapshot) -> dict:
    """Report fixed indicators only. An incomplete baseline cannot establish freshness."""
    result = {"status": "UNAVAILABLE", "new_summaries": 0, "sample_truncated": False,
              "indicators": []}
    if not before.complete:
        return result
    indicators = set()
    complete = after.complete
    for path, expected in after.files.items():
        if before.files.get(path) == expected:
            continue
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
            with os.fdopen(fd, "rb") as stream:
                st = os.fstat(stream.fileno())
                if not stat.S_ISREG(st.st_mode) or stamp(st) != expected:
                    complete = False
                    continue
                size = st.st_size
                if size > READ_LIMIT:
                    half = READ_LIMIT // 2
                    data = stream.read(half)
                    start = size - half
                    encoding = encoding_for(data)
                    if encoding.startswith("utf-16"):
                        start += start % 2
                    stream.seek(start)
                    big_endian = encoding == "utf-16-be" or data.startswith(b"\xfe\xff")
                    separator = (b"\x00\n" if big_endian else b"\n\x00"
                                 if encoding.startswith("utf-16") else b"\n")
                    data += separator + stream.read(half)
                    result["sample_truncated"] = True
                else:
                    data = stream.read(READ_LIMIT)
                if stamp(os.fstat(stream.fileno())) != expected:
                    complete = False
                    continue
            indicators.update(classify(data))
            result["new_summaries"] += 1
        except OSError:
            complete = False
    result["indicators"] = sorted(indicators)
    result["status"] = ("PARTIAL" if not complete else
                        "OBSERVED" if result["new_summaries"] else "NONE_NEW")
    return result
