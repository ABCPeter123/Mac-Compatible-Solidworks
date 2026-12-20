"""Deploy a verified, authorized SOLIDWORKS administrative image in a disposable Wine prefix.

The Windows verify command authenticates the launcher and reads the core MSI
product code. The run command rechecks the complete image before launching
the original StartSWInstall.exe with the documented /install /now switches.
No installer output, credentials or raw logs are retained by this tool.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import time

MAX_ENTRIES = 50_000
MAX_DEPTH = 16
MAX_MANIFEST = 8192
MARKER = ".swcompat-admin-image-disposable"
LAUNCHER = ("StartSWInstall.exe",)
CORE = ("64bit", "SOLIDWORKS", "SOLIDWORKS.msi")
GUID = re.compile(r"\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}")
SHA = re.compile(r"[0-9a-f]{64}")
RESERVED = re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", re.I)


class ImageError(ValueError):
    """A fixed, non-sensitive failure category."""


def ordinary(path: Path, directory: bool = False):
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
            or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))):
        raise ImageError("NONREGULAR_ENTRY")
    return info


def image_root(path: Path) -> Path:
    path = path.expanduser().absolute()
    ordinary(path, True)
    return path.resolve(strict=True)


def find_component(root: Path, parts: tuple[str, ...]) -> Path:
    current = root
    for index, part in enumerate(parts):
        matches = [p for p in current.iterdir() if p.name.casefold() == part.casefold()]
        if len(matches) != 1:
            raise ImageError("REQUIRED_COMPONENT")
        current = matches[0]
        ordinary(current, index < len(parts) - 1)
    return current


def validate_headers(launcher: Path, core: Path):
    with launcher.open("rb") as f:
        header = f.read(64)
        if len(header) != 64 or header[:2] != b"MZ":
            raise ImageError("LAUNCHER_FORMAT")
        offset = struct.unpack_from("<I", header, 0x3C)[0]
        if not 64 <= offset <= 1024 * 1024:
            raise ImageError("LAUNCHER_FORMAT")
        f.seek(offset)
        if f.read(4) != b"PE\0\0":
            raise ImageError("LAUNCHER_FORMAT")
    with core.open("rb") as f:
        if f.read(8) != bytes.fromhex("d0cf11e0a1b11ae1"):
            raise ImageError("CORE_FORMAT")


def hash_file(path: Path) -> tuple[bytes, int]:
    before = ordinary(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        opened = os.fstat(f.fileno())
        if (before.st_dev, before.st_ino, before.st_size) != (opened.st_dev, opened.st_ino, opened.st_size):
            raise ImageError("IMAGE_CHANGED")
        digest = hashlib.file_digest(f, "sha256").digest()
        after = os.fstat(f.fileno())
    if (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ImageError("IMAGE_CHANGED")
    return digest, opened.st_size


def fingerprint(root: Path) -> dict:
    """Hash names and bytes in deterministic order without exporting filenames."""
    launcher = find_component(root, LAUNCHER)
    core = find_component(root, CORE)
    validate_headers(launcher, core)
    tree = hashlib.sha256()
    count, total, selected = 0, 0, {}
    pending = [(root, 0)]
    entries = 0
    while pending:
        directory, depth = pending.pop()
        if depth > MAX_DEPTH:
            raise ImageError("IMAGE_LIMIT")
        children = sorted(directory.iterdir(), key=lambda p: (p.name.casefold(), p.name))
        names = set()
        subdirs = []
        for path in children:
            entries += 1
            if entries > MAX_ENTRIES:
                raise ImageError("IMAGE_LIMIT")
            name = path.name
            folded = name.casefold()
            if (folded in names or name.endswith((" ", ".")) or any(c in name for c in '\\:<>"|?*') or any(ord(c) < 32 for c in name)
                    or RESERVED.fullmatch(name)):
                raise ImageError("AMBIGUOUS_NAME")
            names.add(folded)
            info = path.lstat()
            is_dir = stat.S_ISDIR(info.st_mode)
            ordinary(path, is_dir)
            relative = path.relative_to(root).as_posix().encode("utf-8")
            tree.update((b"D" if is_dir else b"F") + struct.pack("<I", len(relative)) + relative)
            if is_dir:
                subdirs.append((path, depth + 1))
                continue
            digest, size = hash_file(path)
            tree.update(struct.pack("<Q", size) + digest)
            count += 1
            total += size
            if path == launcher:
                selected["launcher_sha256"] = digest.hex()
            if path == core:
                selected["core_sha256"] = digest.hex()
        pending.extend(reversed(subdirs))
    if len(selected) != 2:
        raise ImageError("REQUIRED_COMPONENT")
    return {"schema": 1, "tree_sha256": tree.hexdigest(), "files": count, "bytes": total, **selected}


def verify_launcher(launcher: Path):
    if sys.platform != "win32":
        raise ImageError("WINDOWS_VERIFICATION_REQUIRED")
    command = (
        "$ErrorActionPreference='Stop'; "
        "$s=Get-AuthenticodeSignature -LiteralPath $env:SWCOMPAT_VERIFY_LAUNCHER; "
        "if ($s.Status -eq 'Valid' -and $s.SignerCertificate -and "
        "$s.SignerCertificate.Subject -match '(?i)SOLIDWORKS|DASSAULT') "
        "{ [Console]::Write('PASS'); exit 0 }; exit 1"
    )
    env = {**os.environ, "SWCOMPAT_VERIFY_LAUNCHER": str(launcher)}
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=60, check=False)
    if result.returncode or result.stdout.strip() != b"PASS":
        raise ImageError("PUBLISHER_UNVERIFIED")


def read_product_code(core: Path) -> str:
    if sys.platform != "win32":
        raise ImageError("WINDOWS_VERIFICATION_REQUIRED")
    from ctypes import wintypes
    msi = ctypes.WinDLL("msi", use_last_error=True)
    handle = wintypes.UINT
    signatures = {
        "MsiOpenDatabaseW": ([wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(handle)], handle),
        "MsiDatabaseOpenViewW": ([handle, wintypes.LPCWSTR, ctypes.POINTER(handle)], handle),
        "MsiViewExecute": ([handle, handle], handle),
        "MsiViewFetch": ([handle, ctypes.POINTER(handle)], handle),
        "MsiRecordGetStringW": ([handle, handle, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)], handle),
        "MsiCloseHandle": ([handle], handle),
    }
    for name, (args, result) in signatures.items():
        fn = getattr(msi, name)
        fn.argtypes, fn.restype = args, result
    opened = []

    def take(code, value):
        if code != 0 or not value.value:
            raise ImageError("CORE_METADATA")
        opened.append(value.value)
        return value.value

    try:
        db = handle()
        take(msi.MsiOpenDatabaseW(str(core), None, ctypes.byref(db)), db)
        values = {}
        for property_name in ("ProductCode", "ProductName"):
            view, record = handle(), handle()
            sql = "SELECT \x60Value\x60 FROM \x60Property\x60 WHERE \x60Property\x60 = '" + property_name + "'"
            take(msi.MsiDatabaseOpenViewW(db, sql, ctypes.byref(view)), view)
            if msi.MsiViewExecute(view, 0) != 0:
                raise ImageError("CORE_METADATA")
            take(msi.MsiViewFetch(view, ctypes.byref(record)), record)
            buffer, length = ctypes.create_unicode_buffer(256), wintypes.DWORD(256)
            if msi.MsiRecordGetStringW(record, 1, buffer, ctypes.byref(length)) != 0:
                raise ImageError("CORE_METADATA")
            values[property_name] = buffer.value
        code = values["ProductCode"].upper()
        if not GUID.fullmatch(code) or not values["ProductName"].upper().startswith("SOLIDWORKS"):
            raise ImageError("CORE_METADATA")
        return code
    finally:
        for item in reversed(opened):
            msi.MsiCloseHandle(item)


def outside_image(path: Path, root: Path) -> Path:
    result = path.expanduser().absolute()
    if result.is_symlink() or result.resolve().is_relative_to(root.resolve(strict=True)):
        raise ImageError("MANIFEST_LOCATION")
    return result


def create_manifest(root: Path, destination: Path):
    destination = outside_image(destination, root)
    launcher, core = find_component(root, LAUNCHER), find_component(root, CORE)
    validate_headers(launcher, core)
    launcher_digest, _ = hash_file(launcher)
    core_digest, _ = hash_file(core)
    verify_launcher(launcher)
    product = read_product_code(core)
    image = fingerprint(root)
    if (image["launcher_sha256"] != launcher_digest.hex()
            or image["core_sha256"] != core_digest.hex()):
        raise ImageError("IMAGE_CHANGED")
    manifest = {**image, "product_code": product}
    with destination.open("x", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")


def load_manifest(path: Path) -> dict:
    ordinary(path)
    with path.open("rb") as f:
        raw = f.read(MAX_MANIFEST + 1)
    if len(raw) > MAX_MANIFEST:
        raise ImageError("MANIFEST_INVALID")
    data = json.loads(raw)
    keys = {"schema", "tree_sha256", "launcher_sha256", "core_sha256", "files", "bytes", "product_code"}
    if (not isinstance(data, dict) or set(data) != keys or type(data["schema"]) is not int or data["schema"] != 1
            or any(not isinstance(data[k], str) or not SHA.fullmatch(data[k])
                   for k in ("tree_sha256", "launcher_sha256", "core_sha256"))
            or type(data["files"]) is not int or not 1 <= data["files"] <= MAX_ENTRIES
            or type(data["bytes"]) is not int or data["bytes"] < 1
            or not isinstance(data["product_code"], str) or not GUID.fullmatch(data["product_code"])):
        raise ImageError("MANIFEST_INVALID")
    return data


def validate_prefix(path: Path, image: Path) -> Path:
    prefix = path.expanduser().absolute()
    ordinary(prefix, True)
    prefix = prefix.resolve(strict=True)
    image = image.resolve(strict=True)
    if prefix.is_relative_to(image) or image.is_relative_to(prefix):
        raise ImageError("PREFIX_LOCATION")
    ordinary(prefix / MARKER)
    ordinary(prefix / "drive_c", True)
    ordinary(prefix / "system.reg")
    return prefix


def run_deployment(root: Path, manifest_path: Path, wine: Path, prefix: Path, timeout: int) -> dict:
    if not 60 <= timeout <= 14400:
        raise ImageError("TIMEOUT_RANGE")
    manifest = load_manifest(outside_image(manifest_path, root))
    expected = {k: v for k, v in manifest.items() if k != "product_code"}
    if fingerprint(root) != expected:
        raise ImageError("IMAGE_MISMATCH")
    prefix = validate_prefix(prefix, root)
    wine = wine.expanduser().resolve(strict=True)
    server = wine.parent / "wineserver"
    if not wine.is_file() or not os.access(wine, os.X_OK) or not server.is_file() or not os.access(server, os.X_OK):
        raise ImageError("WINE_UNAVAILABLE")
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("SWCOMPAT_", "WEBVIEW2_", "ACTIONS_"))
           and k not in {"GITHUB_TOKEN", "GH_TOKEN", "WINEDEBUG", "WINEPREFIX", "WINEARCH"}}
    env.update(WINEPREFIX=str(prefix), WINEARCH="win64", WINEDEBUG="-all")

    def server_call(flag, seconds):
        return subprocess.run([str(server), flag], env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=seconds, check=False).returncode

    # This Wine command can return 1 when no server was running.
    if server_call("-k", 30) not in (0, 1) or server_call("-w", 30) != 0:
        raise ImageError("PREFIX_INITIAL_CLEANUP")
    report = {"launch": "NOT_COMPLETED", "core_registration": "NOT_VERIFIED",
              "cleanup": "UNVERIFIED", "installation": "NOT_VERIFIED"}
    deadline = time.monotonic() + timeout

    def remaining():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise subprocess.TimeoutExpired("deployment", timeout)
        return seconds

    phase = "LAUNCH"
    try:
        result = subprocess.run([str(wine), str(find_component(root, LAUNCHER)), "/install", "/now"],
                                cwd=root, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=remaining(), check=False)
        report["launch"] = "EXIT_ZERO" if result.returncode == 0 else "EXIT_NONZERO"
        phase = "WAIT"
        if result.returncode == 0 and server_call("-w", remaining()) == 0:
            report["prefix_wait"] = "RETURNED"
            phase = "REGISTRATION"
            key = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall" + "\\" + manifest["product_code"]
            query = subprocess.run([str(wine), "reg.exe", "query", key, "/v", "DisplayName", "/reg:64"],
                                   env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, timeout=min(30, remaining()), check=False)
            if query.returncode == 0 and len(query.stdout) <= 8192 and b"solidworks" in query.stdout.lower():
                report["core_registration"] = "OBSERVED"
    except subprocess.TimeoutExpired:
        report[phase.lower()] = "TIMEOUT"
    finally:
        try:
            if server_call("-k", 30) in (0, 1) and server_call("-w", 30) == 0:
                report["cleanup"] = "STOP_WAIT_RETURNED"
        except subprocess.TimeoutExpired:
            pass
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "verify", "run"):
        p = commands.add_parser(name)
        p.add_argument("--image", required=True, type=Path)
        if name != "plan":
            p.add_argument("--manifest", required=True, type=Path)
        if name == "run":
            p.add_argument("--wine", required=True, type=Path)
            p.add_argument("--prefix", required=True, type=Path)
            p.add_argument("--agree-disposable-prefix", action="store_true", required=True)
            p.add_argument("--timeout-seconds", type=int, default=3600)
    args = parser.parse_args(argv)
    try:
        root = image_root(args.image)
        if args.command == "plan":
            validate_headers(find_component(root, LAUNCHER), find_component(root, CORE))
            print(json.dumps({"admin_image_entrypoints": "OBSERVED", "signature": "NOT_VERIFIED",
                              "installation": "NOT_ATTEMPTED"}))
        elif args.command == "verify":
            create_manifest(root, args.manifest)
            print("ADMIN_IMAGE_MANIFEST=VERIFIED")
        else:
            report = run_deployment(root, args.manifest, args.wine, args.prefix, args.timeout_seconds)
            print(json.dumps(report, sort_keys=True))
            return 0 if (report["launch"] == "EXIT_ZERO" and report.get("prefix_wait") == "RETURNED"
                         and report["core_registration"] == "OBSERVED"
                         and report["cleanup"] == "STOP_WAIT_RETURNED") else 1
        return 0
    except (OSError, ValueError, subprocess.SubprocessError, OverflowError):
        print("ADMIN_IMAGE_OPERATION=UNVERIFIED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
