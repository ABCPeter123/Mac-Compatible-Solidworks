"""Bounded offline extraction of a verified ZIP self-extracting bootstrapper.

Never executes media or downloads anything. Reject unsupported formats rather
than guessing a command-line switch. Output directory must be new and private.
Only fixed categories/counts are reported, never archive entry names.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import zipfile
import zlib

from scripts.solidworks_bootstrap_trial import verify_media
from scripts.installer_media_preflight import analyze_pe

MAX_ENTRIES = 10000
MAX_TOTAL = 1024 * 1024 * 1024
MAX_FILE = 256 * 1024 * 1024
MAX_DEPTH = 16
MAX_CENTRAL_DIRECTORY = 16 * 1024 * 1024
SAFE_COMPONENT = re.compile(r"[A-Za-z0-9_ .()+,@!#%&'\[\]{}=$;^-]{1,120}")
RESERVED = re.compile(r"(?i)(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]|CONIN\$|CONOUT\$|CLOCK\$)")

class ExtractionError(ValueError):
    pass

def check_directory_budget(media):
    # Bounded non-ZIP64, single-disk EOCD inspection before ZipFile allocates
    # central-directory metadata. Reject formats that need another extractor.
    with media.open("rb") as src:
        src.seek(0, os.SEEK_END)
        end = src.tell()
        src.seek(max(0, end - 65557))
        tail = src.read(65557)
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or len(tail) - pos < 22:
        raise ExtractionError("ZIP_UNSUPPORTED")
    _, disk, central_disk, disk_count, count, size, offset, comment = struct.unpack_from(
        "<4s4H2IH", tail, pos)
    if disk or central_disk or disk_count != count or count == 0xffff or size == 0xffffffff or offset == 0xffffffff:
        raise ExtractionError("ZIP_UNSUPPORTED")
    if not 1 <= count <= MAX_ENTRIES or size > MAX_CENTRAL_DIRECTORY:
        raise ExtractionError("ENTRY_LIMIT")
    if pos + 22 + comment > len(tail) or size > end - len(tail) + pos:
        raise ExtractionError("ZIP_UNSUPPORTED")

def plan(archive):
    infos = archive.infolist()
    if not 1 <= len(infos) <= MAX_ENTRIES:
        raise ExtractionError("ENTRY_LIMIT")
    paths = {}
    explicit = set()
    total = 0
    entries = []
    for info in infos:
        raw = info.orig_filename
        # WinZip/SFX archives may use Windows relative separators. Normalize
        # separators only, never remove a traversal or absolute component.
        name = raw.replace("\\", "/")
        if "\x00" in raw or info.filename.replace("\\", "/") != name:
            raise ExtractionError("ENTRY_NAME_MISMATCH")
        if info.flag_bits & 1:
            raise ExtractionError("ENTRY_ENCRYPTED")
        if name.startswith("/"):
            raise ExtractionError("ENTRY_ABSOLUTE")
        directory = name.endswith("/")
        parts = name.removesuffix("/").split("/")
        if len(parts) > MAX_DEPTH or len(name) > 240:
            raise ExtractionError("ENTRY_PATH_LIMIT")
        for part in parts:
            if not part or part in {".", ".."}:
                raise ExtractionError("ENTRY_TRAVERSAL")
            if part.endswith((".", " ")):
                raise ExtractionError("ENTRY_TRAILING_ALIAS")
            if RESERVED.fullmatch(part.split(".", 1)[0].rstrip(" ")):
                raise ExtractionError("ENTRY_DEVICE_NAME")
            if not SAFE_COMPONENT.fullmatch(part):
                raise ExtractionError("ENTRY_CHARACTER")
        mode = info.external_attr >> 16
        kind = stat.S_IFMT(mode)
        if kind not in (0, stat.S_IFDIR if directory else stat.S_IFREG):
            raise ExtractionError("ENTRY_FILE_TYPE")
        # Reject Windows reparse-point entries as well as POSIX links.
        if info.external_attr & 0x400:
            raise ExtractionError("ENTRY_REPARSE")
        key = tuple(p.casefold() for p in parts)
        if key in explicit:
            raise ExtractionError("PATH_COLLISION")
        explicit.add(key)
        for i in range(1, len(parts)+1):
            prefix = tuple(parts[:i])
            folded = key[:i]
            is_dir = directory or i != len(parts)
            if folded in paths and paths[folded] != (prefix, is_dir):
                raise ExtractionError("PATH_COLLISION")
            paths[folded] = (prefix, is_dir)
        if directory and info.file_size:
            raise ExtractionError("ENTRY_DIRECTORY_DATA")
        if not 0 <= info.file_size <= MAX_FILE:
            raise ExtractionError("SIZE_LIMIT")
        total += info.file_size
        if total > MAX_TOTAL:
            raise ExtractionError("SIZE_LIMIT")
        entries.append((info, parts, directory))
    # Official installation uses setup.exe from the extracted directory.
    candidates = [(info, parts) for info, parts, directory in entries
                  if not directory and parts[-1].casefold() == "setup.exe"]
    root = [(info, parts) for info, parts in candidates if len(parts) == 1]
    preferred = root or candidates
    if len(preferred) != 1:
        raise ExtractionError("SETUP_AMBIGUOUS" if preferred else "SETUP_NOT_FOUND")
    return entries, preferred[0][1], total

def web_assets(entries, prefix):
    """Count fixed asset types under a fixed archive directory."""
    counts = {"html": 0, "javascript": 0, "stylesheet": 0}
    extensions = {".html": "html", ".htm": "html", ".js": "javascript", ".css": "stylesheet"}
    for _, parts, directory in entries:
        if directory or len(parts) <= len(prefix):
            continue
        if tuple(p.casefold() for p in parts[:len(prefix)]) != prefix:
            continue
        category = extensions.get(Path(parts[-1]).suffix.casefold())
        if category:
            counts[category] += 1
    return {"status": "OBSERVED" if any(counts.values()) else "NOT_OBSERVED", **counts}

def documented_web_assets(entries):
    """Absence from the documented English tree is diagnostic only."""
    return web_assets(entries, ("sldim", "lang", "english", "html"))

def extract(media: Path, expected: str, destination: Path) -> dict:
    try:
        verify_media(media, expected)
    except (OSError, ValueError):
        raise ExtractionError("MEDIA_VERIFY") from None
    try:
        check_directory_budget(media)
        archive = zipfile.ZipFile(media, "r")
    except (OSError, zipfile.BadZipFile):
        raise ExtractionError("ZIP_UNSUPPORTED") from None
    created = False
    try:
        with archive:
            if destination.exists() or destination.is_symlink() or destination.parent.is_symlink():
                raise ExtractionError("DESTINATION_UNAVAILABLE")
            entries, setup_parts, total = plan(archive)
            destination.mkdir(mode=0o700)
            created = True
            written = 0
            for info, parts, directory in entries:
                target = destination.joinpath(*parts)
                if directory:
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                size = 0
                with archive.open(info) as src, target.open("xb") as dst:
                    while chunk := src.read(1024 * 1024):
                        size += len(chunk)
                        written += len(chunk)
                        if size > info.file_size or written > total:
                            raise ExtractionError("SIZE_LIMIT")
                        dst.write(chunk)
                if size != info.file_size:
                    raise ExtractionError("SIZE_MISMATCH")
            if written != total:
                raise ExtractionError("SIZE_MISMATCH")
            setup = destination.joinpath(*setup_parts)
            meta = analyze_pe(setup)
            if meta.get("format") != "pe" or meta.get("architecture") not in {"x86", "x64"}:
                raise ExtractionError("SETUP_PE_INVALID")
            return {"schema": 1, "media_verification":"SHA256_VERIFIED",
                    "extraction":"ZIP_CRC_VERIFIED", "files":sum(not d for _,_,d in entries),
                    "bytes":written, "entrypoint":"ROOT_SETUP" if len(setup_parts)==1 else "NESTED_SETUP",
                    "english_web_assets":documented_web_assets(entries),
                    "sldim_web_assets":web_assets(entries, ("sldim",)),
                    "architecture":meta["architecture"], "execution":"NOT_ATTEMPTED"}
    except (OSError, ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile, EOFError, zlib.error) as exc:
        if created:
            shutil.rmtree(destination)
        if isinstance(exc, ExtractionError):
            raise
        raise ExtractionError("EXTRACTION_FAILED") from None

def verified_root_setup(destination: Path, report: dict, expected: str | None = None):
    """Only the unique root setup may enter the authentic launch path."""
    if report.get("entrypoint") != "ROOT_SETUP" or destination.is_symlink():
        raise ExtractionError("ROOT_SETUP_REQUIRED")
    matches = [p for p in destination.iterdir() if p.name.casefold() == "setup.exe"]
    if len(matches) != 1 or matches[0].is_symlink() or not matches[0].is_file():
        raise ExtractionError("ROOT_SETUP_REQUIRED")
    setup = matches[0]
    with setup.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if expected is not None and (not re.fullmatch(r"[a-fA-F0-9]{64}", expected)
                                 or digest != expected.lower()):
        raise ExtractionError("INNER_DIGEST_MISMATCH")
    return setup, digest


def verified_manager_engine(destination: Path, report: dict, expected: str | None = None):
    """Resolve only the documented sldim/sldim.exe, never arbitrary nested setup."""
    verified_root_setup(destination, report)
    def unique(directory, name, is_directory=False):
        matches = [p for p in directory.iterdir() if p.name.casefold() == name]
        if len(matches) != 1 or matches[0].is_symlink():
            raise ExtractionError("MANAGER_ENGINE_REQUIRED")
        p = matches[0]
        if not (p.is_dir() if is_directory else p.is_file()):
            raise ExtractionError("MANAGER_ENGINE_REQUIRED")
        return p
    engine = unique(unique(destination, "sldim", True), "sldim.exe")
    metadata = analyze_pe(engine)
    if metadata.get("format") != "pe" or metadata.get("architecture") not in {"x86", "x64"}:
        raise ExtractionError("MANAGER_ENGINE_PE_INVALID")
    with engine.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if expected is not None and (not re.fullmatch(r"[a-fA-F0-9]{64}", expected)
                                 or digest != expected.lower()):
        raise ExtractionError("MANAGER_ENGINE_DIGEST_MISMATCH")
    return engine, digest


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--media", required=True, type=Path)
    p.add_argument("--destination", required=True, type=Path)
    p.add_argument("--require-root", action="store_true")
    p.add_argument("--require-manager-engine", action="store_true")
    a = p.parse_args()
    try:
        if a.destination.exists() or a.destination.is_symlink() or a.destination.parent.is_symlink():
            raise ExtractionError("DESTINATION_UNAVAILABLE")
        result = extract(a.media, os.environ.get("SWCOMPAT_INSTALLER_SHA256", ""), a.destination)
        if a.require_root:
            verified_root_setup(a.destination, result)
        if a.require_manager_engine:
            engine, _ = verified_manager_engine(a.destination, result)
            result["manager_engine"] = "DOCUMENTED_SLDIM"
            result["manager_engine_architecture"] = analyze_pe(engine)["architecture"]
        print(json.dumps(result, sort_keys=True))
        return 0
    except ExtractionError as exc:
        print("SWCOMPAT_MANAGER_EXTRACTION=" + str(exc))
        return 1
    except OSError:
        print("SWCOMPAT_MANAGER_EXTRACTION=FAILED")
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
