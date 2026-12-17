"""Read-only local inventory of legitimately obtained SOLIDWORKS installer media.

No execution, network access, registry edits, or uploads. The report excludes
user file paths, unknown file names, raw DLL names and binary contents.
"""
from __future__ import annotations
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import struct
import stat

MAX_FILES = 50000
MAX_DEPTH = 16
MAX_ENTRIES = 100000
PE_READ_LIMIT = 32 * 1024 * 1024

# Published file names from SOLIDWORKS Design 2026 administrative-image docs.
PACKAGE_GROUPS = {
    "vcredist_x64": ("vc_redist.x64.exe",),
    "vcredist_x86": ("vc_redist.x86.exe",),
    "vba71": ("vba71.msi", "vba71_1033.msi"),
    "webview2": ("microsoftedgewebview2runtimeinstallerx64.exe",),
    "swcef": ("cef for solidworks applications.msi",),
    "dotnet481_server": ("ndp481-x86-x64-allos-enu.exe",),
    "wpt": ("wptx64-x86_en-us.msi",),
}

API_FAMILIES = {
    "msi.dll": "windows_installer",
    "ole32.dll": "com_automation", "oleaut32.dll": "com_automation",
    "combase.dll": "com_automation",
    "advapi32.dll": "services_and_registry",
    "sechost.dll": "services_and_registry",
    "mscoree.dll": "managed_runtime", "clr.dll": "managed_runtime",
    "vcruntime140.dll": "c_cpp_runtime",
    "vcruntime140_1.dll": "c_cpp_runtime",
    "msvcp140.dll": "c_cpp_runtime", "ucrtbase.dll": "c_cpp_runtime",
    "winhttp.dll": "networking", "wininet.dll": "networking",
    "ws2_32.dll": "networking",
    "opengl32.dll": "graphics", "d3d11.dll": "graphics",
    "d3d12.dll": "graphics", "dxgi.dll": "graphics",
    "user32.dll": "user_interface", "gdi32.dll": "user_interface",
    "shell32.dll": "shell_integration", "shlwapi.dll": "shell_integration",
    "kernel32.dll": "base_windows_api",
    "kernelbase.dll": "base_windows_api", "ntdll.dll": "base_windows_api",
}


def _u16(data: bytes, position: int) -> int:
    if position < 0 or position + 2 > len(data):
        raise ValueError("Truncated PE header")
    return struct.unpack_from("<H", data, position)[0]


def _u32(data: bytes, position: int) -> int:
    if position < 0 or position + 4 > len(data):
        raise ValueError("Truncated PE header")
    return struct.unpack_from("<I", data, position)[0]


def analyze_pe(path: Path) -> dict:
    """Read bounded PE headers and standard DLL import families only.

    Does not check delay imports, dynamic LoadLibrary calls, or runtime support.
    Unknown import DLL names must never be included in the JSON report.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(PE_READ_LIMIT)
        if len(data) < 64 or data[:2] != b"MZ":
            return {"format": "not_pe"}
        pe = _u32(data, 0x3C)
        if not 64 <= pe <= min(1024 * 1024, len(data) - 24) or data[pe:pe + 4] != b"PE\x00\x00":
            return {"format": "unrecognized_pe"}
        machine, sections_count = _u16(data, pe + 4), _u16(data, pe + 6)
        opt_size, opt = _u16(data, pe + 20), pe + 24
        end_opt = opt + opt_size
        if not 1 <= sections_count <= 96 or opt_size < 2 or end_opt + 40 * sections_count > len(data):
            return {"format": "invalid_pe"}
        magic = _u16(data, opt)
        if magic == 0x20B:
            data_dirs = opt + 112
        elif magic == 0x10B:
            data_dirs = opt + 96
        else:
            return {"format": "unsupported_pe"}
        if ((machine in {0x14C, 0x8664, 0xAA64}) and
                (machine, magic) not in {(0x14C, 0x10B), (0x8664, 0x20B), (0xAA64, 0x20B)}):
            return {"format": "invalid_pe"}
        result = {
            "format": "pe",
            "architecture": {0x8664: "x64", 0x14C: "x86", 0xAA64: "arm64"}.get(machine, "other"),
            "static_import_analysis": "limited",
            "api_families": [],
            "other_imported_dll_count": 0,
        }
        if data_dirs > end_opt:
            return {"format": "invalid_pe"}
        directory_count = _u32(data, data_dirs - 4)
        if directory_count > (end_opt - data_dirs) // 8:
            result["import_table_readable"] = False
            return result
        if directory_count < 2:
            result["import_table_readable"] = True
            return result
        if data_dirs + 16 > end_opt:
            result["import_table_readable"] = False
            return result
        import_rva, import_size = _u32(data, data_dirs + 8), _u32(data, data_dirs + 12)
        sections = []
        for index in range(sections_count):
            section = end_opt + index * 40
            if section + 40 > len(data):
                return {"format": "invalid_pe"}
            sections.append((_u32(data, section + 12), _u32(data, section + 8),
                             _u32(data, section + 20), _u32(data, section + 16)))

        def raw_span(rva: int) -> tuple[int, int] | None:
            matches = []
            for va, virtual_size, raw, raw_size in sections:
                if va <= rva < va + max(virtual_size, raw_size):
                    delta = rva - va
                    if delta >= raw_size:
                        return None
                    position = raw + delta
                    limit = min(raw + raw_size, len(data))
                    if position >= limit:
                        return None
                    matches.append((position, limit))
            return matches[0] if len(matches) == 1 else None

        if not import_rva and not import_size:
            result["import_table_readable"] = True
            return result
        families = set()
        other = 0
        terminated = False
        valid = bool(import_rva and import_size >= 20)
        for i in range(min(512, import_size // 20) if valid else 0):
            span = raw_span(import_rva + i * 20)
            if span is None or span[0] + 20 > span[1]:
                valid = False
                break
            desc = span[0]
            if data[desc:desc + 20] == b"\x00" * 20:
                terminated = True
                break
            name = raw_span(_u32(data, desc + 12))
            if name is None:
                valid = False
                break
            name_offset, name_limit = name
            terminator = data.find(b"\x00", name_offset, min(name_offset + 128, name_limit))
            if terminator <= name_offset:
                valid = False
                break
            dll = data[name_offset:terminator].decode("ascii", errors="replace").casefold()
            family = API_FAMILIES.get(dll)
            if family:
                families.add(family)
            else:
                other += 1
        result["api_families"] = sorted(families)
        result["other_imported_dll_count"] = other
        result["import_table_readable"] = valid and terminated
        return result
    except (OSError, ValueError, struct.error):
        return {"format": "unreadable_or_invalid_pe"}


def package_header(path: Path, extension: str) -> str:
    """Bounded format screening only; no signature or MSI database validation."""
    try:
        with path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            header = stream.read(512)
            if extension == ".msi":
                # Windows Installer databases ordinarily use Compound File
                # Binary format. Matching CFB does not prove this is an MSI.
                if len(header) < 512 or header[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                    return "HEADER_MISMATCH"
                major, order, sector, mini = struct.unpack_from("<HHHH", header, 26)
                if (order != 0xfffe or mini != 6 or (major,sector) not in {(3,9),(4,12)}
                        or size < 2*(1 << sector) or size % (1 << sector)):
                    return "HEADER_MISMATCH"
                return "HEADER_MATCH"
            if extension != ".exe" or len(header)<64 or header[:2]!=b"MZ":
                return "HEADER_MISMATCH"
            offset = struct.unpack_from("<I", header, 60)[0]
            if not 64 <= offset <= 1024*1024 or offset+26>size:
                return "HEADER_MISMATCH"
            stream.seek(offset)
            pe = stream.read(26)
            if len(pe)!=26 or pe[:4]!=b"PE\0\0":
                return "HEADER_MISMATCH"
            machine, sections = struct.unpack_from("<HH",pe,4)
            optional = struct.unpack_from("<H",pe,20)[0]
            magic = struct.unpack_from("<H",pe,24)[0]
            if ((machine,magic) not in {(0x14c,0x10b),(0x8664,0x20b),(0xaa64,0x20b)}
                    or not 1<=sections<=96 or optional<(96 if magic==0x10b else 112)
                    or offset+24+optional+40*sections>size):
                return "HEADER_MISMATCH"
            return "HEADER_MATCH"
    except (OSError, ValueError, struct.error):
        return "UNREADABLE"


def _entry_kind(path: Path) -> str:
    """Classify one stable filesystem entry without following links.
    
    Windows reparse points are conservatively excluded, including junctions.
    OSError deliberately propagates so an inaccessible entry is not mistaken
    for an absent package. This is not protection against concurrent changes.
    """
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) &
        getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    ):
        return "link_or_reparse"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    if stat.S_ISREG(info.st_mode):
        return "regular"
    return "special_file"


def inventory(media: Path, *, max_files: int = MAX_FILES, max_entries: int = MAX_ENTRIES) -> dict:
    """Inventory a local installer executable or extracted directory without following symlinks."""
    if max_files < 1:
        raise ValueError("max_files must be positive")
    if not 1 <= max_entries <= MAX_ENTRIES:
        raise ValueError("max_entries outside bounded scan range")
    media = media.expanduser()
    root_kind = _entry_kind(media)
    if root_kind not in {"regular", "directory"}:
        raise ValueError("Media root must be a regular file or directory, not a link or reparse point")
    media = media.resolve(strict=True)
    count, skipped_symlinks = 0, 0
    omissions: Counter[str] = Counter()
    public_names_found: set[str] = set()
    public_names = {name for names in PACKAGE_GROUPS.values() for name in names}
    headers = {name:Counter() for name in public_names}
    kinds: Counter[str] = Counter()
    root_setup = nested_setup = bootstrapper = False
    setup_file: Path | None = None
    setup_rank = 0
    entrypoint_counts = Counter({1: 0, 2: 0, 3: 0})
    entries_examined = 0
    entries_queued = 1
    one_file = root_kind == "regular"
    queue = [(media, 0)]
    while queue:
        current, depth = queue.pop()
        entries_examined += 1
        try:
            kind = _entry_kind(current)
        except OSError:
            omissions["metadata_error"] += 1
            continue
        if kind == "link_or_reparse":
            skipped_symlinks += 1
            omissions["link_or_reparse"] += 1
            continue
        if kind == "directory":
            if depth >= MAX_DEPTH:
                omissions["depth_limit"] += 1
                continue
            try:
                children = []
                with os.scandir(current) as items:
                    for item in items:
                        if entries_queued >= max_entries:
                            omissions["entry_limit"] += 1
                            break
                        children.append(Path(item.path))
                        entries_queued += 1
            except OSError:
                omissions["directory_error"] += 1
            queue.extend((child, depth + 1) for child in sorted(
                children, key=lambda p: (p.name.casefold(), p.name), reverse=True))
            continue
        if kind != "regular":
            omissions["special_file"] += 1
            continue
        if count >= max_files:
            omissions["file_limit"] += 1
            break
        count += 1
        extension = current.suffix.casefold()
        kinds[extension if extension in (".exe", ".dll", ".msi", ".cab", ".xml", ".zip")
              else "other"] += 1
        name = current.name.casefold()
        if name in public_names:
            public_names_found.add(name)
            headers[name][package_header(current,extension)] += 1
        if name == "setup.exe":
            if one_file or current.parent == media:
                root_setup = True
                rank = 3
            else:
                nested_setup = True
                rank = 2
        elif name == "solidworkssetup.exe":
            bootstrapper = True
            rank = 1
        else:
            rank = 0
        if rank:
            entrypoint_counts[rank] += 1
        if rank > setup_rank:
            setup_rank, setup_file = rank, current
        elif rank and rank == setup_rank:
            setup_file = None
    incomplete = bool(omissions)
    return {
        "schema": 1,
        "reference_product": "SOLIDWORKS Design 2026",
        "input_kind": "single_file" if one_file else "directory",
        "files_examined": count,
        "entries_examined": entries_examined,
        "selected_entrypoint_kind": ("ambiguous" if setup_rank and entrypoint_counts[setup_rank] > 1 else
                                    {0: "not_observed", 1: "bootstrapper",
                                     2: "nested_setup", 3: "root_setup"}[setup_rank]),
        "entrypoint_selection_status": ("INCOMPLETE_SCAN" if incomplete else
            "AMBIGUOUS" if setup_rank and entrypoint_counts[setup_rank] > 1 else
            "UNIQUE_OBSERVED" if setup_rank else "NOT_OBSERVED"),
        "entrypoint_counts": {"bootstrapper": entrypoint_counts[1],
                              "nested_setup": entrypoint_counts[2],
                              "root_setup": entrypoint_counts[3]},
        "extension_counts": dict(sorted(kinds.items())),
        "scan_incomplete": incomplete,
        "scan_omissions": {reason: omissions[reason] for reason in (
            "metadata_error", "directory_error", "link_or_reparse",
            "special_file", "depth_limit", "entry_limit", "file_limit")},
        "symlinks_skipped": skipped_symlinks,
        "entrypoints": {
            "root_setup_observed": root_setup,
            "nested_setup_observed": nested_setup,
            "bootstrapper_observed": bootstrapper,
        },
        "package_indicators": {
            component: {"observed": any(name in public_names_found for name in filenames),
                        "all_public_filenames_observed": all(name in public_names_found for name in filenames),
                        "observed_public_filenames": [name for name in filenames if name in public_names_found],
                        "expected_public_filenames": list(filenames),
                        "header_screening": {
                            name: {state:headers[name][state] for state in
                                   ("HEADER_MATCH","HEADER_MISMATCH","UNREADABLE")}
                            for name in filenames},
                        "all_public_filenames_have_matching_header": all(
                            headers[name]["HEADER_MATCH"]>0 for name in filenames),
                        "header_screening_scope": "PARTIAL_SCAN" if incomplete else "SCANNED_REGULAR_FILES"}
            for component, filenames in PACKAGE_GROUPS.items()
        },
        "entrypoint_pe": ({"format": "incomplete_scan"} if incomplete else
                          {"format": "ambiguous"} if setup_rank and entrypoint_counts[setup_rank] > 1 else
                          analyze_pe(setup_file) if setup_file else {"format": "not_observed"}),
        "interpretation": [
            "Read-only local media inventory; no SOLIDWORKS installation or compatibility test.",
            "Unobserved files might be downloaded later or omitted from partial media.",
            "Skipped links, special entries, enumeration errors and scan limits make selection incomplete.",
            "Omission counts describe scan events, not the number of files omitted.",
            "Package header matches are format hints only, not authenticity, validity or completeness.",
            "Use SOLIDWORKS Installation Manager; do not manually install component MSI files.",
            "PE imports are limited static indicators, not complete Windows API requirements.",
            "Report excludes paths, unknown file names, binary contents and licensing data.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline SOLIDWORKS media inventory, no execution")
    parser.add_argument("--media", type=Path, required=True,
                        help="Authorized local setup EXE or extracted installer directory")
    parser.add_argument("--output", type=Path, required=True, help="Sanitized JSON report")
    parser.add_argument("--max-files", type=int, default=MAX_FILES)
    args = parser.parse_args(argv)
    try:
        source = args.media.expanduser()
        source_kind = _entry_kind(source)
        if source_kind not in {"regular", "directory"}:
            parser.error("Media root must be a regular file or directory, not a link or reparse point")
        source = source.resolve(strict=True)
        output = args.output.expanduser().resolve(strict=False)
        if source.is_dir() and (output == source or source in output.parents):
            parser.error("Report output must be outside the read-only installation media directory")
        if source.is_file() and output == source:
            parser.error("Report output cannot overwrite installation media")
        report = inventory(source, max_files=args.max_files)
    except (OSError, ValueError):
        parser.error("Media inventory failed")
    # Never overwrite an existing file: a path outside media may be a hardlink
    # to an original package. Exclusive creation also rejects existing symlinks.
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("x", encoding="utf-8") as handle:
            handle.write(json.dumps(report, indent=2) + "\n")
    except OSError:
        parser.error("Cannot create new sanitized report; choose an unused output path")
    print("SOLIDWORKS media preflight: completed (no installation attempted)")
    print("Files examined:", report["files_examined"])
    print("Root setup.exe observed:", report["entrypoints"]["root_setup_observed"])
    print("Scan incomplete:", report["scan_incomplete"])
    print("Sanitized report written")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
