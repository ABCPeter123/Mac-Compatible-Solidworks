"""Read-only direct PE import readiness for a verified extracted root.

No LoadLibrary, execution, registry changes or private DLL names in reports.
Presence is not loader success: API sets, SxS, delay loads, KnownDLLs, runtime
search paths and transitive imports are outside this static diagnostic.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
import re
import struct

MAX_PE = 32 * 1024 * 1024
MAX_IMPORTS = 512
DLL_NAME = re.compile(rb"[A-Za-z0-9_.-]{1,120}\.dll", re.I)

class InvalidPE(ValueError):
    pass

def direct_imports(path: Path):
    if path.is_symlink() or not path.is_file():
        raise InvalidPE("PE_FILE")
    with path.open("rb") as f:
        data = f.read(MAX_PE)
    def u16(p):
        return struct.unpack_from("<H",data,p)[0]
    def u32(p):
        return struct.unpack_from("<I",data,p)[0]
    try:
        if data[:2] != b"MZ":
            raise InvalidPE("PE_HEADER")
        pe = u32(0x3c)
        if pe < 64 or data[pe:pe+4] != b"PE\0\0":
            raise InvalidPE("PE_HEADER")
        machine = u16(pe+4)
        opt = pe+24
        end = opt+u16(pe+20)
        n = u16(pe+6)
        if not 1 <= n <= 96 or end+n*40 > len(data):
            raise InvalidPE("PE_SECTIONS")
        magic = u16(opt)
        if (machine,magic) not in ((0x14c,0x10b),(0x8664,0x20b)):
            raise InvalidPE("PE_ARCH")
        dirs = opt+(96 if magic == 0x10b else 112)
        if dirs+16 > end or u32(dirs-4) < 2:
            raise InvalidPE("PE_DIRECTORY")
        sections = []
        for i in range(n):
            s = end+40*i
            sections.append((u32(s+12),u32(s+16),u32(s+20)))
        def locate(rva,size):
            matches = [raw+rva-va for va,length,raw in sections
                       if va <= rva and rva-va+size <= length]
            if len(matches) != 1 or matches[0]+size > len(data):
                raise InvalidPE("PE_RVA")
            return matches[0]
        rva, length = u32(dirs+8),u32(dirs+12)
        if not rva and not length:
            return machine,set()
        if not rva or length < 20:
            raise InvalidPE("PE_IMPORTS")
        names=set()
        for i in range(min(MAX_IMPORTS+1,length//20)):
            pos=locate(rva+i*20,20)
            if data[pos:pos+20] == bytes(20):
                return machine,names
            if i == MAX_IMPORTS:
                break
            name_rva=u32(pos+12)
            raw=bytearray()
            for j in range(125):
                byte=data[locate(name_rva+j,1)]
                if not byte:
                    break
                raw.append(byte)
            if not DLL_NAME.fullmatch(raw):
                raise InvalidPE("PE_IMPORT_NAME")
            names.add(raw.decode("ascii").casefold())
        raise InvalidPE("PE_IMPORT_TERMINATOR")
    except (struct.error,IndexError,OverflowError):
        raise InvalidPE("PE_TRUNCATED") from None

def category(name):
    if name.startswith(("api-ms-win-","ext-ms-win-")):
        return "API_SET"
    if name.startswith(("msvcp","msvcr","vcruntime","ucrtbase","concrt","mfc")):
        return "C_CPP_RUNTIME"
    if name in {"mscoree.dll","clr.dll","mscorwks.dll"}:
        return "MANAGED_RUNTIME"
    if name in {"kernel32.dll","kernelbase.dll","ntdll.dll","user32.dll","gdi32.dll",
                "advapi32.dll","ole32.dll","oleaut32.dll","combase.dll","shell32.dll",
                "shlwapi.dll","version.dll","rpcrt4.dll","comctl32.dll","msi.dll",
                "wininet.dll","winhttp.dll","ws2_32.dll","crypt32.dll","secur32.dll",
                "setupapi.dll","bcrypt.dll","imm32.dll","uxtheme.dll","dwmapi.dll",
                "oleacc.dll","d3d11.dll","dxgi.dll","opengl32.dll"}:
        return "WINDOWS_API"
    return "OTHER"

def file_index(directory):
    if directory.is_symlink() or not directory.is_dir():
        raise InvalidPE("DIRECTORY")
    index={}
    for i,p in enumerate(directory.iterdir()):
        if i >= 20000:
            raise InvalidPE("ENTRY_LIMIT")
        if p.suffix.casefold() != ".dll":
            continue
        key=p.name.casefold()
        if key in index:
            raise InvalidPE("AMBIGUOUS_DLL")
        index[key]=p
    return index

def machine_of(path):
    if path.is_symlink() or not path.is_file():
        return None
    try:
        with path.open("rb") as f:
            head=f.read(64)
            if len(head)!=64 or head[:2]!=b"MZ":
                return None
            pos=struct.unpack_from("<I",head,0x3c)[0]
            if not 64 <= pos <= MAX_PE-6:
                return None
            f.seek(pos)
            header=f.read(6)
            if len(header)==6 and header[:4]==b"PE\0\0":
                return struct.unpack_from("<H",header,4)[0]
    except OSError:
        pass
    return None

def readiness(setup: Path, prefix: Path):
    machine,names=direct_imports(setup)
    app=file_index(setup.parent)
    system=file_index(prefix/"drive_c/windows"/("syswow64" if machine==0x14c else "system32"))
    result=Counter()
    unresolved=Counter()
    for name in sorted(names):
        family=category(name)
        if family=="API_SET":
            result["api_set_deferred"]+=1
            continue
        selected=app.get(name)
        location="app"
        if selected is None:
            selected=system.get(name)
            location="system"
        if selected is None:
            result["not_observed"]+=1
            unresolved[family]+=1
        elif machine_of(selected)!=machine:
            result["architecture_unverified"]+=1
            unresolved[family]+=1
        else:
            result[location+"_matching_machine"]+=1
    return {"schema":1,"status":"STATIC_ONLY","architecture":"x86" if machine==0x14c else "x64",
            "unique_direct_imports":len(names),
            "locations":{k:result[k] for k in ("app_matching_machine","system_matching_machine",
                "api_set_deferred","not_observed","architecture_unverified")},
            "unresolved_families":{k:unresolved[k] for k in ("C_CPP_RUNTIME","MANAGED_RUNTIME","WINDOWS_API","OTHER")},
            "loader_verified":False}
