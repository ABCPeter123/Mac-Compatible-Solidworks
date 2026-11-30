#!/bin/bash
# Build a source-level DXGI factory replacement only. No executable patching.
set -euo pipefail
root="$(cd "$RUNNER_TEMP" && pwd -P)"
local="$(pwd -P)"
source="$root/dxmt-factory-source"
build="$root/dxmt-factory-build"
engine="$root/msxml3-wine-build/wiage"
winebuild="$root/wiage-dxmt-build/tools/winebuild/winebuild"
test -x "$winebuild"
test ! -e "$source" && test ! -e "$build"
git init "$source"
git -C "$source" remote add origin https://github.com/3Shain/dxmt.git
git -C "$source" fetch --depth 1 origin faa73e4a0686e432ce5d3bb99a02b5363d76885c
git -C "$source" checkout --detach FETCH_HEAD
test "$(git -C "$source" rev-parse HEAD)" = faa73e4a0686e432ce5d3bb99a02b5363d76885c
git -C "$source" submodule update --init --recursive --depth 1
git -C "$source" submodule status --recursive | grep -E '^[+-U]' && exit 1 || true
python3 scripts/patch_dxmt_composition_factory.py "$source" "$local"
python3 -m pip install 'meson==1.10.0' 'pefile==2024.8.26' 'ninja==1.13.0'
mkdir "$source/swcompat-imports"
python3 - "$root" "$source" <<'PY'
import hashlib, pathlib, re, sys, pefile
root, source = map(pathlib.Path,sys.argv[1:])
dll = root/"dxmt-staged/x86_64-windows/winemetal.dll"
pe=pefile.PE(str(dll))
assert pe.FILE_HEADER.Machine==0x8664
symbols=pe.DIRECTORY_ENTRY_EXPORT.symbols
assert symbols and len(symbols)<4096
names=[x.name.decode("ascii") for x in symbols if x.name]
assert len(names)==len(symbols) and len(names)==len(set(names))
assert all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_@]*",name) for name in names)
(source/"swcompat-imports/winemetal.def").write_text("LIBRARY winemetal.dll\nEXPORTS\n"+"\n".join(names)+"\n")
print("Authenticated winemetal named import count:",len(names))
PY
x86_64-w64-mingw32-dlltool -m i386:x86-64 -d "$source/swcompat-imports/winemetal.def" \
  -l "$source/swcompat-imports/libwinemetal.a"
# This target still requires the upstream Metal helper shader. No shader
# compiler or shader compilation bypass is substituted.
xcrun --find metal
xcrun --find metallib
(
 cd "$source"
 meson setup --cross-file build-win64.txt -Dwine_build_path="$root/wiage-dxmt-build" \
   -Denable_nvapi=false -Denable_nvngx=false -Denable_d3d12=false -Dwine_builtin_dll=true \
   --buildtype release "$build"
 meson compile -C "$build" dxgi -j 4
)
dll="$build/src/dxgi/dxgi.dll"
test -f "$dll"
"$winebuild" --builtin "$dll"
python3 - "$root" "$dll" <<'PY'
import hashlib, os, pathlib, shutil, sys, pefile
from scripts.netfx481_trial import validate_prefix
root, source = map(pathlib.Path,sys.argv[1:])
prefix=root/"netfx40-msxml3-prefix"
validate_prefix(prefix)
staged=root/"dxmt-staged/x86_64-windows/dxgi.dll"
old=pefile.PE(str(staged));new=pefile.PE(str(source))
assert new.FILE_HEADER.Machine==old.FILE_HEADER.Machine==0x8664
def exports(pe):
    return {(s.ordinal,s.name) for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
assert exports(new)==exports(old), "DXGI export ABI changed"
def digest(path):
    with path.open("rb") as stream:return hashlib.file_digest(stream,"sha256").hexdigest()
original=digest(staged)
expected=digest(source)
targets=[root/"msxml3-wine-build/wiage/lib/wine/x86_64-windows/dxgi.dll",prefix/"drive_c/windows/system32/dxgi.dll"]
backups=[p.with_name(p.name+".swcompat-dxmt-original") for p in targets]
for target,backup in zip(targets,backups):
    assert target.is_file() and not target.is_symlink() and not backup.exists() and not backup.is_symlink()
    assert digest(target)==original,"Original DXMT file mismatch"
moved=[]
try:
    for target,backup in zip(targets,backups):
        target.rename(backup)
        moved.append((target,backup))
        with source.open("rb") as i,target.open("xb") as o:shutil.copyfileobj(i,o)
        assert digest(target)==expected
except BaseException:
    for target,backup in reversed(moved):
        target.unlink(missing_ok=True);backup.rename(target)
    raise
print("Source-built DXGI factory installed; original export ABI and prefix digest verified")
PY
