#!/bin/bash
# Compile a narrowly scoped Unix thunk adapter, leaving upstream shader
# compiler and every other original function unchanged.
set -euo pipefail
root="$(cd "$RUNNER_TEMP" && pwd -P)"
engine="$root/msxml3-wine-build/wiage/lib/wine/x86_64-unix"
source="$root/dxmt-iosurface-source"
test ! -e "$source"
git init "$source"
git -C "$source" remote add origin https://github.com/3Shain/dxmt.git
git -C "$source" fetch --depth 1 origin faa73e4a0686e432ce5d3bb99a02b5363d76885c
git -C "$source" checkout --detach FETCH_HEAD
test "$(git -C "$source" rev-parse HEAD)" = faa73e4a0686e432ce5d3bb99a02b5363d76885c
python3 - "$source" <<'PY'
from pathlib import Path
import re,sys
root=Path(sys.argv[1])
s=(root/"src/winemetal/unix/winemetal_unix.c").read_text()
tables=re.findall(r"const void \*(__wine_unix_call\w*)\[\] = \{([\s\S]*?)\n\};",s)
assert [n for n,_ in tables]==["__wine_unix_call_funcs","__wine_unix_call_wow64_funcs"]
for _,body in tables:
    entries=[e.strip() for e in body.split(",") if e.strip()]
    assert len(entries)==146 and entries[120]=="&_MTLDevice_newSharedTexture"
    assert [i for i,x in enumerate(entries) if x=="NULL"]==[83]
(root/"swcompat_thunk_layout.h").write_text(
    "#define SWCOMPAT_THUNK_COUNT 146\n#define SWCOMPAT_THUNK_SHARED_TEXTURE 120\n#define SWCOMPAT_THUNK_RESERVED 83\n")
PY
# Original is already verified by dxmt_macos_trial's exact archive digest.
original="$engine/winemetal.so"
backup="$engine/winemetal.swcompat-upstream.so"
test -f "$original" && test ! -L "$original" && test ! -e "$backup"
lipo "$original" -verify_arch x86_64
nm -gU "$original" | grep ' ___wine_unix_call_funcs$'
nm -gU "$original" | grep ' ___wine_unix_call_wow64_funcs$'
xcrun clang -arch x86_64 -std=gnu2x -dynamiclib -fno-objc-arc -O2 \
  -I"$source/src/winemetal" -I"$source" \
  -framework Foundation -framework Metal -framework IOSurface \
  -Wl,-install_name,@rpath/winemetal-swcompat.so \
  patches/dxmt-iosurface-unix-bridge.m -o "$root/winemetal-swcompat.so"
lipo "$root/winemetal-swcompat.so" -verify_arch x86_64
nm -gU "$root/winemetal-swcompat.so" | grep ' ___wine_unix_call_funcs$'
nm -gU "$root/winemetal-swcompat.so" | grep ' ___wine_unix_call_wow64_funcs$'
mv "$original" "$backup"
if ! cp "$root/winemetal-swcompat.so" "$original"; then
  rm -f "$original"
  mv "$backup" "$original"
  exit 1
fi
echo "Version-pinned DXMT IOSurface Unix thunk adapter installed"
