#!/bin/bash
# Rebuild the selected matched components against the exact pinned Wiage source.
set -euo pipefail
root="$(cd "$RUNNER_TEMP" && pwd -P)"
src="$root/wiage-dxmt-source"
build="$root/wiage-dxmt-build"
engine="$root/msxml3-wine-build/wiage"
test ! -e "$src" && test ! -e "$build"
git init "$src"
git -C "$src" remote add origin https://github.com/dttdrv/wiage.git
git -C "$src" fetch --depth 1 origin f72bc6d08d6239b9c831454a8b3dca0251c0c1f3
git -C "$src" checkout --detach FETCH_HEAD
test "$(git -C "$src" rev-parse HEAD)" = f72bc6d08d6239b9c831454a8b3dca0251c0c1f3
cp patches/wiage-dxmt-window-bridge.c "$src/dlls/winemac.drv/swcompat_dxmt.c"
python3 - "$src" <<'PY'
from pathlib import Path
import sys
root=Path(sys.argv[1])/"dlls/winemac.drv"
p=root/"Makefile.in"
s=p.read_text()
anchor="SOURCES = " + chr(92) + "\n"
assert s.count(anchor)==1
p.write_text(s.replace(anchor,anchor+"\tswcompat_dxmt.c "+chr(92)+"\n"))
p=root/"window.c"
s=p.read_text()
anchor="surface = client_surface_create(sizeof(*surface), &macdrv_client_surface_funcs, hwnd);"
assert s.count(anchor)==1
p.write_text(s.replace(anchor,anchor+"\n    if (!surface) return NULL;"))
PY
if [ "${SWCOMPAT_BUILD_DCOMP_SURFACE:-0}" = 1 ]; then
  python3 scripts/patch_wiage_dcomp_surface.py "$src"
  if [ "${SWCOMPAT_BUILD_CHILD_TRANSFER:-0}" = 1 ]; then
    python3 -m scripts.patch_wiage_child_transfer "$src"
    python3 -m scripts.patch_wiage_frame_server "$src"
  fi
fi
brew install bison flex mingw-w64
export PATH="$(brew --prefix bison)/bin:$(brew --prefix flex)/bin:$PATH"
export MACOSX_DEPLOYMENT_TARGET=26.0
mkdir "$build"
(
 cd "$build"
 "$src/configure" --host=x86_64-apple-darwin --enable-archs=i386,x86_64 \
  --disable-tests CC="clang -arch x86_64" CXX="clang++ -arch x86_64" OBJC="clang -arch x86_64" \
  --without-x --without-wayland --without-freetype --without-fontconfig --without-gstreamer \
  --without-sdl --without-gnutls --without-cups --without-sane --without-gphoto \
  --without-ffmpeg --without-krb5 --without-netapi --without-pcap --without-usb \
  --without-inotify --without-capi --without-v4l2 \
  ac_cv_func_pipe2=no >configure.log 2>&1 || { tail -80 configure.log; exit 1; }
 targets=(dlls/winemac.drv/winemac.so)
 if [ "${SWCOMPAT_BUILD_CHILD_TRANSFER:-0}" = 1 ]; then targets+=(server/wineserver dlls/win32u/win32u.so); fi
 if [ "${SWCOMPAT_BUILD_DCOMP_SURFACE:-0}" = 1 ]; then targets+=(dlls/dcomp/x86_64-windows/dcomp.dll); fi
 make -j"$(sysctl -n hw.ncpu)" "${targets[@]}" >make.log 2>&1 || { tail -120 make.log; exit 1; }
)
# Validate every native build product before replacing any component.
if [ "${SWCOMPAT_BUILD_CHILD_TRANSFER:-0}" = 1 ]; then
  test -x "$build/server/wineserver"
  lipo "$build/server/wineserver" -verify_arch x86_64
  lipo "$build/dlls/win32u/win32u.so" -verify_arch x86_64
fi
driver="$build/dlls/winemac.drv/winemac.so"
test -f "$driver"
lipo "$driver" -verify_arch x86_64
nm -gU "$driver" | grep ' _macdrv_functions$'
# Caller has quiesced its private prefix. Stage all matched components,
# including the prefix DComp copy when present, before moving originals.
python3 -m scripts.install_wiage_matched_components
