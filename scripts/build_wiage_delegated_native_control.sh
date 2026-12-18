#!/bin/bash
# Build only a disposable matched ntdll and wineserver for the private control.
set -euo pipefail
root="$(cd "$RUNNER_TEMP" && pwd -P)"
src="$root/wiage-delegated-source"
build="$root/wiage-delegated-build"
engine="$root/delegated-native-engine/wiage"
test -d "$engine" && test ! -e "$src" && test ! -e "$build"
git init "$src"
git -C "$src" remote add origin https://github.com/dttdrv/wiage.git
git -C "$src" fetch --depth 1 origin f72bc6d08d6239b9c831454a8b3dca0251c0c1f3
git -C "$src" checkout --detach FETCH_HEAD
test "$(git -C "$src" rev-parse HEAD)" = f72bc6d08d6239b9c831454a8b3dca0251c0c1f3
python3 scripts/patch_wiage_synthetic_child_identity.py "$src"
python3 scripts/patch_wiage_delegated_identity.py "$src"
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
  --without-inotify --without-capi --without-v4l2 ac_cv_func_pipe2=no \
  >configure.log 2>&1 || { tail -80 configure.log; exit 1; }
 make -j"$(sysctl -n hw.ncpu)" dlls/ntdll/ntdll.so server/wineserver \
  >make.log 2>&1 || { tail -120 make.log; exit 1; }
)
lipo "$build/dlls/ntdll/ntdll.so" -verify_arch x86_64
lipo "$build/server/wineserver" -verify_arch x86_64
python3 - "$build" "$engine" <<'PY'
from pathlib import Path
import sys
from scripts.install_wiage_matched_components import install_set, digest
build, engine = map(Path, sys.argv[1:])
pairs = [(build/"dlls/ntdll/ntdll.so", engine/"lib/wine/x86_64-unix/ntdll.so"),
         (build/"server/wineserver", engine/"bin/wineserver")]
install_set([(src, dst, engine, False) for src, dst in pairs])
if any(digest(src) != digest(dst) for src, dst in pairs):
    raise SystemExit("Component identity mismatch")
print("SWCOMPAT_DELEGATED_NATIVE_BUILD=PASS")
PY
