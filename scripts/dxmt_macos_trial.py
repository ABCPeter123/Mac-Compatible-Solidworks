"""Install authenticated DXMT into a runner-private Wine engine only."""
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tarfile
import zipfile
import stat
from scripts.installer_media_preflight import analyze_pe
from scripts.netfx481_trial import validate_prefix

DEV_DIGEST = "a2414712c02a77b990e1a2fc998d6520e4b35c0015fd8e717c24eeef279bfa1a"
DIGEST = "8f260e36b5739e68f3bad613381441385c4dc7b85b78ba8de653d5a6a264529d"
EXPECTED = {("x86_64-windows", name) for name in
            ("d3d11.dll", "dxgi.dll", "d3d10core.dll", "winemetal.dll")}
EXPECTED.add(("x86_64-unix", "winemetal.so"))


def main():
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    prefix = root/"netfx40-msxml3-prefix"
    validate_prefix(prefix)
    engine = root/"msxml3-wine-build"/"wiage"
    if prefix.is_symlink() or engine.is_symlink() or engine.resolve() != engine:
        raise ValueError("Require isolated engine and prefix")
    development = os.environ.get("SWCOMPAT_DXMT_DEVELOPMENT") == "1"
    archive = root/("dxmt-dev.zip" if development else "dxmt.tar.gz")
    if archive.is_symlink() or not archive.is_file():
        raise ValueError("Require regular pinned DXMT package")
    with archive.open("rb") as src:
        if hashlib.file_digest(src, "sha256").hexdigest() != (DEV_DIGEST if development else DIGEST):
            raise ValueError("DXMT digest mismatch")
    staged = root/"dxmt-staged"
    if staged.exists() or staged.is_symlink():
        raise ValueError("Fresh DXMT staging required")
    with (zipfile.ZipFile(archive) if development else tarfile.open(archive, "r:gz")) as package:
        selected = {}
        for item in (package.infolist() if development else package):
            p = PurePosixPath(item.filename if development else item.name)
            if p.is_absolute() or ".." in p.parts or "\\" in str(p):
                raise ValueError("Unsafe archive path")
            key = tuple(p.parts[-2:])
            if key not in EXPECTED:
                continue
            size = item.file_size if development else item.size
            regular = (not item.is_dir() and not stat.S_ISLNK(item.external_attr >> 16)) if development else item.isfile()
            if not regular or key in selected or not 1024 <= size <= 128*1024*1024:
                raise ValueError("Unexpected DXMT library")
            selected[key] = item
        if set(selected) != EXPECTED:
            print("Expected DXMT files located:", len(selected), "of", len(EXPECTED))
            raise ValueError("Incomplete DXMT package layout")
        for (arch, name), item in selected.items():
            target = staged/arch/name
            target.parent.mkdir(parents=True, exist_ok=True)
            with (package.open(item) if development else package.extractfile(item)) as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            if target.stat().st_size != (item.file_size if development else item.size):
                raise ValueError("Incomplete DXMT file")
            if arch.endswith("windows") and analyze_pe(target).get("architecture") != "x64":
                raise ValueError("DXMT PE architecture mismatch")
    subprocess.run(["lipo", str(staged/"x86_64-unix/winemetal.so"), "-verify_arch", "x86_64"],
                   check=True)
    # The built-in PE/Unix thunk pair must be loaded from the same engine.
    # Keep the original built-in graphics libraries and any prefix copies.
    moves = []
    for arch, name in sorted(EXPECTED):
        dest = engine/"lib/wine"/arch/name
        moves.append((staged/arch/name, dest))
        if arch.endswith("windows"):
            moves.append((staged/arch/name, prefix/"drive_c/windows/system32"/name))
    for src, dest in moves:
        owner = engine if dest.is_relative_to(engine) else prefix
        backup = dest.with_name(dest.name+".swcompat-original")
        if (not dest.parent.is_dir() or not dest.parent.resolve().is_relative_to(owner)
                or backup.exists() or backup.is_symlink()
                or (dest.exists() and not dest.is_file())):
            raise ValueError("Unexpected private DXMT destination")
    for src, dest in moves:
        if dest.exists() or dest.is_symlink():
            dest.rename(dest.with_name(dest.name+".swcompat-original"))
        shutil.copyfile(src,dest)
    print("Authenticated DXMT", "development faa73e4" if development else "v0.80", "built-in PE and Unix Metal bridge staged")


if __name__ == "__main__":
    main()
