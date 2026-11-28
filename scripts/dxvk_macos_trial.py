"""Test a matched, checksum-pinned macOS DXVK and MoltenVK pair in private CI."""
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tarfile
from scripts.netfx481_trial import validate_prefix
from scripts.magevk_backend_trial import wire_loader
from scripts.installer_media_preflight import analyze_pe

DXVK_DIGEST = "793a0f002585f483351e45f1d4ead23115c1e8ae04a75b0c1c1b1dba6c689666"
MVK_DIGEST = "ba66e8b8ffb94b1553cf9eff1a92c32cac4e3331ab998bcff20b08f896693309"
NAMES = {"d3d11.dll", "dxgi.dll", "d3d10core.dll"}


def unpack(archive: Path, destination: Path, names: set[str], digest: str):
    if archive.is_symlink() or not archive.is_file() or destination.exists():
        raise ValueError("Require regular archive and fresh staging")
    with archive.open("rb") as src:
        if hashlib.file_digest(src, "sha256").hexdigest() != digest:
            raise ValueError("Archive digest mismatch")
    # Python 3.12 does not support zstd tarfiles directly. Use zstd only
    # after authenticating the compressed bytes; never unpack member paths.
    expanded = archive.with_suffix(".verified.tar")
    if expanded.exists() or expanded.is_symlink():
        raise ValueError("Unexpected existing temporary tar")
    try:
        subprocess.run(["zstd", "-d", "--quiet", "-o", str(expanded), str(archive)],
                       check=True, timeout=60)
        if expanded.stat().st_size > 256*1024*1024:
            raise ValueError("Oversized release tar")
        with tarfile.open(expanded, "r:") as tar:
            selected = {}
            for item in tar:
                p = PurePosixPath(item.name)
                if p.is_absolute() or ".." in p.parts:
                    raise ValueError("Unsafe archive")
                if p.name not in names or not item.isfile():
                    continue
                if p.name in selected or not 1024 <= item.size <= 128*1024*1024:
                    raise ValueError("Unexpected release library")
                selected[p.name] = item
            if set(selected) != names:
                raise ValueError("Missing expected release libraries")
            destination.mkdir(parents=True)
            for name, item in selected.items():
                with tar.extractfile(item) as src, (destination/name).open("xb") as out:
                    shutil.copyfileobj(src, out)
                if (destination/name).stat().st_size != item.size:
                    raise ValueError("Incomplete library")
    finally:
        expanded.unlink(missing_ok=True)


def main():
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    prefix = root/"netfx40-msxml3-prefix"
    validate_prefix(prefix)
    if prefix.is_symlink() or prefix.resolve() != prefix:
        raise ValueError("Disposable graphics prefix required")
    dst = root/"dxvk-macos-staged"
    mvk = root/"dxvk-moltenvk-staged"
    unpack(root/"dxvk-macos.tar.zst", dst, NAMES, DXVK_DIGEST)
    unpack(root/"dxvk-moltenvk.tar.zst", mvk, {"libMoltenVK.dylib"}, MVK_DIGEST)
    for name in NAMES:
        if analyze_pe(dst/name).get("architecture") != "x64":
            raise ValueError("DXVK DLL architecture mismatch")
    lib = mvk/"libMoltenVK.dylib"
    subprocess.run(["lipo", str(lib), "-verify_arch", "x86_64"], check=True)
    engine = root/"msxml3-wine-build"/"wiage"
    if engine.is_symlink() or engine.resolve() != engine:
        raise ValueError("Private engine required")
    system = prefix/"drive_c/windows/system32"
    if not system.is_dir() or not system.resolve().is_relative_to(prefix):
        raise ValueError("Private system32 required")
    for name in sorted(NAMES):
        target = system/name
        backup = system/(name+".swcompat-original")
        if backup.exists() or backup.is_symlink() or not target.is_file():
            raise ValueError("Unexpected existing DLL state")
    wire_loader(engine, lib)
    for name in sorted(NAMES):
        target = system/name
        target.rename(system/(name+".swcompat-original"))
        shutil.copyfile(dst/name,target)
    print("Verified matched x64 DXVK 3.1.1-macos.5 and MoltenVK installed in disposable CI")


if __name__ == "__main__":
    main()
