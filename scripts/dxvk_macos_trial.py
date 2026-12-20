"""Test checksum-pinned macOS DXVK in a fresh, private Wine graphics session."""
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile
from scripts.netfx481_trial import validate_prefix

DIGEST = "810b1e5caf8ce975b784fae866a130ad23fa0ea233b0e5609cbc4a45f3ef6f00"
NAMES = {"d3d11.dll", "dxgi.dll", "d3d10core.dll"}


def prepare(archive: Path, destination: Path):
    if archive.is_symlink() or not archive.is_file() or destination.exists():
        raise ValueError("Require fresh private DXVK staging")
    with archive.open("rb") as src:
        if hashlib.file_digest(src, "sha256").hexdigest() != DIGEST:
            raise ValueError("DXVK archive digest mismatch")
    with tarfile.open(archive, "r:gz") as tar:
        selected = {}
        for item in tar:
            p = PurePosixPath(item.name)
            if p.is_absolute() or ".." in p.parts:
                raise ValueError("Unsafe archive")
            if p.name.lower() not in NAMES or not item.isfile() or not any(x in ("x64", "x86_64") for x in p.parts):
                continue
            name = p.name.lower()
            if name in selected or not 1024 <= item.size <= 32*1024*1024:
                raise ValueError("Unexpected DXVK DLL")
            selected[name] = item
        if set(selected) != NAMES:
            raise ValueError("Missing DXVK x64 files")
        destination.mkdir(parents=True)
        for name, item in selected.items():
            with tar.extractfile(item) as src, (destination/name).open("xb") as out:
                shutil.copyfileobj(src, out)
            from scripts.installer_media_preflight import analyze_pe
            if analyze_pe(destination/name).get("architecture") != "x64":
                raise ValueError("DXVK DLL architecture mismatch")


def main():
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    prefix = root/"netfx40-msxml3-prefix"
    validate_prefix(prefix)
    if prefix.is_symlink() or prefix.resolve() != prefix:
        raise ValueError("Disposable graphics prefix required")
    dst = root/"dxvk-macos-staged"
    prepare(root/"dxvk-macos.tar.gz", dst)
    system = prefix/"drive_c/windows/system32"
    if not system.is_dir() or not system.resolve().is_relative_to(prefix):
        raise ValueError("Private system32 required")
    for name in sorted(NAMES):
        target = system/name
        backup = system/(name+".swcompat-original")
        if backup.exists() or backup.is_symlink() or not target.is_file():
            raise ValueError("Unexpected existing DLL state")
    for name in sorted(NAMES):
        target = system/name
        target.rename(system/(name+".swcompat-original"))
        shutil.copyfile(dst/name,target)
    print("Verified x64 DXVK files installed in disposable prefix")


if __name__ == "__main__":
    main()
