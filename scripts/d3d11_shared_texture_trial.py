"""Isolated cross-process shared texture differential; no HWND or private media."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

from scripts.dxmt_macos_trial import main as install_dxmt
from scripts.netfx481_trial import validate_prefix, wineboot_restart
from scripts.netfx40_legacy import _terminate_private_setup_wineserver

MARKER = re.compile(r"SWCOMPAT_SHARED_(?:(?:PARENT_DEVICE|CREATE_TEXTURE|RESOURCE1|PARENT_MUTEX|CREATE_HANDLE|PARENT_ACQUIRE|PARENT_RELEASE|SECOND_DEVICE|SECOND_OPEN|SECOND_MUTEX|SECOND_ACQUIRE|SECOND_RELEASE|CHILD_DEVICE|CHILD_OPEN|CHILD_MUTEX|CHILD_ACQUIRE|CHILD_RELEASE|CHILD_LAUNCH|CHILD_WAIT|CHILD_EXIT|RETURN_ACQUIRE|RETURN_RELEASE)=[0-9A-F]{8}|(?:SECOND_READ|CHILD_READ|RETURN_READ)=(?:MATCH|NO_MATCH)|RESULT=COMPLETE)")

def main():
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    prefix = root/"netfx40-msxml3-prefix"
    wine = Path(os.environ["SWCOMPAT_WINE"])
    validate_prefix(prefix)
    if wineboot_restart(wine, prefix) != "COMPLETED" or not _terminate_private_setup_wineserver(wine,prefix):
        raise ValueError("Cannot establish isolated graphics session")
    statuses = {}
    for profile in ("vulkan_original","dxmt"):
        if profile == "dxmt":
            install_dxmt()
        if wineboot_restart(wine,prefix) != "COMPLETED":
            raise ValueError("Cannot restart isolated graphics session")
        try:
            env=dict(os.environ,WINEPREFIX=str(prefix),WINEARCH="win64",
                     WINEDEBUG="-all,err+winediag,err+wined3d,err+vulkan")
            env.pop("WINEDLLOVERRIDES",None)
            env.pop("WINE_D3D_CONFIG",None)
            if profile == "dxmt":
                env["WINEDLLOVERRIDES"]="d3d11,dxgi,d3d10core,winemetal=b"
            else:
                env["WINE_D3D_CONFIG"]="renderer=vulkan"
            for driver in ("hardware","warp"):
                with tempfile.TemporaryFile() as log:
                    try:
                        code=subprocess.run([str(wine),str(Path("build/d3d11_shared_texture_probe.exe").resolve()),driver],
                            env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=80).returncode
                    except subprocess.TimeoutExpired:
                        code=124
                    log.seek(0)
                    raw=log.read(262145)
                lines=raw.decode("ascii","replace").splitlines() if len(raw)<=262144 else []
                safe=[line for line in lines if MARKER.fullmatch(line)]
                complete=code==0 and all(safe.count(x)==1 for x in (
                    "SWCOMPAT_SHARED_SECOND_READ=MATCH","SWCOMPAT_SHARED_CHILD_EXIT=00000000",
                    "SWCOMPAT_SHARED_RETURN_READ=MATCH","SWCOMPAT_SHARED_RESULT=COMPLETE"))
                statuses[profile,driver]=complete
                print("Shared texture",profile,driver,"exit",code,"verified",complete)
                for line in safe:
                    print(line)
                # Preserve bounded diagnostic signatures only, no handle names.
                for signature in ("CreateSharedHandle","OpenSharedResource","AcquireSync","ReleaseSync","Not implemented","Using the Vulkan renderer"):
                    if any(signature in line for line in lines if not MARKER.fullmatch(line)):
                        print("Driver signature",signature,"OBSERVED")
                Path(f"build/shared-{profile}-{driver}-sanitized.txt").write_text("\n".join(safe)+"\n",encoding="ascii")
        finally:
            if not _terminate_private_setup_wineserver(wine,prefix):
                raise ValueError("Isolated graphics session did not terminate")
    # A backend must complete an actual two-way cross-process pixel roundtrip.
    return 0 if any(statuses.get(("dxmt",d),False) for d in ("hardware","warp")) else 1

if __name__=="__main__":
    raise SystemExit(main())
