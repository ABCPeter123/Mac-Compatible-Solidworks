"""Windowless composition frame queue differential; no HWND or private media."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

from scripts.dxmt_macos_trial import main as install_dxmt
from scripts.netfx481_trial import validate_prefix, wineboot_restart
from scripts.netfx40_legacy import _terminate_private_setup_wineserver

MARKER = re.compile(r"SWCOMPAT_FRAME_(?:(?:DEVICE|INITIALIZE|EMPTY|DRAW_BUFFER|FIRST_SUBMIT|FIRST_PIXELS|UNSUBMITTED_ISOLATION|TEST_NO_SUBMISSION|INVALID_NO_SUBMISSION|SECOND_SUBMIT|SECOND_PIXELS|RETAINED_FRAME|DEVICE_HEALTH|SWAP_FACTORY|SWAP_CREATE|SWAP_IDENTITY|SWAP_DESCRIPTOR|SWAP_EMPTY|SWAP_BUFFER|SWAP_PRESENT|SWAP_TEST|SWAP_PRESENT1|SWAP_UNSUPPORTED|SWAP_RETAINED)=(?:PASS|FAIL)|RESULT=COMPLETE)")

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
                        code=subprocess.run([str(wine),str(Path("build/d3d11_composition_frame_probe.exe").resolve()),driver],
                            env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=80).returncode
                    except subprocess.TimeoutExpired:
                        code=124
                    log.seek(0)
                    raw=log.read(262145)
                lines=raw.decode("ascii","replace").splitlines() if len(raw)<=262144 else []
                safe=[line for line in lines if MARKER.fullmatch(line)]
                complete=code==0 and safe.count("SWCOMPAT_FRAME_RESULT=COMPLETE")==1 and all(safe.count("SWCOMPAT_FRAME_"+x+"=PASS")==1 for x in ("DEVICE","INITIALIZE","EMPTY","DRAW_BUFFER","FIRST_SUBMIT","FIRST_PIXELS","UNSUBMITTED_ISOLATION","TEST_NO_SUBMISSION","INVALID_NO_SUBMISSION","SECOND_SUBMIT","SECOND_PIXELS","RETAINED_FRAME","DEVICE_HEALTH","SWAP_FACTORY","SWAP_CREATE","SWAP_IDENTITY","SWAP_DESCRIPTOR","SWAP_EMPTY","SWAP_BUFFER","SWAP_PRESENT","SWAP_TEST","SWAP_PRESENT1","SWAP_UNSUPPORTED","SWAP_RETAINED"))
                statuses[profile,driver]=complete
                print("Composition frame",profile,driver,"exit",code,"verified",complete)
                for line in safe:
                    print(line)
                # Preserve bounded diagnostic signatures only, no handle names.
                for signature in ("CreateTexture2D","CopyResource","Map","Not implemented","Using the Vulkan renderer"):
                    if any(signature in line for line in lines if not MARKER.fullmatch(line)):
                        print("Driver signature",signature,"OBSERVED")
                Path(f"build/frame-{profile}-{driver}-sanitized.txt").write_text("\n".join(safe)+"\n",encoding="ascii")
        finally:
            if not _terminate_private_setup_wineserver(wine,prefix):
                raise ValueError("Isolated graphics session did not terminate")
    # Require both distinct presented frames and retained-frame pixels.
    return 0 if any(statuses.get(("dxmt",d),False) for d in ("hardware","warp")) else 1

if __name__=="__main__":
    raise SystemExit(main())
