"""Strict actual factory-created swapchain to presented window pixel test."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
from scripts.dxmt_macos_trial import main as install_dxmt
from scripts.netfx481_trial import validate_prefix, wineboot_restart
from scripts.netfx40_legacy import _terminate_private_setup_wineserver

def main():
    root=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    prefix=root/"netfx40-msxml3-prefix"
    wine=Path(os.environ["SWCOMPAT_WINE"])
    validate_prefix(prefix)
    if wineboot_restart(wine,prefix)!="COMPLETED" or not _terminate_private_setup_wineserver(wine,prefix):
        raise ValueError("Cannot quiesce private prefix")
    install_dxmt()
    subprocess.run(["bash","scripts/build_dxmt_iosurface_bridge.sh"],check=True)
    subprocess.run(["bash","scripts/build_dxmt_composition_factory.sh"],check=True)
    if wineboot_restart(wine,prefix)!="COMPLETED":
        raise ValueError("Factory experiment restart failed")
    env=dict(os.environ,WINEPREFIX=str(prefix),WINEARCH="win64",WINEDLLOVERRIDES="d3d11,dxgi,d3d10core,winemetal=b",
             WINEDEBUG="-all,err+dcomp,warn+dcomp,err+d2d,err+module")
    try:
        with tempfile.TemporaryFile() as log:
            try:
                rc=subprocess.run([str(wine),str(Path("build/d3d11_composition_factory_probe.exe").resolve())],
                    env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=90).returncode
            except subprocess.TimeoutExpired:
                rc=124
            log.seek(0);raw=log.read(262145)
        lines=raw.decode("ascii","replace").splitlines() if len(raw)<=262144 else []
        safe=[x for x in lines if re.fullmatch(r"SWCOMPAT_D3D_DCOMPADAPTER_(?:(?:CREATE|SWAPCHAIN|COMMIT|PRESENT|SHADER_ONLY_CREATE|COPY_ONLY_CREATE)=[0-9A-F]{8}|(?:FIRST|UNSUBMITTED|SECOND)=(?:MATCH|NO_MATCH)|RESULT=COMPLETE)",x)]
        safe.extend(x for x in lines if re.fullmatch(r"SWCOMPAT_PUBLIC_(?:SWAPCHAIN3=PASS|FRONT_(?:FIRST|SECOND)=MATCH|SHADER_ONLY=PASS|CLIP_CLEAR=PASS|COPY_ONLY=PASS|DIRTY_PIXELS=PASS)", x))
        print("\n".join(safe))
        Path("build/composition-factory-sanitized.txt").write_text("\n".join(safe)+"\n",encoding="ascii")
        for signature in ("SWCOMPAT_IOSURFACE_BRIDGE_LOAD=PASS","SWCOMPAT composition CPU readback PASS.","Failed to get the swapchain front buffer","Not implemented"):
            print("Factory driver signature",signature,"OBSERVED" if any(signature in l for l in lines) else "NOT_OBSERVED")
        complete=rc==0 and all(safe.count("SWCOMPAT_D3D_DCOMPADAPTER_"+x)==1 for x in (
            "SWAPCHAIN=00000000","COMMIT=00000000","FIRST=MATCH","UNSUBMITTED=MATCH","SECOND=MATCH","RESULT=COMPLETE"))
        complete=complete and all(safe.count("SWCOMPAT_PUBLIC_"+x)==1 for x in ("SWAPCHAIN3=PASS","FRONT_FIRST=MATCH","FRONT_SECOND=MATCH","SHADER_ONLY=PASS","CLIP_CLEAR=PASS","COPY_ONLY=PASS","DIRTY_PIXELS=PASS"))
        print("Actual public composition factory and window pixels:","PASS" if complete else "FAIL","exit",rc)
        return 0 if complete else 1
    finally:
        if not _terminate_private_setup_wineserver(wine,prefix):
            raise ValueError("Factory session cleanup failed")

if __name__=="__main__":
    raise SystemExit(main())
