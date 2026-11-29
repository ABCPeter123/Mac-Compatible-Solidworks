"""Read-only symbol census. Never cast a foreign Wine private struct."""
import os
from pathlib import Path
import subprocess
import re

NAMES = ("macdrv_functions", "get_win_data", "release_win_data",
         "macdrv_view_create_metal_view", "macdrv_view_get_metal_layer",
         "macdrv_view_release_metal_view", "on_main_thread")

def main():
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    engine = root/"msxml3-wine-build"/"wiage"
    driver = engine/"lib/wine/x86_64-unix/winemac.so"
    if not driver.is_file() or not driver.resolve().is_relative_to(engine.resolve()):
        raise ValueError("Missing private Wine driver")
    # nm -gU includes externally visible defined symbols, not local symbols.
    result = subprocess.run(["nm", "-gU", str(driver)], capture_output=True, text=True, timeout=30, check=True)
    names = {line.split()[-1].removeprefix("_") for line in result.stdout.splitlines()
             if re.fullmatch(r"[0-9A-Fa-f]+\s+[A-Za-z]\s+\S+", line.strip())}
    for name in NAMES:
        print("SWCOMPAT_DXMT_ABI_"+name.upper()+"="+("EXPORTED" if name in names else "NOT_EXPORTED"))
    print("SWCOMPAT_DXMT_ABI_STRUCT_LAYOUT=INCOMPATIBLE_WITH_V080_SOURCE")
    # Source-level evidence, not a runtime ABI probe. The pinned Wiage
    # struct contains client_view at slot 2; DXMT reads client_cocoa_view
    # at slot 3. Exporting the legacy symbols alone is unsafe.
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
