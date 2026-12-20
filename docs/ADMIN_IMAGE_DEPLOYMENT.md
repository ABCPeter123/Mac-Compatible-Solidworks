# SOLIDWORKS administrative image deployment

This route uses the original `StartSWInstall.exe /install /now` from a complete, authorized administrative image. SOLIDWORKS documents these switches in [Using StartSWInstall.exe](https://help.solidworks.com/2025/english/SolidWorks/install_guide/c_using_startswinstall_deploy.htm). The image must already be configured in the Administrative Image Option Editor. A downloaded bootstrapper alone is insufficient.

## Verify on Windows

From the repository, use an authorized Windows machine with a complete image:

```powershell
python -m scripts.solidworks_admin_image verify --image "D:\SWAdminImage" --manifest "D:\sw-image-manifest.json"
```

This checks the launcher's Authenticode signature, reads the core MSI product identity, and hashes the image. The manifest contains hashes, counts and the product code. Keep it outside the image and transfer it through a trusted channel with the image. The command refuses to overwrite an existing manifest.

## Run in a disposable Wine prefix

Initialize a separate Wine prefix using your installed Wine build. Mark that prefix explicitly after initialization:

```bash
touch "$WINEPREFIX/.swcompat-admin-image-disposable"
python3 -m scripts.solidworks_admin_image run \
  --image "/path/to/SWAdminImage" --manifest "/path/to/sw-image-manifest.json" \
  --wine "/path/to/wine/bin/wine" --prefix "$WINEPREFIX" \
  --agree-disposable-prefix --timeout-seconds 3600
```

The run rehashes the complete image before executing the original launcher. It requests a stop and wait for the selected prefix before and after execution. This stops other processes in that prefix, so use a disposable prefix only. A zero exit and observed MSI registration do not establish activation or CAD functionality. The report never contains raw installer output. Full installation and CAD validation remain separate steps.
