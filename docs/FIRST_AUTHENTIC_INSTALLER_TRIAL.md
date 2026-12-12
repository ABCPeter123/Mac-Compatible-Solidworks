# First authentic SOLIDWORKS installer test on Apple Silicon Wine

## December 11: original census trial blocked by expired private URL

[Run 48724396510](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/48724396510) at a7b14ed passed source preflight but Windows job 149778489287 reported `PRESIGNED_URL_EXPIRED` at 05:56:52 UTC. The original file was not downloaded or authenticated and the Mac job was skipped. The complete public MSAA integration remains verified at f012697 ([48291952326](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/48291952326)).

Renew the existing signed GET URL from the owner's authenticated local AWS CLI. With the previously configured `$endpoint` and R2 profile, the following PowerShell commands use the documented private bucket/key (adjust only if the actual key differs). Use the seven-day maximum for this multi-day development cycle; this URL is a bearer credential, so keep the bucket private and the URL only in the GitHub Actions secret.

```powershell
$bucket = "swcompat-installer-private"
$key = "SolidworksSetup.exe"
$url = aws s3 presign "s3://$bucket/$key" --endpoint-url $endpoint --profile swcompat-r2 --region auto --expires-in 604800
if ($LASTEXITCODE -ne 0 -or -not $url) { throw "Presign failed" }
$url | gh secret set SWCOMPAT_INSTALLER_URL --repo ABCPeter123/Mac-Compatible-Solidworks
if ($LASTEXITCODE -ne 0) { throw "Secret update failed" }
Remove-Variable url
```

Keep the existing expected SHA-256 only if the original object is unchanged. The retried Windows publisher and hash gate remains mandatory. Optionally validate a local download and hash as described below before changing the secret. If GitHub CLI is unavailable, update the secret via repository Settings > Secrets and variables > Actions. Do not post the URL. After renewal retry the failed jobs of run 48724396510, not an older commit, with `gh run rerun 48724396510 --failed --repo ABCPeter123/Mac-Compatible-Solidworks` or the Actions UI. No repeat until the owner confirms renewal; if the rerun still uses the expired secret, dispatch a fresh run on the exact authorized branch with all three integrated/native observation flags. No public media cache or authorization bypass.

## December 7: scoped root observation and failure triage

The authorized active branch is `experiment/stage10-authentic-integrated`; use [PROJECT_HANDOFF.md](PROJECT_HANDOFF.md) for its exact current SHA and run ID, not the historical commit references below. The combined public runtime [47850736069](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/47850736069) verified native CLR, all ten managed CAD controls, graphics authorization, both browser compositor profiles, direct and nested staged synthetic window ownership, native interior variation, post-capture identity and canonical session shutdown.

The original-media path now checks all six same-job gate outcomes, the matched runtime component bytes, the tested launcher and observer digests, the initialized disposable prefix and the original SHA-256 configuration before fetching the private Mac copy. This read-only preflight emits `SWCOMPAT_ORIGINAL_PREFLIGHT=PASS` or `SWCOMPAT_ORIGINAL_FAILURE=<category>`. The actual launch rechecks the same constraints and original executable bytes; only an exclusive staged copy is executed. The Windows publisher signature check remains independent and mandatory. No screenshot, title, process identifier or license information is retained.

Interpret the fixed categories as follows:

| Evidence | Next action |
| --- | --- |
| SCOPE, RUNNER_ROOT, PREFIX, STAGE_AVAILABLE | Inspect the exact CI scope and disposable filesystem layout. Do not relax isolation. |
| WINE_PATH, MATCHED_* or PREFIX_DCOMP | Compare the same-build native components and prefix copy; correct the mismatched installation, not the digest requirement. |
| LAUNCHER_DIGEST or OBSERVER_DIGEST | Inspect the tested artifact and its same-job digest. Do not regenerate the expected value after an unexpected change. |
| MEDIA_DIGEST_CONFIG, MEDIA_VERIFY, MEDIA_STAGE | Verify the original configured digest, regular PE file, and exclusive staging. Keep the original vendor bytes and signature. |
| PRE_LAUNCH_CLEANUP, LAUNCH_START, RELAY, STAGED_MEDIA_REMOVAL, REPORT_WRITE | Diagnose the named operation. No acceptance without verified canonical session cleanup. |
| Cancelled job with no steps or logs | Treat as an incomplete infrastructure result, not a compatibility failure. Check current runner/job status; a targeted retry may be appropriate. Avoid overlapping runs. |

A successful root relay with `identity=PASS`, `observation=INTERIOR_VARIATION`, and `cleanup=PREFIX_REAPED` demonstrates scoped native pixel variation from the original launch tree. It still does not establish readable content, user input, full installation, or activation. The Stage 11 gate remains separate.

## December 4: authorized automatic trial

The project owner requested automatic execution on the active Stage 10 branch. The accepted implementation from `experiment/stage10-automatic-licensed-trial` enables the integrated licensed trial on implementation pushes to the exact `experiment/stage10-authentic-integrated` branch in the original repository. The workflow still authenticates the original publisher and digest, requires all same-prefix runtime gates, uses temporary Wine prefixes, and retains only sanitized aggregate native observation results. Manual dispatch remains available; its native observation option still defaults to false.

Documentation and test-only changes do not trigger the expensive trial. No schedules, forks, pull requests or other branch pushes authorize automatic private execution. The existing private URL and SHA-256 secrets are still required, and the URL must remain valid through both downloads. Do not cache or publish licensed media. Consult PROJECT_HANDOFF.md for whether this candidate is active and for current CI results.

## December 3: MSYNC-disabled integrated runtime verified

The authorized native-observation trial [47171731347](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/47171731347) failed before SOLIDWORKS launch at original WebView2 setup (0x80040708). The new startup profile with WINEMSYNC=0 passed independent signed WebView2 setup and clean controller restart in [47174898915](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/47174898915), then the complete same-prefix public runtime integration in [47186739260](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/47186739260). This verifies the alternative configuration, not that MSYNC was the root cause or that intermittent failures are eliminated.

The active branch `experiment/stage10-authentic-integrated` now points to [4a91f19](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/commit/4a91f1920c0a5736b5e94a56ef0a1de045c5ff06). For the next authorized native-observation trial, open [the integrated workflow](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/workflows/netfx481-ipd-apply-candidate-ci.yml), choose this branch, and enable `try_matched_graphics_after_ipd`, `try_solidworks_after_ipd`, and `observe_installer_native_pixels`. The verified synchronization mode is automatically selected by the integrated private caller before Wineboot. No additional input is necessary. The private signed GET URL must remain valid through both Windows authentication and Mac launch; retain the expected digest for the unchanged installer. All original prerequisite and privacy gates remain in force. Do not use a rerun of the old commit to test this change.

The new complete runtime verification did not execute licensed SOLIDWORKS. Actual native installer visibility remains the next gate. See PROJECT_HANDOFF.md for live-checkpoint instructions.

## Historical December 3: first native observation trial

The active integrated Stage 10 branch is `experiment/stage10-authentic-integrated` at [d631ea2](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/commit/d631ea273202c8afd2b9b09adfe65ec84529cf8d). The complete source preflight (342 tests), platform guardrails (78 tests each) and synthetic native observation controls passed. The native observer measures only coarse interior variation in an unambiguously owned native window in memory. It does not retain screenshots, titles or pixel values.

[Current manual run 47171731347](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/47171731347) has passed the Windows publisher/digest check and POSIX consent guard. The Mac job 144489546704 subsequently failed at the original WebView2 prerequisite before reaching SOLIDWORKS. See the newer checkpoint above.

For any subsequent justified repeat, open [Experimental verified IPD WUSA servicing on native CLR4](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/workflows/netfx481-ipd-apply-candidate-ci.yml), select the active Stage 10 branch and enable all three inputs: `try_matched_graphics_after_ipd`, `try_solidworks_after_ipd`, and `observe_installer_native_pixels`. The third input explicitly authorizes the bounded native pixel diagnostic and defaults to false. Use a valid private URL and the exact original SHA-256. See [PROJECT_HANDOFF.md](PROJECT_HANDOFF.md) for the latest run status; this runbook is not a live checkpoint.

### Interpret the genuine native observation correctly

| Result | Meaning / next action |
| --- | --- |
| INTERIOR_VARIATION | Native graphical variation observed for the direct launch PID; does not verify correct installer controls or interactivity. Prepare authorized interactive installation on a persistent Mac prefix. |
| NO_INTERIOR_VARIATION | No variation at the bounded sample points; do not conclude the UI is blank. Check the sampling limitation and timing. |
| NO_DIRECT_OWNER_WINDOW / AMBIGUOUS | Direct ownership or uniqueness not established. Do not capture other windows; independently establish descendant ownership or use local visual verification. |
| PERMISSION_UNAVAILABLE / CAPTURE_FAILED / OWNER_CHANGED / INCONCLUSIVE_ALPHA / other failure | Native observation inconclusive; investigate the specific diagnostic failure rather than patching the installer blindly. |
| NOT_VERIFIED | No qualifying observation, or the option was not enabled; examine prerequisite and launch evidence. |

The Win32 census and native owner observation are complementary, not an exact HWND-to-native-window proof. A controlled timeout and a responsive HWND are not installation completion. No serial, EULA acceptance or activation is automated.

### Stage 11 preparation

1. Obtain the legitimately entitled complete installation directory, not merely the bootstrapper. Use the existing offline media scanner (see [INSTALLER_MEDIA_PREFLIGHT.md](INSTALLER_MEDIA_PREFLIGHT.md)) to determine whether the Installation Manager entrypoint and public prerequisite filenames are present. Do not upload full vendor media to public CI or reuse it via GitHub cache.
2. Run the original Installation Manager interactively in a persistent, separately authorized Wine prefix on Apple Silicon. Do not install component MSIs independently in place of the official manager. Enter licensing information and accept terms only through the official product UI when authorized.
3. Record the actual selected release, installation completion state, original MSI transaction outcomes, required component presence and loadability, and post-restart persistence. A registry key or a successful process exit alone is insufficient. Investigate specific original package/API failures before expanding patches.
4. Verify the installed product executable and registration survive a Wine restart, without starting licensed CAD operation until the Stage 12 activation/startup test is separately authorized.

Hosted CI's temporary prefix and current 120-second first-launch observation cannot demonstrate persistent full installation. Keep Stage 11 blocked until actual installation evidence exists. This plan does not assume any specific component failure.

## Historical December 3: verified combined runtime, expired private URL

[Stage 9 integration 46989307469](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46989307469) passed the complete matched native CLR4.8.1, WinForms/WPF, DXMT graphics and original signed WebView2 controls in one disposable Apple Silicon prefix. The new Stage 10 branch is `experiment/stage10-authentic-integrated` at a7a855d. Its 338-test source preflight and synthetic installer guardrails passed. The first explicit licensed dispatch [47008309507](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/47008309507) failed before download on Windows job 143919279592 with `PRESIGNED_URL_EXPIRED`; POSIX prerequisites passed, Mac was skipped. No compatibility failure was established.

Renew only the private `SWCOMPAT_INSTALLER_URL` secret if the same original file is still in private R2 storage. Keep the existing SHA-256 unchanged. Generate a short-lived URL with enough time for the complete integration and both downloads (for example, 24 hours); verify the GET and digest locally before setting the secret. Do not put it in a repository file, workflow input or chat. Once renewed, the already authorized failed workflow jobs can be retried on the same verified source commit; alternatively dispatch the workflow on the Stage 10 branch with **both** `try_matched_graphics_after_ipd` and `try_solidworks_after_ipd` enabled. Do not select main for this combined trial. Private launch remains manual and original signature/hash verification remains mandatory.


## November 27: native Microsoft .NET 4.8.1 milestone

Three independent Apple Silicon Wine IPD servicing trials have demonstrated
genuine native managed execution after restart:
[45948583502](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45948583502),
[45948606890](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45948606890),
and [45954548511](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45954548511).
Each registered all 274 original GAC payloads through native Fusion,
verified all four core CLR/mscorlib binaries, and verified all eight deferred
replacements. Before the GAC operation, managed startup did not pass.

This demonstrates a functioning native CLR4.8.1 candidate, not full Windows CBS
equivalence or SOLIDWORKS installation. The experimental compatibility path
still uses a bounded package-local resource/prerequisite graph.

## November 27: combined runtime milestone

[Run 46082976493](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46082976493) passed the complete integrated test on Wiage 11.13 / Apple Silicon macOS 26. Official WebView2 installed with full Win32 exit zero before CLR servicing. The browser remained READY after Wine shutdown, restart, original CLR4 setup and 4.8.1 IPD servicing. All ten native CAD prerequisite controls and native Win32 GDI passed. DOM, Canvas and CSS layout passed; browser screenshot/window pixels remain unverified. The native framework candidate is not strict CBS equivalence.

Historical November route (not the current Stage 10 workflow): the integrated workflow was on `main`. Open [Experimental verified IPD WUSA servicing on native CLR4](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/workflows/netfx481-ipd-apply-candidate-ci.yml), click **Run workflow**, select `main`, enable `try_solidworks_after_ipd`, and run it. Configure the private, unexpired installer URL and exact SHA-256 secrets below before starting. A failed media fetch, mismatched digest, invalid original publisher signature, unverified framework, or nonzero/timeout WebView2 installer blocks the licensed launch. A diagnostic timeout recovery never satisfies that strict installer gate. Ordinary PR validation cannot fetch licensed media.

The manual run executes the unchanged bootstrapper with process-local native CLR overrides, only after the live same-prefix runtime controls. It produces fixed sanitized window/process evidence; it does not enter a serial, accept terms, activate, or install the full CAD product automatically.


**Current state:** the authentic signed SOLIDWORKS bootstrapper has been verified and executed on hosted Apple Silicon Wine, but its process timed out after 120 seconds. A responsive Win32 installer window was detected, while GDI pixel readback failed. Installation Manager visibility, full installation, activation and CAD operation remain unverified.

## Getting legitimate installation media

For an eligible student edition license whose serial number **begins with 9020**, use the [official SOLIDWORKS Community Download page](https://www.solidworks.com/support/community-download). Choose **Yes** for already having a 9020 serial, provide the requested personal information to SOLIDWORKS directly, and select the **specific version covered by the license**. Do not assume that a license for an older release is entitled to 2026. Refer to the official [2026 student installation instructions](https://files.solidworks.com/education/SOLIDWORKS_Student_Premium_Instructions_2026_v2.pdf) and [version-specific entitlement FAQ](https://www.solidworks.com/support/frequently-asked-questions?page=1&term_id=422).

The official download produces a self-extracting installer, commonly `SolidworksSetup.exe`. This is **not** necessarily the full multi-gigabyte installation media. Download and terms acceptance must happen through SOLIDWORKS under the user's own authorization. This repository never asks for, stores, validates, or transmits the serial or activation credentials. Do **not** paste them into any repository issue, workflow input or GitHub secret.

## Supply the installer without publishing it

The repository is **public**. Never commit SOLIDWORKS installation media, installer logs, serials or a link that grants unauthorized public access.

1. Obtain the authentic `SolidworksSetup.exe` through the official student download page, using your licensed release.
2. Compute its SHA-256 on your Windows computer:
   `Get-FileHash -Algorithm SHA256 "C:\path\to\SolidworksSetup.exe"`
3. Upload only this already authorized installer to a **private** cloud object store under your control. Make a time-limited, HTTPS-only signed GET URL. It must stay valid long enough for Windows signature verification and the following Mac job. Neither the private URL nor the executable belongs in the Git repository.
4. Open repository **Settings > Secrets and variables > Actions > New repository secret**. Create:
   - `SWCOMPAT_INSTALLER_URL`: the temporary HTTPS download link.
   - `SWCOMPAT_INSTALLER_SHA256`: the exact locally calculated 64-character SHA-256.
5. Open **Actions > Experimental verified IPD WUSA servicing on native CLR4**, choose **Run workflow** on `experiment/stage10-authentic-integrated`, and enable `try_matched_graphics_after_ipd`, `try_solidworks_after_ipd`, and `observe_installer_native_pixels` for an explicitly authorized native observation trial. The older `main` route is a historical pre-matched-graphics comparison.

You can delete both secrets and private storage object after testing. The workflow never exposes the signed URL, uploads binary bytes or captures screenshot/log data. Only sanitized JSON diagnostics are uploaded.

## Troubleshooting an HTTP 404 from a private R2 URL

[GitHub Actions run 43492860260](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43492860260) reached the original-install media download on native Windows but R2 or the configured download endpoint returned **HTTP 404**. The program never downloaded the installer, and the Apple Silicon launch was correctly skipped. A valid SHA-256 does **not** fix a missing object or a broken temporary URL.

Before starting another run, check the private R2 object key on your **own Windows PC**. In PowerShell, using the R2 AWS CLI profile and endpoint created earlier:

```powershell
$endpoint = "https://YOUR_ACCOUNT_ID.r2.cloudflarestorage.com"
$bucket = "swcompat-installer-private"
$key = "SolidworksSetup.exe"

aws s3api head-object --bucket $bucket --key $key `
  --endpoint-url $endpoint --profile swcompat-r2
```

This must succeed. If the returned object is not found, open Cloudflare R2, check the **exact case-sensitive object name and subfolder**, and update `$key` to match. For example, an object uploaded under `downloads/SolidworksSetup.exe` needs `$key = "downloads/SolidworksSetup.exe"`.

Generate a **new** signed GET URL for the confirmed key and endpoint:

```powershell
$url = aws s3 presign "s3://$bucket/$key" `
  --endpoint-url $endpoint --profile swcompat-r2 `
  --region auto --expires-in 86400
```

Verify the actual executable transfer *on your computer* **before** storing the URL in GitHub. This avoids repeatedly starting a CI job for a broken link:

```powershell
$trial = Join-Path $env:TEMP "swcompat-installer-url-test.exe"
try {
    Invoke-WebRequest -Uri $url -OutFile $trial -ErrorAction Stop
    Get-FileHash -Path $trial -Algorithm SHA256
} finally {
    Remove-Item -LiteralPath $trial -ErrorAction SilentlyContinue
}
```

Confirm the calculated hash matches the original installer SHA-256. Never paste the signed `$url`, R2 credentials, installer, or personal license number into a public GitHub issue, commit, or chat.

Update the `SWCOMPAT_INSTALLER_URL` value in **Settings → Secrets and variables → Actions**: delete the existing secret and recreate it with the new complete signed URL, or edit it if GitHub provides that control. Do **not** change `SWCOMPAT_INSTALLER_SHA256` unless you have downloaded a genuinely different installer and calculated its new hash. Retry the failed jobs of the authorized Stage 10 run, or dispatch a new Stage 10 trial with both flags before the signed URL expires.

The workflow now uses `scripts/solidworks_private_media_fetch.py` on both Windows and Apple Silicon. It distinguishes `HTTP_404_NOT_FOUND`, `HTTP_403_FORBIDDEN`, `PRESIGNED_URL_EXPIRED`, `TRANSPORT_ERROR`, and a successful download in sanitized artifacts. It does not retry a definitive 404 and never prints signed URLs or response bodies. This diagnostic fix cannot make a missing private object available by itself.

## First original installer result and follow-up probe

[Manual Actions run 43494158179](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43494158179), executed November 13, 2026, **successfully downloaded and verified the genuine SOLIDWORKS installer on Windows** (expected SHA-256 and valid Dassault/SOLIDWORKS Authenticode). On hosted Apple Silicon macOS 15 / Wine 11.21, the **same installer downloaded, passed SHA-256 again, and the original process started**. It remained running until the deliberate **120-second timeout**, then its process group was terminated.

This is the project's first authentic SOLIDWORKS installer process execution, **not a completed installation**. A timeout can represent a UI waiting for input, installation/bootstrapper work, or a hang. No Mac browser pixels or installation manager UI were verified, no activation was attempted, and no CAD functionality was exercised.

The subsequent Win32 window census improves that evidence: while the same authentic process is running, the workflow launches a newly compiled, read-only Windows x64 probe inside the **same Wine prefix**. It enumerates Win32 processes and visible top-level window rectangles, counts probable installer-related processes by a small explicit executable-name allowlist (including the SOLIDWORKS setup and installation manager names), and samples several times. Its output contains only bounded numeric counts. It does not record window titles, window contents, paths, process command lines, screenshots, user/serial data or binaries.

The sanitized diagnostic fields are `installer_window_census`, `census_samples_complete`, `candidate_installer_processes_max`, and `candidate_visible_windows_max`. `CANDIDATE_WINDOW_SEEN` establishes only that the Wine Win32 window API detected a sufficiently large, visible, installer-associated top-level window in the hosted CI environment. It does **not** establish that the window's pixels were painted on a macOS screen. `NO_CANDIDATE_WINDOW_OBSERVED` may miss helper processes or delayed windows and is not proof that installation UI never exists. The `installation_manager_ui` field remains `NOT_VERIFIED` in either case.

## Verified installer window evidence and new responsiveness/pixel diagnostics

[Original installer manual workflow 43497081980](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43497081980) **passed all four jobs**. The authentic, publisher-verified SOLIDWORKS bootstrapper was downloaded and executed on hosted Apple Silicon Wine. It remained active to the bounded 120-second timeout. Crucially, the original Win32 process/window census reported `CANDIDATE_WINDOW_SEEN`, with a maximum of **one visible, installer-associated HWND**.

That indicates the Wine Win32 window model recognizes a visible top-level window associated with the genuine installer or an installer child process. It does **not** establish that a physical macOS screen displayed the window, that the contents painted, or that SOLIDWORKS installed.

The next read-only diagnostic distinguishes three layers:
- **Window census**: a visible, sufficiently large Win32 installer-associated HWND exists.
- **Message-loop responsiveness**: a `SendMessageTimeoutW(WM_NULL)` returned within one second. This is only an instantaneous liveness signal. It does not prove that installation is progressing or that UI interaction works.
- **GDI client-area variation**: a 32×32 transient, in-memory bitmap sampled from the center of the HWND's client DC via `StretchBlt` contained at least two distinct RGB values (`NONUNIFORM`) or fewer (`UNIFORM`). `READBACK_FAILED` indicates the GDI surface could not be read. This is a coarse surface heuristic, **not** proof that the installer content or any macOS desktop pixels were rendered. No bitmap, RGB values, title, paths or image can leave the diagnostic executable.

Each state is independently exported as a fixed allowlisted enum: `installer_hwnd_responsiveness` and `installer_gdi_client_variation`. `macos_onscreen_pixels` remains `NOT_VERIFIED` even when GDI produces a nonuniform surface. The native Windows CI reference uses a **new original synthetic two-color test HWND** to verify that the probe's own responsiveness and readback algorithm works before we trust its diagnostics on Wine.

## Distinguishing a Wine GDI limitation from an installer-specific one

A later authentic installer run, [#43499104522](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43499104522), confirmed a **responsive installer-associated Win32 window** (`installer_hwnd_responsiveness=RESPONSIVE`) but client-area GDI readback returned `READBACK_FAILED`. This does not demonstrate a frozen installer, and does not prove the user could see or operate the window on macOS.

The next diagnostic runs our **original, synthetic two-color Win32 test window** under the same pinned Apple Silicon Wine environment **before downloading or executing SOLIDWORKS**. This is separate from the actual proprietary installer trial and has no access to installer contents. Its strict status is recorded as `REFERENCE_PASS`, `REFERENCE_FAILED`, `REFERENCE_TIMEOUT`, `REFERENCE_UNAVAILABLE` or `REFERENCE_UNEXPECTED`.

- If synthetic GDI **passes** while genuine installer client GDI **fails**, investigate that installer's HWND, drawing/composition path, and windowless/child-window surfaces.
- If both **fail**, investigate Wine's general Win32 GDI readback and hosted macOS display environment before drawing installer-specific conclusions.
- In either case, passing GDI tests is **not equivalent to macOS onscreen pixel proof**, rendered or interactive Installation Manager UI, installation completion, activation, or CAD operation.

The reference reports fixed allowlisted statuses. Neither full process output nor user paths, window text, screenshots, serial numbers, or RGB values are retained.

## Confirmed contrast: original installer versus a synthetic Wine GDI window

[Manual workflow #43503360082](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43503360082) completed with all four jobs passing as **diagnostics** on November 13, 2026. The nonproprietary two-color Win32 HWND self-test reported **`REFERENCE_PASS` directly on hosted Apple Silicon Wine**. The same environment then downloaded and verified the authentic, Dassault/SOLIDWORKS-signed installer. The original installer's process started; one installer-associated window was visible to Win32 enumeration and **responsive** to a bounded message, but GDI `StretchBlt`-based client readback was **`READBACK_FAILED`**. The installer remained open until the deliberate 120-second cutoff.

This establishes that the project's basic Win32 GDI client-area probe works **for a synthetic two-color window in the same hosted Wine configuration**. It does **not** establish macOS desktop pixel presentation or prove that all Wine GDI functionality works for all window types. The remaining failure is likely specific to the original installer's HWND, client geometry, readback method or drawing/surface composition, not a universal GDI absence.

The next diagnostic distinguishes the *first failed API stage* in the original window's GDI readback (`CLIENT_RECT_FAILED`, `CLIENT_TOO_SMALL`, `SOURCE_DC_FAILED`, `MEMORY_DC_FAILED`, `DIB_CREATE_FAILED`, `BITMAP_SELECT_FAILED`, or `STRETCH_BLT_FAILED`). It also independently reads a bounded sample through `GetPixel` and reports only `NONUNIFORM`, `UNIFORM`, or `READBACK_FAILED`. The new result fields are `installer_gdi_failure_stage` and `installer_direct_getpixel`; no actual pixel values, window titles, paths, screenshots, executable bytes, license keys or serials are exported.

The readback controls distinguish acquisition of a DC, copying into a DIB, and reading individual pixels. A synthetic test passing or an installer `GetPixel` returning multiple colors **still does not verify painted macOS window pixels, successful installation, or CAD functionality**.

## Genuine installer Win32 drawing failure and child-window follow-up

The November 13, 2026 user-authorized [manual run #43550466404](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43550466404) verified the authentic publisher/digest and passed the original synthetic GDI reference on hosted Apple Silicon Wine (`REFERENCE_PASS`). The real installer started with one visible, responsive Win32 window and stayed active to the bounded 120-second timeout. Both direct `GetPixel` and client `StretchBlt` readback failed; the first recorded failed operation was **`STRETCH_BLT_FAILED`**. The window's DC was obtained and a bitmap was created and selected successfully before copying failed. This narrows the original Win32 GDI readback limitation but **does not prove that macOS screen pixels cannot render or that installation is impossible**.

The next diagnostic checks whether content may live on **child HWNDs** of the installer window, potentially an embedded browser or other composed UI. It enumerates at most 128 descendants of each candidate installer HWND, aggregates only visible children with window rectangles at least 100×100, and attempts the same bounded GDI client sample on up to eight child HWNDs total. It also counts the `WS_EX_LAYERED` and `WS_EX_NOREDIRECTIONBITMAP` extended styles on candidate parent/child HWNDs. These are **window-structure hints**, not evidence of the actual graphics backend or successfully painted macOS pixels.

The sanitized statuses are `installer_child_visible_max`, `installer_child_gdi`, `installer_parent_layered_max`, `installer_parent_no_redirection_max`, `installer_child_layered_max` and `installer_child_no_redirection_max`. No child window text, classes, handles, IDs, pixels, screenshots, paths, URLs or serials are uploaded. If a child GDI surface can be read while its parent cannot, investigate which child displays the interface; if all client readbacks fail, investigate Wine compositing/redirection or other native display verification. The workflow does not perform license activation or install SOLIDWORKS.

## What the workflow actually tests

On native Windows Server, it downloads the executable over HTTPS, verifies its full SHA-256 and PE structure, and checks that the Authenticode publisher is valid and identifies SOLIDWORKS or Dassault. **It does not execute the installer on Windows.** A mismatch aborts the Mac test.

On a GitHub-hosted Apple Silicon `macos-15` runner, it retrieves the checksum-pinned Wine 11.21 bundle, initializes a disposable x64 Wine prefix, sets the reported OS version to Windows 11, downloads the same private installer, checks its SHA-256 again, and launches the authentic executable once with a bounded 120-second timeout. No command-line serial number, license key, automated EULA acceptance, activation bypass, unsupported silent-install options, or installer binary modification is performed.

The original installer may return, exit with an error or remain in a UI loop and reach the timeout. The only recorded statuses are `EXIT_ZERO`, `EXIT_NONZERO`, `TIMEOUT` or `START_FAILED`. A launched process or a timeout does **not** prove that the Installation Manager UI appeared, that any package was installed, or that CAD geometry works.

The report always marks `installation_manager_ui=NOT_VERIFIED`, `full_installation=NOT_VERIFIED`, `activation=NOT_ATTEMPTED`, `cad_launch=NOT_TESTED`. Interactive installation and license activation require separate authorized testing.

## Local preflight alternative

If you cannot host media privately, run the existing [offline media scanner](INSTALLER_MEDIA_PREFLIGHT.md) on your Windows machine. It reads the local executable without execution and writes sanitized JSON. This is less evidence than an Apple Silicon installer launch, but does not require uploading proprietary software.

## Safeguards

- The original standalone workflow requires manual dispatch for genuine media. The separate integrated workflow also permits the exact authorized active-branch implementation pushes described above. Pull requests and ordinary pushes do not authorize private execution.
- An authentic executable is downloaded twice, each time over HTTPS with the same SHA-256, and a native Windows job checks the official publisher signature before the Mac job.
- The launch script refuses native-Windows installation, missing disposable-prefix sentinels, uninitialized prefixes, invalid executables or wrong digests. It redirects process output to null to prevent leakage.
- The temporary hosted runners are deleted after completion. Workflow artifacts contain only fixed allowlisted status fields, never executables or broad logs.
- This cannot demonstrate a fully installed SOLIDWORKS GUI on a physical Mac. No Windows VM is used.

See [graphics blocker issue #26](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/issues/26).

## Owned installer dialogs and popup windows

Some Win32 installer dialogs are visible **owned top-level windows**, not child HWNDs. Previous probes excluded them through the `GW_OWNER` filter, potentially missing an installer dialog even when its process was running. The updated read-only probe includes visible installer-associated owned windows in the bounded HWND/GDI analysis and reports `installer_owned_windows_max`. It retains the same process allowlist and never exports window titles, owner handles, class names, contents, screenshots, paths, installer media or credentials. A nonzero popup count is only Win32 structural evidence. The actual macOS display and SOLIDWORKS installation remain unverified.

## Install the real WebView2 prerequisite before bootstrapping SOLIDWORKS

The prior genuine bootstrapper workflow created a new Windows 11-profile Wine prefix and launched the publisher-verified SOLIDWORKS executable **without Microsoft WebView2**, even though our separate original Windows WebView2 workflow already proved signed Evergreen x64 installation and a real browser controller on Apple Silicon Wine. SOLIDWORKS requires WebView2 for its web content. We cannot assume this is the sole cause of the UI capture failure, but installing it before launching the real bootstrapper removes a concrete missing dependency.

The updated manual workflow downloads the official Microsoft x64 Evergreen standalone installer and checksum-pinned controller SDK on Windows, validates Authenticode and hashes, and stages only a short-lived Microsoft runtime/controller artifact. On Apple Silicon, it installs the unmodified runtime in the **same** isolated SOLIDWORKS prefix. The dedicated gate requires successful Microsoft installer completion and a verified WebView2 controller READY state. If not confirmed, the proprietary SOLIDWORKS launcher does not start. This avoids misinterpreting a missing browser runtime as a native UI rendering failure.

No licensed SOLIDWORKS file, license, serial, signed private URL or raw installer log is stored in the Microsoft artifact. Genuine SOLIDWORKS is still run only by explicit manual workflow dispatch. A passing WebView2 readiness check is **not** proof that browser pixels reached a macOS screen. No input handling, multi-gigabyte download, Installation Manager completion, SOLIDWORKS activation or geometry editing is automated by this workflow. An interactive licensed Windows x86-64 environment remains the most dependable route to full desktop CAD today.

## November 28: genuine installer launch with both runtimes verified

[Run 46114429550, attempt 2](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46114429550) authenticated the original licensed SOLIDWORKS bootstrapper, passed native CLR4.8.1 and genuine WebView2 in the same Wine prefix, then launched the original executable. It remained active until the 120-second observation deadline. One responsive visible candidate window, zero owned popup windows and zero child HWNDs were detected; both client GDI pixel APIs failed (StretchBlt and GetPixel). No macOS onscreen installer pixels or full installation were verified. The prior standalone synthetic control verified internal Canvas pixels and CSS layout but reported stalled animation frames and CDP capture timeout. The next PR-only synthetic differential tests foreground scheduling and software compositing separately from the default run, with fresh browser sessions and no security-related flag changes. No private installer receives these experimental settings until supported by evidence.

## Direct3D backend differential

[Run 46181590645](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46181590645) established that default and explicit OpenGL WineD3D both reject D3D11 creation with DXGI_ERROR_UNSUPPORTED. Selecting `WINE_D3D_CONFIG=renderer=vulkan` on the same pinned Wiage engine restored D3D11 device creation, expected texture readback and DXGI Present for both driver requests, without replacing the bundled Vulkan loader. The replacement authenticated MageVK produced identical results. Window GDI readback did not match; DirectComposition device, target, visual and composition swapchain were created successfully, but SetContent returned E_FAIL. No visible browser or SOLIDWORKS pixels established. Independent Direct2D API probes and fresh WebView2 Vulkan control are the next experiments; no licensed media or security changes.
