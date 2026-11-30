# SOLIDWORKS macOS Compatibility Lab

An open-source engineering testbed for running the **original, licensed Windows SOLIDWORKS application** on macOS, without rebuilding SOLIDWORKS or requiring a commercial VM.

**Status: native Microsoft CLR 4.8.1 and official WebView2 now coexist in one Apple Silicon Wine prefix. All 10 x86/x64 CAD prerequisite probes and native Win32 GDI passed. SOLIDWORKS installation, activation and CAD functionality remain unverified.**


## Start here: current project handoff

**[PROJECT_HANDOFF.md](docs/PROJECT_HANDOFF.md)** is the canonical linear roadmap, verified milestone ledger, current blockers, branch dependencies and exact next action. All coding agents and new project chats should read it first, check live CI, and update it after each development session. See [AGENTS.md](AGENTS.md) for continuation rules. The older roadmap and diagnostics remain historical evidence.

## Current milestone: combined runtime prerequisites verified

[Integrated Apple Silicon run 46082976493](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46082976493) installed genuine WebView2 with exit zero, verified controller creation after full Wine shutdown/restart, serviced the authentic Microsoft CLR4 to the experimental original-payload 4.8.1 candidate, registered all 274 original GAC entries, verified eight deferred files and all four native CLR/mscorlib byte identities, and rechecked WebView2 afterward. Both architectures passed CLR, WinForms, WPF pixel readback, WCF and COM tests. HTML/DOM, Canvas 2D and CSS layout passed; browser compositor pixels and animation frames remain unverified. This is not complete Windows CBS equivalence.

**Next: [run the integrated licensed bootstrapper workflow](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/workflows/netfx481-ipd-apply-candidate-ci.yml)** on `main` with `try_solidworks_after_ipd` enabled. Supply a private unexpired installer URL and matching SHA-256 through GitHub Actions secrets; see [setup instructions](docs/FIRST_AUTHENTIC_INSTALLER_TRIAL.md). The original installer is never fetched during an ordinary PR or push. No license activation or full installation is automated.

## Authentic installer launch (verified process execution, installation unverified)

For a legitimately licensed **SOLIDWORKS Student Edition** serial beginning with 9020, the official [Community Download](https://www.solidworks.com/support/community-download) offers the installer for the student's entitled release. Student licenses are version-specific; possession of a serial alone does not verify access to SOLIDWORKS 2026.

The opt-in [licensed installer trial](.github/workflows/solidworks-bootstrap-trial.yml) verifies the original installer’s SHA-256 and Windows Authenticode publisher, then attempt its initial process launch in a disposable Apple Silicon Wine prefix. Installer media stays private and is never committed to this public repository. It requires a user-authorized time-limited private download URL and expected SHA-256 stored as GitHub Actions secrets. See [private setup instructions](docs/FIRST_AUTHENTIC_INSTALLER_TRIAL.md).

**The authentic SOLIDWORKS installer has now been downloaded, digitally verified and executed under hosted Apple Silicon Wine** ([CI run 43494158179](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43494158179)). Its process started and remained running until the bounded 120-second timeout. Installation Manager visibility, completed installation, activation and working CAD remain **NOT VERIFIED**. Later diagnostic runs detected one visible, responsive installer-associated Win32 window, but client-area pixel readback failed. The current probe also checks visible child HWNDs, owned popup windows and composition styles on the next manually dispatched trial, without collecting screenshots or licenses.

## Historical compatibility blocker: original Microsoft .NET 4.8 MSP error 1603

The experimental original-payload IPD route now provides a functional native 4.8.1 runtime candidate without asserting that the original 4.8 MSP or Windows CBS servicing succeeds. The following evidence remains historical context, not the current integrated runtime blocker.

**Verified on authenticated Apple Silicon, November 24, 2026:** [Run #45426863980, attempt 2](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45426863980) passed genuine .NET 4.0 x64 and x86 NGen preflights, installed the original signed .NET 4.8 x64 MSI, changed the authentic x64 Microsoft CLR binary, reached genuine registry `NETFX48_RANGE`, and ran native-only managed code successfully **after a clean Wine restart**.

The **unchanged original Microsoft .NET 4.8 x64 MSP failed**, however, and an independently compiled Win32 process monitor established the full Windows Installer exit code **`00000643` (decimal 1603)**, rather than inferring it from Wine's POSIX low byte 67. The private verbose patch log identified an x64 NGen custom-action hint and a missing-service error class, **not a proven causal operation**. Both original CLR optimization services were registered; their state does not establish patch success. Changing Wine's reported Windows version and pausing authentic NGen queues did not fix the MSP.

The [current authenticated Apple Silicon workflow](.github/workflows/netfx48-wiage-ngen-progress-msi-once-ci.yml) authenticates unchanged Microsoft setup media and requires the genuine native CLR4/NGen preflight, exact original MSI **and** MSP success, a restarted real Microsoft CLR, a genuine Release value and native-only managed execution. [Run #45502751553, attempt 2](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45502751553) passed both original NGen preflights, the signed x64 .NET 4.8 MSI and post-restart native managed code, but the **unchanged x64 MSP still returned full Win32 `00000643` (1603)**. [PR #261](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/pull/261) fixed truncation of the private Wine MSI trace. Its first complete authenticated trace classified only `MSI_UNATTRIBUTED_SCRIPT_ENGINE` and `MSI_TRACE_NONFINAL_UNKNOWN`, without identifying a causal vendor action. [PR #262](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/pull/262) allows one isolated, genuine fresh-prefix retry only after a proven original CLR4 MSI 1603 without any installed CLR, and does not bypass success gates. [PR #264](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/pull/264) adds a **read-only** native product registration and package-cache check before the original MSP, reporting only private-safe fixed enums. [Authenticated run #45512909191](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45512909191) did not reach the MSP because a prior CLR4 bootstrapper timed out even though original Microsoft CLR binaries survived and native-only managed code passed after a clean Wine restart. [Merged PR #265](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/pull/265) fixed that evidence mismatch without treating timed-out setup as successful. [Authenticated run #45516726602](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45516726602) reached original .NET4.0 MSI 1603 without a CLR, then exposed a bad import in its one-time clean-prefix retry before signed MSP testing. [PR #266](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/pull/266) fixed that workflow import. [Authenticated run #45518474022](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45518474022) then passed the original signed .NET4.8 x64 MSI, genuine CLR after restart, and independently proved that the original MSI product **IS registered** and its cached LocalPackage **IS present**. The unchanged original MSP still failed exact native Win32 **1603**. [Merged PR #267](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/pull/267) and [authenticated run #45522878087](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45522878087) proved the original MSP is **APPLICABLE in the machine installation context**, yet the unchanged quiet `/p` still returned Win32 1603. [Merged PR #268](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/pull/268) adds an opt-in, documented Microsoft silent patch servicing command with `REINSTALL=ALL REINSTALLMODE=ecmus` ([Microsoft reference](https://learn.microsoft.com/windows-server/administration/windows-commands/msiexec#update-options)). The original signed package bytes, Wine version, exact native Win32 exit and independently verified CLR acceptance gates are unchanged. [Authenticated experiment #45527110314](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45527110314) selected this distinct command profile, but the original MSI timed out and was safely reaped at 420 seconds, before any original MSP invocation. [Merged PR #269](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/pull/269) restricts a 1200-second MSI prerequisite budget to this native explicit-reinstall arm and retains the 420-second MSP deadline. Its signed-installer contract and full compatibility CI passed. [Authenticated experiment #45690667294](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45690667294) completed the genuine MSI and actually executed `NATIVE_REINSTALL`, but the original MSP again returned full native Win32 1603. Registered product, cached package and machine-context applicability were still confirmed. [PR #270](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/pull/270) distinguishes Wine's immediate-sequence, deferred commit and assembly-finalization failures and tests an inherited 65520 KiB host stack in the actual signed MSI/MSP launch shell (the earlier NGen step's stack setting did not carry between shells). This is a distinct host compatibility experiment motivated by [Wine bug #60281](https://bugs.winehq.org/show_bug.cgi?id=60281), not a proven 1603 remedy. Existing Wine service processes may retain their prior stack. The original packages, documented silent reinstall arguments, bounded deadlines and genuine success gates remain unchanged.

**Complete .NET 4.8 servicing is not verified.** The original MSP must return genuine success before installing .NET 4.8.1. SOLIDWORKS installation, activation, and CAD functionality remain unverified.

The following paragraphs preserve earlier milestones as historical evidence. The [current roadmap](docs/ROADMAP.md), [CI scope](docs/CI_SCOPING.md), and [Issue #115](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/issues/115) carry the latest acceptance criteria.

### Historical .NET diagnostics

**November 15, 2026:** Native Microsoft .NET Framework 4.0 has now loaded, completed native-only managed execution, and survived a Wine restart in two authenticated Apple Silicon runs ([first](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43743135426), [repeat](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43744752248)). Other runs still fail, and neither a timeout nor an infrastructure-green job proves that the installer finished correctly.

**November 19, 2026 Rosetta-patched Wine result:** The independently checksum-pinned Wiage Wine 11.13 macOS 26 trial [44442151805](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/44442151805) reproduced a genuine original Microsoft **.NET 4.0 x64 and x86** runtime in a newly initialized Apple Silicon prefix. The Microsoft installer monitor timed out, but both managed-runtime architectures passed, x64 Microsoft CLR hosting via native `mscoree.dll` passed, and x64 native-only managed execution still passed after Wine restart. Wine's builtin `mscoree` did **not** pass the same hosting test. This verifies working original Microsoft **4.0 runtime execution**, not a completed installer transaction or .NET 4.8/4.8.1. [An isolated original signed .NET 4.8 experiment](.github/workflows/netfx48-wiage-direct-once-ci.yml) now tests this specific Wine engine after independently checking the functioning native 4.0 prefix. It must not claim 4.8 from the 4.0 milestone. Actual SOLIDWORKS remains unverified.

**November 16, 2026 native 4.8 loader breakthrough:** [Apple Silicon run 43798619311](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43798619311) reproduced error 126 loading the genuine signed-package Microsoft .NET 4.8 x64 `clr.dll`. It identified two missing direct imports, recovered both original x64 dependencies from the *same authenticated Microsoft MZZ*, and subsequently loaded that original CLR successfully (`LOADED`, process exit 0). This proves a **native Windows loader milestone only**. It does not prove CLR hosting, managed execution, framework installation, or SOLIDWORKS operation. The subsequent [CLR-hosting and shim activation diagnostic](docs/NETFX48_SHIM_ACTIVATION.md) established that Wine's mscoree selects another runtime; direct original Microsoft mscoreei.dll LoadLibrary returns 1114 even on genuine Windows, while the public mscoree.dll/CLRCreateInstance path succeeds on Windows. The next gate is coherent **native mscoree CLR activation in a genuinely installed Wine prefix**, not further standalone shim copying.

The original Microsoft **4.8.1 upgrade** still returns **5100 (system requirements)** on the persistent 4.0 prefix under both Wine's Windows 10 and Windows 11 21H2 reported profiles. The failing prerequisite remains unidentified. The 4.8.1 CLR update and Release registration have not been verified. SOLIDWORKS installation, activation and CAD operation remain unverified.

The single active workstream is [Issue #115](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/issues/115), with decision gates in the [roadmap](docs/ROADMAP.md). Repeating generic MSI, SCM or graphics tests does not advance this blocker. Signed Microsoft installer workflows are [manual-only](docs/CI_SCOPING.md) to avoid redundant cloud runs.

## Real Microsoft .NET Framework 4.8.1 experiment on Apple Silicon Wine

Earlier managed-code tests could run on Wine Mono, which is not Microsoft's .NET Framework 4.8.1. The new [real .NET 4.8.1 experiment](docs/NETFX481_REAL_RUNTIME.md) runs the original Microsoft-signed offline installer in disposable Apple Silicon Wine and checks the registry Release version, managed CLR identity and functional C# operations using an independently compiled Windows probe. The sanitized outcome separately reports whether the framework is READY and whether the installer actually succeeded. An experiment finishing successfully does not prove SOLIDWORKS runs.

## Functional WebView2 and correct MSI paths in the real Mac prefix

The local Mac tooling now verifies a **real Microsoft WebView2 browser controller** in the persistent SOLIDWORKS Wine prefix. \`native-webview2\` accepts an original user-supplied Microsoft Evergreen x64 installer, SHA-256 manifest and our compiled x64 controller probe; it installs the runtime only when that controller is not already ready. \`native-install --require-webview2-probe <probe.exe>\` blocks SOLIDWORKS until the browser controller works in the same prefix. Windows MSI packages now receive Windows drive-qualified paths through Wine's actual drive mapping instead of macOS-style paths. See the [local setup guide](docs/NATIVE_MAC_INSTALL.md#verify-actual-webview2-operation-before-solidworks).

This removes known runtime and package-path obstacles. It does **not** establish correct macOS pixel composition, .NET Framework 4.8.1 compatibility, complete SOLIDWORKS installation, activation, or CAD operation.

## Native macOS Wine installation (experimental, local, no VM)

The repository now has a **real interactive local installer workflow** for users with a Mac, a supported Wine build and legitimately obtained original SOLIDWORKS media. It uses a persistent isolated Wine prefix, discovers expected SOLIDWORKS 2026 prerequisite installers in full installation media, and optionally starts those original installers with a visible UI when explicitly requested. The original Installation Manager runs **from its media directory**, without the hosted CI test's 120-second forced termination. This is an actual user-facing execution path, though **successful SOLIDWORKS installation and operation remain unverified**.

```bash
# On a Mac with Python and Wine installed, from this repository:
python3 -m swcompat native-audit "/path/to/extracted/SOLIDWORKS-media"
python3 -m swcompat native-install "/path/to/extracted/SOLIDWORKS-media"
```

Both commands require the original licensed installation media; neither downloads proprietary product binaries nor accepts license terms or activation on your behalf. The first command inspects files without Wine; the second creates or reuses an isolated persistent prefix and launches the original installer interactively. To attempt manual prerequisite installation from a complete official administrative image, explicitly add `--install-prerequisites`. Normal setup should first use the original Installation Manager. Complete steps and limits: [native Mac installation guide](docs/NATIVE_MAC_INSTALL.md).

## Working desktop SOLIDWORKS access from a Mac without a Mac-hosted VM

The direct Apple Silicon Wine port is still experimental and has not demonstrated a working SOLIDWORKS installation. For actual CAD work, use a **licensed Windows 11 x86-64 workstation** with SOLIDWORKS installed and access it from macOS using the official Microsoft Windows App. The workstation does the CAD execution; there is no Windows VM on the Mac. An available Windows host or hosted Windows workstation, a private LAN/VPN, and a valid license are required.

Generate a safe RDP connection profile without exposing Remote Desktop on the public Internet:

```sh
python3 -m scripts.solidworks_remote_mac --host 100.100.55.4 --output SOLIDWORKS-Remote.rdp
```

Open the generated file with Windows App on macOS. The tool refuses public IP endpoints, embeds no credentials, and requires certificate validation. See [Mac remote desktop setup](docs/MAC_REMOTE_DESKTOP.md). This provides real remote Windows SOLIDWORKS rather than claiming a native macOS port.

## Why this exists

The goal is to identify and fix missing interfaces between SOLIDWORKS, Wine, and macOS. First we establish basic Windows x64 execution and Windows OpenGL/WGL support, then investigate dependencies and installer behavior. We do not try to reverse-engineer Windows in its entirety.

## Cloud-first development

You do **not** need a Mac to develop this project. GitHub Actions runs tests on macOS Apple Silicon (`macos-15`), macOS Intel (`macos-15-intel`), and Linux. It builds an independent Windows x64 OpenGL probe and uploads machine reports. An optional Linux Wine/WGL smoke test runs through manual workflow dispatch.

Go to [Actions](../../actions) and select **Compatibility foundation**, or see [cloud testing](docs/CLOUD_TESTING.md).

Hosted test runners have limited GPU, interactivity, and licensing capabilities. Passing CI **does not mean SOLIDWORKS works**. Eventually we need a licensed physical Mac or equivalent suitable interactive environment.

## Experimental Wine execution on hosted Macs

The separate [macOS Wine experiment](.github/workflows/wine-macos-experimental.yml) downloads the upstream Wine 11.21 development bundle on hosted Intel and Apple Silicon machines. The exact 225 MB archive is pinned to its SHA-256 digest and is not committed to this repository. This workflow tries actual Win32 execution and a WGL/OpenGL context under Wine, collecting logs even if either operation fails.

[Inspect the experiment's workflow runs](../../actions/workflows/wine-macos-experimental.yml). A passing dependency or download step is not equivalent to a passing WGL probe, and neither proves SOLIDWORKS compatibility.

## Graphics backend research

Our first hosted macOS tests proved Windows x64 execution but **not** WGL graphics: the tested Gcenx Wine 11.21 package explicitly disables OpenGL (`--without-opengl`). Native Metal framebuffer rendering has passed on both hosted Mac architectures.

We now test **Mesa Zink → Vulkan/MoltenVK → Metal**, using an independent Windows x64 OpenGL probe and a checksum-pinned Mesa 26.2.6 Windows distribution. See the [Zink experiment](.github/workflows/wine-zink-macos.yml) and [documented evidence](docs/KNOWN_ISSUES.md). Test logs are published as workflow artifacts. The experiment uses only open-source runtime DLLs and a disposable Wine prefix, never SOLIDWORKS binaries.

### Confirmed Apple Silicon Windows OpenGL software-rendering fallback

Our [macOS and Linux experiment](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43261277885) succeeded at **Windows x64 WGL OpenGL 4.5 context creation** on hosted Apple Silicon, using Wine 11.21 plus Mesa 25.1.9 with the `llvmpipe` software renderer. This avoids the missing Vulkan features that blocked the newer Mesa Zink path. The independent Windows program creates a context, selects a pixel format, clears the viewport, and swaps buffers. The stricter pixel-readback test and latest CI results are tracked in [the software OpenGL workflow](.github/workflows/wine-software-opengl.yml).

See [software OpenGL installation and launching](docs/SOFTWARE_OPENGL.md) for a reproducible test configuration and `scripts.software_launch` launcher. This is still experimental, potentially slow CPU rendering. **The actual SOLIDWORKS installer, activation, and CAD functions have not been tested.**

## Event-driven Windows GUI compatibility probe

The original [Win32 GUI/WGL session test](docs/GUI_SESSION.md) exercises a real Windows window and child button, a message pump, synthetic mouse/selection input, viewport resize, two pixel-verified OpenGL frames and Win32 state save/reopen. It runs using the existing Mesa llvmpipe path on Linux Wine and Apple Silicon Wine. Compile it with `sh scripts/build-wgl-probe.sh`, then run:

```sh
python3 -m swcompat --prefix "$SWPREFIX" probe-wgl --exe build/win_gui_session_probe.exe
```

A passing test does not demonstrate physical Mac input, the SOLIDWORKS GUI or a real CAD document.

## Fix applied: prepare the real SOLIDWORKS prefix with Microsoft WebView2

Previous genuine SOLIDWORKS installer tests launched the original bootstrapper in an otherwise fresh Wine prefix. The independent Microsoft WebView2 test had already confirmed official x64 Evergreen runtime installation and controller creation on hosted Apple Silicon Wine, but **that runtime was missing from the actual SOLIDWORKS prefix**.

The manual licensed installer workflow now downloads the official Microsoft-signed WebView2 runtime, validates its publisher and SHA-256 on Windows, installs it into the **same** disposable Apple Silicon Wine prefix, and **requires an actual READY WebView2 controller before starting the signed SOLIDWORKS bootstrapper**. This addresses a known missing requirement for SOLIDWORKS web content, but does not demonstrate installer UI pixels, full product installation or CAD use. See [details](docs/FIRST_AUTHENTIC_INSTALLER_TRIAL.md#install-the-real-webview2-prerequisite-before-bootstrapping-solidworks).

## SOLIDWORKS installer prerequisites research

The [installation prerequisite reconnaissance workflow](.github/workflows/installer-prereq-ci.yml) builds a small read-only Windows x64 executable. It checks Windows Installer, COM, service manager access, VC++ runtime indicators, .NET Framework registry signals, and basic host information on native Windows, Linux Wine, and Apple Silicon Wine.

The reference requirements come from SOLIDWORKS Design 2026. See [installation compatibility findings](docs/INSTALLER_READINESS.md) and the [machine-readable prerequisite catalog](config/prerequisites_2026.json). Run the probe in an existing Wine prefix:

```sh
python3 -m swcompat probe-prereqs
```

The probe needs the Windows x64 executable from CI. A successful probe only confirms its own completion, not readiness to install SOLIDWORKS. No proprietary installer or licensing material is used in public CI.

## Offline SOLIDWORKS installation-media preflight

We can now inspect an **authorized local SOLIDWORKS 2026 installer folder** without installing or uploading it:

```sh
python3 -m scripts.installer_media_preflight \
  --media "/path/to/authorized/SOLIDWORKS_2026" \
  --output "$HOME/swcompat-preflight.json"
```

The inventory identifies the Installation Manager entrypoint, official prerequisite filenames, and broad Windows PE import categories. It does not run the installer, expose user paths in JSON, or claim the installation media is complete. See [local media preflight and privacy controls](docs/INSTALLER_MEDIA_PREFLIGHT.md) and its [synthetic-media CI tests](.github/workflows/installer-media-preflight.yml).

## Local SOLIDWORKS installation-log analysis

When an authorized Installation Manager run produces `IM_Logs.zip`, you can generate a redacted, **offline** diagnostic report:

```sh
python3 -m scripts.solidworks_log_triage \
  --logs "/path/to/IM_Logs.zip" \
  --output "$HOME/swcompat-log-report.json"
```

The tool recognizes a fixed set of MSI, COM, service, runtime, and WebView2 error patterns. It never exports raw log lines, user paths, license tokens, or unknown error codes. See [log collection and safe triage](docs/INSTALLATION_LOG_TRIAGE.md). A recognized error remains a possible diagnostic, not proof of its root cause.

## Offline installer evidence correlation

After generating either sanitized report, use the [offline evidence correlator](docs/INSTALLER_EVIDENCE_REPORT.md) to prioritize the next compatibility investigation:

```sh
python3 -m scripts.installer_evidence_report \
  --media-report "$HOME/swcompat-preflight.json" \
  --log-report "$HOME/swcompat-log-report.json" \
  --output "$HOME/swcompat-evidence.json"
```

Either input report is optional if unavailable. The output contains only known diagnostic categories and fixed next-step guidance. It never claims that SOLIDWORKS is installed or usable.

## Microsoft WebView2 loader compatibility research

The [Windows WebView2 SDK loader probe](docs/WEBVIEW2_LOADER.md) tests the genuine Microsoft loader's browser-version API on Windows Server, Linux Wine, and Apple Silicon Wine using the independent x64 executable. It distinguishes a callable SDK loader from a runtime that could not be discovered. This is a narrower prerequisite check, **not** a WebView2 browser-controller test or a SOLIDWORKS installation.

## WebView2 environment and controller creation test

The [WebView2 Win32 controller compatibility experiment](docs/WEBVIEW2_CONTROLLER.md) now tests real asynchronous COM environment creation, controller creation inside an HWND, and access to the controller's WebView2 interface. It builds an independent Windows x64 executable against Microsoft's checksum-pinned SDK, then compares native Windows Server with Linux Wine and Apple Silicon Wine.

The report distinguishes an API test that **completed** from a browser controller that actually reached **READY**. No HTML rendering, SOLIDWORKS installation, licensing or CAD workflows are claimed.

## Official WebView2 Runtime installation under Wine

The [Evergreen standalone runtime experiment](docs/WEBVIEW2_RUNTIME_INSTALL.md) now tests the real Microsoft-signed Windows x64 WebView2 Runtime installer in **disposable** Linux Wine and Apple Silicon Wine prefixes. Native Windows verifies the installer publisher signature and stages the exact SHA-256 for the Wine hosts. We run the original WebView2 controller test before and after installation.

In [hosted CI run 43346665424](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43346665424), the Apple Silicon installation **succeeded**, and the WebView2 environment/controller became READY. The same installer exited with code 1 under Linux Wine and did not produce a runtime. A created controller is not proof of rendered HTML or SOLIDWORKS UI compatibility.

## Chromium CSS layout and frame scheduling diagnostics

The [CSS layout and animation frame experiment](docs/WEBVIEW2_LAYOUT_FRAMES.md) **verified** Chromium's CSS box geometry, `elementFromPoint` hit testing and ticking `requestAnimationFrame` callbacks on hosted Apple Silicon Wine ([CI 43378297592](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43378297592)). These browser-internal functions work despite the ongoing screenshot `CDP_TIMEOUT` and unverified GDI window pixels. They **do not** prove visible WebView2 window output or SOLIDWORKS compatibility.

## Chromium Canvas 2D internal pixel isolation

The [Canvas 2D experiment](docs/WEBVIEW2_CANVAS.md) **verified** original Chromium Canvas `fillRect`, actual `getImageData` RGBA samples, and browser-internal PNG encoding on hosted Apple Silicon Wine in [CI run 43367914050](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43367914050). This narrows the observed incompatibility to later window presentation or capture behavior. Correct internal Canvas pixels **do not** prove the WebView2 window displays them: screenshot APIs still time out and GDI window pixels remain unverified. The fail-closed Canvas report is required for the known screenshot-blocker diagnostic classification.

## WebView2 HTML, DOM, screenshot, and compositor diagnostics

The [Win32 WebView2 rendering experiment](docs/WEBVIEW2_RENDERING.md) tests inline HTML navigation, JavaScript DOM execution, WebView2 CapturePreview, Chromium DevTools screenshots, and independent GDI readback from the window and desktop. It decodes the PNG and checks two actual pixel colors on native Windows.

**Verified outcome:** The signed Microsoft WebView2 Runtime installs and supports controller creation, HTML navigation and DOM execution on hosted Apple Silicon Wine. However, WebView2 screenshot callbacks time out, GDI window readback returns NO_MATCH, and GDI desktop readback fails. **No WebView2 display pixels have been verified on macOS.**

The default macOS CI run distinguishes a complete known-negative compositor diagnostic from unexpected regressions. A manual workflow run with `require_macos_pixels=true` enforces real screenshot or GDI pixel proof and **fails** on the current Mac configuration. A green *diagnostic* does not establish rendering or SOLIDWORKS compatibility.

All pages and pixel colors are synthetic. No external pages, user data, screenshot artifacts or SOLIDWORKS installer files are involved.

## Local development

Requires Python 3.10+:

```sh
python3 -m unittest discover -s tests -v
python3 -m swcompat doctor --json
```

With a compatible externally installed Wine binary:

```sh
python3 -m swcompat init
python3 -m swcompat probe-win32
```

With an x86_64 MinGW-w64 cross-compiler:

```sh
./scripts/build-wgl-probe.sh
python3 -m swcompat probe-wgl
```

Use `--wine /path/to/wine` if Wine is not found. Wine prefixes and logs are isolated from `~/.wine`. For a properly licensed installer, `python3 -m swcompat install /path/to/installer.exe` starts an investigation and logs errors. It does **not** promise a successful installation. Analyze failures with `python3 -m swcompat analyze /path/to/logfile`.

## Scope and licensing

This project neither includes SOLIDWORKS nor distributes its binaries, activation keys, Windows files, or copy-protection bypasses. Use only installers and software you are licensed to run. Wine and any dependencies retain their own licenses. Project-authored code is MIT licensed. This project is not affiliated with Dassault Systèmes.
