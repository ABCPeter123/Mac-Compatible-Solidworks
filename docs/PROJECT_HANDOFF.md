# Project handoff and linear roadmap

**Last checkpoint:** 2026-11-29 (Toronto), 2026-11-30 UTC.  
**Goal:** Run the original legitimately licensed Windows SOLIDWORKS application on Apple Silicon macOS, using Wine/Wiage, Rosetta and a Metal graphics compatibility stack, without a full Windows VM.  
**Current priority:** Stage 8, composition swapchain presentation, then Stage 9 browser frame scheduling and visible pixels. The user authorized resuming implementation; first software-cadence fix is committed on PR #298 and awaiting CI.

## Resume protocol

1. Read this file and root AGENTS.md first, even in a new chat. Check current main and named PR heads, latest CI results and failed job logs; the snapshot below is not live.
2. Work on the first unresolved gate. If a relevant run is pending, use the time for a bounded independent test or root-cause analysis, not another duplicate run.
3. Commit changes on the appropriate branch, record the actual run IDs and results, and update this file on main before ending the session. Record exact next files/symbols and hypotheses. Keep prior successful evidence links.
4. Never assume green diagnostic CI proves product success. No license bypass, signature bypass, fake APIs, or redistribution of original vendor media. Keep experiments isolated and preserve strict gates.

## Linear roadmap (acceptance criteria, not a time estimate)

| Stage | Status | Evidence / completion gate |
| --- | --- | --- |
| 1. Windows execution environment | Verified scoped | Apple Silicon Wine/Wiage + Rosetta, x64/x86 probes, Win11 profile. OS version emulation is not Windows equivalence. |
| 2. Core Windows subsystems | Verified scoped | Synthetic COM, MSI, SCM, registry and process controls; vendor-specific transactions remain separate. |
| 3. Native CLR4 | Verified scoped | Original x86/x64 native managed execution after restart; setup reliability varies. |
| 4. Native .NET 4.8.1 candidate | Verified scoped | [2,446/2,446 files](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/45848826050), [274/274 GAC, four core binaries, eight deferred files](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46082976493). Not full CBS equivalence; original 4.8 MSP 1603 remains historical. |
| 5. Managed CAD prerequisites | Verified scoped | [10/10 x64/x86 CLR, WinForms, WPF, WCF, COM plus GDI](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46082976493). Not the real CAD application. |
| 6. WebView2 runtime/controller | Verified scoped | Same integrated run 46082976493: original setup exit zero, real controller persisted through CLR servicing and restart. Later fresh runs sometimes timeout; do not count recovery as installer success. |
| 7. Fundamental GPU stack | Verified scoped, experimental branches | [Shared textures/keyed mutex](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46334862343), [native HWND, D3D11 FL11.0, D2D](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46339434420). Not yet consolidated with CLR. |
| 8. Complete graphics integration | Partial, active | [Public factory passed at interval 0](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46338904196). [Combined test](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46340406253) passes native HWND but fails interval 1. Require actual frame submission, timing semantics, pixel checks and combined regressions. |
| 9. WebView2 compositor | Partial | DOM/CSS/CPU canvas verified, animation stalled, screenshot/pixels unverified. Require real rAF progress and independent visible native browser pixels. |
| 10. Original Installation Manager | Partial | [Authentic signed bootstrapper launched](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/43494158179); responsive window observed later; 120 s timeout, no verified visible interactive installer. Require visible, responsive UI in integrated prefix. |
| 11. Full installation | Not demonstrated | Complete original installation, required VBA/CEF/VC++/other version-specific prerequisites, real MSI/custom actions/services, and persisted installation. |
| 12. Licensed startup | Not demonstrated | Official activation by entitled user and visible application workspace after restart. |
| 13. Real CAD workflows | Not demonstrated | Sketch, extrude, rotate, assemblies, drawings, save/reopen actual SLDPRT/SLDASM/SLDDRW. Synthetic OLE/OpenGL tests are not product evidence. |
| 14. Mac packaging and reliability | Not demonstrated | Reproducible installation, persistent prefix, clean update/uninstall, physical Mac input/rendering, stability and performance. |

Seven scoped milestones verified, three partial, four not demonstrated. The earlier chat's ~60–65% estimate is subjective engineering-roadmap progress, not a measured compatibility percentage or completion ETA. The actual product has never completed installation or launched into its CAD workspace.

## Current exact checkpoint

- Main implementation baseline: `78cc08bac44bcf7ca7eea5d31e8726f89cb3af9f` (merge PR #289). Newer experiments are NOT on main.
- [PR #298](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/pull/298), `experiment/dxmt-native-hwnd-observer`, head `d0d3bdcadfc97a28f0e296901ea3248e81d9dd6f`, is the active graphics branch. Previous failing head was `bd8a38a36f131f83c37d3fa37b05a28072854d53`. Foundation [46340406277](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46340406277) passed; combined [46340406253](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46340406253), Mac job 141590632326, failed.
- In that combined run, native capture MATCH, hardware Present S_OK, D2D and surface/adapter controls passed. Public factory, SetContent, SetRoot and render target creation all returned S_OK, then `SWCOMPAT_D3D_DCOMP_PRESENT=887A0004` (DXGI_ERROR_UNSUPPORTED). Native HWND gate PASS, public composition window gate FAIL. GDI reads NO_MATCH for hardware HWND despite independent native capture MATCH; do not treat GDI as a GPU display oracle.
- [PR #297](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/pull/297), `experiment/dxmt-public-composition-factory`, head `b065a403d891359f7621901aac96eddb9a63e156`. Factory pixel regression 46338904196 passed at interval 0. Genuine browser differential [46338904202](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46338904202), job 141585893808, failed; all four experimental browser profiles ran.
- Browser setup timed out, but real controller survived clean restart; original transaction remains unconfirmed. Default original backend, DXMT software, DXMT CPU canvas with GPU retained, and CPU canvas with DirectComposition disabled all verified DOM/CSS/internal canvas and PNG, but rAF stalled and CDP timed out. Unmodified DXMT default canvas failed E_FAIL; explicit CPU canvas passed. No profile established browser window pixels. Do not repeat the same GPU-disable or DirectComposition-disable experiments.
- Earlier native observer failure (-6) was resolved by main-actor/AppKit initialization. Independent native AppKit positive control and actual Wine HWND native capture passed in run 46339434420 (commit 01f23f03d73dbc97c1fcb89d654bd3367b35e876).

- **New implementation:** commit [d0d3bdc](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/commit/d0d3bdcadfc97a28f0e296901ea3248e81d9dd6f) adds display-mode-derived QPC deadlines to CompositionFrameQueue::submit for intervals 1–4. Each nonzero submitted frame is retained until its nominal refresh-period hold expires before the next nonzero submission; interval 0 supersedes the hold, TEST does not mutate state, unsupported flags remain rejected. Actual texture copies and publication remain required. Native Wine DComp polls on a refresh timer; this is bounded software pacing, not hardware vblank, scanout acknowledgement, or full flip-queue semantics. Tests measure consecutive interval 4/1 timing, invalid/TEST non-submission, sequence and actual BGRA GPU snapshot readback with 0–4 and Present1, and retain both existing window pixel gates. Windows local adapter reference is separate from the actual patched Mac public factory. No CI outcome is yet established.
- **Pending CI at checkpoint:** [combined graphics 46344466767](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46344466767), [genuine browser 46344466721](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46344466721), [foundation 46344466683](https://github.com/ABCPeter123/Mac-Compatible-Solidworks/actions/runs/46344466683), all on d0d3bdc. Read logs before further edits.

## Next actions in order

1. **Fix real Present interval support.** On PR #298 (or a narrowly scoped dependent branch), inspect `compat/dxmt/composition_frame_queue.hpp` (`CompositionFrameQueue::submit`), `compat/dxmt/composition_swapchain.hpp` (`Present/Present1`), `scripts/patch_dxmt_composition_factory.py`, and `probes/d3d11_present_probe.cpp` (`run_composition`). The queue explicitly rejects nonzero sync intervals. Implement real bounded pacing/refresh semantics using appropriate macOS/compositor timing evidence; do not merely remove the guard, return S_OK, or change the failing probe to interval 0. Investigate upstream timing support (the pinned DXMT WaitForVBlank is a stub, not a timing oracle). Test intervals 0/1 and supported range, invalid input, TEST non-submission, ordered distinct frame pixels and unsubmitted-frame isolation. Preserve strict HWND capture and public composition pixel gates. Initial bounded software pacing implementation committed at d0d3bdc. Next inspect Windows pacing control, Mac public pacing markers and combined DCOMP_PRESENT/COMMIT/WINDOW results. Fix actual failures; if these pass, retain the scoped cadence result and move to Stage 9. Do not describe timer pacing as physical refresh synchronization; investigate real consumption/feedback if needed.
2. **Browser scheduling.** Investigate real compositor timing, presentation feedback and host/browser cross-process window paths. Use the existing browser probe `probes/webview2_render_probe.cpp`, `scripts/netfx481_webview2_render.py`, and confirmed native capture control `probes/metal_window_capture.swift`. Isolate scheduling separately from Canvas 2D acceleration; inspect genuine fixed-category browser/driver evidence. Require multiple actual rAF callbacks and verified browser pixels, not inferred DOM success.
3. **Consolidate proven branch changes** into a reproducible integration branch and verify original CLR4.8.1, official WebView2 installation transaction, restart, all ten managed controls and graphics in the same prefix. Keep prior passing evidence and retire obsolete workflows only after equivalent coverage is verified.
4. **Authentic installer.** Follow `docs/FIRST_AUTHENTIC_INSTALLER_TRIAL.md` and the manual opt-in `netfx481-ipd-apply-candidate-ci.yml` on main once integration is ready. Private media needs a valid signed URL and expected SHA-256 in existing Actions secrets; require the original publisher signature and strict browser transaction. User handles license/terms and any secret renewal. Do not infer availability of secrets or media. Verify actual visible installer, proceed through real installation, then stages 12–14. Do not block unrelated post-install synthetic controls if useful, but do not expand unrelated Windows reconstruction.

## Branch dependency map

Current open chain (base <- head, inspect live PR state before merging):
- main <- #290 direct2d-webview-vulkan <- #291 matched-modern-dxvk <- #292 dxmt-direct-metal <- #294 webview-dxmt-rendering <- #295 dxmt-shared-textures <- #297 dxmt-public-composition-factory <- #298 dxmt-native-hwnd-observer.
- #296 dxmt-composition-frame-queue targets #294; inspect overlap with #295/#297 before consolidation; do not blindly merge duplicate changes.
- #293 webview-host-activation targets main; #287 private-url-diagnostics targets main; #271 fresh-msi-stack-session targets main; #279 IPD manifest audit and #282 IPD msxml parser control target older IPD branches. Relevance must be assessed before closing or merging.
- Use GitHub PR and Actions APIs for live statuses. Three pending runs on PR #298 are listed in the checkpoint above.

## Supporting historical documents

- [Native IPD and integrated runtime](NETFX481_NATIVE_IPD.md)
- [Authentic installer and private media instructions](FIRST_AUTHENTIC_INSTALLER_TRIAL.md)
- [Installer prerequisites](INSTALLER_READINESS.md)
- [CAD post-install component controls](CAD_POSTINSTALL_PARALLEL.md)
- [Historical .NET/MSI investigation](ROADMAP.md)
- [CI scoping](CI_SCOPING.md)

## Checkpoint update template

Update the top date and relevant entries above rather than appending an endless chronological log. Include: latest branch/commit; actual CI run and failed job IDs; observed pass/fail markers; scope/limitations; next exact edit and acceptance test; pending runs; user-side dependencies. Keep the linear roadmap and branch map accurate. A docs-only checkpoint belongs on main even when experimental implementation is unmerged.
