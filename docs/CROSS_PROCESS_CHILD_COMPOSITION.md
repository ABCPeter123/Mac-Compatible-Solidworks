# Browser-shaped cross-process window control

This independent experiment is prepared while the actual WebView2 native capture CI runs. It is not yet compiled or run. The previous same-process synthetic HWND and DirectComposition tests do not cover a GPU-owned child window embedded in a browser-owned parent.

Chromium's documented historical architecture creates a GPU-process-owned child for DirectComposition: https://issues.chromium.org/issues/40433007 . Microsoft explicitly restricts CreateTargetForHwnd to windows owned by the caller: https://learn.microsoft.com/en-us/windows/win32/api/dcomp/nf-dcomp-idcompositiondesktopdevice-createtargetforhwnd . Never bypass that ownership check.

Pinned Wiage f72bc6d08d6239b9c831454a8b3dca0251c0c1f3 dlls/dcomp/target.c enforces same-process target ownership. Its device.c resolves shared visual handles to a same-process pointer and has unimplemented WaitForCommitCompletion/GetFrameStatistics on both interface generations. Those are source-level gaps, NOT confirmed calls by the genuine WebView2 runtime. Earlier browser logs showed IOSurface bridge load but no observed export/import, cross-process-window failure, or composition CPU transfer. Absence of those markers does not establish that no such operations occurred.

The self-authored probe first creates a 480x320 blue parent, launches the same executable in a distinct process, then creates a 240x160 centered child with its own DComp target and public composition swapchain. It preserves owner checks and requires actual Present and Commit HRESULT success, bounded child lifetime, and parent observation of the child PID. The independent native observer checks green center and both blue margins. No screenshot files are retained.

Build on native Windows x64 MSVC:
```
cl /nologo /W4 /O2 /EHsc /std:c++17 probes/d3d11_cross_process_child_probe.cpp d3d11.lib dxgi.lib user32.lib gdi32.lib
```

Use the existing authenticated and isolated DXMT integration runner for the Apple Silicon comparison; compile the native capture helper with swiftc -parse-as-library, invoke with --child-control before the probe. Require exact single CHILD_OWNER=SEPARATE_PROCESS, CHILD_PRESENT=PASS, CHILD_RESULT=COMPLETE, CHILD_HOST_OWNERSHIP=PASS, CHILD_HOST_RESULT=COMPLETE and exit zero, plus independent SWCOMPAT_NATIVE_WINDOW=MATCH and observer exit zero. A child-window presentation is not actual WebView2 compatibility. A mismatch can mean window capture omits an independently composited child; compare host capture semantics against Windows and separately inspect child/window tree if necessary. Do not loosen existing browser or graphics gates.

The prepared branch has no open PR or newly dispatched expensive CI. Integrate or test it only if actual browser evidence warrants it, after the current run.
