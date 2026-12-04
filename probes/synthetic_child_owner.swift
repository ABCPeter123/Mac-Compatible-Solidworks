import AppKit
import Foundation
import CoreGraphics
import ScreenCaptureKit

// Synthetic fixture discovery only. The owner PID is returned exclusively
// through a private pipe; no titles, pixels, paths or window IDs are emitted.
@main struct SyntheticChildOwner {
    @MainActor static func main() async {
        guard CommandLine.arguments.count == 1 else { exit(2) }
        _ = NSApplication.shared
        guard CGPreflightScreenCaptureAccess() else { exit(3) }
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
            let matches = content.windows.filter { $0.title == "SWCOMPAT owner capture fixture" }
            guard matches.count == 1, let pid = matches[0].owningApplication?.processID, pid > 1 else { exit(4) }
            print(pid)
        } catch { exit(5) }
    }
}
