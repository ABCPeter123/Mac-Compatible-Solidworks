import Foundation
import AppKit
import CoreGraphics
import ScreenCaptureKit

@main struct SyntheticWindowOracle {
    @MainActor static func main() async {
        guard CommandLine.arguments.count == 1 else { exit(2) }
        _ = NSApplication.shared
        guard CGPreflightScreenCaptureAccess() else { exit(3) }
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
            let a = content.windows.filter { $0.title == "SWCOMPAT mapping fixture A" }
            let b = content.windows.filter { $0.title == "SWCOMPAT mapping fixture B" }
            if a.isEmpty || b.isEmpty { exit(4) }
            guard a.count == 1, b.count == 1, a[0].windowID != b[0].windowID,
                  let pid = a[0].owningApplication?.processID, pid > 1,
                  b[0].owningApplication?.processID == pid else { exit(5) }
            print("\(pid),\(a[0].windowID),\(b[0].windowID)")
        } catch { exit(6) }
    }
}
