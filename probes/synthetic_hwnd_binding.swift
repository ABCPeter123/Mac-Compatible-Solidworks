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
            let held = ProcessInfo.processInfo.environment["SWCOMPAT_SYNTHETIC_HELD_ORACLE"] == "1"
            let a = content.windows.filter { $0.title == (held ? "SWCOMPAT owner capture fixture" : "SWCOMPAT mapping fixture A") }
            let b = content.windows.filter { $0.title == (held ? "SWCOMPAT secondary late fixture" : "SWCOMPAT mapping fixture B") }
            if a.isEmpty && b.isEmpty { exit(4) }
            guard a.count == 1, b.count <= 1,
                  let pid = a[0].owningApplication?.processID, pid > 1 else { exit(5) }
            if let other = b.first {
                guard other.windowID != a[0].windowID,
                      other.owningApplication?.processID == pid else { exit(5) }
            }
            print("\(pid),\(a[0].windowID),\(b.first?.windowID ?? 0)")
        } catch { exit(6) }
    }
}
