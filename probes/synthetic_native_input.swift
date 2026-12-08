import AppKit
import CoreGraphics
import Foundation
import ScreenCaptureKit

// No arbitrary title, coordinates, application selector or desktop-wide
// event posting. Only the self-authored fixture at the expected native PID.
@main struct SyntheticNativeInput {
    static func emit(_ state: String) {
        print("SWCOMPAT_NATIVE_INPUT=" + state)
    }

    @MainActor static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        guard args.isEmpty || args == ["--activate-fixture"] else { emit("INVALID"); return }
        guard let line = readLine(), line.count <= 10,
            let expected = Int32(line), expected > 1,
            String(expected) == line else { emit("INVALID"); return }
        _ = NSApplication.shared
        guard CGPreflightScreenCaptureAccess() else {
            emit("CAPTURE_PERMISSION_UNAVAILABLE"); return
        }
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(true,
                onScreenWindowsOnly: true)
            let matches = content.windows.filter { $0.title == "SWCOMPAT native input fixture" }
            guard matches.count == 1, let window = matches.first,
                window.owningApplication?.processID == expected else {
                emit("OWNER_REJECTED"); return
            }
            let frame = window.frame
            guard frame.width >= 200, frame.width <= 800,
                frame.height >= 150, frame.height <= 800,
                frame.midX.isFinite, frame.midY.isFinite else {
                emit("GEOMETRY_REJECTED"); return
            }
            guard CGPreflightPostEventAccess() else {
                emit("INPUT_PERMISSION_UNAVAILABLE"); return
            }
            if args == ["--activate-fixture"] {
                guard let app = NSRunningApplication(processIdentifier: expected),
                      app.activate(options: []) else {
                    emit("ACTIVATION_FAILED"); return
                }
                let deadline = ProcessInfo.processInfo.systemUptime + 2
                while !app.isActive && ProcessInfo.processInfo.systemUptime < deadline {
                    try await Task.sleep(nanoseconds: 100_000_000)
                }
                guard app.isActive else { emit("ACTIVATION_FAILED"); return }
            }
            // Recheck the same window immediately before the targeted event.
            let again = try await SCShareableContent.excludingDesktopWindows(true,
                onScreenWindowsOnly: true)
            let candidates = again.windows.filter { $0.title == "SWCOMPAT native input fixture" }
            guard candidates.count == 1, let current = candidates.first,
                current.windowID == window.windowID,
                current.owningApplication?.processID == expected,
                current.frame == frame else {
                emit("OWNER_REJECTED"); return
            }
            let center = CGPoint(x: frame.midX, y: frame.midY)
            guard let down = CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown,
                mouseCursorPosition: center, mouseButton: .left),
                let up = CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp,
                mouseCursorPosition: center, mouseButton: .left) else {
                emit("EVENT_CREATION_FAILED"); return
            }
            down.setIntegerValueField(.mouseEventClickState, value: 1)
            up.setIntegerValueField(.mouseEventClickState, value: 1)
            down.postToPid(expected)
            try await Task.sleep(nanoseconds: 100_000_000)
            up.postToPid(expected)
            emit("POSTED")
        } catch {
            emit("ENUMERATION_FAILED")
        }
    }
}
