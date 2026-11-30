import AppKit
import Foundation

// Known positive control independent of Wine and DXMT.
@main struct NativeCaptureControl {
    @MainActor static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        let window = NSWindow(contentRect: NSRect(x: 100, y: 100, width: 320, height: 240),
                              styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = "SWCOMPAT native capture control"
        window.isReleasedWhenClosed = false
        window.backgroundColor = NSColor(srgbRed: 29.0/255, green: 205.0/255, blue: 91.0/255, alpha: 1)
        window.makeKeyAndOrderFront(nil)
        app.activate(ignoringOtherApps: true)
        Timer.scheduledTimer(withTimeInterval: 40, repeats: false) { _ in
            DispatchQueue.main.async { NSApplication.shared.stop(nil) }
        }
        withExtendedLifetime(window) { app.run() }
    }
}
