import AppKit
import Foundation

// Independent, native-only positive control for the exact same public
// process-targeted event sender. No Wine, private media or vendor windows.
@MainActor final class InputControl: NSObject {
    var actions = 0
    var down = false
    var up = false
    var monitor: Any?
    var window: NSWindow?
    var finished = false

    @objc func clicked(_ sender: NSButton) {
        actions += 1
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { self.finish() }
    }

    func emit(_ message: String) {
        FileHandle.standardOutput.write(Data((message + "\n").utf8))
    }

    func finish() {
        guard !finished else { return }
        finished = true
        if let monitor = monitor { NSEvent.removeMonitor(monitor) }
        emit("SWCOMPAT_APPKIT_MESSAGES=D\(down ? 1 : 0)_U\(up ? 1 : 0)_A\(actions == 1 ? 1 : 0)")
        let ok = actions == 1 && down
        emit(ok ? "SWCOMPAT_APPKIT_INPUT=PASS" : "SWCOMPAT_APPKIT_INPUT=FAIL")
        window?.orderOut(nil)
        exit(ok ? 0 : 1)
    }

    func run(local: Bool) {
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        app.finishLaunching()
        let win = NSWindow(contentRect: NSRect(x: 100, y: 100, width: 360, height: 280),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        win.title = "SWCOMPAT native input fixture"
        win.isReleasedWhenClosed = false
        guard let view = win.contentView else { exit(2) }
        let button = NSButton(frame: NSRect(x: 90, y: 90, width: 180, height: 100))
        button.title = "Synthetic click"
        button.bezelStyle = .rounded
        button.target = self
        button.action = #selector(clicked(_:))
        view.addSubview(button)
        window = win
        win.makeKeyAndOrderFront(nil)
        app.activate(ignoringOtherApps: true)
        if local {
            button.performClick(nil)
            emit(actions == 1 ? "SWCOMPAT_APPKIT_LOCAL=PASS" : "SWCOMPAT_APPKIT_LOCAL=FAIL")
            exit(actions == 1 ? 0 : 1)
        }
        monitor = NSEvent.addLocalMonitorForEvents(matching: [.leftMouseDown, .leftMouseUp]) { event in
            if event.window === win {
                if event.type == .leftMouseDown { self.down = true }
                if event.type == .leftMouseUp { self.up = true }
            }
            return event
        }
        emit("SWCOMPAT_APPKIT_FIXTURE=READY")
        DispatchQueue.main.asyncAfter(deadline: .now() + 20) { self.finish() }
        app.run()
    }
}

@main struct AppKitInputFixture {
    @MainActor static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        guard args.isEmpty || args == ["--local"] else { exit(2) }
        let control = InputControl()
        control.run(local: args == ["--local"])
    }
}
