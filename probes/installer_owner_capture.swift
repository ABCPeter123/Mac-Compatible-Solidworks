import Foundation
import AppKit
import CoreGraphics
import ScreenCaptureKit

// Explicitly requested diagnostic in a disposable environment. Only the
// exact live host launch PID is eligible; never read titles or save images.
@main struct OwnerScopedCapture {
    static func emit(_ state: String) {
        print("SWCOMPAT_OWNER_CAPTURE=" + state)
    }
    @MainActor static func main() async {
        guard CommandLine.arguments.count == 1,
              let line = readLine(), line.utf8.count <= 10,
              let pid = Int32(line), pid > 1 else { emit("INVALID"); return }
        _ = NSApplication.shared
        guard CGPreflightScreenCaptureAccess() else { emit("PERMISSION_UNAVAILABLE"); return }
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
            let windows = content.windows.filter { $0.owningApplication?.processID == pid }
            guard windows.count == 1 else {
                emit(windows.isEmpty ? "NO_DIRECT_OWNER_WINDOW" : "AMBIGUOUS"); return
            }
            let window = windows[0]
            guard window.frame.width >= 200, window.frame.height >= 150,
                  window.frame.width <= 2048, window.frame.height <= 2048 else {
                emit("INVALID_GEOMETRY"); return
            }
            let late = ProcessInfo.processInfo.environment["SWCOMPAT_OWNER_LATE_CAPTURE"] == "1"
            var samples = [String]()
            for attempt in 0..<(late ? 2 : 1) {
                if attempt > 0 { try await Task.sleep(nanoseconds: 15_000_000_000) }
                let current = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
                let candidates = current.windows.filter { $0.owningApplication?.processID == pid }
                guard candidates.count == 1, candidates[0].windowID == window.windowID,
                      candidates[0].frame == window.frame else { emit("OWNER_CHANGED"); return }
            let filter = SCContentFilter(desktopIndependentWindow: candidates[0])
            let config = SCStreamConfiguration()
            config.width = Int(window.frame.width)
            config.height = Int(window.frame.height)
            config.showsCursor = false
            let image = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
            let w = image.width, h = image.height
            guard w >= 200, h >= 150, w <= 2048, h <= 2048 else {
                emit("INVALID_GEOMETRY"); return
            }
            // Interior samples exclude most titlebar/border decoration. Report
            // coarse variation, never content, coordinates, colors or identifiers.
            var bytes = [UInt8](repeating: 0, count: w*h*4)
            let state = bytes.withUnsafeMutableBytes { data -> String in
                guard let ctx = CGContext(data: data.baseAddress, width: w, height: h,
                    bitsPerComponent: 8, bytesPerRow: w*4,
                    space: CGColorSpace(name: CGColorSpace.sRGB) ?? CGColorSpaceCreateDeviceRGB(),
                    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return "CAPTURE_FAILED" }
                ctx.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
                let p = data.bindMemory(to: UInt8.self)
                var bins = [Int: Int]()
                for y in 3...7 {
                    for x in 2...8 {
                        let at = ((h*y/10)*w+w*x/10)*4
                        guard p[at+3] >= 230 else { return "INCONCLUSIVE_ALPHA" }
                        let key = (Int(p[at])/32)*64 + (Int(p[at+1])/32)*8 + Int(p[at+2])/32
                        bins[key, default: 0] += 1
                    }
                }
                return bins.values.filter { $0 >= 2 }.count >= 2 ? "INTERIOR_VARIATION" : "NO_INTERIOR_VARIATION"
            }
            // Recheck uniqueness and native window ID after capture. This is
            // still a heuristic, not proof of correct installer UI or input.
            let after = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
            let remaining = after.windows.filter { $0.owningApplication?.processID == pid }
            guard remaining.count == 1, remaining[0].windowID == window.windowID, remaining[0].frame == window.frame else {
                emit("OWNER_CHANGED"); return
            }
                samples.append(state)
            }
            if late {
                print("SWCOMPAT_OWNER_LATE_CAPTURE=" + samples.joined(separator: ","))
            } else {
                emit(samples[0])
            }
        } catch {
            emit("CAPTURE_FAILED")
        }
    }
}
