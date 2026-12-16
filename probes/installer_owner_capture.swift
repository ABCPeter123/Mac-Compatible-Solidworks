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
        let visibilityOnly = CommandLine.arguments == [CommandLine.arguments[0], "--binding-visibility"]
        guard (CommandLine.arguments.count == 1 || visibilityOnly),
              let line = readLine(), line.utf8.count <= 32 else { emit("INVALID"); return }
        let parts = line.split(separator: ",", omittingEmptySubsequences: false)
        let bound = ProcessInfo.processInfo.environment["SWCOMPAT_SYNTHETIC_BOUND_CAPTURE"] == "1"
        let requireCompetitor = ProcessInfo.processInfo.environment["SWCOMPAT_SYNTHETIC_BOUND_REQUIRE_COMPETITOR"] == "1"
        if visibilityOnly && !bound { emit("INVALID"); return }
        guard parts.count == (bound ? 2 : 1),
              let pid = Int32(parts[0]), pid > 1 else { emit("INVALID"); return }
        let boundID: UInt32? = bound ? UInt32(parts[1]) : nil
        if bound && (boundID == nil || boundID == 0) { emit("INVALID"); return }
        func eligible(_ windows: [SCWindow]) -> [SCWindow] {
            windows.filter { $0.owningApplication?.processID == pid &&
                (boundID == nil || $0.windowID == boundID) }
        }
        _ = NSApplication.shared
        guard CGPreflightScreenCaptureAccess() else { emit("PERMISSION_UNAVAILABLE"); return }
        do {
            let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
            let windows = eligible(content.windows)
            if visibilityOnly {
                // Only classify the exact requested native ID, never choose
                // an alternative window or expose titles, geometry or pixels.
                let matches = content.windows.filter { $0.windowID == boundID }
                if matches.isEmpty { print("SWCOMPAT_BINDING_VISIBILITY=ABSENT") }
                else if matches.count == 1 && windows.count == 1 {
                    print("SWCOMPAT_BINDING_VISIBILITY=VISIBLE")
                } else { print("SWCOMPAT_BINDING_VISIBILITY=MISMATCH") }
                return
            }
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
            var frames = [CGRect]()
            var recoveredUniqueness = false
            for attempt in 0..<(late ? 2 : 1) {
                let phase = attempt == 0 ? "INITIAL_" : "LATE_"
                func reject(_ reason: String) {
                    emit(late ? phase + reason : "OWNER_CHANGED")
                }
                if attempt > 0 { try await Task.sleep(nanoseconds: 15_000_000_000) }
                let current = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
                if bound && requireCompetitor && attempt > 0 &&
                    current.windows.filter({ $0.owningApplication?.processID == pid }).count < 2 {
                    emit("LATE_OWNER_MISSING"); return
                }
                var candidates = eligible(current.windows)
                // Only retry a late ambiguity while the original ID remains
                // present. Never capture any window during an ambiguous census.
                if attempt > 0 && candidates.count > 1 {
                    let clock = ContinuousClock()
                    let deadline = clock.now.advanced(by: .seconds(10))
                    while candidates.count > 1 {
                        guard candidates.filter({ $0.windowID == window.windowID }).count == 1 else {
                            emit("LATE_ORIGINAL_WINDOW_MISSING"); return
                        }
                        guard clock.now < deadline else {
                            emit("LATE_ORIGINAL_WINDOW_AMBIGUOUS"); return
                        }
                        try await Task.sleep(nanoseconds: 500_000_000)
                        let refreshed = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
                        candidates = eligible(refreshed.windows)
                    }
                    recoveredUniqueness = true
                }
                guard candidates.count == 1 else {
                    reject(candidates.isEmpty ? "OWNER_MISSING" : "OWNER_AMBIGUOUS"); return
                }
                guard candidates[0].windowID == window.windowID else {
                    reject("WINDOW_CHANGED"); return
                }
                // The exact window may resize between samples, but each sample
                // must retain a stable frame and the same PID/window ID.
                let frame = candidates[0].frame
                guard frame.width >= 200, frame.height >= 150,
                      frame.width <= 2048, frame.height <= 2048 else {
                    emit("INVALID_GEOMETRY"); return
                }
                if !late && frame != window.frame { emit("OWNER_CHANGED"); return }
            let filter = SCContentFilter(desktopIndependentWindow: candidates[0])
            let config = SCStreamConfiguration()
            config.width = Int(frame.width)
            config.height = Int(frame.height)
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
            if bound && requireCompetitor && attempt > 0 &&
                after.windows.filter({ $0.owningApplication?.processID == pid }).count < 2 {
                emit("LATE_OWNER_MISSING"); return
            }
            let remaining = eligible(after.windows)
            guard remaining.count == 1 else {
                reject(remaining.isEmpty ? "OWNER_MISSING" : "OWNER_AMBIGUOUS"); return
            }
            guard remaining[0].windowID == window.windowID else {
                reject("WINDOW_CHANGED"); return
            }
            guard remaining[0].frame == frame else { reject("FRAME_UNSTABLE"); return }
                samples.append(state)
                frames.append(frame)
            }
            if late {
                let geometry = frames[0] == frames[1] ? "SAME_FRAME" : "FRAME_CHANGED"
                let uniqueness = bound ? "BOUND_WINDOW" : (recoveredUniqueness ? "RECOVERED_UNIQUENESS" : "UNAMBIGUOUS")
                print("SWCOMPAT_OWNER_LATE_CAPTURE=" + samples.joined(separator: ",") + "," + geometry + "," + uniqueness)
            } else {
                emit(samples[0])
            }
        } catch {
            emit("CAPTURE_FAILED")
        }
    }
}
