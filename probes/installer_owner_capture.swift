import Foundation
import Darwin
import AppKit
import CoreGraphics
import ScreenCaptureKit

// Explicitly requested diagnostic in a disposable environment. Only the
// exact live host launch PID is eligible; never read titles or save images.
@main struct OwnerScopedCapture {
    static func emit(_ state: String) {
        print("SWCOMPAT_OWNER_CAPTURE=" + state)
    }
    // Classify only the density of quantized interior pixels. Never return colors
    // or positions. This diagnostic does not participate in the visibility gate.
    static func denseVariation(_ p: UnsafeBufferPointer<UInt8>, _ w: Int, _ h: Int) -> String {
        guard w >= 200, h >= 150, w <= 2048, h <= 2048, p.count >= w*h*4 else {
            return "INVALID_GEOMETRY"
        }
        var bins = [Int](repeating: 0, count: 512)
        var total = 0
        for y in (h*3/10)..<(h*7/10) {
            for x in (w*2/10)..<(w*8/10) {
                let at = (y*w+x)*4
                guard p[at+3] >= 230 else { return "INCONCLUSIVE_ALPHA" }
                let key = (Int(p[at]) >> 5)*64 + (Int(p[at+1]) >> 5)*8 + (Int(p[at+2]) >> 5)
                bins[key] += 1
                total += 1
            }
        }
        guard let dominant = bins.max(), total > 0 else { return "INVALID_GEOMETRY" }
        let different = total-dominant
        if different == 0 { return "UNIFORM" }
        return different*100 <= total ? "SPARSE" : "DISTRIBUTED"
    }

    // Count high-contrast local edges across the interior without exporting
    // their positions or colors. This is diagnostic evidence only.
    static func spatialVariation(_ p: UnsafeBufferPointer<UInt8>, _ w: Int, _ h: Int) -> String {
        guard w >= 200, h >= 150, w <= 2048, h <= 2048, p.count >= w*h*4 else {
            return "INVALID_GEOMETRY"
        }
        let left = w*2/10, right = w*8/10, top = h*3/10, bottom = h*7/10
        func different(_ a: Int, _ b: Int) -> Bool {
            for channel in 0..<3 {
                if abs((Int(p[a+channel]) >> 5) - (Int(p[b+channel]) >> 5)) >= 2 {
                    return true
                }
            }
            return false
        }
        var active = 0, quadrants = 0
        for tileY in 0..<4 {
            for tileX in 0..<4 {
                let x0 = left + (right-left)*tileX/4
                let x1 = left + (right-left)*(tileX+1)/4
                let y0 = top + (bottom-top)*tileY/4
                let y1 = top + (bottom-top)*(tileY+1)/4
                var edges = 0, samples = 0
                for y in stride(from: y0, to: y1-2, by: 2) {
                    for x in stride(from: x0, to: x1-2, by: 2) {
                        let a = (y*w+x)*4, b = a+8, c = a+w*8
                        guard p[a+3] >= 230, p[b+3] >= 230, p[c+3] >= 230 else {
                            return "INCONCLUSIVE_ALPHA"
                        }
                        samples += 1
                        if different(a,b) || different(a,c) { edges += 1 }
                    }
                }
                if edges >= max(4, (samples+199)/200) {
                    active += 1
                    quadrants |= 1 << ((tileY/2)*2 + tileX/2)
                }
            }
        }
        if active >= 6 && quadrants.nonzeroBitCount >= 3 { return "MULTI_REGION" }
        return active == 0 ? "NO_EDGES" : "LOCALIZED"
    }

    static func spatialSelfTest() -> Bool {
        let w = 400, h = 300
        var pixels = [UInt8](repeating: 255, count: w*h*4)
        func state() -> String {
            pixels.withUnsafeBufferPointer { spatialVariation($0, w, h) }
        }
        func paint(_ x: Int, _ y: Int, _ value: UInt8) {
            let a = (y*w+x)*4
            pixels[a] = value; pixels[a+1] = value; pixels[a+2] = value
        }
        guard state() == "NO_EDGES" else { return false }
        for y in 0..<20 { for x in 0..<w { paint(x,y,0) } }
        guard state() == "NO_EDGES" else { return false }
        for y in 100..<116 { for x in 152..<172 { paint(x,y,0) } }
        guard state() == "LOCALIZED" else { return false }
        for y in 0..<h { for x in 0..<w { paint(x,y,UInt8(x*255/(w-1))) } }
        guard state() == "NO_EDGES" else { return false }
        for y in 0..<h { for x in 0..<w { paint(x,y,((x/8+y/8)%2 == 0) ? 0 : 255) } }
        guard state() == "MULTI_REGION" else { return false }
        pixels[((h*3/10)*w+w*2/10)*4+3] = 0
        return state() == "INCONCLUSIVE_ALPHA"
    }

    static func densitySelfTest() -> Bool {
        let w = 200, h = 150
        var pixels = [UInt8](repeating: 255, count: w*h*4)
        func state() -> String {
            pixels.withUnsafeBufferPointer { denseVariation($0, w, h) }
        }
        guard state() == "UNIFORM" else { return false }
        let center = ((h/2)*w+w/2)*4
        pixels[center] = 0
        guard state() == "SPARSE" else { return false }
        for y in 50..<80 {
            for x in 70..<110 { pixels[(y*w+x)*4] = 0 }
        }
        guard state() == "DISTRIBUTED" else { return false }
        pixels[center+3] = 0
        return state() == "INCONCLUSIVE_ALPHA"
    }

    @MainActor static func main() async {
        if CommandLine.arguments == [CommandLine.arguments[0], "--density-self-test"] {
            let passed = densitySelfTest()
            let spatialPassed = spatialSelfTest()
            print("SWCOMPAT_OWNER_DENSITY_SELF_TEST=" + (passed ? "PASS" : "FAIL"))
            print("SWCOMPAT_OWNER_SPATIAL_SELF_TEST=" + (spatialPassed ? "PASS" : "FAIL"))
            if !passed || !spatialPassed { exit(1) }
            return
        }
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
            let density = ProcessInfo.processInfo.environment["SWCOMPAT_OWNER_DENSE_DIAGNOSTIC"] == "1"
            guard !density || (bound && late) else { emit("INVALID"); return }
            var densities = [String]()
            var spatial = [String]()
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
            var densityState = "NOT_REQUESTED"
            let state = bytes.withUnsafeMutableBytes { data -> String in
                guard let ctx = CGContext(data: data.baseAddress, width: w, height: h,
                    bitsPerComponent: 8, bytesPerRow: w*4,
                    space: CGColorSpace(name: CGColorSpace.sRGB) ?? CGColorSpaceCreateDeviceRGB(),
                    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return "CAPTURE_FAILED" }
                ctx.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
                let p = data.bindMemory(to: UInt8.self)
                if density {
                    densityState = denseVariation(UnsafeBufferPointer(p), w, h)
                    spatial.append(spatialVariation(UnsafeBufferPointer(p), w, h))
                }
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
                if density { densities.append(densityState) }
                frames.append(frame)
            }
            if late {
                let geometry = frames[0] == frames[1] ? "SAME_FRAME" : "FRAME_CHANGED"
                let uniqueness = bound ? "BOUND_WINDOW" : (recoveredUniqueness ? "RECOVERED_UNIQUENESS" : "UNAMBIGUOUS")
                print("SWCOMPAT_OWNER_LATE_CAPTURE=" + samples.joined(separator: ",") + "," + geometry + "," + uniqueness)
                if density {
                    print("SWCOMPAT_OWNER_DENSITY=" + densities.joined(separator: ","))
                    print("SWCOMPAT_OWNER_SPATIAL=" + spatial.joined(separator: ","))
                }
            } else {
                emit(samples[0])
            }
        } catch {
            emit("CAPTURE_FAILED")
        }
    }
}
