import Foundation
import CoreGraphics
import AppKit
import ScreenCaptureKit

// Only capture the specifically named self-authored test window. No
// whole-screen capture, no pixel images on disk, no application data.
@main struct SyntheticWindowCapture {
    static func emit(_ value: String) {
        FileHandle.standardOutput.write(Data((value + "\n").utf8))
    }
    @MainActor static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        guard args.isEmpty || args == ["--native-control"] || args == ["--browser-control"] || args == ["--child-control"] || args == ["--child-offset-control"] else { emit("SWCOMPAT_NATIVE_WINDOW=CAPTURE_FAILED"); return }
        let browser = args == ["--browser-control"]
        let translated = args == ["--child-offset-control"]
        let child = args == ["--child-control"] || translated
        let title = child ? "SWCOMPAT cross-process composition control" : (browser ? "SWCOMPAT local browser pixel control" : (args.isEmpty ? "Synthetic D3D11 control" : "SWCOMPAT native capture control"))
        _ = NSApplication.shared
        emit("SWCOMPAT_CAPTURE_STAGE=PREFLIGHT")
        guard CGPreflightScreenCaptureAccess() else {
            emit("SWCOMPAT_NATIVE_WINDOW=PERMISSION_UNAVAILABLE"); return
        }
        emit("SWCOMPAT_CAPTURE_STAGE=ENUMERATION")
        var seen = false
        var attemptedCapture = false
        var validReadback = false
        var captureErrors = 0
        var observedPageColors = 0
        let deadline = ProcessInfo.processInfo.systemUptime + (browser ? 12.0 : 25.0)
        while ProcessInfo.processInfo.systemUptime < deadline {
            do {
                let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
                let windows = content.windows.filter { $0.title == title }
                if windows.count == 1 {
                    seen = true
                    let window = windows[0]
                    if !attemptedCapture { emit("SWCOMPAT_CAPTURE_STAGE=WINDOW_FOUND"); attemptedCapture = true }
                    let filter = SCContentFilter(desktopIndependentWindow: window)
                    let config = SCStreamConfiguration()
                    guard window.frame.width >= 1 && window.frame.height >= 1 &&
                        window.frame.width <= 2048 && window.frame.height <= 2048 else {
                        emit("SWCOMPAT_CAPTURE_STAGE=INVALID_GEOMETRY")
                        try? await Task.sleep(nanoseconds: 500_000_000)
                        continue
                    }
                    config.width = Int(window.frame.width)
                    config.height = Int(window.frame.height)
                    config.showsCursor = false
                    emit("SWCOMPAT_CAPTURE_STAGE=CAPTURE_REQUEST")
                    let image = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
                    emit("SWCOMPAT_CAPTURE_STAGE=PIXEL_READBACK")
                    let width = image.width, height = image.height
                    if width > 0 && height > 0 && width <= 2048 && height <= 2048 {
                        var bytes = [UInt8](repeating: 0, count: width * height * 4)
                        let matches = bytes.withUnsafeMutableBytes { data -> Bool in
                            guard let ctx = CGContext(data: data.baseAddress, width: width, height: height,
                                bitsPerComponent: 8, bytesPerRow: width * 4, space: CGColorSpace(name: CGColorSpace.sRGB) ?? CGColorSpaceCreateDeviceRGB(),
                                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return false }
                            ctx.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
                            validReadback = true
                            let p = data.bindMemory(to: UInt8.self)
                            func pixel(_ x: Int, _ y: Int, _ r: Int, _ g: Int, _ b: Int) -> Bool {
                                let at = (y*width+x)*4
                                return abs(Int(p[at])-r)<=20 && abs(Int(p[at+1])-g)<=20 && abs(Int(p[at+2])-b)<=20 && p[at+3]>=230
                            }
                            if browser {
                                // Independent coarse grid color census, strictly diagnostic.
                                // Fixed categories only, no screenshots, colors, or coordinates
                                // emitted. Detect whether the expected page colors occur away
                                // from the three strict acceptance sample locations.
                                var green = 0, blue = 0
                                for gy in 1...19 {
                                    for gx in 1...19 {
                                        let x = gx * width / 20, y = gy * height / 20
                                        if pixel(x,y,29,205,91) { green += 1 }
                                        if pixel(x,y,19,83,147) { blue += 1 }
                                    }
                                }
                                let found = green >= 4 && blue >= 4 ? 2 : (green >= 4 || blue >= 4 ? 1 : 0)
                                observedPageColors = max(observedPageColors, found)
                            }
                            let center = pixel(width/2,height/2,29,205,91)
                            // Browser client area is sized exactly to the synthetic page.
                            // Sample two background regions as well as the marker, so a
                            // solid green window cannot pass the browser control.
                            if translated {
                                // Measure the actual solid green rectangle, in
                                // the middle cross-section. Its horizontal center
                                // must shift by 20/480 of the client width. For
                                // vertical positioning allow either bitmap row
                                // orientation, using the asymmetric blue margin
                                // above/below the marker to identify the shift.
                                // No screenshot bytes or coordinates are exported.
                                guard width >= 400 && height >= 250 else { return false }
                                let xs = (0..<width).filter { pixel($0,height/2,29,205,91) }
                                let ys = (0..<height).filter { pixel(width/2,$0,29,205,91) }
                                guard let left = xs.first, let right = xs.last,
                                      let top = ys.first, let bottom = ys.last else { return false }
                                let dx = Double(left+right-width+1)/2
                                let dy = Double(top+bottom-height+1)/2
                                // The native frame includes titlebar/borders;
                                // verify the horizontal translation tightly and
                                // require a contiguous, non-clipped rectangle.
                                guard abs(dx-Double(width)/24) <= 8,
                                    abs(Double(xs.count)-Double(width)/2) <= 12,
                                    abs(Double(ys.count)-Double(height)*0.46) <= 20,
                                    xs.count == right-left+1, ys.count == bottom-top+1,
                                    abs(dy) >= 5, abs(dy) <= 45 else { return false }
                            }
                            if browser || child {
                                return width>=200 && height>=150 && center &&
                                    pixel(width/10,height/2,19,83,147) &&
                                    pixel(width*9/10,height/2,19,83,147)
                            }
                            return center
                        }
                        if matches { emit("SWCOMPAT_NATIVE_WINDOW=MATCH"); return }
                    }
                }
            } catch {
                if seen {
                    captureErrors += 1
                    if captureErrors == 1 { emit("SWCOMPAT_CAPTURE_STAGE=CAPTURE_ERROR") }
                }
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
        if browser && validReadback {
            emit("SWCOMPAT_CAPTURE_STAGE=" + (observedPageColors == 2 ? "PAGE_COLORS_PRESENT" : observedPageColors == 1 ? "PAGE_COLORS_PARTIAL" : "PAGE_COLORS_ABSENT"))
        }
        emit(validReadback ? "SWCOMPAT_NATIVE_WINDOW=NO_MATCH" : seen ? "SWCOMPAT_NATIVE_WINDOW=CAPTURE_FAILED" : "SWCOMPAT_NATIVE_WINDOW=NOT_FOUND")
    }
}
