import Foundation
import CoreGraphics
import AppKit
import ScreenCaptureKit
import CryptoKit

// Only capture the specifically named self-authored test window. No
// whole-screen capture, no pixel images on disk, no application data.
@main struct SyntheticWindowCapture {
    static func emit(_ value: String) {
        FileHandle.standardOutput.write(Data((value + "\n").utf8))
    }
    @MainActor static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        guard args.isEmpty || args == ["--native-control"] || args == ["--browser-control"] || args == ["--child-control"] || args == ["--child-scale-control"] || args == ["--foreign-gdi-control"] || args == ["--foreign-identity-control"] || args == ["--foreign-owner-control"] else { emit("SWCOMPAT_NATIVE_WINDOW=CAPTURE_FAILED"); return }
        let ownerControl = args == ["--foreign-owner-control"]
        let identity = args == ["--foreign-identity-control"] || ownerControl
        let foreignGdi = args == ["--foreign-gdi-control"] || identity
        var challenge: (String, String)? = nil
        var expectedOwner: Int32? = nil
        if identity {
            // Private pipe only. Never print either nonce or digest.
            guard let line = readLine(), line.utf8.count <= 108 else {
                emit("SWCOMPAT_NATIVE_WINDOW=IDENTITY_INVALID"); return
            }
            let parts = line.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == (ownerControl ? 3 : 2), parts[0].count == 32, parts[1].count == 64,
                  parts.prefix(2).allSatisfy({ $0.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) } }) else {
                emit("SWCOMPAT_NATIVE_WINDOW=IDENTITY_INVALID"); return
            }
            challenge = (String(parts[0]), String(parts[1]))
            if ownerControl {
                guard let pid = Int32(parts[2]), pid > 1 else {
                    emit("SWCOMPAT_NATIVE_WINDOW=IDENTITY_INVALID"); return
                }
                expectedOwner = pid
            }
        }
        let browser = args == ["--browser-control"]
        let scaledChild = args == ["--child-scale-control"]
        let child = args == ["--child-control"] || scaledChild
        let title = foreignGdi ? "SWCOMPAT foreign GDI control" : child ? "SWCOMPAT cross-process composition control" : (browser ? "SWCOMPAT local browser pixel control" : (args.isEmpty ? "Synthetic D3D11 control" : "SWCOMPAT native capture control"))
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
                let exactWindows = content.windows.filter { $0.title == title }
                if identity && exactWindows.count > 1 {
                    emit("SWCOMPAT_NATIVE_WINDOW=IDENTITY_AMBIGUOUS"); return
                }
                let windows = exactWindows.filter { window in
                    // This branch remains restricted to our exact synthetic title.
                    // No proprietary titles or arbitrary desktop windows are captured.
                    guard window.title == title else { return false }
                    guard let (nonce, digest) = challenge else { return true }
                    guard let data = (nonce + "|" + title).data(using: .utf16LittleEndian) else { return false }
                    let observed = SHA256.hash(data: data).map { String(format: "%02x", Int($0)) }.joined()
                    return observed == digest
                }
                if identity && exactWindows.count == 1 && windows.isEmpty {
                    emit("SWCOMPAT_NATIVE_WINDOW=IDENTITY_MISMATCH"); return
                }
                if windows.count == 1 {
                    let window = windows[0]
                    if let pid = expectedOwner, window.owningApplication?.processID != pid {
                        emit("SWCOMPAT_NATIVE_WINDOW=OWNER_MISMATCH"); return
                    }
                    seen = true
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
                            if foreignGdi {
                                // Two horizontally uniform bands, with opposite colors.
                                // Accept either bitmap row orientation; require both
                                // bands at three interior columns, not just one pixel.
                                guard width >= 200 && height >= 150 else { return false }
                                func band(_ y: Int, _ r: Int, _ g: Int, _ b: Int) -> Bool {
                                    return [width/4, width/2, width*3/4].allSatisfy { pixel($0,y,r,g,b) }
                                }
                                let a = height*35/100, b = height*75/100
                                return (band(a,19,83,147) && band(b,29,205,91)) ||
                                       (band(b,19,83,147) && band(a,29,205,91))
                            }
                            let center = pixel(width/2,height/2,29,205,91)
                            // Browser client area is sized exactly to the synthetic page.
                            // Sample two background regions as well as the marker, so a
                            // solid green window cannot pass the browser control.
                            if browser || child {
                                return width>=200 && height>=150 && center &&
                                    pixel(width/10,height/2,19,83,147) &&
                                    pixel(width*9/10,height/2,19,83,147) &&
                                    (!scaledChild || pixel(width*42/100,height/2,223,48,28))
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
