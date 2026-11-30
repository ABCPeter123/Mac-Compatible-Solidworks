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
        guard args.isEmpty || args == ["--native-control"] || args == ["--browser-control"] || args == ["--child-control"] else { emit("SWCOMPAT_NATIVE_WINDOW=CAPTURE_FAILED"); return }
        let browser = args == ["--browser-control"]
        let child = args == ["--child-control"]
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
        let deadline = ProcessInfo.processInfo.systemUptime + (browser ? 180.0 : 25.0)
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
                            let center = pixel(width/2,height/2,29,205,91)
                            // Browser client area is sized exactly to the synthetic page.
                            // Sample two background regions as well as the marker, so a
                            // solid green window cannot pass the browser control.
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
        emit(validReadback ? "SWCOMPAT_NATIVE_WINDOW=NO_MATCH" : seen ? "SWCOMPAT_NATIVE_WINDOW=CAPTURE_FAILED" : "SWCOMPAT_NATIVE_WINDOW=NOT_FOUND")
    }
}
