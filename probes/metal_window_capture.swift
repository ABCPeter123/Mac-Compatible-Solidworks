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
        guard args.isEmpty || args == ["--native-control"] else { emit("SWCOMPAT_NATIVE_WINDOW=CAPTURE_FAILED"); return }
        let title = args.isEmpty ? "Synthetic D3D11 control" : "SWCOMPAT native capture control"
        _ = NSApplication.shared
        emit("SWCOMPAT_CAPTURE_STAGE=PREFLIGHT")
        guard CGPreflightScreenCaptureAccess() else {
            emit("SWCOMPAT_NATIVE_WINDOW=PERMISSION_UNAVAILABLE"); return
        }
        emit("SWCOMPAT_CAPTURE_STAGE=ENUMERATION")
        var seen = false
        var attemptedCapture = false
        for _ in 0..<45 {
            do {
                let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
                let windows = content.windows.filter { $0.title == title }
                if windows.count == 1 {
                    seen = true
                    let window = windows[0]
                    if !attemptedCapture { emit("SWCOMPAT_CAPTURE_STAGE=WINDOW_FOUND"); attemptedCapture = true }
                    let filter = SCContentFilter(desktopIndependentWindow: window)
                    let config = SCStreamConfiguration()
                    config.width = max(1, Int(window.frame.width))
                    config.height = max(1, Int(window.frame.height))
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
                            let p = data.bindMemory(to: UInt8.self)
                            let at = (height/2*width+width/2)*4
                            return abs(Int(p[at])-29)<=20 && abs(Int(p[at+1])-205)<=20 && abs(Int(p[at+2])-91)<=20 && p[at+3]>=230
                        }
                        if matches { emit("SWCOMPAT_NATIVE_WINDOW=MATCH"); return }
                    }
                }
            } catch {
                if seen { emit("SWCOMPAT_NATIVE_WINDOW=CAPTURE_FAILED"); return }
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
        emit(seen ? "SWCOMPAT_NATIVE_WINDOW=NO_MATCH" : "SWCOMPAT_NATIVE_WINDOW=NOT_FOUND")
    }
}
