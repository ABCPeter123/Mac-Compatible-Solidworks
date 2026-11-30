import Foundation
import Metal

// Run each mode separately: a native Metal assertion must not conceal
// other tests. No raw handles, texture contents, or registry IDs logged.
func mark(_ stage: String, _ ok: Bool) {
    print("SWCOMPAT_METAL_SHARED_\(stage)=\(ok ? "PASS" : "FAIL")")
    fflush(stdout)
}
let args = CommandLine.arguments
guard args.count == 2, ["ordinary", "shared"].contains(args[1]),
      let device = MTLCreateSystemDefaultDevice() else { exit(2) }
let d = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: .bgra8Unorm, width: 32, height: 32, mipmapped: false)
d.storageMode = .private
d.usage = [.renderTarget, .shaderRead]
let shared = args[1] == "shared"
let allocated = shared ? device.makeSharedTexture(descriptor: d) : device.makeTexture(descriptor: d)
guard let texture = allocated else { mark("ALLOCATE", false); exit(1) }
mark("ALLOCATE", true)
var alias = texture
if shared {
    guard let handle = texture.makeSharedTextureHandle() else { mark("HANDLE", false); exit(1) }
    mark("HANDLE", true)
    guard let imported = device.makeSharedTexture(handle: handle) else { mark("IMPORT", false); exit(1) }
    mark("IMPORT", true)
    alias = imported
}
guard let queue = device.makeCommandQueue(), let command = queue.makeCommandBuffer(),
      let buffer = device.makeBuffer(length: 32 * 256, options: .storageModeShared) else { mark("COMMAND", false); exit(1) }
let pass = MTLRenderPassDescriptor()
pass.colorAttachments[0].texture = texture
pass.colorAttachments[0].loadAction = .clear
pass.colorAttachments[0].storeAction = .store
pass.colorAttachments[0].clearColor = MTLClearColor(red: 29.0/255, green: 205.0/255, blue: 91.0/255, alpha: 1)
guard let render = command.makeRenderCommandEncoder(descriptor: pass) else { mark("RENDER", false); exit(1) }
render.endEncoding()
guard let blit = command.makeBlitCommandEncoder() else { mark("BLIT", false); exit(1) }
blit.copy(from: alias, sourceSlice: 0, sourceLevel: 0, sourceOrigin: MTLOrigin(x: 0,y: 0,z: 0),
          sourceSize: MTLSize(width: 32,height: 32,depth: 1), to: buffer,
          destinationOffset: 0, destinationBytesPerRow: 256, destinationBytesPerImage: 8192)
blit.endEncoding()
command.commit()
command.waitUntilCompleted()
guard command.status == .completed else { mark("COMMAND", false); exit(1) }
mark("COMMAND", true)
let pixels = buffer.contents().assumingMemoryBound(to: UInt8.self)
var match = true
for y in 0..<32 {
    for x in 0..<32 {
        let i = y*256+x*4
        match = match && pixels[i] == 91 && pixels[i+1] == 205 && pixels[i+2] == 29 && pixels[i+3] == 255
    }
}
mark("PIXELS", match)
exit(match ? 0 : 1)
