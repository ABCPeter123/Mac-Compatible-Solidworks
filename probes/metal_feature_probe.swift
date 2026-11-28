import Metal
let devices = MTLCopyAllDevices()
print("SWCOMPAT_METAL_DEVICE_COUNT=\(devices.count)")
for device in devices {
    print("SWCOMPAT_METAL_DEVICE=\(device.name)")
    print("SWCOMPAT_METAL_APPLE7=\(device.supportsFamily(.apple7))")
    print("SWCOMPAT_METAL_APPLE8=\(device.supportsFamily(.apple8))")
    print("SWCOMPAT_METAL_MAC2=\(device.supportsFamily(.mac2))")
    print("SWCOMPAT_METAL_METAL3=\(device.supportsFamily(.metal3))")
    print("SWCOMPAT_METAL_ARGUMENT_BUFFERS=\(device.argumentBuffersSupport.rawValue)")
    print("SWCOMPAT_METAL_BARYCENTRIC=\(device.supportsShaderBarycentricCoordinates)")
    print("SWCOMPAT_METAL_MAX_THREADS=\(device.maxThreadsPerThreadgroup.width)")
    print("SWCOMPAT_METAL_COMMAND_QUEUE=\(device.makeCommandQueue() != nil)")
}
