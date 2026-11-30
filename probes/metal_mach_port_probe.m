// Synthetic native Metal Mach-port diagnostics. No external process data.
// The private selector is examined solely to reproduce DXMT's current path.
// IOSurface fallback uses documented texture and Mach-port APIs.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <IOSurface/IOSurface.h>
#import <mach/mach.h>
#import <servers/bootstrap.h>
#import <objc/message.h>
#import <stdio.h>
#import <stdint.h>
#import <string.h>

static void mark(const char *stage, BOOL ok) {
    printf("SWCOMPAT_MACH_%s=%s\n",stage,ok?"PASS":"FAIL");
    fflush(stdout);
}
static MTLTextureDescriptor *descriptor(BOOL iosurface) {
    MTLTextureDescriptor *d=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:32 height:32 mipmapped:NO];
    d.usage=MTLTextureUsageRenderTarget|MTLTextureUsageShaderRead|MTLTextureUsagePixelFormatView;
    d.resourceOptions=(iosurface?MTLResourceStorageModeShared:MTLResourceStorageModePrivate)|MTLResourceHazardTrackingModeUntracked;
    return d;
}
static BOOL transfer(id<MTLDevice> dev,id<MTLTexture> source,id<MTLTexture> alias) {
    id<MTLCommandQueue> queue=[dev newCommandQueue];
    id<MTLCommandBuffer> command=[queue commandBuffer];
    id<MTLBuffer> buffer=[dev newBufferWithLength:8192 options:MTLResourceStorageModeShared];
    if(!queue||!command||!buffer)return NO;
    MTLRenderPassDescriptor *pass=[MTLRenderPassDescriptor renderPassDescriptor];
    pass.colorAttachments[0].texture=source;
    pass.colorAttachments[0].loadAction=MTLLoadActionClear;
    pass.colorAttachments[0].storeAction=MTLStoreActionStore;
    pass.colorAttachments[0].clearColor=MTLClearColorMake(29.0/255,205.0/255,91.0/255,1);
    id<MTLRenderCommandEncoder> render=[command renderCommandEncoderWithDescriptor:pass];
    if(!render)return NO;
    [render endEncoding];
    [command commit];[command waitUntilCompleted];
    if(command.status!=MTLCommandBufferStatusCompleted)return NO;
    // Separate command buffers and CPU completion avoid alias hazards.
    id<MTLCommandBuffer> read=[queue commandBuffer];
    id<MTLBlitCommandEncoder> blit=[read blitCommandEncoder];
    if(!read||!blit)return NO;
    [blit copyFromTexture:alias sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0,0,0)
       sourceSize:MTLSizeMake(32,32,1) toBuffer:buffer destinationOffset:0
       destinationBytesPerRow:256 destinationBytesPerImage:8192];
    [blit endEncoding];[read commit];[read waitUntilCompleted];
    if(read.status!=MTLCommandBufferStatusCompleted)return NO;
    const uint8_t *bytes=buffer.contents;
    if(!bytes)return NO;
    for(unsigned y=0;y<32;y++)for(unsigned x=0;x<32;x++){
        const uint8_t *p=bytes+y*256+x*4;
        if(p[0]!=91||p[1]!=205||p[2]!=29||p[3]!=255)return NO;
    }
    return YES;
}
static int private_port(id<MTLDevice> device) {
    id<MTLTexture> texture=[device newSharedTextureWithDescriptor:descriptor(NO)];
    mark("ALLOCATE",texture!=nil);if(!texture)return 1;
    MTLSharedTextureHandle *handle=[texture newSharedTextureHandle];
    mark("HANDLE",handle!=nil);if(!handle)return 2;
    id<MTLTexture> alias=[device newSharedTextureWithHandle:handle];
    mark("PUBLIC_IMPORT",alias!=nil);if(!alias)return 3;
    mark("PUBLIC_PIXELS",transfer(device,texture,alias));
    SEL selector=NSSelectorFromString(@"createMachPort");
    BOOL responds=[handle respondsToSelector:selector];
    mark("PRIVATE_SELECTOR",responds);if(!responds)return 4;
    mach_port_t port=((mach_port_t(*)(id,SEL))objc_msgSend)(handle,selector);
    BOOL valid=MACH_PORT_VALID(port);
    mark("PRIVATE_PORT",valid);
    if(valid)mach_port_deallocate(mach_task_self(),port);
    IOSurfaceRef surface=texture.iosurface;
    mark("PUBLIC_BACKING_SURFACE",surface!=NULL);
    return valid?0:5;
}
static int surface_port(id<MTLDevice> device) {
    NSDictionary *properties=@{
        (NSString *)kIOSurfaceWidth:@32,(NSString *)kIOSurfaceHeight:@32,
        (NSString *)kIOSurfaceBytesPerElement:@4,(NSString *)kIOSurfaceBytesPerRow:@256,
        (NSString *)kIOSurfaceAllocSize:@8192,(NSString *)kIOSurfacePixelFormat:@(0x42475241u)
    };
    IOSurfaceRef surface=IOSurfaceCreate((__bridge CFDictionaryRef)properties);
    mark("IOSURFACE_ALLOCATE",surface!=NULL);if(!surface)return 1;
    id<MTLTexture> texture=[device newTextureWithDescriptor:descriptor(YES) iosurface:surface plane:0];
    mark("IOSURFACE_TEXTURE",texture!=nil);
    if(!texture){CFRelease(surface);return 2;}
    mach_port_t port=IOSurfaceCreateMachPort(surface);
    mark("IOSURFACE_PORT",MACH_PORT_VALID(port));
    if(!MACH_PORT_VALID(port)){CFRelease(surface);return 3;}
    IOSurfaceRef imported=IOSurfaceLookupFromMachPort(port);
    mark("IOSURFACE_LOOKUP",imported!=NULL);
    id<MTLTexture> alias=imported?[device newTextureWithDescriptor:descriptor(YES) iosurface:imported plane:0]:nil;
    mark("IOSURFACE_IMPORT",alias!=nil);
    BOOL pass=alias&&transfer(device,texture,alias);
    mark("IOSURFACE_PIXELS",pass);
    if(imported)CFRelease(imported);
    mach_port_deallocate(mach_task_self(),port);CFRelease(surface);
    return pass?0:4;
}
int main(int argc,const char **argv) {
    @autoreleasepool {
        if(argc!=2)return 2;
        id<MTLDevice> dev=MTLCreateSystemDefaultDevice();
        mark("DEVICE",dev!=nil);if(!dev)return 2;
        if(!strcmp(argv[1],"private"))return private_port(dev);
        if(!strcmp(argv[1],"iosurface"))return surface_port(dev);
        return 2;
    }
}
