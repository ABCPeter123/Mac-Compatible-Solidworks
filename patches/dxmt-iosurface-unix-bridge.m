// Experimental adapter for EXACT DXMT faa73e4 x86_64 Unix thunk ABI.
// The authenticated original library remains responsible for all other calls.
// No private Metal texture handle selectors or global IOSurface IDs are used.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <IOSurface/IOSurface.h>
#import <mach/mach.h>
#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "winemetal_thunks.h"
#include "swcompat_thunk_layout.h"

typedef int32_t NTSTATUS;
typedef NTSTATUS (*unixcall_fn)(void *);
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xc0000001)
static void *original_module;
__attribute__((visibility("default"))) unixcall_fn __wine_unix_call_funcs[SWCOMPAT_THUNK_COUNT];
__attribute__((visibility("default"))) unixcall_fn __wine_unix_call_wow64_funcs[SWCOMPAT_THUNK_COUNT];

static void evidence(const char *stage, bool ok) {
    fprintf(stderr,"SWCOMPAT_IOSURFACE_%s=%s\n",stage,ok?"PASS":"FAIL");
    fflush(stderr);
}
static bool supported_format(MTLPixelFormat f) {
    return f==MTLPixelFormatBGRA8Unorm || f==MTLPixelFormatRGBA8Unorm;
}
static MTLTextureDescriptor *make_descriptor(NSUInteger w,NSUInteger h, MTLPixelFormat f, NSUInteger usage) {
    MTLTextureDescriptor *d=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:f width:w height:h mipmapped:NO];
    d.usage=(MTLTextureUsage)usage;
    d.resourceOptions=MTLResourceStorageModeShared|MTLResourceHazardTrackingModeUntracked;
    return d;
}
static bool valid_dimensions(NSUInteger w,NSUInteger h) {
    return w && h && w<=8192 && h<=8192;
}
static bool valid_usage(NSUInteger usage) {
    const NSUInteger mask=MTLTextureUsageShaderRead|MTLTextureUsageRenderTarget|MTLTextureUsagePixelFormatView;
    return (usage & ~mask)==0;
}
static void export_info(struct WMTTextureInfo *info,id<MTLTexture> t,mach_port_t port) {
    info->type=(enum WMTTextureType)t.textureType;
    info->pixel_format=(enum WMTPixelFormat)t.pixelFormat;
    info->width=(uint32_t)t.width;info->height=(uint32_t)t.height;info->depth=(uint32_t)t.depth;
    info->array_length=(uint32_t)t.arrayLength;
    info->mipmap_level_count=(uint32_t)t.mipmapLevelCount;info->sample_count=(uint32_t)t.sampleCount;
    info->usage=(enum WMTTextureUsage)t.usage;
    info->options=(enum WMTResourceOptions)t.resourceOptions;
    info->reserved=0;info->mach_port=port;info->gpu_resource_id=[t gpuResourceID]._impl;
}
static NTSTATUS shared_texture(void *opaque) {
    @autoreleasepool {
        struct unixcall_mtldevice_newtexture *params=opaque;
        if(!params || !params->info.ptr || !params->device)return STATUS_UNSUCCESSFUL;
        struct WMTTextureInfo *info=params->info.ptr;
        id<MTLDevice> device=(id<MTLDevice>)params->device;
        params->ret=0;
        IOSurfaceRef surface=NULL;
        id<MTLTexture> t=nil;
        mach_port_t port=info->mach_port;
        bool importing=port!=MACH_PORT_NULL;
        NSUInteger w=0,h=0,usage=0;
        MTLPixelFormat format=MTLPixelFormatInvalid;
        if(importing) {
            surface=IOSurfaceLookupFromMachPort(port);
            if(!surface){evidence("LOOKUP",false);return STATUS_UNSUCCESSFUL;}
            CFTypeRef meta=IOSurfaceCopyValue(surface,CFSTR("org.swcompat.dxmt.texture.v1"));
            if(meta && CFGetTypeID(meta)==CFDictionaryGetTypeID()){
                NSDictionary *d=(NSDictionary *)meta;
                id f=d[@"format"],u=d[@"usage"];
                if([f isKindOfClass:[NSNumber class]]&&[u isKindOfClass:[NSNumber class]]){
                    format=(MTLPixelFormat)[f unsignedIntegerValue];usage=[u unsignedIntegerValue];
                }
            }
            if(meta)CFRelease(meta);
            w=IOSurfaceGetWidth(surface);h=IOSurfaceGetHeight(surface);
            if(!supported_format(format)||!valid_dimensions(w,h)||!valid_usage(usage)||
               IOSurfaceGetPlaneCount(surface)!=0||IOSurfaceGetBytesPerElement(surface)!=4||
               IOSurfaceGetBytesPerRow(surface)<w*4||
               IOSurfaceGetPixelFormat(surface)!=(format==MTLPixelFormatBGRA8Unorm?0x42475241u:0x52474241u)){
                CFRelease(surface);evidence("IMPORT_DESCRIPTOR",false);return STATUS_UNSUCCESSFUL;
            }
        }else{
            w=info->width;h=info->height;usage=info->usage;
            format=(MTLPixelFormat)ORIGINAL_FORMAT(info->pixel_format);
            if(!supported_format(format)||!valid_dimensions(w,h)||!valid_usage(usage)||
               info->type!=WMTTextureType2D||info->depth!=1||info->array_length!=1||
               info->mipmap_level_count!=1||info->sample_count!=1){
                evidence("EXPORT_DESCRIPTOR",false);return STATUS_UNSUCCESSFUL;
            }
            size_t stride=(w*4+255)&~(size_t)255;
            size_t size=IOSurfaceAlignProperty(kIOSurfaceAllocSize,stride*h);
            NSDictionary *d=@{(NSString *)kIOSurfaceWidth:@(w),(NSString *)kIOSurfaceHeight:@(h),
                (NSString *)kIOSurfaceBytesPerElement:@4,(NSString *)kIOSurfaceBytesPerRow:@(stride),
                (NSString *)kIOSurfaceAllocSize:@(size),
                (NSString *)kIOSurfacePixelFormat:@(format==MTLPixelFormatBGRA8Unorm?0x42475241u:0x52474241u)};
            surface=IOSurfaceCreate((CFDictionaryRef)d);
            if(!surface){evidence("ALLOCATE",false);return STATUS_UNSUCCESSFUL;}
            IOSurfaceSetValue(surface,CFSTR("org.swcompat.dxmt.texture.v1"),
                (CFDictionaryRef)@{@"format":@(format),@"usage":@(usage)});
        }
        t=[device newTextureWithDescriptor:make_descriptor(w,h,format,usage) iosurface:surface plane:0];
        if(!t){CFRelease(surface);evidence(importing?"IMPORT_TEXTURE":"EXPORT_TEXTURE",false);return STATUS_UNSUCCESSFUL;}
        if(!importing)port=IOSurfaceCreateMachPort(surface);
        CFRelease(surface);
        if(!MACH_PORT_VALID(port)){
            [t release];evidence("PORT",false);return STATUS_UNSUCCESSFUL;
        }
        // Export returns an owned send right, as the original API expects.
        // Import preserves the caller's existing send-right ownership.
        export_info(info,t,port);
        params->ret=(obj_handle_t)t;
        evidence(importing?"IMPORT":"EXPORT",true);
        return 0;
    }
}
static void fail_load(void) {
    evidence("BRIDGE_LOAD",false);
    abort(); // fail closed; never publish a partial dispatch table
}
__attribute__((constructor))
static void init_bridge(void) {
    Dl_info self;
    char path[PATH_MAX];
    if(!dladdr((const void *)&init_bridge,&self)||!self.dli_fname||
       strlen(self.dli_fname)>=sizeof(path))fail_load();
    strcpy(path,self.dli_fname);
    char *slash=strrchr(path,'/');
    if(!slash)fail_load();
    const char *name="winemetal.swcompat-upstream.so";
    if((size_t)(slash-path)+1+strlen(name)>=sizeof(path))fail_load();
    strcpy(slash+1,name);
    original_module=dlopen(path,RTLD_NOW|RTLD_LOCAL|RTLD_FIRST);
    if(!original_module)fail_load();
    const unixcall_fn *native=dlsym(original_module,"__wine_unix_call_funcs");
    const unixcall_fn *wow=dlsym(original_module,"__wine_unix_call_wow64_funcs");
    if(!native||!wow||native==__wine_unix_call_funcs||wow==__wine_unix_call_wow64_funcs)fail_load();
    for(unsigned i=0;i<SWCOMPAT_THUNK_COUNT;i++){
        if(i==SWCOMPAT_THUNK_RESERVED){if(native[i]||wow[i])fail_load();}
        else if(!native[i]||!wow[i])fail_load();
        __wine_unix_call_funcs[i]=native[i];
        __wine_unix_call_wow64_funcs[i]=wow[i];
    }
    __wine_unix_call_funcs[SWCOMPAT_THUNK_SHARED_TEXTURE]=shared_texture;
    // WoW64 uses the upstream ABI; only x64 path is validated here.
    evidence("BRIDGE_LOAD",true);
}
