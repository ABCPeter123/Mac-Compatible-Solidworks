/* Portable test of the actual patched axis raster, not a reimplementation.
 * Minimal Windows ABI-shaped types are sufficient for this pure CPU path. */
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
typedef int BOOL;
typedef uint8_t BYTE;
typedef unsigned int UINT;
typedef size_t SIZE_T;
typedef enum { DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_R8G8B8A8_UNORM } DXGI_FORMAT;
typedef struct { UINT Width, Height; DXGI_FORMAT Format; } D3D11_TEXTURE2D_DESC;
typedef struct { void *pData; UINT RowPitch; } D3D11_MAPPED_SUBRESOURCE;
typedef struct { long left, top, right, bottom; } RECT;
typedef const RECT *HWND;
#define TRUE 1
#define FALSE 0
#define SWCOMPAT_CHILD_FRAME_LIMIT 4096
enum { DCOMPOSITION_BITMAP_INTERPOLATION_MODE_INHERIT,
       DCOMPOSITION_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR,
       DCOMPOSITION_BITMAP_INTERPOLATION_MODE_LINEAR };
struct composition_visual {
    struct composition_visual *parent;
    BOOL swcompat_matrix_active;
    float swcompat_sx, swcompat_sy, swcompat_tx, swcompat_ty, offset_x;
    int interpolation_mode;
};
static BOOL GetClientRect(HWND hwnd, RECT *out)
{
    if (!hwnd) return FALSE;
    *out = *hwnd;
    return TRUE;
}
#include "../patches/wiage-axis-raster.c"

static void pixel(const BYTE *b, UINT w, UINT x, UINT y, BYTE blue, BYTE green, BYTE red, BYTE alpha)
{
    const BYTE *p = b+((SIZE_T)y*w+x)*4;
    assert(p[0]==blue && p[1]==green && p[2]==red && p[3]==alpha);
}
int main(void)
{
    const RECT bounds={0,0,8,4}, clipped={0,0,3,3};
    /* Two RGBA pixels per row, with sentinel row padding. */
    BYTE rgba[24]={200,20,10,0, 100,40,30,0, 255,255,255,255,
                   60,80,50,0, 20,100,90,0, 255,255,255,255};
    BYTE *raster=NULL;
    D3D11_TEXTURE2D_DESC desc={2,2,DXGI_FORMAT_R8G8B8A8_UNORM};
    D3D11_MAPPED_SUBRESOURCE map={rgba,12};
    struct swcompat_axis_matrix a={2,1,1,1,TRUE};
    assert(swcompat_axis_raster(&bounds,&a,&desc,&map,TRUE,&raster));
    assert(desc.Width==5 && desc.Height==3 && map.RowPitch==20 && map.pData==raster);
    pixel(raster,5,0,1,0,0,0,0);
    pixel(raster,5,1,0,0,0,0,0);
    pixel(raster,5,1,1,10,20,200,255);
    pixel(raster,5,2,1,10,20,200,255);
    pixel(raster,5,3,1,30,40,100,255);
    pixel(raster,5,4,2,90,100,20,255);
    free(raster);
    /* Negative translation, clipped output, original row stride preserved. */
    desc=(D3D11_TEXTURE2D_DESC){2,2,DXGI_FORMAT_R8G8B8A8_UNORM};
    map=(D3D11_MAPPED_SUBRESOURCE){rgba,12}; raster=NULL;
    a=(struct swcompat_axis_matrix){2,2,-1,-1,TRUE};
    assert(swcompat_axis_raster(&clipped,&a,&desc,&map,TRUE,&raster));
    assert(desc.Width==3 && desc.Height==3);
    pixel(raster,3,0,0,10,20,200,255);
    pixel(raster,3,1,0,30,40,100,255);
    pixel(raster,3,0,1,50,80,60,255);
    pixel(raster,3,2,2,90,100,20,255);
    free(raster);
    /* Interpolate premultiplied BGRA: center between transparent black
     * and half-alpha red must keep red and alpha proportional. */
    BYTE bgra[8]={0,0,0,0,0,0,128,128};
    desc=(D3D11_TEXTURE2D_DESC){2,1,DXGI_FORMAT_B8G8R8A8_UNORM};
    map=(D3D11_MAPPED_SUBRESOURCE){bgra,8}; raster=NULL;
    a=(struct swcompat_axis_matrix){2,1,0,0,FALSE};
    assert(swcompat_axis_raster(&bounds,&a,&desc,&map,FALSE,&raster));
    assert(desc.Width==4 && desc.Height==1);
    pixel(raster,4,0,0,0,0,0,0);
    pixel(raster,4,1,0,0,0,32,32);
    pixel(raster,4,2,0,0,0,96,96);
    pixel(raster,4,3,0,0,0,128,128);
    free(raster);
    /* Newly supported large magnification clips to the client; it
     * cannot allocate a surface proportional to the requested scale. */
    desc=(D3D11_TEXTURE2D_DESC){2,2,DXGI_FORMAT_R8G8B8A8_UNORM};
    map=(D3D11_MAPPED_SUBRESOURCE){rgba,12}; raster=NULL;
    a=(struct swcompat_axis_matrix){65536,65536,0,0,TRUE};
    assert(swcompat_axis_raster(&bounds,&a,&desc,&map,TRUE,&raster));
    assert(desc.Width==8 && desc.Height==4);
    pixel(raster,8,7,3,10,20,200,255);
    free(raster);
    /* A tiny scale may cover a pixel center only after translation.
     * Do not substitute an identity image for a subpixel frame. */
    desc=(D3D11_TEXTURE2D_DESC){2,2,DXGI_FORMAT_R8G8B8A8_UNORM};
    map=(D3D11_MAPPED_SUBRESOURCE){rgba,12}; raster=NULL;
    a=(struct swcompat_axis_matrix){1.0/1024,1.0/1024,0.5-1.0/2048,0.5-1.0/2048,TRUE};
    assert(swcompat_axis_raster(&bounds,&a,&desc,&map,TRUE,&raster));
    assert(desc.Width==1 && desc.Height==1);
    pixel(raster,1,0,0,10,20,200,255);
    free(raster);
    /* Failure must not mutate the caller's map or dimensions. */
    desc=(D3D11_TEXTURE2D_DESC){2,1,DXGI_FORMAT_B8G8R8A8_UNORM};
    map=(D3D11_MAPPED_SUBRESOURCE){bgra,8}; raster=NULL;
    a=(struct swcompat_axis_matrix){0,1,0,0,FALSE};
    assert(!swcompat_axis_raster(&bounds,&a,&desc,&map,FALSE,&raster));
    assert(!raster && map.pData==bgra && desc.Width==2);
    a=(struct swcompat_axis_matrix){1,1,99,0,FALSE};
    assert(!swcompat_axis_raster(&bounds,&a,&desc,&map,FALSE,&raster));
    assert(!raster && map.pData==bgra && desc.Width==2);
    a=(struct swcompat_axis_matrix){1,1,0,0,FALSE};
    map.RowPitch=1;
    assert(!swcompat_axis_raster(&bounds,&a,&desc,&map,FALSE,&raster));
    assert(!raster && map.pData==bgra && desc.Width==2);
    /* Two-dimensional bilinear weights, nonuniform scale and row padding.
     * The old per-pixel inverse formula yields these exact values. */
    desc=(D3D11_TEXTURE2D_DESC){2,2,DXGI_FORMAT_R8G8B8A8_UNORM};
    map=(D3D11_MAPPED_SUBRESOURCE){rgba,12}; raster=NULL;
    a=(struct swcompat_axis_matrix){2,2,0,0,FALSE};
    assert(swcompat_axis_raster(&bounds,&a,&desc,&map,TRUE,&raster));
    assert(desc.Width==4 && desc.Height==4);
    pixel(raster,4,1,1,26,40,144,255);
    pixel(raster,4,2,2,66,80,55,255);
    pixel(raster,4,3,3,90,100,20,255);
    free(raster);
    /* Tap computation rejects outside samples before unsigned casts. */
    struct swcompat_axis_tap tap=swcompat_axis_tap(0,2,1,1,TRUE);
    assert(!tap.valid);
    tap=swcompat_axis_tap(1,2,2,0,FALSE);
    assert(tap.valid && tap.lo==0 && tap.hi==1 && tap.fraction==0.25);
    tap=swcompat_axis_tap(3,2,2,0,FALSE);
    assert(tap.valid && tap.lo==1 && tap.hi==1 && tap.fraction==0.25);
    /* Inherited order, local offset before matrix, inherited nearest mode. */
    struct composition_visual root={NULL,TRUE,1.5f,1.5f,14,-15,0,
        DCOMPOSITION_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR};
    struct composition_visual leaf={&root,TRUE,0.5f,0.5f,24,20,0,
        DCOMPOSITION_BITMAP_INTERPOLATION_MODE_INHERIT};
    assert(swcompat_axis_for_visual(&leaf,&a));
    assert(a.sx==0.75 && a.sy==0.75 && a.tx==50 && a.ty==15 && a.nearest);
    leaf.offset_x=4;
    assert(swcompat_axis_for_visual(&leaf,&a) && a.tx==53);
    leaf.swcompat_matrix_active=root.swcompat_matrix_active=FALSE;
    assert(!swcompat_axis_for_visual(&leaf,&a));
    puts("AXIS_RASTER_CONTROL=PASS");
    return 0;
}
