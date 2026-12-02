/* Bounded axis-aligned transform of an immutable published frame.
 * Coordinates use pixel centers; channels are premultiplied before filtering.
 * The result is clipped to the target client, padded with transparent pixels
 * where translated, and uses the unchanged authenticated section layout. */
struct swcompat_axis_matrix { double sx, sy, tx, ty; BOOL nearest; };
static BOOL swcompat_axis_for_visual(struct composition_visual *visual,
        struct swcompat_axis_matrix *out)
{
    struct composition_visual *v;
    unsigned int depth = 0;
    BOOL active = FALSE, interpolation = FALSE;
    *out = (struct swcompat_axis_matrix){1,1,0,0,FALSE};
    for (v = visual; v && depth < 128; v = v->parent, ++depth)
    {
        double sx = v->swcompat_matrix_active ? v->swcompat_sx : 1;
        double sy = v->swcompat_matrix_active ? v->swcompat_sy : 1;
        double tx = v->swcompat_matrix_active ? v->swcompat_tx : 0;
        double ty = v->swcompat_matrix_active ? v->swcompat_ty : 0;
        active |= v->swcompat_matrix_active;
        if (!interpolation && v->interpolation_mode != DCOMPOSITION_BITMAP_INTERPOLATION_MODE_INHERIT)
        {
            out->nearest = v->interpolation_mode == DCOMPOSITION_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR;
            interpolation = TRUE;
        }
        /* Offset precedes local transform; ancestors apply afterwards. */
        out->tx = (out->tx + v->offset_x) * sx + tx;
        out->ty = out->ty * sy + ty;
        out->sx *= sx;
        out->sy *= sy;
    }
    if (v) { out->sx = 0; return TRUE; }
    return active;
}
static BYTE swcompat_axis_channel(const BYTE *p, UINT channel, DXGI_FORMAT format, BOOL opaque)
{
    if (channel == 3 && opaque) return 255;
    if (format == DXGI_FORMAT_R8G8B8A8_UNORM && (channel == 0 || channel == 2))
        channel = 2 - channel;
    return p[channel];
}
static BOOL swcompat_axis_raster(HWND hwnd, const struct swcompat_axis_matrix *a,
        D3D11_TEXTURE2D_DESC *desc, D3D11_MAPPED_SUBRESOURCE *map, BOOL opaque, BYTE **storage)
{
    RECT rect;
    UINT x,y,k,w,h,iw=desc->Width,ih=desc->Height;
    double right,bottom;
    BYTE *dst;
    const BYTE *src = map->pData;
    SIZE_T pitch = map->RowPitch;
    /* Destination allocation is limited by the client, not by the
     * transformed extent. Large/tiny positive scales are safe to sample
     * after clipping; bound composed doubles before multiplication/division. */
    if (!(a->sx >= 1e-100 && a->sx <= 1e100 && a->sy >= 1e-100 && a->sy <= 1e100 &&
          a->tx >= -1e100 && a->tx <= 1e100 && a->ty >= -1e100 && a->ty <= 1e100) ||
        !iw || !ih || iw > SWCOMPAT_CHILD_FRAME_LIMIT || ih > SWCOMPAT_CHILD_FRAME_LIMIT ||
        !src || pitch < (SIZE_T)iw*4 ||
        (desc->Format != DXGI_FORMAT_B8G8R8A8_UNORM && desc->Format != DXGI_FORMAT_R8G8B8A8_UNORM) ||
        !GetClientRect(hwnd,&rect) || rect.left || rect.top || rect.right <= 0 || rect.bottom <= 0 ||
        rect.right > SWCOMPAT_CHILD_FRAME_LIMIT || rect.bottom > SWCOMPAT_CHILD_FRAME_LIMIT)
        return FALSE;
    right = a->tx + iw*a->sx;
    bottom = a->ty + ih*a->sy;
    if (right <= 0 || bottom <= 0 || a->tx >= rect.right || a->ty >= rect.bottom) return FALSE;
    w = right >= rect.right ? rect.right : (UINT)right + (right != (UINT)right);
    h = bottom >= rect.bottom ? rect.bottom : (UINT)bottom + (bottom != (UINT)bottom);
    if (!w || !h) return FALSE;
    if (!(dst = calloc((SIZE_T)w*h,4))) return FALSE;
    for (y=0;y<h;++y)
    {
        double sy = (y+0.5-a->ty)/a->sy;
        if (!(sy >= 0 && sy < ih)) continue;
        for (x=0;x<w;++x)
        {
            double sx = (x+0.5-a->tx)/a->sx;
            BYTE *d = dst+((SIZE_T)y*w+x)*4;
            if (!(sx >= 0 && sx < iw)) continue;
            if (a->nearest)
            {
                const BYTE *p = src+(SIZE_T)(UINT)sy*pitch+(UINT)sx*4;
                for (k=0;k<4;++k) d[k]=swcompat_axis_channel(p,k,desc->Format,opaque);
            }
            else
            {
                UINT x0,x1,y0,y1;
                double fx,fy;
                const BYTE *p00,*p10,*p01,*p11;
                sx = sx < 0.5 ? 0 : sx-0.5;
                sy = (y+0.5-a->ty)/a->sy;
                sy = sy < 0.5 ? 0 : sy-0.5;
                x0=(UINT)sx; y0=(UINT)sy;
                x1=x0+1<iw?x0+1:x0; y1=y0+1<ih?y0+1:y0;
                fx=sx-x0; fy=sy-y0;
                p00=src+(SIZE_T)y0*pitch+x0*4; p10=src+(SIZE_T)y0*pitch+x1*4;
                p01=src+(SIZE_T)y1*pitch+x0*4; p11=src+(SIZE_T)y1*pitch+x1*4;
                for (k=0;k<4;++k)
                    d[k]=(BYTE)(0.5+(1-fy)*((1-fx)*swcompat_axis_channel(p00,k,desc->Format,opaque)+
                        fx*swcompat_axis_channel(p10,k,desc->Format,opaque))+
                        fy*((1-fx)*swcompat_axis_channel(p01,k,desc->Format,opaque)+
                        fx*swcompat_axis_channel(p11,k,desc->Format,opaque)));
                /* sy is reused for subsequent pixels in this row. */
                sy=(y+0.5-a->ty)/a->sy;
            }
        }
    }
    *storage=dst;
    desc->Width=w; desc->Height=h; desc->Format=DXGI_FORMAT_B8G8R8A8_UNORM;
    map->pData=dst; map->RowPitch=w*4;
    return TRUE;
}

