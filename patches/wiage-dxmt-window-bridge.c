/*
 * Experimental, version-specific DXMT v0.80 window ABI for Wiage 11.13.
 * Compile inside the exact Wine source, never cast the newer window struct.
 * DXMT only uses the client view and the four lookup/create/release slots.
 * No cross-process window support is claimed.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#if 0
#pragma makedep unix
#endif
#include "config.h"
#include <stdlib.h>
#include "macdrv.h"

struct bridge_data
{
    HWND hwnd;
    macdrv_window cocoa_window;
    macdrv_view cocoa_view;
    macdrv_view client_cocoa_view;
    struct client_surface *surface;
};
struct bridge_view
{
    macdrv_metal_view view;
    struct client_surface *surface;
};
/* DXMT v0.80 invokes get/create/get_layer/release_data synchronously on
 * one calling thread. A non-null empty proxy also handles missing HWND:
 * that DXMT version dereferences the result without checking for NULL. */
static __thread struct bridge_data current;
static struct bridge_data *bridge_get(HWND hwnd)
{
    struct macdrv_win_data *data;
    struct client_surface *surface;
    if (current.surface) client_surface_release(current.surface);
    current = (struct bridge_data){0};
    current.hwnd = hwnd;
    if (!(data = get_win_data(hwnd))) return &current;
    current.cocoa_window = data->cocoa_window;
    release_win_data(data);
    if (!(surface = macdrv_CreateClientSurface(hwnd, 0))) return &current;
    current.surface = surface;
    current.cocoa_view = impl_from_client_surface(surface)->cocoa_view;
    current.client_cocoa_view = current.cocoa_view;
    return &current;
}
static void bridge_release(struct bridge_data *data)
{
    if (data != &current) return;
    if (current.surface) client_surface_release(current.surface);
    current = (struct bridge_data){0};
}
static macdrv_metal_view bridge_create(macdrv_view view, macdrv_metal_device device)
{
    struct bridge_view *handle;
    if (!view || !current.surface || view != current.client_cocoa_view || !device) return NULL;
    if (!(handle = calloc(1, sizeof(*handle)))) return NULL;
    if (!(handle->view = macdrv_view_create_metal_view(view, device)))
    {
        free(handle);
        return NULL;
    }
    /* Transfer the owned client-surface reference to the swapchain handle. */
    handle->surface = current.surface;
    current.surface = NULL;
    return (macdrv_metal_view)handle;
}
static macdrv_metal_layer bridge_layer(macdrv_metal_view view)
{
    struct bridge_view *handle = (struct bridge_view *)view;
    return handle ? macdrv_view_get_metal_layer(handle->view) : NULL;
}
static void bridge_destroy(macdrv_metal_view view)
{
    struct bridge_view *handle = (struct bridge_view *)view;
    if (!handle) return;
    macdrv_view_release_metal_view(handle->view);
    client_surface_release(handle->surface);
    free(handle);
}
struct bridge_functions
{
    void (*init_display)(BOOL);
    struct bridge_data *(*get_data)(HWND);
    void (*release_data)(struct bridge_data *);
    macdrv_window (*get_window)(HWND, BOOL);
    macdrv_metal_device (*create_device)(void);
    void (*release_device)(macdrv_metal_device);
    macdrv_metal_view (*create_view)(macdrv_view, macdrv_metal_device);
    macdrv_metal_layer (*get_layer)(macdrv_metal_view);
    void (*release_view)(macdrv_metal_view);
    void (*on_main_thread)(void *);
};
/* Only the exact v0.80 lookup ABI is supported by this experiment. */
__attribute__((visibility("default"))) struct bridge_functions macdrv_functions =
{
    NULL, bridge_get, bridge_release, macdrv_get_cocoa_window,
    macdrv_create_metal_device, macdrv_release_metal_device,
    bridge_create, bridge_layer, bridge_destroy, NULL
};
