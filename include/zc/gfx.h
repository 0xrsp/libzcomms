#pragma once
// D3D11 device + flip-model swapchain + back-buffer render target for one HWND: the part of every app's
// main_gui.cpp that talks to Direct3D (create_device / create_rtv / release_rtv / destroy_device), plus the small
// per-frame steps of the shared frame loop (resize, occlusion test, clear, present). UI thread only.
//
//     Gfx g = {};
//     if (!create_device(&g, hwnd, 0)) fail();
//     WM_SIZE:     gfx_on_size(&g, wp, lp);
//     each frame:  if (gfx_occluded(&g)) sleep; gfx_apply_resize(&g); ... gfx_clear(&g, rgba); render; gfx_present(&g);
//     exit:        destroy_device(&g);
#include "zc/types.h"

struct ID3D11Device;
struct ID3D11DeviceContext;
struct IDXGISwapChain;
struct ID3D11RenderTargetView;

struct Gfx {
    ID3D11Device* device;
    ID3D11DeviceContext* ctx;
    IDXGISwapChain* swapchain;
    ID3D11RenderTargetView* rtv;        // null when the back buffer couldn't be had (nothing is drawn then)
    u32 resize_w, resize_h;             // pending ResizeBuffers (WM_SIZE), 0 = none
    bool occluded;                      // the last Present reported DXGI_STATUS_OCCLUDED
};

// Hardware device (WARP when the hardware reports DXGI_ERROR_UNSUPPORTED), feature level 11.0, 2-buffer
// R8G8B8A8_UNORM FLIP_DISCARD swapchain for `hwnd`, and the back buffer's RTV. `d3d_flags`: extra
// D3D11_CREATE_DEVICE_* flags (e.g. D3D11_CREATE_DEVICE_BGRA_SUPPORT = 0x20 for B8G8R8A8 shared textures).
// False (and *g left empty) on failure.
bool create_device(Gfx* g, void* hwnd, u32 d3d_flags);
void destroy_device(Gfx* g);            // releases everything, *g = {}
bool create_rtv(Gfx* g);                // back buffer → g->rtv; false (rtv null) when GetBuffer / the view fails
void release_rtv(Gfx* g);

// WM_SIZE: remembers the new client size (ignored for SIZE_MINIMIZED) for gfx_apply_resize.
void gfx_on_size(Gfx* g, uintptr_t wp, intptr_t lp);
// Between frames: ResizeBuffers to the pending size (RTV released and recreated). True when it resized.
bool gfx_apply_resize(Gfx* g);
// True when the last Present was occluded and a test Present still reports it (DXGI_PRESENT_TEST).
bool gfx_occluded(Gfx* g);
// Binds the RTV and clears it to `rgba`.
void gfx_clear(Gfx* g, const f32 rgba[4]);
// Present(sync_interval, 0); remembers whether the window is occluded. Returns the HRESULT.
i32 gfx_present(Gfx* g, u32 sync_interval = 1);
