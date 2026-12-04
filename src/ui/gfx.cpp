// D3D11 device / swapchain / RTV (zc/gfx.h).
#include "zc/gfx.h"
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>

bool create_rtv(Gfx* g) {
    if (!g->swapchain || !g->device) return false;
    ID3D11Texture2D* back = nullptr;
    if (FAILED(g->swapchain->GetBuffer(0, IID_PPV_ARGS(&back))) || !back) return false;
    const HRESULT hr = g->device->CreateRenderTargetView(back, nullptr, &g->rtv);
    back->Release();
    if (FAILED(hr)) g->rtv = nullptr;
    return g->rtv != nullptr;
}

void release_rtv(Gfx* g) {
    if (g->rtv) {
        g->rtv->Release();
        g->rtv = nullptr;
    }
}

bool create_device(Gfx* g, void* hwnd, u32 d3d_flags) {
    *g = {};
    DXGI_SWAP_CHAIN_DESC sd = {};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = (HWND)hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0 };
    HRESULT hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, d3d_flags, levels, 1,
                                               D3D11_SDK_VERSION, &sd, &g->swapchain, &g->device, nullptr, &g->ctx);
    if (hr == DXGI_ERROR_UNSUPPORTED)
        hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, d3d_flags, levels, 1, D3D11_SDK_VERSION,
                                           &sd, &g->swapchain, &g->device, nullptr, &g->ctx);
    if (FAILED(hr)) {
        destroy_device(g);
        return false;
    }
    create_rtv(g);
    return true;
}

void destroy_device(Gfx* g) {
    release_rtv(g);
    if (g->swapchain) g->swapchain->Release();
    if (g->ctx) g->ctx->Release();
    if (g->device) g->device->Release();
    *g = {};
}

void gfx_on_size(Gfx* g, uintptr_t wp, intptr_t lp) {
    if (wp == SIZE_MINIMIZED) return;
    g->resize_w = LOWORD(lp);
    g->resize_h = HIWORD(lp);
}

bool gfx_apply_resize(Gfx* g) {
    if (!g->resize_w || !g->resize_h || !g->swapchain) return false;
    release_rtv(g);
    g->swapchain->ResizeBuffers(0, g->resize_w, g->resize_h, DXGI_FORMAT_UNKNOWN, 0);
    g->resize_w = g->resize_h = 0;
    create_rtv(g);
    return true;
}

bool gfx_occluded(Gfx* g) {
    return g->occluded && g->swapchain && g->swapchain->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED;
}

void gfx_clear(Gfx* g, const f32 rgba[4]) {
    if (!g->rtv) return;
    g->ctx->OMSetRenderTargets(1, &g->rtv, nullptr);
    g->ctx->ClearRenderTargetView(g->rtv, rgba);
}

i32 gfx_present(Gfx* g, u32 sync_interval) {
    if (!g->swapchain) return E_POINTER;
    const HRESULT hr = g->swapchain->Present(sync_interval, 0);
    g->occluded = hr == DXGI_STATUS_OCCLUDED;
    return hr;
}
