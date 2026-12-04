// Window → PNG (zc/capture.h).
#include "zc/capture.h"
#include <windows.h>
#include <wincodec.h>

bool capture_window_png(void* hwnd_, const wchar_t* path) {
    const HWND hwnd = (HWND)hwnd_;
    RECT rc;
    if (!path || !path[0] || !GetClientRect(hwnd, &rc)) return false;
    const int w = rc.right - rc.left, h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0 || w > 16384 || h > 16384) return false;      // w * h * 4 fits a UINT
    HDC wdc = GetDC(hwnd);
    if (!wdc) return false;
    HDC mdc = CreateCompatibleDC(wdc);
    BITMAPINFO bi = {};
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    void* bits = nullptr;
    HBITMAP bmp = mdc ? CreateDIBSection(wdc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0) : nullptr;
    bool saved = false;
    if (bmp && bits) {
        HGDIOBJ old = SelectObject(mdc, bmp);
        const BOOL ok = PrintWindow(hwnd, mdc, PW_CLIENTONLY | 2 /* PW_RENDERFULLCONTENT */);
        SelectObject(mdc, old);
        IWICImagingFactory* f = nullptr;
        IWICStream* st = nullptr;
        IWICBitmapEncoder* enc = nullptr;
        IWICBitmapFrameEncode* frame = nullptr;
        if (ok && SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&f))) &&
            SUCCEEDED(f->CreateStream(&st)) && SUCCEEDED(st->InitializeFromFilename(path, GENERIC_WRITE)) &&
            SUCCEEDED(f->CreateEncoder(GUID_ContainerFormatPng, nullptr, &enc)) && SUCCEEDED(enc->Initialize(st, WICBitmapEncoderNoCache)) &&
            SUCCEEDED(enc->CreateNewFrame(&frame, nullptr)) && SUCCEEDED(frame->Initialize(nullptr)) &&
            SUCCEEDED(frame->SetSize((UINT)w, (UINT)h))) {
            // PrintWindow leaves alpha undefined: make it opaque and write BGRA (PNG's native 32-bit format).
            u8* px = (u8*)bits;
            for (size_t i = 0, n = (size_t)w * (size_t)h; i < n; ++i) px[i * 4 + 3] = 0xFF;
            WICPixelFormatGUID fmt = GUID_WICPixelFormat32bppBGRA;
            saved = SUCCEEDED(frame->SetPixelFormat(&fmt)) && IsEqualGUID(fmt, GUID_WICPixelFormat32bppBGRA) &&
                    SUCCEEDED(frame->WritePixels((UINT)h, (UINT)w * 4, (UINT)w * 4 * (UINT)h, px)) && SUCCEEDED(frame->Commit()) &&
                    SUCCEEDED(enc->Commit());
        }
        if (frame) frame->Release();
        if (enc) enc->Release();
        if (st) st->Release();
        if (f) f->Release();
    }
    if (bmp) DeleteObject(bmp);
    if (mdc) DeleteDC(mdc);
    ReleaseDC(hwnd, wdc);
    return saved;
}
