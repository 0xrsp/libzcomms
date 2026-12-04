#pragma once
// PNG of one window's client area (PrintWindow with PW_RENDERFULLCONTENT, so D3D / DWM content is included; never
// the screen). For --shot dev flags and tests. Needs COM initialized on the calling thread (WIC).
#include "zc/types.h"

// Writes `path` (created / overwritten). The alpha PrintWindow leaves undefined is forced opaque; the pixels are
// written as 32bppBGRA, and nothing is written when the encoder would want another format. False on any failure
// (empty client area, PrintWindow, WIC).
bool capture_window_png(void* hwnd, const wchar_t* path);
