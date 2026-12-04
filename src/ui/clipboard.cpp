// Clipboard UTF-8 helpers (zc/clipboard.h).
#include "zc/clipboard.h"
#include <windows.h>
#include <stdlib.h>
#include <wchar.h>

bool open_clipboard(void* owner) {
    for (u32 i = 0; i < 5; ++i) {
        if (OpenClipboard((HWND)owner)) return true;
        Sleep(5);
    }
    return false;
}

bool clipboard_set(void* owner, const char* s, u32 len) {
    if (!s || !len || len > 0x7FFFFFFF) return false;
    const int wn = MultiByteToWideChar(CP_UTF8, 0, s, (int)len, nullptr, 0);
    if (wn <= 0) return false;
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, ((size_t)wn + 1) * sizeof(wchar_t));
    if (!h) return false;
    wchar_t* w = (wchar_t*)GlobalLock(h);
    if (!w) {
        GlobalFree(h);
        return false;
    }
    MultiByteToWideChar(CP_UTF8, 0, s, (int)len, w, wn);
    w[wn] = 0;
    GlobalUnlock(h);
    if (!open_clipboard(owner)) {
        GlobalFree(h);
        return false;
    }
    EmptyClipboard();
    const bool ok = SetClipboardData(CF_UNICODETEXT, h) != nullptr;
    if (!ok) GlobalFree(h);
    CloseClipboard();
    return ok;
}

char* clipboard_get(void* owner, u32* out_len, u32 max_len, bool* too_large) {
    *out_len = 0;
    if (too_large) *too_large = false;
    if (!IsClipboardFormatAvailable(CF_UNICODETEXT) || !open_clipboard(owner)) return nullptr;
    constexpr size_t UNCAPPED_UNITS = 64ull * 1024 * 1024;     // keeps the UTF-8 length well inside u32 / int
    char* s = nullptr;
    if (HANDLE h = GetClipboardData(CF_UNICODETEXT)) {
        if (const wchar_t* w = (const wchar_t*)GlobalLock(h)) {
            size_t units = GlobalSize(h) / sizeof(wchar_t);
            // Every UTF-16 unit is at least one UTF-8 byte: more than max_len units is too large unconverted.
            size_t cap = max_len ? (size_t)max_len + 1 : UNCAPPED_UNITS;
            if (cap > UNCAPPED_UNITS) cap = UNCAPPED_UNITS;
            if (units > cap) units = cap;
            const size_t wl = wcsnlen(w, units);
            const bool over_units = max_len && wl > max_len;
            const int n = wl && !over_units ? WideCharToMultiByte(CP_UTF8, 0, w, (int)wl, nullptr, 0, nullptr, nullptr) : 0;
            if (over_units || (max_len && (u32)n > max_len)) {
                if (too_large) *too_large = true;
            } else if (n > 0 && (s = (char*)malloc((size_t)n + 1)) != nullptr) {
                WideCharToMultiByte(CP_UTF8, 0, w, (int)wl, s, n, nullptr, nullptr);
                s[n] = 0;
                *out_len = (u32)n;
            }
            GlobalUnlock(h);
        }
    }
    CloseClipboard();
    return s;
}
