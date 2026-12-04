#include "zc/err.h"
#include "zc/str.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>

const char* win32_error_text(u32 code, char* out, u32 cap) {
    if (!out || !cap) return out;
    out[0] = 0;
    wchar_t w[512];
    const DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, w,
                                   ARRAY_COUNT(w), nullptr);
    if (n) {
        DWORD len = n;
        while (len && (w[len - 1] == L'\r' || w[len - 1] == L'\n' || w[len - 1] == L' ' || w[len - 1] == L'.')) --len;
        w[len] = 0;
        if (len && utf8_from_wide_trunc(out, cap, w)) return out;
    }
    snprintf(out, cap, "error 0x%08X", code);
    return out;
}

static void vset(char* err, u32 cap, const char* fmt, va_list ap) {
    if (!err || !cap) return;
    const int n = vsnprintf(err, cap, fmt, ap);
    if (n < 0) err[0] = 0;
}

bool err_set(char* err, u32 cap, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vset(err, cap, fmt, ap);
    va_end(ap);
    return false;
}

bool err_set_win32(char* err, u32 cap, u32 code, const char* fmt, ...) {
    if (!err || !cap) return false;
    va_list ap;
    va_start(ap, fmt);
    vset(err, cap, fmt, ap);
    va_end(ap);
    if (code) {
        char t[384];
        win32_error_text(code, t, sizeof(t));
        str_append(err, cap, ": ");
        str_append(err, cap, t);
    }
    return false;
}
