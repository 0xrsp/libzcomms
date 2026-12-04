#pragma once
// Error text for Win32 / HRESULT codes. Library APIs report errors as (char* err, u32 cap): a UTF-8 message, ""
// on success; the caller owns the buffer.
#include "zc/types.h"

// FormatMessageW text for `code` (GetLastError / HRESULT) as UTF-8 without the trailing newline; falls back to
// "error 0x%08X". Returns out.
const char* win32_error_text(u32 code, char* out, u32 cap);
// printf into err (if err && cap), then appends ": <win32_error_text(code)>" when code != 0. Returns false so
// callers can `return err_set_win32(...)`.
bool err_set_win32(char* err, u32 cap, u32 code, const char* fmt, ...) PRINTF_FMT(4, 5);
// printf into err (if err && cap). Returns false.
bool err_set(char* err, u32 cap, const char* fmt, ...) PRINTF_FMT(3, 4);
