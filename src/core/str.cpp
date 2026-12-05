#include "zc/str.h"
#include <windows.h>
#include <stdlib.h>
#include <string.h>

u32 utf8_from_wide_trunc(char* out, u32 cap, const wchar_t* s) {
    if (!cap) return 0;
    out[0] = 0;
    if (!s || !*s) return 0;
    int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, out, (int)cap, nullptr, nullptr);
    if (n > 0) return (u32)n - 1;
    // Too long: convert into a big enough buffer and cut at a code point boundary. The failed call may have
    // filled `out` without a NUL: clear it before any early return below.
    out[0] = 0;
    const int need = WideCharToMultiByte(CP_UTF8, 0, s, -1, nullptr, 0, nullptr, nullptr);
    if (need <= 0) return 0;
    char* tmp = (char*)malloc((size_t)need);
    if (!tmp) return 0;
    if (WideCharToMultiByte(CP_UTF8, 0, s, -1, tmp, need, nullptr, nullptr) != need) { free(tmp); return 0; }
    u32 len = cap - 1;
    if (len > (u32)need - 1) len = (u32)need - 1;     // cap > INT_MAX fails the first call without being short
    while (len > 0 && ((u8)tmp[len] & 0xC0) == 0x80) --len;
    memcpy(out, tmp, len);
    out[len] = 0;
    free(tmp);
    return len;
}

u32 wide_from_utf8_trunc(wchar_t* out, u32 cap, const char* s) {
    if (!cap) return 0;
    out[0] = 0;
    if (!s || !*s) return 0;
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, out, (int)cap);
    if (n > 0) return (u32)n - 1;
    out[0] = 0;     // the failed call may have filled `out` without a NUL
    const int need = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
    if (need <= 0) return 0;
    wchar_t* tmp = (wchar_t*)malloc((size_t)need * sizeof(wchar_t));
    if (!tmp) return 0;
    if (MultiByteToWideChar(CP_UTF8, 0, s, -1, tmp, need) != need) { free(tmp); return 0; }
    u32 len = cap - 1;
    if (len > (u32)need - 1) len = (u32)need - 1;
    if (len > 0 && tmp[len - 1] >= 0xD800 && tmp[len - 1] <= 0xDBFF) --len;    // don't split a surrogate pair
    memcpy(out, tmp, len * sizeof(wchar_t));
    out[len] = 0;
    free(tmp);
    return len;
}

// A cap above INT_MAX would turn negative and fail the call: no string that long exists, so clamping is exact.
static int int_cap(u32 cap) { return cap > 0x7FFFFFFFu ? 0x7FFFFFFF : (int)cap; }

u32 utf8_from_wide(char* out, u32 cap, const wchar_t* s) {
    if (!cap) return 0;
    out[0] = 0;
    if (!s || !*s) return 0;
    const int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, out, int_cap(cap), nullptr, nullptr);
    if (n <= 0) { out[0] = 0; return 0; }
    return (u32)n - 1;
}

u32 wide_from_utf8(wchar_t* out, u32 cap, const char* s) {
    if (!cap) return 0;
    out[0] = 0;
    if (!s || !*s) return 0;
    const int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, out, int_cap(cap));
    if (n <= 0) { out[0] = 0; return 0; }
    return (u32)n - 1;
}

wchar_t* wide_dup(const char* s, u32 len) {
    if (!s) return nullptr;
    if (len == 0xFFFFFFFFu) {
        const size_t n = strlen(s);
        if (n >= 0x7FFFFFFFu) return nullptr;
        len = (u32)n;
    }
    if (len > 0x7FFFFFFEu) return nullptr;
    const int need = len ? MultiByteToWideChar(CP_UTF8, 0, s, (int)len, nullptr, 0) : 0;
    if (len && need <= 0) return nullptr;
    wchar_t* w = (wchar_t*)malloc(((size_t)need + 1) * sizeof(wchar_t));
    if (!w) return nullptr;
    if (need) MultiByteToWideChar(CP_UTF8, 0, s, (int)len, w, need);
    w[need] = 0;
    return w;
}

char* utf8_dup(const wchar_t* s, u32 len) {
    if (!s) return nullptr;
    if (len == 0xFFFFFFFFu) {
        const size_t n = wcslen(s);
        if (n >= 0x7FFFFFFFu) return nullptr;
        len = (u32)n;
    }
    if (len > 0x7FFFFFFEu) return nullptr;
    const int need = len ? WideCharToMultiByte(CP_UTF8, 0, s, (int)len, nullptr, 0, nullptr, nullptr) : 0;
    if (len && need <= 0) return nullptr;
    char* u = (char*)malloc((size_t)need + 1);
    if (!u) return nullptr;
    if (need) WideCharToMultiByte(CP_UTF8, 0, s, (int)len, u, need, nullptr, nullptr);
    u[need] = 0;
    return u;
}

u32 str_copy(char* out, u32 cap, const char* s) {
    if (!cap) return 0;
    u32 n = 0;
    if (s)
        while (s[n] && n + 1 < cap) { out[n] = s[n]; ++n; }
    if (s && s[n])      // truncated: don't end inside a UTF-8 sequence
        while (n > 0 && ((u8)s[n] & 0xC0) == 0x80) --n;
    out[n] = 0;
    return n;
}

u32 str_copy_n(char* out, u32 cap, const char* s, u32 len) {
    if (!cap) return 0;
    u32 n = 0;
    if (s)
        while (n < len && s[n] && n + 1 < cap) { out[n] = s[n]; ++n; }
    if (s && n < len && s[n])       // truncated: don't end inside a UTF-8 sequence
        while (n > 0 && ((u8)s[n] & 0xC0) == 0x80) --n;
    out[n] = 0;
    return n;
}

u32 str_append(char* out, u32 cap, const char* s) {
    if (!cap) return 0;
    const u32 len = (u32)strnlen(out, cap);
    if (len >= cap) { out[cap - 1] = 0; return cap - 1; }
    return len + str_copy(out + len, cap - len, s);
}

bool str_ieq(const char* a, const char* b) {
    for (;; ++a, ++b) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return false;
        if (!x) return true;
    }
}

bool str_starts_with(const char* s, const char* prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

u32 utf8_encode(u32 cp, char* out) {
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) cp = 0xFFFD;
    if (cp < 0x80) { out[0] = (char)cp; return 1; }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

bool str_expand_env(char* out, u32 cap, const char* s) {
    if (!cap) return false;
    out[0] = 0;
    if (!s || !*s) return true;
    wchar_t in[2048], exp[2048];
    const int need_in = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
    if (need_in <= 0 || need_in > (int)ARRAY_COUNT(in)) return false;
    MultiByteToWideChar(CP_UTF8, 0, s, -1, in, ARRAY_COUNT(in));
    const DWORD n = ExpandEnvironmentStringsW(in, exp, ARRAY_COUNT(exp));
    if (n == 0 || n > ARRAY_COUNT(exp)) return false;
    const int need_out = WideCharToMultiByte(CP_UTF8, 0, exp, -1, nullptr, 0, nullptr, nullptr);
    if (need_out <= 0 || (u32)need_out > cap) return false;
    WideCharToMultiByte(CP_UTF8, 0, exp, -1, out, (int)cap, nullptr, nullptr);
    return true;
}

static DWORD attrs8(const char* path8) {
    wchar_t w[PATH_CAP];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path8)) return INVALID_FILE_ATTRIBUTES;     // never probe a cut path
    return GetFileAttributesW(w);
}

bool path_is_dir(const char* path8) {
    const DWORD a = attrs8(path8);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

bool path_is_file(const char* path8) {
    const DWORD a = attrs8(path8);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static bool is_sep(char c) { return c == '\\' || c == '/'; }

static bool is_drive_letter(char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }

bool path_is_network(const char* path8) {
    if (!path8) return false;
    if (is_sep(path8[0]) && is_sep(path8[1])) return true;     // UNC, \\?\..., \\.\..., //host/share
    // "\??\" NT prefix: Win32 file APIs pass it through, so "\??\UNC\host\share" reaches the network.
    if (is_sep(path8[0]) && path8[1] == '?' && path8[2] == '?' && is_sep(path8[3])) return true;
    if (!is_drive_letter(path8[0]) || path8[1] != ':') return false;
    // GetDriveTypeW asks the mount manager / redirector; it doesn't contact the server.
    const wchar_t root[4] = { (wchar_t)path8[0], L':', L'\\', 0 };
    return GetDriveTypeW(root) == DRIVE_REMOTE;
}

bool path_is_absolute(const char* path8) {
    if (!path8) return false;
    if (is_sep(path8[0]) && is_sep(path8[1])) return true;
    return is_drive_letter(path8[0]) && path8[1] == ':' && is_sep(path8[2]);
}
