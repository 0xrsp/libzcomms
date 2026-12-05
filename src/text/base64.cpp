// Base64 encode / decode (zc/base64.h).
#include "zc/base64.h"
#include <string.h>

static const char B64_STD[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char B64_URLSAFE[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

u64 base64_encoded_len(u64 n, u32 flags) {
    if (flags & B64_NO_PAD) return (n * 4 + 2) / 3;
    return (n + 2) / 3 * 4;
}

// Writes exactly base64_encoded_len(n, flags) characters (no NUL).
static void encode_raw(char* o, const u8* p, u32 n, u32 flags) {
    const char* tbl = (flags & B64_URL) ? B64_URLSAFE : B64_STD;
    const bool pad = !(flags & B64_NO_PAD);
    u32 i = 0;
    for (; i + 3 <= n; i += 3) {
        const u32 v = (u32)p[i] << 16 | (u32)p[i + 1] << 8 | p[i + 2];
        *o++ = tbl[v >> 18];
        *o++ = tbl[(v >> 12) & 63];
        *o++ = tbl[(v >> 6) & 63];
        *o++ = tbl[v & 63];
    }
    if (n - i == 1) {
        const u32 v = (u32)p[i] << 16;
        *o++ = tbl[v >> 18];
        *o++ = tbl[(v >> 12) & 63];
        if (pad) { *o++ = '='; *o++ = '='; }
    } else if (n - i == 2) {
        const u32 v = (u32)p[i] << 16 | (u32)p[i + 1] << 8;
        *o++ = tbl[v >> 18];
        *o++ = tbl[(v >> 12) & 63];
        *o++ = tbl[(v >> 6) & 63];
        if (pad) *o++ = '=';
    }
}

u32 base64_encode_buf(char* out, u32 cap, const void* data, u32 n, u32 flags) {
    if (!cap) return 0;
    const u64 need = base64_encoded_len(n, flags);
    if (need + 1 > cap) {
        out[0] = 0;
        return 0;
    }
    encode_raw(out, (const u8*)data, n, flags);
    out[need] = 0;
    return (u32)need;
}

bool base64_encode_append(Vec<char>* out, const void* data, u32 n, u32 flags) {
    const u64 need = base64_encoded_len(n, flags);
    if ((u64)out->count + need + 1 > 0xFFFFFFF0u || !vec_reserve(out, out->count + (u32)need + 1)) return false;
    encode_raw(out->data + out->count, (const u8*)data, n, flags);
    out->count += (u32)need;
    out->data[out->count] = 0;
    return true;
}

static int b64_val(char c, u32 flags) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    const bool any = (flags & B64_ANY_ALPHABET) != 0, url = (flags & B64_URL) != 0;
    if (c == '+' && (any || !url)) return 62;
    if (c == '/' && (any || !url)) return 63;
    if (c == '-' && (any || url)) return 62;
    if (c == '_' && (any || url)) return 63;
    return -1;
}

static bool is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

u32 base64_decode_buf(void* out, u32 cap, const char* s, u32 len, u32 flags) {
    u8* o = (u8*)out;
    u32 n = 0, acc = 0, bits = 0, chars = 0, pad = 0;
    for (u32 i = 0; i < len; ++i) {
        const char c = s[i];
        if ((flags & B64_SKIP_SPACE) && is_space(c)) continue;
        if (c == '=') {
            if (flags & B64_STOP_AT_PAD) break;
            ++pad;
            continue;
        }
        const int v = b64_val(c, flags);
        if (v < 0 || pad) {         // not base64, or data after the padding
            if (flags & B64_STOP_AT_INVALID) break;
            return B64_ERROR;
        }
        acc = (acc << 6 | (u32)v) & 0xFFFFFu;
        bits += 6;
        ++chars;
        if (bits >= 8) {
            bits -= 8;
            if (n >= cap) return (flags & B64_TRUNCATE) ? n : B64_ERROR;
            o[n++] = (u8)(acc >> bits);
        }
    }
    const u32 rem = chars % 4;
    if (rem == 1 && !(flags & B64_IGNORE_DANGLING)) return B64_ERROR;
    if (pad && !(flags & B64_PAD_ANY) && (pad > 2 || (chars + pad) % 4 != 0)) return B64_ERROR;
    if ((flags & B64_PAD_REQUIRED) && rem && !pad) return B64_ERROR;
    if ((flags & B64_STRICT_BITS) && rem >= 2 && (acc & ((1u << bits) - 1)) != 0) return B64_ERROR;
    return n;
}

bool base64_decode_append(Vec<u8>* out, const char* s, u32 len, u32 flags) {
    const u32 bound = base64_decoded_max(len);
    if ((u64)out->count + bound + 1 > 0xFFFFFFF0u || !vec_reserve(out, out->count + bound)) return false;
    const u32 n = base64_decode_buf(out->data + out->count, bound, s, len, flags & ~(u32)B64_TRUNCATE);
    if (n == B64_ERROR) return false;
    out->count += n;
    return true;
}

void base64_encode(const void* data, u32 len, Vec<char>* out) {
    out->count = 0;
    if (!base64_encode_append(out, data, len, 0) && out->cap) out->data[0] = 0;     // old contents must not show
}

u32 base64url_encode(char* out, u32 cap, const void* data, u32 n) {
    return base64_encode_buf(out, cap, data, n, B64_URL | B64_NO_PAD);
}

u32 base64url_decode(void* out, u32 cap, const char* s, u32 len) {
    return base64_decode_buf(out, cap, s, len, B64_ANY_ALPHABET | B64_PAD_ANY);
}
