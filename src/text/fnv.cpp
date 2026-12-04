// FNV-1a over NUL-terminated strings (zc/fnv.h).
#include "zc/fnv.h"

u32 fnv1a32_str(const char* s, u32 basis, bool ascii_lower) {
    u32 h = basis;
    for (; s && *s; ++s) {
        u32 c = (u8)*s;
        if (ascii_lower && c >= 'A' && c <= 'Z') c |= 0x20;
        h = (h ^ c) * FNV1A32_PRIME;
    }
    return h;
}

u64 fnv1a64_str(const char* s, u64 basis, bool ascii_lower) {
    u64 h = basis;
    for (; s && *s; ++s) {
        u64 c = (u8)*s;
        if (ascii_lower && c >= 'A' && c <= 'Z') c |= 0x20;
        h = (h ^ c) * FNV1A64_PRIME;
    }
    return h;
}
