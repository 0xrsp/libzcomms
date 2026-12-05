#include "zc/strpool.h"
#include <stdlib.h>
#include <string.h>

static bool reserve(StrPool* p, u64 need) {
    if (need <= p->cap) return true;
    if (need > 0xFFFFFFF0ull) return false;
    u64 cap = p->cap ? p->cap : 4096;
    while (cap < need) cap *= 2;
    if (cap > 0xFFFFFFF0ull) cap = 0xFFFFFFF0ull;
    char* d = (char*)realloc(p->data, (size_t)cap);
    if (!d) return false;
    p->data = d;
    p->cap = (u32)cap;
    return true;
}

static u32 cut_len(const StrPool* p, size_t n) {
    const u32 max = p->max_len ? p->max_len : 0xFFFFFFu;
    return n > max ? max : (u32)n;
}

// First use (size 0): the empty string at offset 0. Keeps max_len set on a zeroed pool.
static bool start(StrPool* p) {
    if (!reserve(p, 1)) return false;
    p->data[0] = 0;
    p->size = 1;
    return true;
}

bool strpool_init(StrPool* p) {
    *p = {};
    return start(p);
}

void strpool_free(StrPool* p) {
    free(p->data);
    hm_free(&p->interned);
    *p = {};
}

u32 strpool_add(StrPool* p, const char* s, u32 len) {
    if (!s) return 0;
    if (len == 0xFFFFFFFFu) len = cut_len(p, strlen(s));
    if (!len) return 0;
    if (!p->size && !start(p)) return 0;
    // s may be a string of this pool (strpool_intern(p, strpool_get(p, x))): keep its offset across a reallocation.
    const uintptr_t base = (uintptr_t)p->data, at = (uintptr_t)s;
    const bool inside = p->data && at >= base && at < base + p->cap;
    if (!reserve(p, (u64)p->size + len + 1)) return 0;
    if (inside) s = p->data + (at - base);
    const u32 off = p->size;
    memmove(p->data + off, s, len);
    p->data[off + len] = 0;
    p->size += len + 1;
    return off;
}

u32 strpool_intern(StrPool* p, const char* s, u32 len) {
    if (!s) return 0;
    if (len == 0xFFFFFFFFu) len = cut_len(p, strlen(s));
    if (!len) return 0;
    const u64 h = hash64(s, len);
    u32 off;
    if (hm_get(&p->interned, h, &off)) {
        if (off < p->size && len < p->size - off && !memcmp(p->data + off, s, len) && p->data[off + len] == 0)
            return off;
        return strpool_add(p, s, len);      // 64-bit hash collision: keep the first one interned
    }
    off = strpool_add(p, s, len);
    if (off) hm_put(&p->interned, h, off);
    return off;
}

bool strpool_assign(StrPool* p, const char* blob, u32 size) {
    if (!size || blob[size - 1] != 0 || blob[0] != 0) return false;
    hm_clear(&p->interned);
    if (!reserve(p, size)) return false;
    memcpy(p->data, blob, size);
    p->size = size;
    return true;
}
