// Fuzz tests for core (json excluded): UTF-8 / UTF-16 converters and bounded copies into exactly-sized buffers with
// guard bytes, HashMap / Vec / StrPool against naive reference models, radix sort against qsort, arena alloc patterns.
#include "fuzz.h"
#include "zc/arena.h"
#include "zc/hashmap.h"
#include "zc/sort.h"
#include "zc/str.h"
#include "zc/strpool.h"
#include "zc/vec.h"
#include <wchar.h>

namespace {

constexpr u32 GUARD = 32;
constexpr u8 GUARD_BYTE = 0xA5;

// `bytes` usable bytes followed by GUARD guard bytes, everything pre-filled with GUARD_BYTE.
u8* guarded_alloc(size_t bytes) {
    u8* p = (u8*)malloc(bytes + GUARD);
    if (p) memset(p, GUARD_BYTE, bytes + GUARD);
    return p;
}

bool guard_ok(const u8* p, size_t bytes) {
    for (u32 i = 0; i < GUARD; ++i)
        if (p[bytes + i] != GUARD_BYTE) return false;
    return true;
}

// Strict UTF-8: no overlongs, surrogates, values above U+10FFFF or cut sequences.
bool valid_utf8(const u8* s, u32 n) {
    for (u32 i = 0; i < n;) {
        const u8 c = s[i];
        if (c < 0x80) { ++i; continue; }
        u32 len, cp;
        if (c >= 0xC2 && c <= 0xDF) { len = 2; cp = c & 0x1Fu; }
        else if (c >= 0xE0 && c <= 0xEF) { len = 3; cp = c & 0x0Fu; }
        else if (c >= 0xF0 && c <= 0xF4) { len = 4; cp = c & 0x07u; }
        else return false;
        if (n - i < len) return false;
        for (u32 k = 1; k < len; ++k) {
            if ((s[i + k] & 0xC0) != 0x80) return false;
            cp = cp << 6 | (s[i + k] & 0x3Fu);
        }
        if ((len == 3 && cp < 0x800) || (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)) || (cp >= 0xD800 && cp <= 0xDFFF))
            return false;
        i += len;
    }
    return true;
}

bool valid_utf16(const wchar_t* w, u32 n) {
    for (u32 i = 0; i < n; ++i) {
        if (w[i] >= 0xD800 && w[i] <= 0xDBFF) {
            if (i + 1 >= n || w[i + 1] < 0xDC00 || w[i + 1] > 0xDFFF) return false;
            ++i;
        } else if (w[i] >= 0xDC00 && w[i] <= 0xDFFF) {
            return false;
        }
    }
    return true;
}

u32 utf8_seq_len(u8 lead) { return lead < 0x80 ? 1 : lead < 0xE0 ? 2 : lead < 0xF0 ? 3 : 4; }

u32 rand_cp(FuzzRng* r) {
    static const u32 edge[] = { 0x01, 0x7F, 0x80, 0x7FF, 0x800, 0xD7FF, 0xE000, 0xFEFF, 0xFFFD, 0xFFFE, 0xFFFF,
                                0x10000, 0x1F600, 0x10FFFF };
    switch (fuzz_below(r, 10)) {
    case 0: return edge[fuzz_below(r, ARRAY_COUNT(edge))];
    case 1: case 2: case 3: return fuzz_range(r, 1, 0x7F);
    case 4: case 5: return fuzz_range(r, 0x80, 0x7FF);
    case 6: case 7: {
        u32 c;
        do c = fuzz_range(r, 0x800, 0xFFFF); while (c >= 0xD800 && c <= 0xDFFF);
        return c;
    }
    default: return fuzz_range(r, 0x10000, 0x10FFFF);
    }
}

// A random valid string in both encodings with the code point boundaries (b8[i] / b16[i]: units before cp i).
constexpr u32 MAX_CP = 48;
struct Text {
    u32 n;                      // code points
    char s8[MAX_CP * 4 + 1];
    wchar_t s16[MAX_CP * 2 + 1];
    u32 b8[MAX_CP + 1], b16[MAX_CP + 1];
};

void make_text(FuzzRng* r, Text* t) {
    t->n = fuzz_below(r, MAX_CP + 1);
    u32 n8 = 0, n16 = 0;
    for (u32 i = 0; i < t->n; ++i) {
        t->b8[i] = n8;
        t->b16[i] = n16;
        const u32 cp = rand_cp(r);
        n8 += utf8_encode(cp, t->s8 + n8);
        if (cp >= 0x10000) {
            t->s16[n16++] = (wchar_t)(0xD800 + ((cp - 0x10000) >> 10));
            t->s16[n16++] = (wchar_t)(0xDC00 + ((cp - 0x10000) & 0x3FF));
        } else {
            t->s16[n16++] = (wchar_t)cp;
        }
    }
    t->b8[t->n] = n8;
    t->b16[t->n] = n16;
    t->s8[n8] = 0;
    t->s16[n16] = 0;
}

// Largest boundary <= limit.
u32 fit(const u32* b, u32 n, u32 limit) {
    u32 best = 0;
    for (u32 i = 0; i <= n; ++i)
        if (b[i] <= limit) best = b[i];
    return best;
}

u32 rand_cap(FuzzRng* r, u32 len) {
    switch (fuzz_below(r, 4)) {
    case 0: return len + 1;                       // exact fit
    case 1: return len;                           // one too small
    case 2: return fuzz_below(r, 4);              // tiny (incl. 0)
    default: return fuzz_below(r, len + 3);
    }
}

// ---- reference models ----

struct KV {
    u64 key;
    u32 val;
};

i32 kv_find(const KV* m, u32 n, u64 key) {
    for (u32 i = 0; i < n; ++i)
        if (m[i].key == key) return (i32)i;
    return -1;
}

// Mirrors slot_of in src/core/hashmap.cpp to build long probe runs; the test stays correct if the hash changes.
u32 home_slot4096(u64 key) {
    return (u32)((key * 0x9E3779B97F4A7C15ull) >> 32) & 4095;
}

struct SortRec {
    u64 key;
    u32 idx;
    u32 pad;
};

int cmp_sort_rec(const void* a, const void* b) {
    const SortRec* x = (const SortRec*)a;
    const SortRec* y = (const SortRec*)b;
    if (x->key != y->key) return x->key < y->key ? -1 : 1;
    return x->idx < y->idx ? -1 : x->idx > y->idx ? 1 : 0;
}

int cmp_u32(const void* a, const void* b) {
    const u32 x = *(const u32*)a, y = *(const u32*)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

} // namespace

// ---- (a) UTF-8 <-> UTF-16 ----

TEST(test_fz_core_utf_roundtrip, "fuzz: core utf8 <-> utf16 round trips, exact / tight / tiny buffers") {
    FuzzRng r = fuzz_rng("fuzz: core utf8 <-> utf16 round trips");
    FuzzWatchdog wd(60);
    static Text t;
    for (u32 it = 0, iters = fuzz_iters(30000); it < iters; ++it) {
        make_text(&r, &t);
        const u32 n8 = t.b8[t.n], n16 = t.b16[t.n];
        // Windows agrees with utf8_encode + the hand-made UTF-16.
        char ref8[MAX_CP * 4 + 1];
        const int wn = WideCharToMultiByte(CP_UTF8, 0, t.s16, (int)n16, ref8, sizeof(ref8), nullptr, nullptr);
        FUZZ_CHECK(wn == (int)n8 && !memcmp(ref8, t.s8, n8), it, t.s8, n8);

        for (u32 k = 0; k < 3; ++k) {
            // UTF-8 -> UTF-16
            const u32 cap16 = rand_cap(&r, n16);
            u8* raw = guarded_alloc((size_t)cap16 * 2);
            wchar_t* w = (wchar_t*)raw;
            u32 got = wide_from_utf8(w, cap16, t.s8);
            if (cap16 > n16) FUZZ_CHECK(got == n16 && w[got] == 0 && !wmemcmp(w, t.s16, n16), it, t.s8, n8);
            else FUZZ_CHECK(got == 0 && (!cap16 || w[0] == 0), it, t.s8, n8);
            FUZZ_CHECK(guard_ok(raw, (size_t)cap16 * 2), it, t.s8, n8);
            memset(raw, GUARD_BYTE, (size_t)cap16 * 2);
            got = wide_from_utf8_trunc(w, cap16, t.s8);
            const u32 want16 = cap16 ? fit(t.b16, t.n, cap16 - 1) : 0;
            FUZZ_CHECK(got == want16 && (!cap16 || w[got] == 0) && !wmemcmp(w, t.s16, got), it, t.s8, n8);
            FUZZ_CHECK(guard_ok(raw, (size_t)cap16 * 2), it, t.s8, n8);
            free(raw);

            // UTF-16 -> UTF-8
            const u32 cap8 = rand_cap(&r, n8);
            raw = guarded_alloc(cap8);
            char* u = (char*)raw;
            got = utf8_from_wide(u, cap8, t.s16);
            if (cap8 > n8) FUZZ_CHECK(got == n8 && u[got] == 0 && !memcmp(u, t.s8, n8), it, t.s8, n8);
            else FUZZ_CHECK(got == 0 && (!cap8 || u[0] == 0), it, t.s8, n8);
            FUZZ_CHECK(guard_ok(raw, cap8), it, t.s8, n8);
            memset(raw, GUARD_BYTE, cap8);
            got = utf8_from_wide_trunc(u, cap8, t.s16);
            const u32 want8 = cap8 ? fit(t.b8, t.n, cap8 - 1) : 0;
            FUZZ_CHECK(got == want8 && (!cap8 || u[got] == 0) && !memcmp(u, t.s8, got), it, t.s8, n8);
            FUZZ_CHECK(guard_ok(raw, cap8), it, t.s8, n8);

            // Bounded copies of valid UTF-8: whole code points only, as many as fit.
            memset(raw, GUARD_BYTE, cap8);
            got = str_copy(u, cap8, t.s8);
            FUZZ_CHECK(got == want8 && (!cap8 || u[got] == 0) && !memcmp(u, t.s8, got), it, t.s8, n8);
            FUZZ_CHECK(guard_ok(raw, cap8), it, t.s8, n8);
            const u32 len = fuzz_chance(&r, 2) ? t.b8[fuzz_below(&r, t.n + 1)] : fuzz_below(&r, n8 + 3);
            memset(raw, GUARD_BYTE, cap8);
            got = str_copy_n(u, cap8, t.s8, len);
            const u32 avail = len < n8 ? len : n8;
            const u32 want_n = !cap8 ? 0 : avail <= cap8 - 1 ? avail : want8;
            FUZZ_CHECK(got == want_n && (!cap8 || u[got] == 0) && !memcmp(u, t.s8, got), it, t.s8, n8);
            FUZZ_CHECK(guard_ok(raw, cap8), it, t.s8, n8);
            if (cap8) {
                const u32 pre = fuzz_below(&r, cap8);       // < cap8: a terminated prefix
                memset(raw, GUARD_BYTE, cap8);
                memset(u, 'p', pre);
                u[pre] = 0;
                got = str_append(u, cap8, t.s8);
                const u32 want_a = pre + fit(t.b8, t.n, cap8 - 1 - pre);
                FUZZ_CHECK(got == want_a && u[got] == 0 && !memcmp(u + pre, t.s8, got - pre), it, t.s8, n8);
                FUZZ_CHECK(guard_ok(raw, cap8), it, t.s8, n8);
            }
            free(raw);
        }

        // Heap copies of any prefix that ends on a boundary.
        const u32 k = fuzz_below(&r, t.n + 1);
        wchar_t* wdp = wide_dup(t.s8, t.b8[k]);
        FUZZ_CHECK(wdp && wdp[t.b16[k]] == 0 && !wmemcmp(wdp, t.s16, t.b16[k]), it, t.s8, n8);
        free(wdp);
        char* udp = utf8_dup(t.s16, t.b16[k]);
        FUZZ_CHECK(udp && udp[t.b8[k]] == 0 && !memcmp(udp, t.s8, t.b8[k]), it, t.s8, n8);
        free(udp);
    }
}

TEST(test_fz_core_utf8_soup, "fuzz: core byte soup into wide_from_utf8(_trunc) / wide_dup / str_copy(_n) / str_append") {
    FuzzRng r = fuzz_rng("fuzz: core byte soup into wide_from_utf8");
    FuzzWatchdog wd(60);
    static const char* const dict[] = { "\xC3\xA9", "\xE2\x82\xAC", "\xF0\x9F\x98\x80", "\xED\xA0\x80", "\xED\xB0\x80",
                                        "\xC0\x80", "\xC0\xAF", "\xEF\xBF\xBD", "\xF4\x8F\xBF\xBF", "\xF4\x90\x80\x80",
                                        "\xEF\xBB\xBF", "\xE0\x80", "\xF0\x9F", "\x80\x80\x80" };
    static Text t;
    constexpr u32 CAP = 256;
    u8 in[CAP + 1];
    wchar_t full[CAP + 2];
    for (u32 it = 0, iters = fuzz_iters(30000); it < iters; ++it) {
        u32 n;
        if (fuzz_chance(&r, 4)) {
            n = fuzz_below(&r, 64);
            fuzz_bytes(&r, in, n);
        } else {
            make_text(&r, &t);
            n = t.b8[t.n] < CAP ? t.b8[t.n] : CAP;
            memcpy(in, t.s8, n);
            n = fuzz_mutate(&r, in, n, CAP, dict, ARRAY_COUNT(dict));
        }
        in[n] = 0;
        const char* s = (const char*)in;
        const u32 slen = (u32)strlen(s);
        // Reference: Windows on the same bytes.
        const int need = slen ? MultiByteToWideChar(CP_UTF8, 0, s, -1, full, CAP + 2) : 1;
        if (!slen) full[0] = 0;
        FUZZ_CHECK(need >= 1, it, in, n);
        if (need < 1) continue;
        const u32 nfull = (u32)need - 1;
        FUZZ_CHECK(valid_utf16(full, nfull), it, in, n);

        for (u32 k = 0; k < 2; ++k) {
            const u32 cap = rand_cap(&r, nfull);
            u8* raw = guarded_alloc((size_t)cap * 2);
            wchar_t* w = (wchar_t*)raw;
            u32 got = wide_from_utf8(w, cap, s);
            if (cap > nfull) FUZZ_CHECK(got == nfull && w[got] == 0 && !wmemcmp(w, full, nfull), it, in, n);
            else FUZZ_CHECK(got == 0 && (!cap || w[0] == 0), it, in, n);
            FUZZ_CHECK(guard_ok(raw, (size_t)cap * 2), it, in, n);
            memset(raw, GUARD_BYTE, (size_t)cap * 2);
            got = wide_from_utf8_trunc(w, cap, s);
            if (!cap) {
                FUZZ_CHECK(got == 0, it, in, n);
            } else {
                const u32 lim = cap - 1 < nfull ? cap - 1 : nfull;
                const bool split = lim < nfull && lim > 0 && full[lim - 1] >= 0xD800 && full[lim - 1] <= 0xDBFF;
                FUZZ_CHECK(got == (split ? lim - 1 : lim) && w[got] == 0 && !wmemcmp(w, full, got), it, in, n);
                FUZZ_CHECK(valid_utf16(w, got), it, in, n);
            }
            FUZZ_CHECK(guard_ok(raw, (size_t)cap * 2), it, in, n);
            free(raw);

            // Bounded byte copies of the soup: a prefix, NUL-terminated, never ending on a cut sequence it saw.
            const u32 cap8 = rand_cap(&r, slen);
            raw = guarded_alloc(cap8);
            char* u = (char*)raw;
            got = str_copy(u, cap8, s);
            FUZZ_CHECK((!cap8 && got == 0) || (got < cap8 && got <= slen && u[got] == 0 && !memcmp(u, s, got)), it, in, n);
            if (cap8 && got < slen) FUZZ_CHECK(got == 0 || ((u8)s[got] & 0xC0) != 0x80, it, in, n);
            FUZZ_CHECK(guard_ok(raw, cap8), it, in, n);
            const u32 len = fuzz_below(&r, n + 2);
            memset(raw, GUARD_BYTE, cap8);
            got = str_copy_n(u, cap8, s, len);
            const u32 avail = len < slen ? len : slen;
            FUZZ_CHECK((!cap8 && got == 0) || (got < cap8 && got <= avail && u[got] == 0 && !memcmp(u, s, got)), it, in, n);
            if (cap8 && avail <= cap8 - 1) FUZZ_CHECK(got == avail, it, in, n);
            FUZZ_CHECK(guard_ok(raw, cap8), it, in, n);
            if (cap8) {
                memset(raw, GUARD_BYTE, cap8);
                const bool unterminated = fuzz_chance(&r, 8);
                const u32 pre = unterminated ? cap8 : fuzz_below(&r, cap8);
                memset(u, 'p', pre);
                if (!unterminated) u[pre] = 0;
                got = str_append(u, cap8, s);
                if (unterminated) FUZZ_CHECK(got == cap8 - 1 && u[cap8 - 1] == 0, it, in, n);
                else FUZZ_CHECK(got >= pre && got < cap8 && u[got] == 0 && !memcmp(u + pre, s, got - pre), it, in, n);
                FUZZ_CHECK(guard_ok(raw, cap8), it, in, n);
            }
            free(raw);
        }

        // Explicit-length heap copy (may include NULs and cut sequences): same as Windows on those bytes.
        const u32 dl = fuzz_below(&r, n + 1);
        wchar_t* d = wide_dup(s, dl);
        static wchar_t ref[CAP * 2 + 2];
        const int rn = dl ? MultiByteToWideChar(CP_UTF8, 0, s, (int)dl, ref, CAP * 2 + 2) : 0;
        FUZZ_CHECK(d && rn >= 0 && d[rn] == 0 && !wmemcmp(d, ref, (size_t)rn), it, in, dl);
        free(d);
    }
}

TEST(test_fz_core_utf16_soup, "fuzz: core UTF-16 soup (lone surrogates) into utf8_from_wide(_trunc) / utf8_dup") {
    FuzzRng r = fuzz_rng("fuzz: core UTF-16 soup into utf8_from_wide");
    FuzzWatchdog wd(60);
    constexpr u32 CAP = 96;
    wchar_t in[CAP + 1];
    char full[CAP * 3 + 1];
    for (u32 it = 0, iters = fuzz_iters(30000); it < iters; ++it) {
        const u32 n = fuzz_below(&r, CAP + 1);
        for (u32 i = 0; i < n; ++i) {
            switch (fuzz_below(&r, 8)) {
            case 0: in[i] = (wchar_t)fuzz_range(&r, 0xD800, 0xDBFF); break;
            case 1: in[i] = (wchar_t)fuzz_range(&r, 0xDC00, 0xDFFF); break;
            case 2:
                if (i + 1 < n) {
                    in[i++] = (wchar_t)fuzz_range(&r, 0xD800, 0xDBFF);
                    in[i] = (wchar_t)fuzz_range(&r, 0xDC00, 0xDFFF);
                } else {
                    in[i] = L'x';
                }
                break;
            case 3: in[i] = (wchar_t)fuzz_range(&r, 0x80, 0x7FF); break;
            case 4: in[i] = (wchar_t)fuzz_range(&r, 0x800, 0xFFFF); break;
            case 5: in[i] = fuzz_chance(&r, 2) ? (wchar_t)0xFFFF : (wchar_t)0xFFFE; break;
            case 6: in[i] = fuzz_chance(&r, 20) ? 0 : (wchar_t)fuzz_range(&r, 1, 0x7F); break;
            default: in[i] = (wchar_t)fuzz_range(&r, 1, 0x7F); break;
            }
        }
        in[n] = 0;
        const u32 slen = (u32)wcslen(in);
        const int need = slen ? WideCharToMultiByte(CP_UTF8, 0, in, -1, full, sizeof(full), nullptr, nullptr) : 1;
        if (!slen) full[0] = 0;
        FUZZ_CHECK(need >= 1, it, in, n * 2);
        if (need < 1) continue;
        const u32 nfull = (u32)need - 1;
        FUZZ_CHECK(valid_utf8((const u8*)full, nfull), it, in, n * 2);

        for (u32 k = 0; k < 2; ++k) {
            const u32 cap = rand_cap(&r, nfull);
            u8* raw = guarded_alloc(cap);
            char* u = (char*)raw;
            u32 got = utf8_from_wide(u, cap, in);
            if (cap > nfull) FUZZ_CHECK(got == nfull && u[got] == 0 && !memcmp(u, full, nfull), it, in, n * 2);
            else FUZZ_CHECK(got == 0 && (!cap || u[0] == 0), it, in, n * 2);
            FUZZ_CHECK(guard_ok(raw, cap), it, in, n * 2);
            memset(raw, GUARD_BYTE, cap);
            got = utf8_from_wide_trunc(u, cap, in);
            if (!cap) {
                FUZZ_CHECK(got == 0, it, in, n * 2);
            } else {
                // A prefix ending on a code point boundary, and the next code point wouldn't fit.
                const bool prefix = got <= nfull && u[got] == 0 && !memcmp(u, full, got);
                const bool boundary = got == nfull || ((u8)full[got] & 0xC0) != 0x80;
                const bool maximal = got == nfull || got + utf8_seq_len((u8)full[got]) > cap - 1;
                FUZZ_CHECK(prefix && boundary && maximal && got < cap, it, in, n * 2);
            }
            FUZZ_CHECK(guard_ok(raw, cap), it, in, n * 2);
            free(raw);
        }
        const u32 dl = fuzz_below(&r, n + 1);
        char* d = utf8_dup(in, dl);
        static char ref[CAP * 3 + 1];
        const int rn = dl ? WideCharToMultiByte(CP_UTF8, 0, in, (int)dl, ref, sizeof(ref), nullptr, nullptr) : 0;
        FUZZ_CHECK(d && rn >= 0 && d[rn] == 0 && !memcmp(d, ref, (size_t)rn) && valid_utf8((const u8*)d, (u32)rn), it,
                   in, dl * 2);
        free(d);
    }
}

// ---- (b) containers vs reference models ----

TEST(test_fz_core_hashmap_model, "fuzz: core hashmap vs a naive array (collisions, wrap-around, remove, clear)") {
    FuzzRng r = fuzz_rng("fuzz: core hashmap vs a naive array");
    FuzzWatchdog wd(60);
    // Key pool: small ints, two long collision chains (one on the last slot, wrapping), random keys, reserved key.
    constexpr u32 NKEYS = 700;
    static u64 keys[NKEYS];
    u32 nk = 0;
    for (u32 i = 0; i < 200; ++i) keys[nk++] = i;
    for (u64 k = 1000; nk < 400; ++k)
        if (home_slot4096(k) == 4095) keys[nk++] = k;
    for (u64 k = 1000; nk < 550; ++k)
        if (home_slot4096(k) == 9) keys[nk++] = k;
    while (nk < NKEYS - 1) keys[nk++] = fuzz_next(&r);
    keys[nk++] = HM_EMPTY;
    static KV model[NKEYS];
    for (u32 seq = 0, seqs = fuzz_iters(300); seq < seqs; ++seq) {
        HashMap m = {};
        u32 nm = 0;
        const u32 put_weight = fuzz_range(&r, 2, 8);         // inserts vs removes: some sequences grow, some churn
        u64 trace[4] = {};
        for (u32 op = 0; op < 600; ++op) {
            const u64 key = keys[fuzz_below(&r, NKEYS)];
            const u32 kind = fuzz_below(&r, put_weight + 5);
            const i32 at = kv_find(model, nm, key);
            trace[op & 3] = key;
            if (kind < put_weight) {
                const u32 val = (u32)fuzz_next(&r);
                const bool ok = hm_put(&m, key, val);
                FUZZ_CHECK(ok == (key != HM_EMPTY), seq * 1000 + op, &key, 8);
                if (ok) {
                    if (at >= 0) model[at].val = val;
                    else model[nm++] = { key, val };
                }
            } else if (kind < put_weight + 3) {
                u32 v = 0xDEADBEEF;
                const bool found = hm_get(&m, key, &v);
                FUZZ_CHECK(found == (at >= 0) && (!found || v == model[at].val), seq * 1000 + op, &key, 8);
            } else if (kind < put_weight + 5) {
                FUZZ_CHECK(hm_remove(&m, key) == (at >= 0), seq * 1000 + op, &key, 8);
                if (at >= 0) model[at] = model[--nm];
            }
            if (fuzz_chance(&r, 400)) {
                hm_clear(&m);
                nm = 0;
            }
            FUZZ_CHECK(m.count == nm && (!m.cap || ((m.cap & (m.cap - 1)) == 0 && (u64)m.count * 4 <= (u64)m.cap * 3)),
                       seq * 1000 + op, trace, sizeof(trace));
            if (op % 150 == 149) {
                bool ok = true;
                for (u32 i = 0; i < nm; ++i) {
                    u32 v = 0;
                    ok &= hm_get(&m, model[i].key, &v) && v == model[i].val;
                }
                u32 used = 0;
                for (u32 i = 0; i < m.cap; ++i) {
                    if (m.keys[i] == HM_EMPTY) continue;
                    ++used;
                    const i32 j = kv_find(model, nm, m.keys[i]);
                    ok &= j >= 0 && model[j].val == m.vals[i];
                }
                FUZZ_CHECK(ok && used == nm, seq * 1000 + op, trace, sizeof(trace));
            }
        }
        hm_free(&m);
    }
}

TEST(test_fz_core_vec_model, "fuzz: core Vec<u32> vs a fixed array (push, append, self-append, reserve, unique)") {
    FuzzRng r = fuzz_rng("fuzz: core Vec vs a fixed array");
    FuzzWatchdog wd(60);
    constexpr u32 MAXN = 4096;
    static u32 model[MAXN], scratch[MAXN], ext[256];
    for (u32 seq = 0, seqs = fuzz_iters(400); seq < seqs; ++seq) {
        Vec<u32> v = {};
        u32 n = 0;
        u32 last_op = 0;
        for (u32 op = 0; op < 300; ++op) {
            const u32 kind = fuzz_below(&r, 10);
            last_op = kind;
            switch (kind) {
            case 0: case 1: {
                if (n >= MAXN) break;
                const u32 x = fuzz_chance(&r, 3) ? fuzz_below(&r, 16) : (u32)fuzz_next(&r);
                FUZZ_CHECK(vec_push(&v, x), op, &kind, 4);
                model[n++] = x;
                break;
            }
            case 2: {
                if (n >= MAXN) break;
                u32* p = vec_push(&v);
                FUZZ_CHECK(p && *p == 0, op, &kind, 4);
                model[n++] = 0;
                break;
            }
            case 3: {           // append from outside
                const u32 k = fuzz_below(&r, 65);
                if (n + k > MAXN) break;
                for (u32 i = 0; i < k; ++i) ext[i] = (u32)fuzz_next(&r);
                FUZZ_CHECK(vec_append(&v, k ? ext : (const u32*)nullptr, k), op, &kind, 4);
                memcpy(model + n, ext, k * sizeof(u32));
                n += k;
                break;
            }
            case 4: {           // append a slice of itself (often right when it must grow)
                if (!n) break;
                const u32 at = fuzz_below(&r, n);
                const u32 k = 1 + fuzz_below(&r, n - at);
                if (n + k > MAXN) break;
                if (fuzz_chance(&r, 2)) {
                    while (v.count < v.cap && n < MAXN) { model[n++] = 7; vec_push(&v, 7u); }
                    if (n + k > MAXN) break;
                }
                FUZZ_CHECK(vec_append(&v, v.data + at, k), op, &kind, 4);
                memmove(model + n, model + at, k * sizeof(u32));
                n += k;
                break;
            }
            case 5: {           // push an element of itself at the growth point
                if (!n || n >= MAXN) break;
                const u32 at = fuzz_below(&r, n);
                FUZZ_CHECK(vec_push(&v, v.data[at]), op, &kind, 4);
                model[n] = model[at];
                ++n;
                break;
            }
            case 6: {
                const u32 want = fuzz_below(&r, MAXN);
                const u32 cap0 = v.cap;
                FUZZ_CHECK(vec_reserve(&v, want) && v.cap >= want && v.cap >= cap0, op, &kind, 4);
                break;
            }
            case 7:             // drop the tail
                if (n) n = v.count = fuzz_below(&r, n + 1);
                break;
            case 8: {           // sort + unique, against qsort + a hand-written unique
                if (!n) break;
                radix_sort_u32(v.data, scratch, v.count);
                vec_unique(&v);
                qsort(model, n, sizeof(u32), cmp_u32);
                u32 k = 0;
                for (u32 i = 0; i < n; ++i)
                    if (!k || model[k - 1] != model[i]) model[k++] = model[i];
                n = k;
                break;
            }
            default:
                if (fuzz_chance(&r, 6)) {
                    vec_free(&v);
                    n = 0;
                }
                break;
            }
            FUZZ_CHECK(v.count == n && v.cap >= v.count && (!n || !memcmp(v.data, model, n * sizeof(u32))), op,
                       &last_op, 4);
        }
        vec_free(&v);
    }
}

TEST(test_fz_core_strpool_model, "fuzz: core strpool add / intern / assign vs a reference list") {
    FuzzRng r = fuzz_rng("fuzz: core strpool vs a reference list");
    FuzzWatchdog wd(60);
    constexpr u32 NV = 48, MAXE = 2048;
    static char vocab[NV][32];
    static u32 vlen[NV];
    for (u32 i = 0; i < NV; ++i) {
        vlen[i] = fuzz_below(&r, 24);
        fuzz_bytes_from(&r, vocab[i], vlen[i], "abcAB01 \xC3\xA9\x80");
        if (fuzz_chance(&r, 6) && vlen[i]) vocab[i][fuzz_below(&r, vlen[i])] = 0;     // embedded NUL
        vocab[i][vlen[i]] = 0;
    }
    struct Entry {
        u32 off, len;
        const char* text;           // points into vocab or into a pool snapshot copy
    };
    static Entry entries[MAXE], interned[MAXE];
    static char snap[1 << 20];
    for (u32 seq = 0, seqs = fuzz_iters(1500); seq < seqs; ++seq) {
        StrPool p = {};
        const bool lazy = fuzz_chance(&r, 2);
        if (lazy) p.max_len = fuzz_chance(&r, 2) ? fuzz_range(&r, 1, 8) : 0;
        else strpool_init(&p);
        const u32 max_len = p.max_len ? p.max_len : 0xFFFFFFu;
        u32 ne = 0, ni = 0;
        u32 size = lazy ? 0 : 1;        // model of p.size
        for (u32 op = 0; op < 300 && ne < MAXE - 1; ++op) {
            const u32 kind = fuzz_below(&r, 12);
            if (kind < 10) {
                // The source: a vocab word (strlen'd or explicit length) or a string already in the pool.
                const char* s;
                u32 len;
                if (ne && kind >= 8) {
                    const Entry& e = entries[fuzz_below(&r, ne)];
                    s = strpool_get(&p, e.off);
                    len = e.len;
                } else {
                    const u32 w = fuzz_below(&r, NV);
                    s = vocab[w];
                    len = fuzz_chance(&r, 2) ? 0xFFFFFFFFu : fuzz_below(&r, vlen[w] + 1);
                }
                u32 eff = len;
                if (len == 0xFFFFFFFFu) {
                    eff = (u32)strlen(s);
                    if (eff > max_len) eff = max_len;
                }
                const bool intern = kind & 1;
                char copy[32];
                memcpy(copy, s, eff);       // s may move with the pool
                i32 hit = -1;
                if (intern)
                    for (u32 i = 0; i < ni && hit < 0; ++i)
                        if (interned[i].len == eff && !memcmp(interned[i].text, copy, eff)) hit = (i32)i;
                const u32 off = intern ? strpool_intern(&p, s, len) : strpool_add(&p, s, len);
                u32 want;
                if (!eff) want = 0;
                else if (hit >= 0) want = interned[hit].off;
                else {
                    if (!size) size = 1;
                    want = size;
                    size += eff + 1;
                }
                FUZZ_CHECK(off == want && p.size == size, seq * 1000 + op, copy, eff);
                if (eff && off == want) {
                    // The text stays reachable through the pool's own copy (immune to vocab / snapshot reuse).
                    const char* stored = strpool_get(&p, off);
                    FUZZ_CHECK(!memcmp(stored, copy, eff) && stored[eff] == 0, seq * 1000 + op, copy, eff);
                    entries[ne++] = { off, eff, nullptr };
                    if (intern && hit < 0) interned[ni++] = { off, eff, nullptr };
                }
            } else if (kind == 10 && p.size && p.size <= sizeof(snap)) {
                // Reload the pool from a copy of itself: every offset stays valid, interning starts over.
                memcpy(snap, p.data, p.size);
                FUZZ_CHECK(strpool_assign(&p, snap, p.size) && p.size == size, seq * 1000 + op, &kind, 4);
                ni = 0;
            } else if (kind == 11 && fuzz_chance(&r, 4)) {
                FUZZ_CHECK(!strpool_assign(&p, "x", 1) && p.size == size, seq * 1000 + op, &kind, 4);
            }
            // Interned / entry texts are compared through the pool, so keep a pointer valid across moves.
            for (u32 i = 0; i < ni; ++i) interned[i].text = p.data + interned[i].off;
            if (op % 32 == 31) {
                bool ok = true;
                for (u32 i = 0; i < ne; ++i) {
                    const char* t = strpool_get(&p, entries[i].off);
                    ok &= entries[i].off + entries[i].len < p.size && t[entries[i].len] == 0;
                }
                FUZZ_CHECK(ok && (!p.size || p.data[0] == 0), seq * 1000 + op, &ne, 4);
            }
        }
        strpool_free(&p);
    }
}

// ---- (c) sort ----

TEST(test_fz_core_sort_model, "fuzz: core radix_sort vs qsort (stability, duplicates, edge sizes, key widths)") {
    FuzzRng r = fuzz_rng("fuzz: core radix_sort vs qsort");
    FuzzWatchdog wd(60);
    constexpr u32 MAXN = 70000;
    SortRec* a = (SortRec*)malloc(MAXN * sizeof(SortRec));
    SortRec* t = (SortRec*)malloc(MAXN * sizeof(SortRec));
    SortRec* ref = (SortRec*)malloc(MAXN * sizeof(SortRec));
    u32* ua = (u32*)malloc(MAXN * sizeof(u32));
    u32* ut = (u32*)malloc(MAXN * sizeof(u32));
    u32* uref = (u32*)malloc(MAXN * sizeof(u32));
    CHECK(a && t && ref && ua && ut && uref);
    for (u32 it = 0, iters = a && t && ref && ua && ut && uref ? fuzz_iters(3000) : 0; it < iters; ++it) {
        u32 n;
        switch (fuzz_below(&r, 20)) {
        case 0: n = fuzz_below(&r, 3); break;
        case 1: n = fuzz_range(&r, 5000, MAXN); break;
        case 2: case 3: case 4: n = fuzz_below(&r, 4000); break;
        default: n = fuzz_below(&r, 300); break;
        }
        if (n > 5000 && fuzz_below(&r, 3)) n = fuzz_below(&r, 5000);      // keep big arrays rare
        const u32 dist = fuzz_below(&r, 8);
        const u32 shift = fuzz_below(&r, 8) * 8;
        const u64 base = fuzz_next(&r);
        for (u32 i = 0; i < n; ++i) {
            u64 k;
            switch (dist) {
            case 0: k = fuzz_next(&r); break;
            case 1: k = fuzz_below(&r, 4); break;                                 // many duplicates
            case 2: k = base; break;                                              // all equal
            case 3: k = i; break;                                                 // sorted
            case 4: k = (u64)(n - i); break;                                      // reversed
            case 5: k = base ^ ((u64)fuzz_below(&r, 256) << shift); break;        // one varying byte
            case 6: k = (u64)fuzz_below(&r, 3) << 63 | fuzz_below(&r, 2); break;  // top / bottom bits only
            default: k = fuzz_chance(&r, 2) ? ~0ull - fuzz_below(&r, 8) : fuzz_below(&r, 8); break;
            }
            a[i] = { k, i, 0 };
        }
        memcpy(ref, a, (size_t)n * sizeof(SortRec));
        if (n) qsort(ref, n, sizeof(SortRec), cmp_sort_rec);
        radix_sort(a, t, n, [](const SortRec& x) { return x.key; });
        FUZZ_CHECK(!n || !memcmp(a, ref, (size_t)n * sizeof(SortRec)), it, &dist, 4);

        // u32 keys: low half via radix_sort (stable), the same values through radix_sort_u32.
        for (u32 i = 0; i < n; ++i) {
            a[i].idx = i;
            ua[i] = (u32)(a[i].key >> (dist == 6 ? 32 : 0));
        }
        for (u32 i = 0; i < n; ++i) a[i].key = ua[i];
        memcpy(ref, a, (size_t)n * sizeof(SortRec));
        if (n) qsort(ref, n, sizeof(SortRec), cmp_sort_rec);
        radix_sort(a, t, n, [](const SortRec& x) { return (u32)x.key; });
        FUZZ_CHECK(!n || !memcmp(a, ref, (size_t)n * sizeof(SortRec)), it, &dist, 4);
        memcpy(uref, ua, (size_t)n * sizeof(u32));
        if (n) qsort(uref, n, sizeof(u32), cmp_u32);
        radix_sort_u32(ua, ut, n);
        FUZZ_CHECK(!n || !memcmp(ua, uref, (size_t)n * sizeof(u32)), it, &dist, 4);
    }
    free(a);
    free(t);
    free(ref);
    free(ua);
    free(ut);
    free(uref);
}

// ---- (d) arena ----

TEST(test_fz_core_arena, "fuzz: core arena random sizes / alignments: aligned, in bounds, zeroed, no overlap") {
    FuzzRng r = fuzz_rng("fuzz: core arena random sizes / alignments");
    FuzzWatchdog wd(60);
    struct Block {
        u8* p;
        u64 size;
        u8 tag;
    };
    constexpr u32 MAXB = 4096;
    static Block blocks[MAXB];
    for (u32 seq = 0, seqs = fuzz_iters(200); seq < seqs; ++seq) {
        Arena a;
        const u64 reserve = fuzz_chance(&r, 2) ? fuzz_range(&r, 1, 64) * 64 * KiB + fuzz_below(&r, 4096) : 8 * MiB;
        CHECK(arena_init(&a, reserve));
        if (!a.base) continue;
        u32 nb = 0;
        u64 prev_end = 0;
        for (u32 op = 0; op < 400; ++op) {
            if (fuzz_chance(&r, 60) || nb == MAXB) {
                bool intact = true;             // every block still holds its own tag: nothing overlapped
                for (u32 i = 0; i < nb; ++i)
                    for (u64 k = 0; k < blocks[i].size; ++k) intact &= blocks[i].p[k] == blocks[i].tag;
                FUZZ_CHECK(intact, seq * 1000 + op, &nb, 4);
                arena_reset(&a);
                nb = 0;
                prev_end = 0;
                continue;
            }
            u64 size;
            switch (fuzz_below(&r, 10)) {
            case 0: size = 0; break;
            case 1: size = fuzz_range(&r, 4096, 70000); break;
            case 2: size = fuzz_chance(&r, 8) ? fuzz_range(&r, 1, 256 * (u32)KiB) : fuzz_below(&r, 300); break;
            default: size = fuzz_range(&r, 1, 64); break;
            }
            u64 align = 1ull << fuzz_below(&r, fuzz_chance(&r, 10) ? 21 : 13);         // up to 1 MiB
            const bool bad_align = fuzz_chance(&r, 30);
            if (bad_align) align = fuzz_chance(&r, 2) ? 0 : align * 3;
            const bool raw = fuzz_chance(&r, 4);
            const u64 used = a.used;
            // Would it fit? Aligned address, then the reservation end.
            const u64 addr = (u64)(uintptr_t)a.base + used;
            const u64 start = bad_align ? 0 : ((addr + align - 1) & ~(align - 1)) - (u64)(uintptr_t)a.base;
            const bool fits = !bad_align && start <= a.reserved && size <= a.reserved - start;
            u8* p = (u8*)(raw ? arena_push_raw(&a, size, align) : arena_push(&a, size, align));
            const u64 info[4] = { size, align, used, a.reserved };
            FUZZ_CHECK((p != nullptr) == fits, seq * 1000 + op, info, sizeof(info));
            if (!p) {
                FUZZ_CHECK(a.used == used, seq * 1000 + op, info, sizeof(info));
                continue;
            }
            const u64 off = (u64)(p - a.base);
            FUZZ_CHECK(((uintptr_t)p & (align - 1)) == 0 && off >= prev_end && off == start && a.used == off + size &&
                           a.used <= a.committed && a.committed <= a.reserved && a.high >= a.used,
                       seq * 1000 + op, info, sizeof(info));
            if (!raw) {
                bool zero = true;
                for (u64 k = 0; k < size; ++k) zero &= p[k] == 0;
                FUZZ_CHECK(zero, seq * 1000 + op, info, sizeof(info));
            }
            prev_end = off + size;
            if (size) {
                const u8 tag = (u8)((nb * 7 + 1) | 1);
                memset(p, tag, (size_t)size);
                blocks[nb++] = { p, size, tag };
            }
        }
        arena_free(&a);
    }
}
