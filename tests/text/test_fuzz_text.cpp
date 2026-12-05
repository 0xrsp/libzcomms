// Fuzz tests for the text area: base64 (round trips, reference decoder, bounds), UTF-8 decode / clean (reference
// decoder), ini (mutated text, doc invariants, parse -> write -> parse stability, writer round trips).
#include "fuzz.h"
#include "zc/base64.h"
#include "zc/ini.h"
#include "zc/text.h"
#include <float.h>
#include <stdint.h>

namespace {
// Readable pages followed by a PAGE_NOACCESS page: inputs placed to end at `end` fault on any read past them.
struct FuzzGuard {
    u8* base = nullptr;
    u8* end = nullptr;
    u32 size = 0;
};
}  // namespace

static bool fuzz_guard_init(FuzzGuard* g, u32 pages) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const SIZE_T page = si.dwPageSize;
    g->base = (u8*)VirtualAlloc(nullptr, page * (pages + 1), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g->base) return false;
    DWORD old;
    if (!VirtualProtect(g->base + page * pages, page, PAGE_NOACCESS, &old)) return false;
    g->end = g->base + page * pages;
    g->size = (u32)(page * pages);
    return true;
}
static void fuzz_guard_free(FuzzGuard* g) {
    if (g->base) VirtualFree(g->base, 0, MEM_RELEASE);
    g->base = g->end = nullptr;
}
static u8* fuzz_guard_place(FuzzGuard* g, const void* data, u32 n) {
    u8* p = g->end - n;
    if (n) memcpy(p, data, n);
    return p;
}

// Output buffer of exactly `cap` bytes followed by guard bytes that must stay untouched.
static const u32 GUARD_BYTES = 16;
static u8* out_alloc(u32 cap) {
    u8* p = (u8*)malloc((size_t)cap + GUARD_BYTES);
    if (p) memset(p, 0xA5, (size_t)cap + GUARD_BYTES);
    return p;
}
static bool out_guard_ok(const u8* p, u32 cap) {
    for (u32 i = 0; i < GUARD_BYTES; ++i)
        if (p[cap + i] != 0xA5) return false;
    return true;
}

// ---- base64 reference decoder (written from the documented rules in zc/base64.h) ----

static const char REF_STD[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char REF_URL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int ref_b64_index(const char* alphabet, char c) {
    for (int i = 0; i < 64; ++i)
        if (alphabet[i] == c) return i;
    return -1;
}

static int ref_b64_value(char c, u32 flags) {
    const int s = ref_b64_index(REF_STD, c), u = ref_b64_index(REF_URL, c);
    if (flags & B64_ANY_ALPHABET) return s >= 0 ? s : u;
    return (flags & B64_URL) ? u : s;
}

// Returns the byte count or B64_ERROR, like base64_decode_buf; writes at most `cap` bytes.
static u32 ref_b64_decode(u8* out, u32 cap, const char* s, u32 len, u32 flags) {
    static u8 vals[8192];
    u32 k = 0, pad = 0;
    bool bad = false;
    for (u32 i = 0; i < len; ++i) {
        const char c = s[i];
        if ((flags & B64_SKIP_SPACE) && (c == ' ' || c == '\t' || c == '\r' || c == '\n')) continue;
        if (c == '=') {
            if (flags & B64_STOP_AT_PAD) break;
            ++pad;
            continue;
        }
        const int v = ref_b64_value(c, flags);
        if (v < 0 || pad) {
            if (!(flags & B64_STOP_AT_INVALID)) bad = true;
            break;
        }
        if (k == sizeof(vals)) return B64_ERROR - 1;      // input too long for the reference (never in these tests)
        vals[k++] = (u8)v;
    }
    // The bytes the values make, group by group: 4 values -> 3 bytes; a partial group of r values -> 6r/8 bytes.
    const u32 total = k / 4 * 3 + (k % 4) * 6 / 8;
    if (total > cap) {      // no room is noticed while decoding, before any later error
        if (!(flags & B64_TRUNCATE)) return B64_ERROR;
    } else {
        if (bad) return B64_ERROR;
        const u32 rem = k % 4;
        if (rem == 1 && !(flags & B64_IGNORE_DANGLING)) return B64_ERROR;
        if (pad && !(flags & B64_PAD_ANY) && (pad > 2 || pad != (4 - rem) % 4)) return B64_ERROR;
        if ((flags & B64_PAD_REQUIRED) && rem && !pad) return B64_ERROR;
        if ((flags & B64_STRICT_BITS) && rem >= 2 && (vals[k - 1] & (rem == 2 ? 15 : 3))) return B64_ERROR;
    }
    const u32 n = total < cap ? total : cap;
    u32 o = 0;
    for (u32 g = 0; g < k && o < n; g += 4) {
        const u32 v0 = vals[g], v1 = g + 1 < k ? vals[g + 1] : 0, v2 = g + 2 < k ? vals[g + 2] : 0, v3 = g + 3 < k ? vals[g + 3] : 0;
        const u8 b[3] = { (u8)(v0 << 2 | v1 >> 4), (u8)((v1 & 15) << 4 | v2 >> 2), (u8)((v2 & 3) << 6 | v3) };
        for (u32 j = 0; j < 3 && o < n; ++j) out[o++] = b[j];
    }
    return n;
}

static const u32 B64_ALL_FLAGS = (1u << 11) - 1;

static u32 b64_rand_len(FuzzRng* r) {
    switch (fuzz_below(r, 4)) {
    case 0: return fuzz_below(r, 8);
    case 1: return fuzz_below(r, 32);
    case 2: return fuzz_below(r, 100);
    default: return fuzz_below(r, 600);
    }
}

// Decodes with the library into an exact-size buffer (guarded) and compares everything with the reference.
static void b64_check_decode(const char* s, u32 len, u32 flags, u32 cap, u32 it, const void* in_for_report) {
    u8* out = out_alloc(cap);
    u8* ref = out_alloc(cap);
    if (!out || !ref) {
        free(out);
        free(ref);
        CHECK(false);
        return;
    }
    const u32 got = base64_decode_buf(out, cap, s, len, flags);
    const u32 want = ref_b64_decode(ref, cap, s, len, flags);
    FUZZ_CHECK(got == want, it, in_for_report, len);
    if (got != want) fprintf(stderr, "  flags 0x%x cap %u: got %u want %u\n", flags, cap, got, want);
    FUZZ_CHECK(got == B64_ERROR || (got <= cap && got <= base64_decoded_max(len)), it, in_for_report, len);
    if (got != B64_ERROR && got == want) FUZZ_CHECK(!memcmp(out, ref, got), it, in_for_report, len);
    FUZZ_CHECK(out_guard_ok(out, cap), it, in_for_report, len);
    free(out);
    free(ref);
}

TEST(test_fuzz_b64_roundtrip, "fuzz: base64 random bytes round trip through every encode / decode flag combo") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: base64 roundtrip");
    FuzzGuard g;
    CHECK(fuzz_guard_init(&g, 2));
    if (!g.base) return;
    static const u32 enc_sets[] = { 0, B64_URL, B64_NO_PAD, B64_URL | B64_NO_PAD };
    u8 src[600];
    for (u32 it = 0, iters = fuzz_iters(5000); it < iters; ++it) {
        const u32 n = b64_rand_len(&r);
        fuzz_bytes(&r, src, n);
        for (u32 e = 0; e < ARRAY_COUNT(enc_sets); ++e) {
            const u32 ef = enc_sets[e];
            const u32 need = (u32)base64_encoded_len(n, ef);
            // Exact fit (with the NUL) succeeds, one short fails; neither writes past cap.
            u8* enc = out_alloc(need + 1);
            if (!enc) { CHECK(false); return; }
            FUZZ_CHECK(base64_encode_buf((char*)enc, need + 1, src, n, ef) == need && enc[need] == 0, it, src, n);
            FUZZ_CHECK(out_guard_ok(enc, need + 1), it, src, n);
            u8* shortb = out_alloc(need);
            if (shortb && need) {
                FUZZ_CHECK(base64_encode_buf((char*)shortb, need, src, n, ef) == 0 && shortb[0] == 0, it, src, n);
                FUZZ_CHECK(out_guard_ok(shortb, need), it, src, n);
            }
            free(shortb);
            // A random decode flag set that keeps the encoder's output valid.
            u32 df = (u32)fuzz_next(&r) & B64_ALL_FLAGS;
            if (!(df & B64_ANY_ALPHABET)) df = (df & ~(u32)B64_URL) | (ef & B64_URL);
            // A partial last group satisfies B64_PAD_REQUIRED only with its '=' counted: not unpadded, not with
            // B64_STOP_AT_PAD (the '=' ends the input before it is counted; documented in test_text_more.cpp).
            if (((ef & B64_NO_PAD) || (df & B64_STOP_AT_PAD)) && n % 3) df &= ~(u32)B64_PAD_REQUIRED;
            // With B64_SKIP_SPACE, whitespace is sprinkled in.
            char spaced[2600];
            u32 slen = 0;
            const char* in = (const char*)enc;
            if (df & B64_SKIP_SPACE) {
                static const char sp[] = " \t\r\n";
                for (u32 i = 0; i <= need; ++i) {
                    for (u32 k = 0; k < 2 && fuzz_chance(&r, 6); ++k) spaced[slen++] = sp[fuzz_below(&r, 4)];
                    if (i < need) spaced[slen++] = (char)enc[i];
                }
                in = spaced;
            } else {
                memcpy(spaced, enc, need);
                slen = need;
            }
            const char* s = (const char*)fuzz_guard_place(&g, in, slen);       // no NUL: reads past len fault
            u8* dec = out_alloc(n);
            if (!dec) { free(enc); CHECK(false); return; }
            const u32 got = base64_decode_buf(dec, n, s, slen, df);
            FUZZ_CHECK(got == n && !memcmp(dec, src, n), it, in, slen);
            if (got != n) fprintf(stderr, "  enc 0x%x dec 0x%x n %u got %u\n", ef, df, n, got);
            FUZZ_CHECK(out_guard_ok(dec, n), it, in, slen);
            b64_check_decode(s, slen, df, n, it, in);
            // One byte short: fails, or returns the prefix with B64_TRUNCATE.
            if (n) {
                memset(dec, 0xA5, (size_t)n + GUARD_BYTES);
                const u32 t = base64_decode_buf(dec, n - 1, s, slen, df);
                if (df & B64_TRUNCATE) FUZZ_CHECK(t == n - 1 && !memcmp(dec, src, n - 1), it, in, slen);
                else FUZZ_CHECK(t == B64_ERROR, it, in, slen);
                FUZZ_CHECK(out_guard_ok(dec, n - 1), it, in, slen);
            }
            free(dec);
            // The Vec form agrees.
            Vec<u8> v = {};
            FUZZ_CHECK(base64_decode_append(&v, s, slen, df) && v.count == n && (!n || !memcmp(v.data, src, n)), it, in, slen);
            vec_free(&v);
            Vec<char> ve = {};
            FUZZ_CHECK(base64_encode_append(&ve, src, n, ef) && ve.count == need && !memcmp(ve.data, enc, need + 1), it, src, n);
            vec_free(&ve);
            free(enc);
        }
    }
    // Every decode flag combination on short inputs of every length mod 3.
    for (u32 n = 0; n < 7; ++n) {
        fuzz_bytes(&r, src, n);
        for (u32 e = 0; e < ARRAY_COUNT(enc_sets); ++e) {
            char enc[16];
            const u32 len = base64_encode_buf(enc, sizeof(enc), src, n, enc_sets[e]);
            for (u32 df = 0; df <= B64_ALL_FLAGS; ++df) {
                const char* s = (const char*)fuzz_guard_place(&g, enc, len);
                b64_check_decode(s, len, df, n, df, enc);
                u8 d[8];
                const u32 got = base64_decode_buf(d, n, s, len, df);
                const bool alphabet_ok = (df & B64_ANY_ALPHABET) || (df & B64_URL) == (enc_sets[e] & B64_URL) ||
                                         !strpbrk(enc, "+/-_");
                const bool pad_ok = !(df & B64_PAD_REQUIRED) || n % 3 == 0 ||
                                    (!(enc_sets[e] & B64_NO_PAD) && !(df & B64_STOP_AT_PAD));
                if (alphabet_ok && pad_ok) FUZZ_CHECK(got == n && !memcmp(d, src, n), df, enc, len);
            }
        }
    }
    fuzz_guard_free(&g);
}

TEST(test_fuzz_b64_random, "fuzz: base64 decode of random strings matches the reference, stays within cap") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: base64 random");
    FuzzGuard g;
    CHECK(fuzz_guard_init(&g, 1));
    if (!g.base) return;
    static const char alpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_====    \t\r\n!.\x80\xFF";
    char buf[600];
    for (u32 it = 0, iters = fuzz_iters(60000); it < iters; ++it) {
        const u32 len = b64_rand_len(&r);
        if (fuzz_chance(&r, 4)) fuzz_bytes(&r, buf, len);
        else fuzz_bytes_from(&r, buf, len, alpha);
        if (len && fuzz_chance(&r, 20)) buf[fuzz_below(&r, len)] = 0;       // embedded NUL
        const u32 flags = (u32)fuzz_next(&r) & B64_ALL_FLAGS;
        const u32 max = base64_decoded_max(len);
        const u32 cap = fuzz_chance(&r, 3) ? max : fuzz_below(&r, max + 3);
        const char* s = (const char*)fuzz_guard_place(&g, buf, len);
        b64_check_decode(s, len, flags, cap, it, buf);
        // decode_append: same verdict as an unbounded decode, out unchanged on failure.
        Vec<u8> v = {};
        vec_push(&v, (u8)0x42);
        static u8 ref[600];
        const u32 want = ref_b64_decode(ref, sizeof(ref), s, len, flags & ~(u32)B64_TRUNCATE);
        const bool ok = base64_decode_append(&v, s, len, flags);
        FUZZ_CHECK(ok == (want != B64_ERROR), it, buf, len);
        if (ok) FUZZ_CHECK(v.count == 1 + want && !memcmp(v.data + 1, ref, want), it, buf, len);
        else FUZZ_CHECK(v.count == 1 && v.data[0] == 0x42, it, buf, len);
        vec_free(&v);
        // The legacy decoder is the documented flag set.
        u8 a[600], b[600];
        const u32 c2 = fuzz_below(&r, max + 1);
        const u32 l1 = base64url_decode(a, c2, s, len), l2 = ref_b64_decode(b, c2, s, len, B64_ANY_ALPHABET | B64_PAD_ANY);
        FUZZ_CHECK(l1 == l2 && (l1 == B64_ERROR || !memcmp(a, b, l1)), it, buf, len);
    }
    fuzz_guard_free(&g);
}

TEST(test_fuzz_b64_mutated, "fuzz: base64 mutated valid input matches the reference decoder") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: base64 mutated");
    FuzzGuard g;
    CHECK(fuzz_guard_init(&g, 1));
    if (!g.base) return;
    static const char* const dict[] = { "=", "==", "===", "+", "/", "-", "_", " ", "\r\n", "\t", "A", "AAAA", "Zg==",
                                        "Zm8=", "!", "\xC3\xA9" };
    u8 src[300];
    u8 buf[1024];
    for (u32 it = 0, iters = fuzz_iters(20000); it < iters; ++it) {
        const u32 n = fuzz_below(&r, sizeof(src));
        fuzz_bytes(&r, src, n);
        const u32 ef = (u32)fuzz_next(&r) & (B64_URL | B64_NO_PAD);
        u32 len = base64_encode_buf((char*)buf, sizeof(buf), src, n, ef);
        len = fuzz_mutate(&r, buf, len, sizeof(buf) - 1, dict, ARRAY_COUNT(dict), 4);
        const u32 flags = (u32)fuzz_next(&r) & B64_ALL_FLAGS;
        const u32 max = base64_decoded_max(len);
        const u32 cap = fuzz_chance(&r, 2) ? max : fuzz_below(&r, max + 3);
        const char* s = (const char*)fuzz_guard_place(&g, buf, len);
        b64_check_decode(s, len, flags, cap, it, buf);
    }
    fuzz_guard_free(&g);
}

// ---- UTF-8 ----

// Reference decoder: Unicode Table 3-7 (well-formed UTF-8 byte sequences). `avail` = bytes before the NUL.
static u32 ref_utf8(const u8* s, u32 avail, u32* cp) {
    const u8 b = s[0];
    *cp = 0xFFFD;
    if (b < 0x80) {
        *cp = b;
        return 1;
    }
    u32 need;
    u8 lo = 0x80, hi = 0xBF;
    if (b >= 0xC2 && b <= 0xDF) need = 1;
    else if (b == 0xE0) { need = 2; lo = 0xA0; }
    else if (b == 0xED) { need = 2; hi = 0x9F; }
    else if (b >= 0xE1 && b <= 0xEF) need = 2;
    else if (b == 0xF0) { need = 3; lo = 0x90; }
    else if (b == 0xF4) { need = 3; hi = 0x8F; }
    else if (b >= 0xF1 && b <= 0xF3) need = 3;
    else return 1;
    if (avail < need + 1 || s[1] < lo || s[1] > hi) return 1;
    for (u32 i = 2; i <= need; ++i)
        if (s[i] < 0x80 || s[i] > 0xBF) return 1;
    u32 v = b & (need == 1 ? 0x1F : need == 2 ? 0x0F : 0x07);
    for (u32 i = 1; i <= need; ++i) v = v << 6 | (s[i] & 0x3F);
    *cp = v;
    return need + 1;
}

// The hidden characters as documented in zc/text.h.
static bool ref_hidden(u32 c) {
    static const u32 r[][2] = { { 0x00, 0x1F }, { 0x7F, 0x9F }, { 0x061C, 0x061C }, { 0x180E, 0x180E },
                                { 0x200B, 0x200F }, { 0x2028, 0x202E }, { 0x2060, 0x206F }, { 0xFEFF, 0xFEFF },
                                { 0xFFF9, 0xFFFB }, { 0x1D173, 0x1D17A }, { 0xE0000, 0xE007F } };
    for (u32 i = 0; i < ARRAY_COUNT(r); ++i)
        if (c >= r[i][0] && c <= r[i][1]) return true;
    return false;
}

static u32 ref_clean(char* out, u32 cap, const u8* s) {
    if (!cap) return 0;
    u32 n = 0, avail = (u32)strlen((const char*)s);
    while (avail) {
        u32 cp;
        const u32 len = ref_utf8(s, avail, &cp);
        const bool invalid = len == 1 && s[0] >= 0x80;
        if (!invalid && !ref_hidden(cp)) {
            if (n + len + 1 > cap) break;
            memcpy(out + n, s, len);
            n += len;
        }
        s += len;
        avail -= len;
    }
    out[n] = 0;
    return n;
}

static u32 put_cp(u8* o, u32 cp, u32 bytes) {      // any cp in 1..4 bytes (overlong / out of range allowed)
    switch (bytes) {
    case 1: o[0] = (u8)cp; return 1;
    case 2: o[0] = (u8)(0xC0 | (cp >> 6 & 0x1F)); o[1] = (u8)(0x80 | (cp & 63)); return 2;
    case 3: o[0] = (u8)(0xE0 | (cp >> 12 & 0x0F)); o[1] = (u8)(0x80 | (cp >> 6 & 63)); o[2] = (u8)(0x80 | (cp & 63)); return 3;
    default:
        o[0] = (u8)(0xF0 | (cp >> 18 & 0x07)); o[1] = (u8)(0x80 | (cp >> 12 & 63));
        o[2] = (u8)(0x80 | (cp >> 6 & 63)); o[3] = (u8)(0x80 | (cp & 63));
        return 4;
    }
}
static u32 cp_bytes(u32 cp) { return cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4; }

// Byte soup biased towards UTF-8 structure: valid sequences (hidden characters too), truncated ones, overlongs,
// surrogates, out-of-range, lone continuations, random bytes. No NUL except rare embedded ones; not terminated.
static u32 utf8_soup(FuzzRng* r, u8* buf, u32 cap) {
    static const u32 hidden[] = { 0x7F, 0x85, 0x9F, 0x061C, 0x180E, 0x200B, 0x200F, 0x2028, 0x202E, 0x2060, 0x2066,
                                  0x206F, 0xFEFF, 0xFFF9, 0xFFFB, 0x1D173, 0x1D17A, 0xE0000, 0xE007F };
    const u32 target = fuzz_below(r, cap);
    u32 n = 0;
    while (n + 8 <= cap && n < target) {
        switch (fuzz_below(r, 10)) {
        case 0: buf[n++] = (u8)(0x20 + fuzz_below(r, 0x5F)); break;
        case 1: buf[n++] = fuzz_chance(r, 30) ? 0 : (u8)fuzz_range(r, 1, 0x1F); break;
        case 2: buf[n++] = (u8)fuzz_next(r); break;
        case 3: buf[n++] = fuzz_interesting_byte(r); break;
        case 4: case 5: {       // valid code point
            static const u32 lo[] = { 0x80, 0x800, 0xE000, 0x10000, 0xFFF0, 0x10FFF0 };
            static const u32 hi[] = { 0x7FF, 0xD7FF, 0xFFFF, 0x10FFFF, 0xFFFF, 0x10FFFF };
            const u32 k = fuzz_below(r, ARRAY_COUNT(lo));
            const u32 cp = fuzz_range(r, lo[k], hi[k]);
            n += put_cp(buf + n, cp, cp_bytes(cp));
            break;
        }
        case 6: {               // hidden character
            const u32 cp = hidden[fuzz_below(r, ARRAY_COUNT(hidden))];
            n += put_cp(buf + n, cp, cp_bytes(cp));
            break;
        }
        case 7: {               // truncated valid sequence
            const u32 cp = fuzz_range(r, 0x80, 0x10FFFF);
            u8 t[4];
            const u32 len = put_cp(t, cp, cp_bytes(cp));
            const u32 keep = fuzz_range(r, 1, len - 1);
            memcpy(buf + n, t, keep);
            n += keep;
            break;
        }
        case 8: {               // overlong / surrogate / beyond U+10FFFF
            const u32 kind = fuzz_below(r, 3);
            if (kind == 0) {
                const u32 bytes = fuzz_range(r, 2, 4);
                const u32 max = bytes == 2 ? 0x7F : bytes == 3 ? 0x7FF : 0xFFFF;
                n += put_cp(buf + n, fuzz_below(r, max + 1), bytes);
            } else if (kind == 1) {
                n += put_cp(buf + n, fuzz_range(r, 0xD800, 0xDFFF), 3);
            } else {
                n += put_cp(buf + n, fuzz_range(r, 0x110000, 0x1FFFFF), 4);
            }
            break;
        }
        default: {              // lone continuation bytes
            const u32 k = fuzz_range(r, 1, 4);
            for (u32 i = 0; i < k; ++i) buf[n++] = (u8)fuzz_range(r, 0x80, 0xBF);
            break;
        }
        }
    }
    return n;
}

TEST(test_fuzz_utf8_decode, "fuzz: utf8 decode matches a reference decoder at every position of byte soup") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: utf8 decode");
    FuzzGuard g;
    CHECK(fuzz_guard_init(&g, 1));
    if (!g.base) return;
    static const char* const dict[] = { "\xC3\xA9", "\xE2\x82\xAC", "\xF0\x9F\x98\x80", "\xED\xA0\x80", "\xF4\x90\x80\x80",
                                        "\xC0\xAF", "\xE2\x80\xAE", "\xEF\xBB\xBF", "\x80", "\xF0\x9F" };
    u8 buf[1024];
    for (u32 it = 0, iters = fuzz_iters(15000); it < iters; ++it) {
        u32 len = utf8_soup(&r, buf, 512);
        if (fuzz_chance(&r, 2)) len = fuzz_mutate(&r, buf, len, sizeof(buf) - 1, dict, ARRAY_COUNT(dict));
        buf[len] = 0;
        const u8* s = fuzz_guard_place(&g, buf, len + 1);       // the NUL is the last readable byte
        const u32 n = (u32)strlen((const char*)s);
        u32 pos = 0, mismatches = 0;
        while (pos < n) {
            u32 cp1 = 0, cp2 = 0;
            const u32 l1 = text_utf8_decode((const char*)s + pos, &cp1);
            const u32 l2 = ref_utf8(s + pos, n - pos, &cp2);
            if (l1 != l2 || cp1 != cp2) {
                if (!mismatches++) {
                    FUZZ_CHECK(l1 == l2 && cp1 == cp2, it, buf, len);
                    fprintf(stderr, "  at %u: lib %u/%x ref %u/%x\n", pos, l1, cp1, l2, cp2);
                }
                break;
            }
            FUZZ_CHECK(l1 >= 1 && l1 <= 4 && pos + l1 <= n, it, buf, len);
            pos += l2;
        }
        // Resynchronization: decoding from every offset (not just sequence starts) also agrees.
        for (u32 p = 0; p < n && !mismatches; p += 1 + fuzz_below(&r, 4)) {
            u32 cp1 = 0, cp2 = 0;
            const u32 l1 = text_utf8_decode((const char*)s + p, &cp1);
            const u32 l2 = ref_utf8(s + p, n - p, &cp2);
            if (l1 != l2 || cp1 != cp2) {
                ++mismatches;
                FUZZ_CHECK(l1 == l2 && cp1 == cp2, it, buf, len);
            }
        }
    }
    fuzz_guard_free(&g);
}

TEST(test_fuzz_utf8_clean, "fuzz: utf8 clean output is valid, visible, bounded and matches a reference") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: utf8 clean");
    FuzzGuard g;
    CHECK(fuzz_guard_init(&g, 1));
    if (!g.base) return;
    u8 buf[1024];
    static char want[1100], again[1100];
    for (u32 it = 0, iters = fuzz_iters(15000); it < iters; ++it) {
        u32 len = utf8_soup(&r, buf, 600);
        if (fuzz_chance(&r, 3)) len = fuzz_mutate(&r, buf, len, sizeof(buf) - 1, nullptr, 0);
        buf[len] = 0;
        const u8* s = fuzz_guard_place(&g, buf, len + 1);
        const u32 slen = (u32)strlen((const char*)s);
        const u32 cap = fuzz_chance(&r, 3) ? slen + 1 + fuzz_below(&r, 3) : fuzz_below(&r, slen + 2);
        u8* out = out_alloc(cap);
        if (!out) { CHECK(false); return; }
        const u32 n = text_clean((char*)out, cap, (const char*)s);
        FUZZ_CHECK(out_guard_ok(out, cap), it, buf, len);
        if (!cap) {
            FUZZ_CHECK(n == 0 && out[0] == 0xA5, it, buf, len);
            free(out);
            continue;
        }
        FUZZ_CHECK(n < cap && n <= slen && out[n] == 0 && strlen((const char*)out) == n, it, buf, len);
        // Valid UTF-8 with no hidden character.
        bool valid = true;
        for (u32 p = 0; p < n && valid;) {
            u32 cp;
            const u32 l = ref_utf8(out + p, n - p, &cp);
            if ((l == 1 && out[p] >= 0x80) || ref_hidden(cp)) valid = false;
            p += l;
        }
        FUZZ_CHECK(valid, it, buf, len);
        const u32 wn = ref_clean(want, cap, s);
        FUZZ_CHECK(wn == n && !memcmp(want, out, n + 1), it, buf, len);
        // Idempotent; a smaller cap gives a prefix.
        FUZZ_CHECK(text_clean(again, sizeof(again), (const char*)out) == n && !strcmp(again, (const char*)out), it, buf, len);
        if (n) {
            const u32 m = text_clean(again, n, (const char*)s);
            FUZZ_CHECK(m < n && !memcmp(again, out, m), it, buf, len);
        }
        free(out);
    }
    fuzz_guard_free(&g);
}

// ---- ini ----

static const char* const INI_DICT[] = { "[", "]", "=", ";", "#", "\"", "\\", "\\x4", "\\x41", "\\n", "\\\"", "\r\n",
                                        "\n", "\r", "\xEF\xBB\xBF", "[Section]", "[General]\n", "key=value\n", " ",
                                        "\t", "\"\"", " ;", " #", "\xC3\xA9", "=\"", "\"\n", "[]", "\\\\" };

static const char* const INI_SEEDS[] = {
    "; comment\r\n[General]\r\nName = Value\r\nPath=C:\\dir\\x.txt\r\nQ=\"a\\tb\\x41\" ; c\r\n[List]\r\nItem=1\r\nItem=2\r\n",
    "\xEF\xBB\xBFtop=1\n[A]\nk=\"unterminated\n[B\nx= ;y\n#c\n[ C ] tail\n=v\nnoeq\n",
    "[S]\nq=\"  spaced  \"\ne=\"\\\"x\\\"\"\nr=a ; b # c\nn=-9223372036854775808\nf=1.5e3\nb=yes\n",
    "[x]\n\r\n[y]\nk=1\rk=2\n\n\n[z]\nK=v\nk=w\n",
};

static void ini_random_dialect(FuzzRng* r, IniDialect* dl) {
    static const u32 line_max[] = { 0, 0, 0, 1, 2, 3, 8, 16, 64, 4096 };
    dl->flags = (u32)fuzz_next(r) & 0x3F;
    dl->line_max = line_max[fuzz_below(r, ARRAY_COUNT(line_max))];
}

static u32 ini_seed_text(FuzzRng* r, u8* buf, u32 cap) {
    const char* seed = INI_SEEDS[fuzz_below(r, ARRAY_COUNT(INI_SEEDS))];
    u32 len = (u32)strlen(seed);
    if (len > cap) len = cap;
    memcpy(buf, seed, len);
    return fuzz_mutate(r, buf, len, cap, INI_DICT, ARRAY_COUNT(INI_DICT), 12);
}

static bool ascii_ieq(const char* a, const char* b) {
    for (;; ++a, ++b) {
        const u8 x = (u8)(*a >= 'A' && *a <= 'Z' ? *a | 0x20 : *a), y = (u8)(*b >= 'A' && *b <= 'Z' ? *b | 0x20 : *b);
        if (x != y) return false;
        if (!x) return true;
    }
}

// Structural invariants of a parsed doc; returns null or what is wrong.
static const char* ini_doc_problem(const IniDoc* d, u32 text_len, const IniDialect* dl) {
    const u32 line_max = dl->line_max ? dl->line_max : INI_LINE_MAX;
    if (d->flags != dl->flags) return "flags";
    if (d->strs.count && d->strs.data[d->strs.count - 1] != 0) return "strs not NUL-terminated";
    if (d->entries.count && !d->sections.count) return "entries without a section";
    u32 next = 0;
    for (u32 s = 0; s < d->sections.count; ++s) {
        const IniSection* sec = &d->sections.data[s];
        if (sec->first != next) return "sections not contiguous";
        next += sec->count;
        if (sec->name >= d->strs.count) return "section name offset";
        if (sec->bad_header && !(dl->flags & INI_BAD_HEADER_SKIPS)) return "bad_header without the flag";
        const char* name = ini_section_name(d, s);
        if (strchr(name, '\n') || strchr(name, ']')) return "section name with LF or ]";
        const u32 found = ini_section(d, name);
        if (sec->bad_header ? found == s : (found == INI_NONE || found > s)) return "ini_section";
    }
    if (next != d->entries.count) return "entry count";
    for (u32 s = 0; s < d->sections.count; ++s) {
        const IniSection* sec = &d->sections.data[s];
        for (u32 e = sec->first; e < sec->first + sec->count; ++e) {
            const IniEntry* en = &d->entries.data[e];
            if (en->key >= d->strs.count || en->value >= d->strs.count || en->raw >= d->strs.count) return "entry offset";
            if (!(dl->flags & INI_KEEP_RAW) && en->raw != en->value) return "raw != value";
            const char* key = ini_key(d, e);
            const u32 klen = (u32)strlen(key), rlen = (u32)strlen(ini_value_raw(d, e));
            if (klen && (key[0] == ' ' || key[0] == '	')) return "key not trimmed";
            if (klen > line_max || klen > text_len || rlen > line_max || rlen > text_len) return "longer than the line";
            if (strchr(key, '\n') || strchr(key, '=')) return "LF / = in key";
            if ((dl->flags & INI_KEEP_RAW) && strchr(ini_value_raw(d, e), '\n')) return "LF in raw";     // values: \n escapes
            // ini_get / ini_has: the last entry with the key (keys with an embedded NUL compare as their prefix).
            u32 last = INI_NONE;
            for (u32 j = sec->first; j < sec->first + sec->count; ++j)
                if (ascii_ieq(ini_key(d, j), key)) last = j;
            if (!ini_has(d, s, key) || ini_get(d, s, key, nullptr) != ini_value(d, last)) return "ini_get";
            if (ini_next(d, s, key) == INI_NONE) return "ini_next";
            char small[5];
            ini_get_str(d, s, key, small, sizeof(small));
            bool b;
            i64 i;
            u64 u;
            f32 f;
            ini_parse_bool(ini_value(d, e), &b);
            ini_parse_i64(ini_value(d, e), &i);
            ini_parse_u64(ini_value(d, e), &u);
            ini_parse_f32(ini_value(d, e), &f);
            (void)ini_get_f32(d, s, key, 0, -1, 1);
        }
    }
    return nullptr;
}

TEST(test_fuzz_ini_parse, "fuzz: ini mutated text in random dialects never crashes, doc invariants hold") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: ini parse");
    FuzzGuard g;
    CHECK(fuzz_guard_init(&g, 2));
    if (!g.base) return;
    u8 buf[4096];
    IniDoc d = {};
    for (u32 it = 0, iters = fuzz_iters(15000); it < iters; ++it) {
        u32 len;
        if (fuzz_chance(&r, 8)) {
            static const char alphabet[] = "[]=\";#\\\r\n abcK\t\x01\xC3\xA9\xEF\xBB\xBFx\\";
            len = fuzz_below(&r, 600);
            fuzz_bytes_from(&r, buf, len, alphabet);
        } else {
            len = ini_seed_text(&r, buf, sizeof(buf));
        }
        IniDialect dl;
        ini_random_dialect(&r, &dl);
        const char* text = (const char*)fuzz_guard_place(&g, buf, len);     // no NUL: reads past len fault
        FUZZ_CHECK(ini_parse_ex(&d, text, len, fuzz_chance(&r, 4) && !dl.flags && !dl.line_max ? nullptr : &dl), it, buf, len);
        const char* why = ini_doc_problem(&d, len, &dl);
        FUZZ_CHECK(!why, it, buf, len);
        if (why) fprintf(stderr, "  %s (dialect 0x%x / %u)\n", why, dl.flags, dl.line_max);
    }
    ini_free(&d);
    fuzz_guard_free(&g);
}

// Writes every section / entry of `d` with the given writer flags.
static bool ini_write_doc(Vec<char>* out, const IniDoc* d, u32 wflags) {
    out->count = 0;
    if (out->data) out->data[0] = 0;
    bool ok = true;
    for (u32 s = 0; s < d->sections.count && ok; ++s) {
        ok = ini_put_section(out, ini_section_name(d, s));
        const IniSection* sec = &d->sections.data[s];
        for (u32 e = sec->first; e < sec->first + sec->count && ok; ++e) ok = ini_put_ex(out, ini_key(d, e), ini_value(d, e), wflags);
    }
    return ok;
}

// a == b once CR / LF in `a` are read as spaces (what the writer does to names).
static bool eq_names(const char* a, const char* b) {
    for (;; ++a, ++b) {
        const char ca = *a == '\r' || *a == '\n' ? ' ' : *a;
        if (ca != *b) return false;
        if (!ca) return true;
    }
}

static const char* ini_docs_differ(const IniDoc* a, const IniDoc* b) {
    if (a->sections.count != b->sections.count) return "section count";
    if (a->entries.count != b->entries.count) return "entry count";
    for (u32 s = 0; s < a->sections.count; ++s) {
        if (!eq_names(ini_section_name(a, s), ini_section_name(b, s))) return "section name";
        if (a->sections.data[s].count != b->sections.data[s].count) return "section entry count";
    }
    for (u32 e = 0; e < a->entries.count; ++e) {
        if (!eq_names(ini_key(a, e), ini_key(b, e))) return "key";
        if (strcmp(ini_value(a, e), ini_value(b, e))) return "value";
    }
    return nullptr;
}

TEST(test_fuzz_ini_stable, "fuzz: ini parse -> write -> parse is stable (default and trailing-comment dialects)") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: ini stable");
    u8 buf[4096];
    IniDoc d1 = {}, d2 = {}, d3 = {};
    Vec<char> t1 = {}, t2 = {}, t3 = {};
    const IniDialect tv = { INI_TRAILING_COMMENTS | INI_QUOTES_VERBATIM, 0 }, tc = { INI_TRAILING_COMMENTS, 0 };
    for (u32 it = 0, iters = fuzz_iters(8000); it < iters; ++it) {
        u32 len = ini_seed_text(&r, buf, sizeof(buf));
        for (u32 i = 0; i < len; ++i)
            if (!buf[i]) buf[i] = '0';      // values are C strings: an embedded NUL can't be written back
        const char* text = (const char*)buf;
        // Default dialect: one round trip keeps every section, key and value (names: CR / LF -> space).
        CHECK(ini_parse(&d1, text, len));
        FUZZ_CHECK(ini_write_doc(&t1, &d1, 0), it, buf, len);
        CHECK(ini_parse(&d2, t1.data, t1.count));
        const char* why = ini_docs_differ(&d1, &d2);
        FUZZ_CHECK(!why, it, buf, len);
        if (why) fprintf(stderr, "  default: %s\n  written: %.300s\n", why, t1.data);
        FUZZ_CHECK(ini_write_doc(&t2, &d2, 0) && t2.count == t1.count && !memcmp(t1.data, t2.data, t1.count), it, buf, len);
        // Trailing comments + escapes: exact as well.
        CHECK(ini_parse_ex(&d1, text, len, &tc));
        FUZZ_CHECK(ini_write_doc(&t1, &d1, tc.flags), it, buf, len);
        CHECK(ini_parse_ex(&d2, t1.data, t1.count, &tc));
        why = ini_docs_differ(&d1, &d2);
        FUZZ_CHECK(!why, it, buf, len);
        if (why) fprintf(stderr, "  trailing: %s\n  written: %.300s\n", why, t1.data);
        // Trailing comments + verbatim quotes: CR / LF become spaces and the quoting is decided on the original value
        // (documented), so the first write may lose edge blanks; from the second write on it is a fixed point.
        CHECK(ini_parse_ex(&d1, text, len, &tv));
        FUZZ_CHECK(ini_write_doc(&t1, &d1, tv.flags), it, buf, len);
        CHECK(ini_parse_ex(&d2, t1.data, t1.count, &tv));
        FUZZ_CHECK(ini_write_doc(&t2, &d2, tv.flags), it, buf, len);
        CHECK(ini_parse_ex(&d3, t2.data, t2.count, &tv));
        why = ini_docs_differ(&d2, &d3);
        FUZZ_CHECK(!why, it, buf, len);
        if (why) fprintf(stderr, "  verbatim: %s\n  written: %.300s\n", why, t2.data);
        FUZZ_CHECK(ini_write_doc(&t3, &d3, tv.flags) && t3.count == t2.count && !memcmp(t2.data, t3.data, t2.count), it, buf, len);
    }
    ini_free(&d1);
    ini_free(&d2);
    ini_free(&d3);
    vec_free(&t1);
    vec_free(&t2);
    vec_free(&t3);
}

TEST(test_fuzz_ini_writer, "fuzz: ini writer round trips random values, names and numbers") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: ini writer");
    struct Pair { u32 wflags; IniDialect rd; bool crlf; };
    const Pair pairs[] = {
        { 0, { 0, 0 }, true },
        { INI_TRAILING_COMMENTS, { INI_TRAILING_COMMENTS | INI_KEEP_RAW, 0 }, true },
        { INI_QUOTES_VERBATIM, { INI_QUOTES_VERBATIM, 0 }, false },
        { INI_TRAILING_COMMENTS | INI_QUOTES_VERBATIM, { INI_TRAILING_COMMENTS | INI_QUOTES_VERBATIM | INI_KEEP_RAW, 0 }, false },
    };
    static const char name_chars[] = "abcXYZ019_.-[ ;#\"\\$\xC3\xA9";
    static char vals[16][64];
    static char keys[16][16];
    Vec<char> o = {};
    IniDoc d = {};
    for (u32 it = 0, iters = fuzz_iters(10000); it < iters; ++it) {
        const Pair* p = &pairs[fuzz_below(&r, ARRAY_COUNT(pairs))];
        o.count = 0;
        char sec[16];
        const u32 sl = fuzz_range(&r, 1, 12);
        fuzz_bytes_from(&r, sec, sl, name_chars);
        sec[sl] = 0;
        sec[0] = 'S';                                   // names: no edge blanks, never empty
        sec[sl - 1] = sl > 1 ? 'e' : sec[sl - 1];
        CHECK(ini_put_section(&o, sec));
        const u32 nv = fuzz_range(&r, 1, 16);
        for (u32 i = 0; i < nv; ++i) {
            const u32 kl = fuzz_range(&r, 1, 15);
            fuzz_bytes_from(&r, keys[i], kl, name_chars);
            keys[i][0] = 'k';                           // a key never starts with '[' / ';' / '#' or a blank
            if (keys[i][kl - 1] == ' ') keys[i][kl - 1] = 'z';
            keys[i][kl] = 0;
            for (char* c = keys[i]; *c; ++c)
                if (*c == '=') *c = '_';
            const u32 vl = fuzz_below(&r, 63);
            for (u32 j = 0; j < vl; ++j) {
                u8 c;
                do c = fuzz_chance(&r, 3) ? fuzz_interesting_byte(&r) : (u8)fuzz_next(&r);
                while (!c || (!p->crlf && (c == '\r' || c == '\n')));
                vals[i][j] = (char)c;
            }
            vals[i][vl] = 0;
            CHECK(ini_put_ex(&o, keys[i], vals[i], p->wflags));
        }
        CHECK(ini_parse_ex(&d, o.data, o.count, &p->rd));
        FUZZ_CHECK(d.sections.count == 1 && d.entries.count == nv && !strcmp(ini_section_name(&d, 0), sec), it, o.data, o.count);
        for (u32 i = 0; i < nv && i < d.entries.count; ++i) {
            FUZZ_CHECK(!strcmp(ini_key(&d, i), keys[i]) && !strcmp(ini_value(&d, i), vals[i]), it, vals[i], strlen(vals[i]));
        }
        // Numbers: any i64 / u64 / bool; any finite f32 below 1e30 reads back bit for bit.
        o.count = 0;
        const i64 iv = fuzz_chance(&r, 8) ? (fuzz_chance(&r, 2) ? INT64_MIN : INT64_MAX) : (i64)fuzz_next(&r) >> fuzz_below(&r, 64);
        const u64 uv = fuzz_next(&r) >> fuzz_below(&r, 64);
        u32 bits = (u32)fuzz_next(&r);
        f32 fv;
        memcpy(&fv, &bits, 4);
        if (!(fv > -1e30f && fv < 1e30f)) fv = (f32)(i32)bits * 1e-3f;
        CHECK(ini_put_i64(&o, "I", iv) && ini_put_u64(&o, "U", uv) && ini_put_f32(&o, "F", fv) && ini_put_bool(&o, "B", bits & 1));
        CHECK(ini_parse(&d, o.data, o.count));
        FUZZ_CHECK(ini_get_i64(&d, 0, "I", 0, INT64_MIN, INT64_MAX) == iv, it, o.data, o.count);
        FUZZ_CHECK(ini_get_u64(&d, 0, "U", 0) == uv, it, o.data, o.count);
        const f32 back = ini_get_f32(&d, 0, "F", 12345.0f, -FLT_MAX, FLT_MAX);
        FUZZ_CHECK(!memcmp(&back, &fv, 4), it, o.data, o.count);
        FUZZ_CHECK(ini_get_bool(&d, 0, "B", !(bits & 1)) == ((bits & 1) != 0), it, o.data, o.count);
    }
    ini_free(&d);
    vec_free(&o);
}
