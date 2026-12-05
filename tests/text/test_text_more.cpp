// More unit tests for the text area: every public function / flag of zc/text.h, zc/fnv.h, zc/base64.h, zc/ini.h.
#include "zc/test.h"
#include "zc/base64.h"
#include "zc/fnv.h"
#include "zc/ini.h"
#include "zc/json.h"
#include "zc/text.h"
#include <windows.h>
#include <float.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
// Two pages, the second PAGE_NOACCESS: data placed to end at `end` faults on any read past it.
struct GuardPages {
    u8* base = nullptr;
    u8* end = nullptr;
};
}  // namespace

static bool guard_init(GuardPages* g) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    g->base = (u8*)VirtualAlloc(nullptr, (SIZE_T)si.dwPageSize * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g->base) return false;
    DWORD old;
    if (!VirtualProtect(g->base + si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &old)) return false;
    g->end = g->base + si.dwPageSize;
    return true;
}
static void guard_free(GuardPages* g) {
    if (g->base) VirtualFree(g->base, 0, MEM_RELEASE);
    g->base = g->end = nullptr;
}
// Copies n bytes so they end exactly at the guard page; returns their start.
static u8* guard_place(GuardPages* g, const void* data, u32 n) {
    u8* p = g->end - n;
    memcpy(p, data, n);
    return p;
}

// Encodes a code point (no validation: surrogates too) as 1-4 bytes.
static u32 enc_utf8(u32 cp, char* o) {
    if (cp < 0x80) { o[0] = (char)cp; return 1; }
    if (cp < 0x800) { o[0] = (char)(0xC0 | cp >> 6); o[1] = (char)(0x80 | (cp & 63)); return 2; }
    if (cp < 0x10000) {
        o[0] = (char)(0xE0 | cp >> 12); o[1] = (char)(0x80 | ((cp >> 6) & 63)); o[2] = (char)(0x80 | (cp & 63));
        return 3;
    }
    o[0] = (char)(0xF0 | cp >> 18); o[1] = (char)(0x80 | ((cp >> 12) & 63));
    o[2] = (char)(0x80 | ((cp >> 6) & 63)); o[3] = (char)(0x80 | (cp & 63));
    return 4;
}

// ---- FNV ----

TEST(test_fnv_more_vectors, "text: fnv1a 32 / 64 reference vectors (fnv test suite)") {
    struct V { const char* s; u32 n; u32 h32; u64 h64; };
    static const V v[] = {
        { "", 0, 0x811C9DC5u, 0xCBF29CE484222325ull },
        { "a", 1, 0xE40C292Cu, 0xAF63DC4C8601EC8Cull },
        { "b", 1, 0xE70C2DE5u, 0xAF63DF4C8601F1A5ull },
        { "fo", 2, 0x6222E842u, 0x08985907B541D342ull },
        { "foo", 3, 0xA9F37ED7u, 0xDCB27518FED9D577ull },
        { "foob", 4, 0x3F5076EFu, 0xDD120E790C2512AFull },
        { "fooba", 5, 0x39AAA18Au, 0xCAC165AFA2FEF40Aull },
        { "foobar", 6, 0xBF9CF968u, 0x85944171F73967E8ull },
        { "\0", 1, 0x050C5D1Fu, 0xAF63BD4C8601B7DFull },
        { "\xFF", 1, 0x7A0B824Eu, 0xAF64724C8602EB6Eull },
        { "chongo was here!\n", 17, 0xD49930D5u, 0x46810940EFF5F915ull },
        { "http://www.isthe.com/chongo/tech/math/prime/mersenne.html", 57, 0xF794F684u, 0xF68AAC9E396D8224ull },
    };
    for (u32 i = 0; i < ARRAY_COUNT(v); ++i) {
        CHECKF(fnv1a32(v[i].s, v[i].n) == v[i].h32, "%u: %08x", i, fnv1a32(v[i].s, v[i].n));
        CHECKF(fnv1a64(v[i].s, v[i].n) == v[i].h64, "%u", i);
        CHECK(fnv1a32_seed(v[i].s, v[i].n, FNV1A32_BASIS) == v[i].h32);
        CHECK(fnv1a64_seed(v[i].s, v[i].n, FNV1A64_BASIS) == v[i].h64);
        CHECK(hash_fnv1a64(v[i].s, v[i].n) == v[i].h64);
        if (v[i].n && (u32)strlen(v[i].s) == v[i].n) {       // the _str forms stop at the NUL
            CHECK(fnv1a32_str(v[i].s) == v[i].h32 && fnv1a64_str(v[i].s) == v[i].h64);
        }
    }
    CHECK(fnv1a32_str("") == FNV1A32_BASIS && fnv1a64_str("") == FNV1A64_BASIS);
    CHECK(fnv1a64_str(nullptr) == FNV1A64_BASIS);
    CHECK(fnv1a32_str(nullptr, 1234u) == 1234u && fnv1a64_str(nullptr, 99ull, true) == 99ull);
    CHECK(fnv1a32(nullptr, 0) == FNV1A32_BASIS && fnv1a64(nullptr, 0) == FNV1A64_BASIS);
}

TEST(test_fnv_more_incremental, "text: fnv1a incremental (seeded) hashing equals one-shot at every split") {
    u8 buf[97];
    for (u32 i = 0; i < sizeof(buf); ++i) buf[i] = (u8)(i * 131 + 7);
    for (u32 n = 0; n <= sizeof(buf); n += 8) {
        const u32 h32 = fnv1a32(buf, n);
        const u64 h64 = fnv1a64(buf, n);
        for (u32 cut = 0; cut <= n; ++cut) {
            CHECK(fnv1a32_seed(buf + cut, n - cut, fnv1a32(buf, cut)) == h32);
            CHECK(fnv1a64_seed(buf + cut, n - cut, fnv1a64(buf, cut)) == h64);
        }
        // Three pieces.
        if (n >= 2) CHECK(fnv1a64_seed(buf + n / 2, n - n / 2, fnv1a64_seed(buf + 1, n / 2 - 1, fnv1a64(buf, 1))) == h64);
    }
    // _str continues the same way through its basis.
    CHECK(fnv1a32_str("bar", fnv1a32_str("foo")) == fnv1a32("foobar", 6));
    CHECK(fnv1a64_str("bar", fnv1a64_str("foo")) == fnv1a64("foobar", 6));
    CHECK(fnv1a64_str("bar", fnv1a64("foo", 3)) == fnv1a64_seed("bar", 3, fnv1a64("foo", 3)));
}

TEST(test_fnv_more_lower, "text: fnv1a _str ascii_lower folds A-Z only") {
    // Every byte 1..255: folded hash == hash of the folded byte.
    for (u32 c = 1; c < 256; ++c) {
        const char s[2] = { (char)c, 0 };
        const char low[2] = { (char)(c >= 'A' && c <= 'Z' ? c | 0x20 : c), 0 };
        CHECKF(fnv1a32_str(s, FNV1A32_BASIS, true) == fnv1a32(low, 1), "byte %02x", c);
        CHECKF(fnv1a64_str(s, FNV1A64_BASIS, true) == fnv1a64(low, 1), "byte %02x", c);
        CHECK(fnv1a32_str(s, FNV1A32_BASIS, false) == fnv1a32(s, 1));
    }
    // Neighbours of the range and non-ASCII letters are not folded.
    CHECK(fnv1a32_str("@[`{", FNV1A32_BASIS, true) == fnv1a32("@[`{", 4));
    CHECK(fnv1a64_str("\xC3\x89", FNV1A64_BASIS, true) == fnv1a64("\xC3\x89", 2));
    CHECK(fnv1a64_str("Mixed Case 123", FNV1A64_BASIS, true) == fnv1a64_str("mixed case 123"));
    CHECK(fnv1a64_str("Mixed", FNV1A64_BASIS, false) != fnv1a64_str("mixed"));
    // Custom basis with folding.
    CHECK(fnv1a32_str("ABC", 0x12345678u, true) == fnv1a32_seed("abc", 3, 0x12345678u));
}

TEST(test_fnv_more_mix, "text: hash_mix64 splitmix64 outputs, bijectivity sample, hash_combine64 formula") {
    // The splitmix64 sequence of seed 0: mix(k * golden gamma).
    const u64 g = 0x9E3779B97F4A7C15ull;
    CHECK(hash_mix64(g) == 0xE220A8397B1DCDAFull);
    CHECK(hash_mix64(2 * g) == 0x6E789E6AA1B965F4ull);
    CHECK(hash_mix64(3 * g) == 0x06C45D188009454Full);
    CHECK(hash_mix64(4 * g) == 0xF88BB8A8724C81ECull);
    CHECK(hash_mix64(1) == 0x5692161D100B05E5ull);
    CHECK(hash_mix64(~0ull) == 0xB4D055FCF2CBBD7Bull);
    // Distinct inputs -> distinct outputs (it is a bijection) over a small sample; outputs well spread.
    static u64 seen[4096];
    for (u32 i = 0; i < ARRAY_COUNT(seen); ++i) seen[i] = hash_mix64(i);
    u32 dup = 0;
    for (u32 i = 0; i < ARRAY_COUNT(seen); ++i)
        for (u32 j = i + 1; j < ARRAY_COUNT(seen); ++j) dup += seen[i] == seen[j];
    CHECK(dup == 0);
    // Avalanche: flipping one input bit flips about half of the output bits.
    u32 total = 0;
    for (u32 b = 0; b < 64; ++b) total += (u32)__builtin_popcountll(hash_mix64(0x123456789ull) ^ hash_mix64(0x123456789ull ^ (1ull << b)));
    CHECKF(total > 64 * 24 && total < 64 * 40, "avalanche %u", total);
    // hash_combine64 is the documented formula.
    const u64 h = 0x0123456789ABCDEFull, v = 42;
    CHECK(hash_combine64(h, v) == hash_mix64(h ^ (v + 0x9E3779B97F4A7C15ull + (h << 6) + (h >> 2))));
    CHECK(hash_combine64(0, 0) == hash_mix64(0x9E3779B97F4A7C15ull));
    CHECK(hash_combine64(hash_combine64(0, 1), 2) != hash_combine64(hash_combine64(0, 2), 1));
}

// ---- UTF-8 decode ----

TEST(test_utf8_more_lead_bytes, "text: utf8 decode, every lead byte class with valid continuations") {
    for (u32 b0 = 1; b0 < 256; ++b0) {
        // Smallest valid continuation for each lead (E0 / F0 need higher ones, ED / F4 lower).
        const u8 c1 = b0 == 0xE0 ? 0xA0 : b0 == 0xF0 ? 0x90 : 0x80;
        const char s[5] = { (char)b0, (char)c1, (char)0x80, (char)0x80, 0 };
        u32 cp = 12345;
        const u32 n = text_utf8_decode(s, &cp);
        u32 want_n = 1, want_cp = 0xFFFD;
        if (b0 < 0x80) { want_cp = b0; }
        else if (b0 >= 0xC2 && b0 <= 0xDF) { want_n = 2; want_cp = (b0 & 0x1F) << 6; }
        else if (b0 >= 0xE0 && b0 <= 0xEF) { want_n = 3; want_cp = (b0 & 0x0F) << 12 | (u32)(c1 & 0x3F) << 6; }
        else if (b0 >= 0xF0 && b0 <= 0xF4) { want_n = 4; want_cp = (b0 & 0x07) << 18 | (u32)(c1 & 0x3F) << 12; }
        CHECKF(n == want_n && cp == want_cp, "lead %02x: n %u cp %x", b0, n, cp);
    }
}

TEST(test_utf8_more_exhaustive, "text: utf8 decode every code point U+0000..U+10FFFF (surrogates rejected)") {
    u32 bad = 0;
    for (u32 c = 1; c <= 0x10FFFF; ++c) {
        char s[5] = {};
        const u32 n = enc_utf8(c, s);
        u32 cp = 0;
        const u32 got = text_utf8_decode(s, &cp);
        const bool surrogate = c >= 0xD800 && c <= 0xDFFF;
        if (surrogate ? (got != 1 || cp != 0xFFFD) : (got != n || cp != c)) {
            if (bad++ < 5) CHECKF(false, "U+%04X: n %u cp %x", c, got, cp);
        }
    }
    CHECK(bad == 0);
}

TEST(test_utf8_more_edges, "text: utf8 decode boundaries, overlongs, out of range, bad continuations, truncation") {
    struct E { const char* s; u32 n; u32 cp; };
    static const E e[] = {
        { "\x7F", 1, 0x7F }, { "\xC2\x80", 2, 0x80 }, { "\xDF\xBF", 2, 0x7FF }, { "\xE0\xA0\x80", 3, 0x800 },
        { "\xEF\xBF\xBF", 3, 0xFFFF }, { "\xF0\x90\x80\x80", 4, 0x10000 }, { "\xF4\x8F\xBF\xBF", 4, 0x10FFFF },
        { "\xED\x9F\xBF", 3, 0xD7FF }, { "\xEE\x80\x80", 3, 0xE000 }, { "\xEF\xBF\xBD", 3, 0xFFFD },
        { "\xEF\xBF\xBE", 3, 0xFFFE },
        // Overlong forms.
        { "\xC0\x80", 1, 0xFFFD }, { "\xC1\xBF", 1, 0xFFFD }, { "\xE0\x80\x80", 1, 0xFFFD }, { "\xE0\x9F\xBF", 1, 0xFFFD },
        { "\xF0\x80\x80\x80", 1, 0xFFFD }, { "\xF0\x8F\xBF\xBF", 1, 0xFFFD },
        // Surrogates, > U+10FFFF, 5 / 6 byte forms, bytes never valid.
        { "\xED\xA0\x80", 1, 0xFFFD }, { "\xED\xBF\xBF", 1, 0xFFFD }, { "\xED\xB0\x80", 1, 0xFFFD },
        { "\xF4\x90\x80\x80", 1, 0xFFFD }, { "\xF5\x80\x80\x80", 1, 0xFFFD }, { "\xF7\xBF\xBF\xBF", 1, 0xFFFD },
        { "\xF8\x88\x80\x80\x80", 1, 0xFFFD }, { "\xFC\x84\x80\x80\x80\x80", 1, 0xFFFD }, { "\xFE", 1, 0xFFFD },
        { "\xFF", 1, 0xFFFD }, { "\xBF", 1, 0xFFFD },
        // Bad continuation at each position.
        { "\xC3\x28", 1, 0xFFFD }, { "\xC3\xC3", 1, 0xFFFD }, { "\xE2\x28\xA1", 1, 0xFFFD }, { "\xE2\x82\x28", 1, 0xFFFD },
        { "\xF0\x28\x8C\xBC", 1, 0xFFFD }, { "\xF0\x9F\x28\xBC", 1, 0xFFFD }, { "\xF0\x9F\x98\x28", 1, 0xFFFD },
        { "\xF0\x9F\x98\xF0", 1, 0xFFFD },
        // Truncated by the NUL at each position.
        { "\xC3", 1, 0xFFFD }, { "\xE2", 1, 0xFFFD }, { "\xE2\x82", 1, 0xFFFD }, { "\xF0", 1, 0xFFFD },
        { "\xF0\x9F", 1, 0xFFFD }, { "\xF0\x9F\x98", 1, 0xFFFD },
    };
    for (u32 i = 0; i < ARRAY_COUNT(e); ++i) {
        u32 cp = 0;
        const u32 n = text_utf8_decode(e[i].s, &cp);
        CHECKF(n == e[i].n && cp == e[i].cp, "%u: n %u cp %x", i, n, cp);
    }
}

TEST(test_utf8_more_guard, "text: utf8 decode / clean never read past the NUL (guard page)") {
    GuardPages g;
    CHECK(guard_init(&g));
    if (!g.base) return;
    const char* tails[] = { "\xF0\x9F\x98", "\xF0\x9F", "\xF0", "\xE2\x82", "\xE2", "\xC3", "\xF4\x8F\xBF", "a" };
    for (u32 i = 0; i < ARRAY_COUNT(tails); ++i) {
        const u32 n = (u32)strlen(tails[i]) + 1;        // with its NUL, which is the last readable byte
        const char* s = (const char*)guard_place(&g, tails[i], n);
        u32 cp = 0;
        const u32 len = text_utf8_decode(s, &cp);
        CHECK(len == 1 && (n == 2 && s[0] == 'a' ? cp == 'a' : cp == 0xFFFD));
        char out[16];
        const u32 m = text_clean(out, sizeof(out), s);
        CHECK(m == (s[0] == 'a' ? 1u : 0u) && out[m] == 0);
        // Decode every position up to the NUL.
        for (const char* p = s; *p; p += text_utf8_decode(p, &cp)) {}
    }
    // A long string ending right at the guard.
    char big[600];
    u32 n = 0;
    while (n + 5 < sizeof(big)) n += enc_utf8(0x1F600 + n, big + n);
    big[n++] = 0;
    const char* s = (const char*)guard_place(&g, big, n);
    char out[700];
    CHECK(text_clean(out, sizeof(out), s) == n - 1 && !memcmp(out, big, n));
    guard_free(&g);
}

// ---- hidden controls / clean ----

TEST(test_hidden_more_ranges, "text: text_is_hidden_control range boundaries and total count") {
    struct R { u32 lo, hi; };
    static const R ranges[] = { { 0x00, 0x1F }, { 0x7F, 0x9F }, { 0x061C, 0x061C }, { 0x180E, 0x180E },
                                { 0x200B, 0x200F }, { 0x2028, 0x202E }, { 0x2060, 0x206F }, { 0xFEFF, 0xFEFF },
                                { 0xFFF9, 0xFFFB }, { 0x1D173, 0x1D17A }, { 0xE0000, 0xE007F } };
    u32 expected = 0;
    for (u32 i = 0; i < ARRAY_COUNT(ranges); ++i) {
        const R r = ranges[i];
        expected += r.hi - r.lo + 1;
        CHECKF(text_is_hidden_control(r.lo) && text_is_hidden_control(r.hi), "range %x-%x", r.lo, r.hi);
        if (r.lo) CHECKF(!text_is_hidden_control(r.lo - 1), "below %x", r.lo);
        CHECKF(!text_is_hidden_control(r.hi + 1), "above %x", r.hi);
    }
    u32 count = 0;
    for (u32 c = 0; c <= 0x10FFFF; ++c) count += text_is_hidden_control(c);
    CHECKF(count == expected && expected == 235, "count %u expected %u", count, expected);
    CHECK(!text_is_hidden_control(0x110000) && !text_is_hidden_control(0xFFFFFFFFu));
    CHECK(!text_is_hidden_control(0xFFFD) && !text_is_hidden_control(0xA0) && !text_is_hidden_control(0x00AD));
    CHECK(!text_is_hidden_control(0x202F));     // U+202F narrow no-break space is visible
}

TEST(test_clean_more, "text: clean caps, whole sequences, resync, everything hidden, output is valid") {
    char out[32];
    // Exact fit / one short.
    CHECK(text_clean(out, 4, "abc") == 3 && !strcmp(out, "abc"));
    CHECK(text_clean(out, 3, "abc") == 2 && !strcmp(out, "ab"));
    CHECK(text_clean(out, 1, "abc") == 0 && out[0] == 0);
    CHECK(text_clean(out, 4, "a\xC3\xA9") == 3 && !strcmp(out, "a\xC3\xA9"));
    CHECK(text_clean(out, 3, "a\xC3\xA9") == 1 && !strcmp(out, "a"));
    CHECK(text_clean(out, 5, "\xF0\x9F\x98\x80") == 4);
    CHECK(text_clean(out, 4, "\xF0\x9F\x98\x80") == 0 && out[0] == 0);
    // Stops at the first sequence that doesn't fit (the output is a prefix of the full result).
    CHECK(text_clean(out, 4, "ab\xE2\x82\xAC" "c") == 2 && !strcmp(out, "ab"));
    // Dropped characters take no room.
    CHECK(text_clean(out, 3, "\x01\x02\x03\xE2\x80\x8B" "ab") == 2 && !strcmp(out, "ab"));
    // Everything hidden / invalid.
    CHECK(text_clean(out, sizeof(out), "\t\r\n\x1b\x7f\xC2\x80\xE2\x80\xAE\xEF\xBB\xBF\xFF\xFE\xC0\xAF") == 0 && out[0] == 0);
    CHECK(text_clean(out, sizeof(out), "") == 0 && out[0] == 0);
    // Invalid bytes are skipped one at a time and decoding resynchronizes.
    CHECK(text_clean(out, sizeof(out), "\xE2\x82" "A\xF0\x9F\x98" "B\xED\xA0\x80" "C") == 3 && !strcmp(out, "ABC"));
    CHECK(text_clean(out, sizeof(out), "\xC3\xC3\xA9") == 2 && !strcmp(out, "\xC3\xA9"));
    // Visible non-ASCII is kept: NBSP, U+FFFE, U+10FFFF, U+202F.
    CHECK(text_clean(out, sizeof(out), "\xC2\xA0\xEF\xBF\xBE\xF4\x8F\xBF\xBF\xE2\x80\xAF") == 12);
    // Every hidden code point is dropped, every other valid one kept.
    u32 wrong = 0;
    for (u32 c = 1; c <= 0x10FFFF; c += (c < 0x30000 ? 1 : 97)) {
        if (c >= 0xD800 && c <= 0xDFFF) continue;
        char s[8] = { 'x' };
        const u32 n = enc_utf8(c, s + 1);
        s[n + 1] = 'y';
        const u32 got = text_clean(out, sizeof(out), s);
        const u32 want = text_is_hidden_control(c) ? 2 : n + 2;
        if (got != want) wrong++;
    }
    CHECKF(wrong == 0, "%u code points cleaned wrong", wrong);
}

// ---- base64 ----

TEST(test_b64_more_lengths, "text: base64 encoded_len / decoded_max formulas and bounds") {
    for (u64 n = 0; n < 64; ++n) {
        CHECK(base64_encoded_len(n, 0) == (n + 2) / 3 * 4);
        CHECK(base64_encoded_len(n, B64_URL) == (n + 2) / 3 * 4);
        const u64 np = n / 3 * 4 + (n % 3 ? n % 3 + 1 : 0);
        CHECKF(base64_encoded_len(n, B64_NO_PAD) == np && base64_encoded_len(n, B64_NO_PAD | B64_URL) == np, "n %llu",
               (unsigned long long)n);
    }
    // Large sizes don't wrap (u64).
    CHECK(base64_encoded_len(0xFFFFFFFFull, 0) == 5726623060ull);
    CHECK(base64_encoded_len(0xFFFFFFFFull, B64_NO_PAD) == 5726623060ull);
    CHECK(base64_encoded_len(3ull << 40, 0) == 4ull << 40);
    // decoded_max covers every length and never overflows.
    CHECK(base64_decoded_max(0) == 3 && base64_decoded_max(1) == 3 && base64_decoded_max(4) == 6);
    CHECK(base64_decoded_max(0xFFFFFFFFu) == 0x3FFFFFFFu * 3 + 3);
    for (u32 len = 0; len < 64; ++len) CHECK(base64_decoded_max(len) >= len * 6 / 8);
}

TEST(test_b64_more_encode_caps, "text: base64 encode exact fit / one short, never past cap") {
    u8 src[40];
    for (u32 i = 0; i < sizeof(src); ++i) src[i] = (u8)(0xA5 ^ (i * 29));
    const u32 flag_sets[] = { 0, B64_URL, B64_NO_PAD, B64_URL | B64_NO_PAD };
    for (u32 f = 0; f < ARRAY_COUNT(flag_sets); ++f) {
        const u32 flags = flag_sets[f];
        for (u32 n = 0; n <= sizeof(src); ++n) {
            const u32 need = (u32)base64_encoded_len(n, flags);
            char buf[80];
            memset(buf, 0x5A, sizeof(buf));
            CHECK(base64_encode_buf(buf, need + 1, src, n, flags) == need && buf[need] == 0 && (u8)buf[need + 1] == 0x5A);
            CHECK(strlen(buf) == need);
            memset(buf, 0x5A, sizeof(buf));
            if (need) CHECK(base64_encode_buf(buf, need, src, n, flags) == 0 && buf[0] == 0 && (u8)buf[1] == 0x5A);
            memset(buf, 0x5A, sizeof(buf));
            CHECK(base64_encode_buf(buf, 0, src, n, flags) == 0 && (u8)buf[0] == 0x5A);   // cap 0: untouched
            // Alphabet and padding of the output.
            char out[80];
            base64_encode_buf(out, sizeof(out), src, n, flags);
            for (u32 i = 0; i < need; ++i) {
                const char c = out[i];
                const bool alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
                const bool ok = alnum || (flags & B64_URL ? c == '-' || c == '_' : c == '+' || c == '/') ||
                                (!(flags & B64_NO_PAD) && c == '=' && i >= need - 2);
                CHECKF(ok, "n %u flags %u char %u '%c'", n, flags, i, c);
            }
        }
    }
    // encode_append: no room for the result -> false, out unchanged.
    Vec<char> v = {};
    CHECK(base64_encode_append(&v, "xy", 2, 0) && !strcmp(v.data, "eHk="));
    CHECK(!base64_encode_append(&v, src, 0xFFFFFFFFu, 0) && v.count == 4 && !strcmp(v.data, "eHk="));
    CHECK(base64_encode_append(&v, "xy", 2, B64_NO_PAD | B64_URL) && !strcmp(v.data, "eHk=eHk"));
    vec_free(&v);
}

static u32 dec_n(const char* s, u32 flags, u8* out, u32 cap) { return base64_decode_buf(out, cap, s, (u32)strlen(s), flags); }

TEST(test_b64_more_decode_caps, "text: base64 decode exact fit / one short / truncate, never past cap") {
    u8 src[40];
    for (u32 i = 0; i < sizeof(src); ++i) src[i] = (u8)(i * 7 + 3);
    for (u32 n = 1; n <= sizeof(src); ++n) {
        char enc[80];
        const u32 len = base64_encode_buf(enc, sizeof(enc), src, n, 0);
        u8 out[64];
        memset(out, 0xCC, sizeof(out));
        CHECK(base64_decode_buf(out, n, enc, len, 0) == n && !memcmp(out, src, n) && out[n] == 0xCC);
        memset(out, 0xCC, sizeof(out));
        CHECK(base64_decode_buf(out, n - 1, enc, len, 0) == B64_ERROR && out[n - 1] == 0xCC);
        memset(out, 0xCC, sizeof(out));
        CHECK(base64_decode_buf(out, n - 1, enc, len, B64_TRUNCATE) == n - 1 && !memcmp(out, src, n - 1) && out[n - 1] == 0xCC);
        memset(out, 0xCC, sizeof(out));
        CHECK(base64_decode_buf(out, 0, enc, len, B64_TRUNCATE) == 0 && out[0] == 0xCC);
        CHECK(base64_decode_buf(out, 0, enc, len, 0) == B64_ERROR);
        CHECK(n <= base64_decoded_max(len));
    }
    // Truncation returns what fit even when the rest of the input is malformed (it is never read).
    u8 d[8];
    CHECK(dec_n("Zm9vYmFy!!!!", B64_TRUNCATE, d, 2) == 2 && !memcmp(d, "fo", 2));
    CHECK(dec_n("Zm9vYmFy!!!!", B64_TRUNCATE, d, 8) == B64_ERROR);
    CHECK(dec_n("Zm9vZ", B64_TRUNCATE, d, 3) == B64_ERROR);         // fits; the dangling char still fails
}

TEST(test_b64_more_flags, "text: base64 decode, each flag and their combinations") {
    u8 d[32];
    // Alphabets: default std, B64_URL url only, B64_ANY_ALPHABET both (with or without B64_URL).
    CHECK(dec_n("+/+/", 0, d, 32) == 3 && dec_n("-_-_", 0, d, 32) == B64_ERROR);
    CHECK(dec_n("-_-_", B64_URL, d, 32) == 3 && dec_n("+/+/", B64_URL, d, 32) == B64_ERROR);
    CHECK(dec_n("+_-/", B64_ANY_ALPHABET, d, 32) == 3 && dec_n("+_-/", B64_ANY_ALPHABET | B64_URL, d, 32) == 3);
    CHECK(d[0] == 0xFB && d[1] == 0xFF && d[2] == 0xBF);
    // Every byte value as a character: exactly the 64 alphabet characters (+ '=' at the end) decode.
    for (u32 c = 0; c < 256; ++c) {
        char s[5] = { 'Q', 'U', 'F', (char)c, 0 };
        const u32 r = base64_decode_buf(d, 32, s, 4, 0);
        const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
        if (alpha) CHECKF(r == 3, "char %02x", c);
        else if (c == '=') CHECKF(r == 2, "char %02x", c);
        else CHECKF(r == B64_ERROR, "char %02x", c);
        const u32 r2 = base64_decode_buf(d, 32, s, 4, B64_STOP_AT_INVALID);
        if (!alpha && c != '=') CHECKF(r2 == 2, "stop char %02x: %u", c, r2);      // "QUF" -> "AA"
        const bool space = c == ' ' || c == '\t' || c == '\r' || c == '\n';
        const u32 r3 = base64_decode_buf(d, 32, s, 4, B64_SKIP_SPACE);
        if (space) CHECKF(r3 == 2, "space %02x", c);
        else if (!alpha && c != '=') CHECKF(r3 == B64_ERROR, "not space %02x", c);
    }
    // B64_SKIP_SPACE: only ' ' \t \r \n, anywhere (between '=' too); \v \f are not spaces.
    CHECK(dec_n("Z g = =", B64_SKIP_SPACE, d, 32) == 1);
    CHECK(dec_n("Zg\v==", B64_SKIP_SPACE, d, 32) == B64_ERROR && dec_n("Zg\f==", B64_SKIP_SPACE, d, 32) == B64_ERROR);
    CHECK(dec_n("Zg== Zg", B64_SKIP_SPACE, d, 32) == B64_ERROR);   // data after padding even with spaces
    CHECK(dec_n("   ", B64_SKIP_SPACE, d, 32) == 0 && dec_n(" ", 0, d, 32) == B64_ERROR);
    // Padding: default = optional but exact; PAD_ANY = any count; PAD_REQUIRED = needed for partial groups.
    CHECK(dec_n("Zg", 0, d, 32) == 1 && dec_n("Zg==", 0, d, 32) == 1 && dec_n("Zg=", 0, d, 32) == B64_ERROR);
    CHECK(dec_n("Zm8", 0, d, 32) == 2 && dec_n("Zm8=", 0, d, 32) == 2 && dec_n("Zm8==", 0, d, 32) == B64_ERROR);
    CHECK(dec_n("Zm9v=", 0, d, 32) == B64_ERROR && dec_n("Zm9v====", 0, d, 32) == B64_ERROR);
    CHECK(dec_n("=", 0, d, 32) == B64_ERROR && dec_n("==", 0, d, 32) == B64_ERROR);
    CHECK(dec_n("Zg=", B64_PAD_ANY, d, 32) == 1 && dec_n("Zm9v=", B64_PAD_ANY, d, 32) == 3);
    CHECK(dec_n("Zm8=====", B64_PAD_ANY, d, 32) == 2 && dec_n("=", B64_PAD_ANY, d, 32) == 0);
    CHECK(dec_n("Zg=g", B64_PAD_ANY, d, 32) == B64_ERROR);          // '=' only at the end
    CHECK(dec_n("Z===", B64_PAD_ANY, d, 32) == B64_ERROR);          // still a lone character
    CHECK(dec_n("Zm9v", B64_PAD_REQUIRED, d, 32) == 3 && dec_n("", B64_PAD_REQUIRED, d, 32) == 0);
    CHECK(dec_n("Zm8", B64_PAD_REQUIRED, d, 32) == B64_ERROR && dec_n("Zm8=", B64_PAD_REQUIRED, d, 32) == 2);
    CHECK(dec_n("Zm9vYg==", B64_PAD_REQUIRED, d, 32) == 4 && dec_n("Zm9vYg", B64_PAD_REQUIRED, d, 32) == B64_ERROR);
    CHECK(dec_n("Zm9vZ", B64_PAD_REQUIRED | B64_IGNORE_DANGLING, d, 32) == B64_ERROR);
    // B64_STRICT_BITS: low bits of the last character, 4 bits for 2 chars, 2 bits for 3 chars, none for full groups.
    for (u32 v = 0; v < 64; ++v) {
        static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        char s2[3] = { 'Q', A[v], 0 }, s3[4] = { 'Q', 'Q', A[v], 0 }, s4[5] = { 'Q', 'Q', 'Q', A[v], 0 };
        CHECKF((dec_n(s2, B64_STRICT_BITS, d, 32) == 1) == ((v & 15) == 0), "2 chars %u", v);
        CHECKF((dec_n(s3, B64_STRICT_BITS, d, 32) == 2) == ((v & 3) == 0), "3 chars %u", v);
        CHECK(dec_n(s4, B64_STRICT_BITS, d, 32) == 3);
        CHECK(dec_n(s2, 0, d, 32) == 1 && dec_n(s3, 0, d, 32) == 2);
    }
    // B64_STOP_AT_PAD: the first '=' ends the input; pad counting never happens.
    CHECK(dec_n("Zg=", B64_STOP_AT_PAD, d, 32) == 1 && dec_n("Zm9v=junk!", B64_STOP_AT_PAD, d, 32) == 3);
    CHECK(dec_n("Z=", B64_STOP_AT_PAD, d, 32) == B64_ERROR && dec_n("=Zm9v", B64_STOP_AT_PAD, d, 32) == 0);
    CHECK(dec_n("Zm8", B64_STOP_AT_PAD | B64_PAD_REQUIRED, d, 32) == B64_ERROR);
    CHECK(dec_n("Zm8=", B64_STOP_AT_PAD | B64_PAD_REQUIRED, d, 32) == B64_ERROR);    // the pad is never counted
    // B64_STOP_AT_INVALID: an invalid char or data after the padding ends the input.
    CHECK(dec_n("Zm9v!Zm9v", B64_STOP_AT_INVALID, d, 32) == 3);
    CHECK(dec_n("Zg==Zg==", B64_STOP_AT_INVALID, d, 32) == 1);
    CHECK(dec_n("Zg=Zg", B64_STOP_AT_INVALID, d, 32) == B64_ERROR);    // the pad before the stop is still checked
    CHECK(dec_n("Z!", B64_STOP_AT_INVALID, d, 32) == B64_ERROR);
    CHECK(dec_n("Z!", B64_STOP_AT_INVALID | B64_IGNORE_DANGLING, d, 32) == 0);
    CHECK(dec_n("Zm9v-", B64_STOP_AT_INVALID, d, 32) == 3 && dec_n("Zm9v-", B64_STOP_AT_INVALID | B64_URL, d, 32) == B64_ERROR);
    // NUL bytes inside `len` are just invalid characters.
    CHECK(base64_decode_buf(d, 32, "Zm9v\0Zm9v", 9, 0) == B64_ERROR);
    CHECK(base64_decode_buf(d, 32, "Zm9v\0Zm9v", 9, B64_STOP_AT_INVALID) == 3);
    // B64_IGNORE_DANGLING drops exactly one 6-bit character.
    CHECK(dec_n("Z", B64_IGNORE_DANGLING, d, 32) == 0 && dec_n("Zm9vYmFyZ", B64_IGNORE_DANGLING, d, 32) == 6);
    CHECK(dec_n("Zm9vZ=", B64_IGNORE_DANGLING, d, 32) == B64_ERROR);
    CHECK(dec_n("Zm9vZ===", B64_IGNORE_DANGLING, d, 32) == B64_ERROR);
    CHECK(dec_n("Zm9vZ=", B64_IGNORE_DANGLING | B64_PAD_ANY, d, 32) == 3);
    // Only `len` characters are read (no NUL needed).
    CHECK(base64_decode_buf(d, 32, "Zm9vYmFy", 4, 0) == 3 && !memcmp(d, "foo", 3));
    CHECK(base64_decode_buf(d, 32, nullptr, 0, 0) == 0);
}

TEST(test_b64_more_guard, "text: base64 decode never reads past len (guard page), any flags") {
    GuardPages g;
    CHECK(guard_init(&g));
    if (!g.base) return;
    const char* inputs[] = { "Zm9vYmFy", "Zm9vYg==", "Zm9vYg", "Zm9vY", "Z", "=", "Zg=", "Zm9v!", " Zm9v ", "-_-_" };
    for (u32 i = 0; i < ARRAY_COUNT(inputs); ++i) {
        const u32 len = (u32)strlen(inputs[i]);
        const char* s = (const char*)guard_place(&g, inputs[i], len);      // no NUL: the next byte faults
        for (u32 flags = 0; flags < (1u << 11); flags += 1 + (flags & 3)) {
            u8 out[16];
            const u32 r = base64_decode_buf(out, sizeof(out), s, len, flags);
            CHECK(r == B64_ERROR || r <= base64_decoded_max(len));
        }
        Vec<u8> v = {};
        base64_decode_append(&v, s, len, B64_ANY_ALPHABET | B64_SKIP_SPACE | B64_PAD_ANY);
        vec_free(&v);
    }
    // Encoding reads exactly n bytes.
    const u8* src = guard_place(&g, "\x01\x02\x03\x04\x05", 5);
    for (u32 n = 0; n <= 5; ++n) {
        char out[16];
        CHECK(base64_encode_buf(out, sizeof(out), src + 5 - n, n, 0) == base64_encoded_len(n, 0));
    }
    guard_free(&g);
}

TEST(test_b64_more_append, "text: base64 decode_append keeps out unchanged on failure, ignores B64_TRUNCATE") {
    Vec<u8> v = {};
    CHECK(base64_decode_append(&v, "", 0, 0) && v.count == 0);
    CHECK(base64_decode_append(&v, "AQID", 4, 0) && v.count == 3);
    const char* bad[] = { "!", "Z", "Zg=", "Zg==Zg", "Zh==" };
    for (u32 i = 0; i < ARRAY_COUNT(bad); ++i) {
        const u32 flags = i == 4 ? B64_STRICT_BITS : 0;
        CHECKF(!base64_decode_append(&v, bad[i], (u32)strlen(bad[i]), flags) && v.count == 3, "%u", i);
        CHECK(v.data[0] == 1 && v.data[1] == 2 && v.data[2] == 3);
    }
    // B64_TRUNCATE is masked (the buffer always has room).
    CHECK(base64_decode_append(&v, "Zm9vYmFy", 8, B64_TRUNCATE) && v.count == 9 && !memcmp(v.data + 3, "foobar", 6));
    CHECK(base64_decode_append(&v, "Zm9v\r\nYg", 8, B64_SKIP_SPACE) && v.count == 13);
    vec_free(&v);
    // Exhaustive two-byte round trip through every alphabet / pad mode.
    Vec<char> e = {};
    u32 bad_rt = 0;
    for (u32 x = 0; x < 65536; ++x) {
        const u8 b[2] = { (u8)x, (u8)(x >> 8) };
        for (u32 f = 0; f < 4; ++f) {
            const u32 flags = (f & 1 ? B64_URL : 0) | (f & 2 ? B64_NO_PAD : 0);
            e.count = 0;
            u8 d[4];
            if (!base64_encode_append(&e, b, 2, flags) || base64_decode_buf(d, 2, e.data, e.count, flags | B64_STRICT_BITS) != 2 ||
                d[0] != b[0] || d[1] != b[1])
                ++bad_rt;
        }
    }
    CHECK(bad_rt == 0);
    vec_free(&e);
}

TEST(test_b64_more_legacy, "text: base64url_* = documented flag sets, base64_encode replaces contents") {
    u8 a[64], b[64];
    const char* inputs[] = { "Zm9vYg", "Zm9vYg==", "Zm9vYg===", "-_+/", "Zm9v Yg", "Z", "Zh", "Zg=g", "" };
    for (u32 i = 0; i < ARRAY_COUNT(inputs); ++i) {
        const u32 len = (u32)strlen(inputs[i]);
        const u32 r1 = base64url_decode(a, sizeof(a), inputs[i], len);
        const u32 r2 = base64_decode_buf(b, sizeof(b), inputs[i], len, B64_ANY_ALPHABET | B64_PAD_ANY);
        CHECKF(r1 == r2 && (r1 == B64_ERROR || !memcmp(a, b, r1)), "%u", i);
    }
    u8 src[20];
    for (u32 i = 0; i < sizeof(src); ++i) src[i] = (u8)(i * 13 + 250);
    for (u32 n = 0; n <= sizeof(src); ++n) {
        char x[40], y[40];
        CHECK(base64url_encode(x, sizeof(x), src, n) == base64_encode_buf(y, sizeof(y), src, n, B64_URL | B64_NO_PAD));
        CHECK(!strcmp(x, y));
        Vec<char> v = {};
        CHECK(base64_encode_append(&v, "old contents", 12, 0));
        base64_encode(src, n, &v);
        CHECK(v.count == base64_encoded_len(n, 0) && v.data && v.data[v.count] == 0);
        CHECK(!strcmp(v.data, (base64_encode_buf(y, sizeof(y), src, n, 0), y)));
        vec_free(&v);
    }
}

// ---- ini ----

static bool ini_text(IniDoc* d, const char* text, const IniDialect* dl = nullptr) {
    return ini_parse_ex(d, text, strlen(text), dl);
}

TEST(test_ini_more_line_endings, "text: ini LF / CRLF / mixed / CR-only line endings, no final newline, BOM") {
    IniDoc d = {};
    const char* variants[] = { "[S]\nA=1\nB=2", "[S]\r\nA=1\r\nB=2\r\n", "[S]\r\nA=1\nB=2\r\n", "\xEF\xBB\xBF[S]\nA=1\r\nB=2\n",
                               "\n\n[S]\n\nA=1\n\r\n\nB=2\n\n" };
    for (u32 i = 0; i < ARRAY_COUNT(variants); ++i) {
        CHECK(ini_text(&d, variants[i]));
        CHECKF(d.sections.count == 1 && d.entries.count == 2, "%u", i);
        CHECK(!strcmp(ini_get(&d, 0, "A"), "1") && !strcmp(ini_get(&d, 0, "B"), "2"));
    }
    // A lone CR is not a line break (CRLF or LF only): the rest of the line is part of the value.
    CHECK(ini_text(&d, "[S]\rA=1\rB=2"));
    CHECK(d.sections.count == 1 && d.entries.count == 0 && !strcmp(ini_section_name(&d, 0), "S"));
    CHECK(ini_text(&d, "A=1\rB=2"));
    CHECK(d.entries.count == 1 && !strcmp(ini_get(&d, 0, "A"), "1\rB=2") && !ini_has(&d, 0, "B"));
    // BOM only / partial BOM / BOM later in the text.
    CHECK(ini_text(&d, "\xEF\xBB\xBF") && d.sections.count == 0 && d.entries.count == 0);
    CHECK(ini_text(&d, "\xEF\xBB") && d.sections.count == 0);
    CHECK(ini_text(&d, "\xEF\xBB\xBF\xEF\xBB\xBFk=1"));     // only one BOM is skipped
    CHECK(d.entries.count == 1 && !strcmp(ini_key(&d, 0), "\xEF\xBB\xBFk"));
    CHECK(ini_text(&d, "a=1\n\xEF\xBB\xBF" "b=2"));
    CHECK(ini_has(&d, 0, "\xEF\xBB\xBF" "b") && !ini_has(&d, 0, "b"));
    // Empty input, only blank lines, only comments.
    CHECK(ini_text(&d, "") && d.sections.count == 0 && d.entries.count == 0 && d.strs.count == 0);
    CHECK(ini_text(&d, " \t\r\n\n\r\n") && d.sections.count == 0);
    CHECK(ini_text(&d, "; a=b\n# c=d\n  ;e=f\n\t#g=h") && d.entries.count == 0 && d.sections.count == 0);
    ini_free(&d);
}

TEST(test_ini_more_structure, "text: ini headers, unnamed section, whitespace, keys, lookups") {
    IniDoc d = {};
    CHECK(ini_text(&d, "pre = 0\n"
                       "\t[ A b ]\t\n"
                       " my key \t=\t value with = sign \n"
                       "k=1\n"
                       "[A b]trailing text\n"
                       "K=2\n"
                       "[]\n"
                       "e=3\n"
                       "[x]y]\n"
                       "z=4\n"
                       "[\n"
                       "u=5\n"
                       "[Empty]\n"
                       "   \n"
                       "noequals\n"
                       "  = novalue\n"
                       "[Last]"));
    CHECK(d.sections.count == 8);
    CHECK(!strcmp(ini_section_name(&d, 0), "") && d.sections.data[0].count == 1);
    CHECK(!strcmp(ini_section_name(&d, 1), "A b") && !strcmp(ini_section_name(&d, 2), "A b"));
    CHECK(!strcmp(ini_get(&d, 1, "MY KEY"), "value with = sign"));
    CHECK(!strcmp(ini_section_name(&d, 3), "") && !strcmp(ini_get(&d, 3, "e"), "3"));
    CHECK(!strcmp(ini_section_name(&d, 4), "x") && !strcmp(ini_get(&d, 4, "z"), "4"));
    CHECK(!strcmp(ini_section_name(&d, 5), "") && !strcmp(ini_get(&d, 5, "u"), "5"));
    CHECK(!strcmp(ini_section_name(&d, 6), "Empty") && d.sections.data[6].count == 0);
    CHECK(!strcmp(ini_section_name(&d, 7), "Last") && d.sections.data[7].count == 0);
    CHECK(d.entries.count == 7);
    // Entries are contiguous per section, in file order.
    u32 next = 0;
    for (u32 s = 0; s < d.sections.count; ++s) {
        CHECK(d.sections.data[s].first == next);
        next += d.sections.data[s].count;
        CHECK(!d.sections.data[s].bad_header);
    }
    // ini_section: after-cursor, "" matches the unnamed sections, past the end.
    CHECK(ini_section(&d, "a B") == 1 && ini_section(&d, "a b", 1) == 2 && ini_section(&d, "A B", 2) == INI_NONE);
    CHECK(ini_section(&d, "") == 0 && ini_section(&d, "", 0) == 3 && ini_section(&d, "", 3) == 5);
    CHECK(ini_section(&d, "Last", 7) == INI_NONE && ini_section(&d, "Last", 100) == INI_NONE);
    // ini_next: an `after` from another section restarts at the section's start; bad section index.
    CHECK(ini_next(&d, 2, "k") == d.sections.data[2].first);
    CHECK(ini_next(&d, 2, "k", 0) == d.sections.data[2].first);
    CHECK(ini_next(&d, 2, "k", d.sections.data[2].first) == INI_NONE);
    CHECK(ini_next(&d, 99, "k") == INI_NONE && ini_next(&d, INI_NONE, "k") == INI_NONE);
    CHECK(!ini_has(&d, INI_NONE, "k") && !ini_has(&d, 99, "k") && !strcmp(ini_get(&d, 99, "k", "def"), "def"));
    CHECK(!strcmp(ini_get_raw(&d, 99, "k", "r"), "r"));
    // Lookups are per section (no fall-through to the unnamed one).
    CHECK(!ini_has(&d, 1, "pre") && ini_has(&d, 0, "PRE"));
    CHECK(d.flags == 0);
    // Reparsing clears the previous doc.
    CHECK(ini_text(&d, "x=1"));
    CHECK(d.sections.count == 1 && d.entries.count == 1);
    ini_free(&d);
    CHECK(d.sections.count == 0 && d.entries.count == 0 && d.strs.count == 0 && !d.strs.data);
    ini_free(&d);       // twice is fine
}

TEST(test_ini_more_quotes, "text: ini quoted values and escapes (default dialect)") {
    IniDoc d = {};
    struct Q { const char* line; const char* want; };
    static const Q q[] = {
        { "k=\"\"", "" },
        { "k=\"", "\"" },
        { "k=\"abc", "\"abc" },
        { "k=abc\"", "abc\"" },
        { "k=  \"  x  \"  ", "  x  " },
        { "k=\"a\"b\"", "a\"b" },
        { "k=\"\\\\ \\\" \\n \\r \\t\"", "\\ \" \n \r \t" },
        { "k=\"\\x41\\x4a\\x4A\\x7f\\xFF\"", "AJJ\x7F\xFF" },
        { "k=\"\\x00\"", "\\x00" },             // \x00 is not decoded (values are C strings)
        { "k=\"\\x4\"", "\\x4" },
        { "k=\"\\xZZ\"", "\\xZZ" },
        { "k=\"\\x4G\"", "\\x4G" },
        { "k=\"\\q\\a\\0\"", "\\q\\a\\0" },     // other backslashes stay
        { "k=\"C:\\dir\\file\"", "C:\\dir\\file" },
        { "k=\"abc\\\"", "abc\\" },              // a lone backslash before the closing quote
        { "k=\"a\" # c", "\"a\" # c" },          // no trailing comments by default
        { "k=\"x\";y\"", "x\";y" },
        { "k='single'", "'single'" },
    };
    for (u32 i = 0; i < ARRAY_COUNT(q); ++i) {
        CHECK(ini_text(&d, q[i].line));
        CHECKF(d.entries.count == 1 && !strcmp(ini_get(&d, 0, "k"), q[i].want), "%u: [%s]", i, ini_get(&d, 0, "k"));
        CHECK(ini_value_raw(&d, 0) == ini_value(&d, 0));       // raw == value without INI_KEEP_RAW
    }
    // INI_KEEP_RAW alone keeps the trimmed text, processed value separately.
    const IniDialect raw = { INI_KEEP_RAW, 0 };
    CHECK(ini_text(&d, "k =  \"a\\tb\"  \nj= plain ", &raw));
    CHECK(!strcmp(ini_get(&d, 0, "k"), "a\tb") && !strcmp(ini_get_raw(&d, 0, "k"), "\"a\\tb\""));
    CHECK(!strcmp(ini_get(&d, 0, "j"), "plain") && !strcmp(ini_get_raw(&d, 0, "j"), "plain"));
    CHECK(d.flags == INI_KEEP_RAW);
    // INI_QUOTES_VERBATIM alone: quotes stripped, no escapes, still needs the closing quote at the end.
    const IniDialect verb = { INI_QUOTES_VERBATIM, 0 };
    CHECK(ini_text(&d, "a=\"x\\ny\"\nb=\"x\" y\nc=\"\"", &verb));
    CHECK(!strcmp(ini_get(&d, 0, "a"), "x\\ny") && !strcmp(ini_get(&d, 0, "b"), "\"x\" y") && !strcmp(ini_get(&d, 0, "c"), ""));
    ini_free(&d);
}

TEST(test_ini_more_trailing, "text: ini INI_TRAILING_COMMENTS edge cases") {
    IniDoc d = {};
    const IniDialect tc = { INI_TRAILING_COMMENTS, 0 };
    struct T { const char* line; const char* want; };
    static const T t[] = {
        { "k=a ;c", "a" }, { "k=a\t#c", "a" }, { "k=a;c", "a;c" }, { "k=a#c", "a#c" }, { "k= ;c", "" },
        { "k=;c", ";c" }, { "k=#c", "#c" }, { "k=a ; b ; c", "a" }, { "k=\"a ; b\" ; c", "a ; b" },
        { "k=\"a\" junk \"b\"", "a\" junk \"b" }, { "k=\"a\\\"b\" ;x", "a\"b" }, { "k=\"unterminated ;x", "\"unterminated" },
        { "k=\"", "\"" }, { "k=\"\" ;x", "" }, { "k=x;y #z", "x;y" },
    };
    for (u32 i = 0; i < ARRAY_COUNT(t); ++i) {
        CHECK(ini_text(&d, t[i].line, &tc));
        CHECKF(!strcmp(ini_get(&d, 0, "k"), t[i].want), "%u: [%s]", i, ini_get(&d, 0, "k"));
    }
    ini_free(&d);
}

TEST(test_ini_more_long, "text: ini line_max limits: exact, one over, cut, CR counted, default") {
    IniDoc d = {};
    const IniDialect skip8 = { 0, 8 }, cut8 = { INI_CUT_LONG_LINES, 8 };
    CHECK(ini_text(&d, "k=123456\nl=1234567\nm=1\n", &skip8));          // 8 bytes ok, 9 skipped
    CHECK(!strcmp(ini_get(&d, 0, "k"), "123456") && !ini_has(&d, 0, "l") && !strcmp(ini_get(&d, 0, "m"), "1"));
    CHECK(ini_text(&d, "k=12345\r\nl=123456\r\n", &skip8));              // the CR counts
    CHECK(!strcmp(ini_get(&d, 0, "k"), "12345") && !ini_has(&d, 0, "l"));
    CHECK(ini_text(&d, "k=123456789abc\nl=1234567\n[S]\n", &cut8));
    CHECK(!strcmp(ini_get(&d, 0, "k"), "123456") && !strcmp(ini_get(&d, 0, "l"), "123456") && d.sections.count == 2);
    CHECK(ini_text(&d, "[Section12345]\nk=1\n", &cut8));                // header cut: malformed, named "Section"
    CHECK(!strcmp(ini_section_name(&d, 0), "Section") && ini_has(&d, 0, "k"));
    // A skipped long header doesn't start a section: its keys stay in the previous one.
    CHECK(ini_text(&d, "[A]\n[VeryLongName]\nk=1\n", &skip8));
    CHECK(d.sections.count == 1 && ini_has(&d, 0, "k"));
    // line_max 0 = INI_LINE_MAX; exactly INI_LINE_MAX bytes is accepted, one more is skipped.
    Vec<char> t = {};
    for (u32 extra = 0; extra < 2; ++extra) {
        t.count = 0;
        buf_append(&t, "k=", 2);
        for (u32 i = 2; i < INI_LINE_MAX + extra; ++i) buf_append(&t, "v", 1);
        buf_append(&t, "\nz=1", 4);
        const IniDialect zero = { 0, 0 };
        CHECK(ini_parse_ex(&d, t.data, t.count, &zero));
        CHECK(ini_has(&d, 0, "k") == (extra == 0) && ini_has(&d, 0, "z"));
        if (!extra) CHECK(strlen(ini_get(&d, 0, "k")) == INI_LINE_MAX - 2);
    }
    // A huge key and many lines.
    t.count = 0;
    for (u32 i = 0; i < 100000; ++i) buf_printf(&t, "key%u=value%u\n", i % 1000, i);
    CHECK(ini_parse(&d, t.data, t.count) && d.entries.count == 100000 && d.sections.count == 1);
    CHECK(!strcmp(ini_get(&d, 0, "key7"), "value99007"));
    u32 n = 0;
    for (u32 e = ini_next(&d, 0, "KEY7"); e != INI_NONE; e = ini_next(&d, 0, "key7", e)) ++n;
    CHECK(n == 100);
    vec_free(&t);
    ini_free(&d);
}

TEST(test_ini_more_dialect_flags, "text: ini bad headers, leading CR, flags stored") {
    IniDoc d = {};
    const IniDialect bad = { INI_BAD_HEADER_SKIPS, 0 };
    CHECK(ini_text(&d, "[A]\nk=1\n[B\nk=2\n[\nk=3\n[C]\nk=4\n", &bad));
    CHECK(d.sections.count == 4 && d.flags == INI_BAD_HEADER_SKIPS);
    CHECK(!d.sections.data[0].bad_header && d.sections.data[1].bad_header && d.sections.data[2].bad_header);
    CHECK(ini_section(&d, "B") == INI_NONE && ini_section(&d, "") == INI_NONE && ini_section(&d, "C") == 3);
    CHECK(!strcmp(ini_get(&d, 1, "k"), "2"));           // still reachable by index
    CHECK(!strcmp(ini_get(&d, ini_section(&d, "A"), "k"), "1"));
    // Without the flag the same text names them.
    CHECK(ini_text(&d, "[A]\nk=1\n[B\nk=2\n"));
    CHECK(ini_section(&d, "B") == 1 && !d.sections.data[1].bad_header);
    // INI_KEEP_LEADING_CR: a CR before a key is kept in the key.
    const IniDialect cr = { INI_KEEP_LEADING_CR, 0 };
    CHECK(ini_text(&d, "\rk=1\n \rj = \r2\r\n", &cr));
    CHECK(ini_has(&d, 0, "\rk") && ini_has(&d, 0, "\rj") && !strcmp(ini_get(&d, 0, "\rj"), "\r2"));
    CHECK(ini_text(&d, "\rk=1\n \rj = \r2\r\n"));
    CHECK(ini_has(&d, 0, "k") && !strcmp(ini_get(&d, 0, "j"), "2"));
    ini_free(&d);
}

TEST(test_ini_more_numbers, "text: ini value parsers and typed getters (bounds, clamps, malformed)") {
    bool b = false;
    const char* yes[] = { "1", "true", "TRUE", "True", "yes", "YES", "on", "On" };
    const char* no[] = { "0", "false", "FALSE", "no", "No", "off", "OFF" };
    const char* neither[] = { "", "2", "y", "n", "t", "f", "truee", " true", "-1", "enabled" };
    for (u32 i = 0; i < ARRAY_COUNT(yes); ++i) CHECKF(ini_parse_bool(yes[i], &b) && b, "%s", yes[i]);
    for (u32 i = 0; i < ARRAY_COUNT(no); ++i) CHECKF(ini_parse_bool(no[i], &b) && !b, "%s", no[i]);
    for (u32 i = 0; i < ARRAY_COUNT(neither); ++i) {
        b = true;
        CHECKF(!ini_parse_bool(neither[i], &b) && b, "%s", neither[i]);
    }
    u64 u = 7;
    CHECK(ini_parse_u64("0", &u) && u == 0 && ini_parse_u64("007", &u) && u == 7);
    CHECK(ini_parse_u64("18446744073709551615", &u) && u == UINT64_MAX);
    u = 1;
    CHECK(!ini_parse_u64("18446744073709551616", &u) && !ini_parse_u64("99999999999999999999", &u) && u == 1);
    CHECK(!ini_parse_u64("", &u) && !ini_parse_u64("-1", &u) && !ini_parse_u64("+1", &u) && !ini_parse_u64(" 1", &u));
    CHECK(!ini_parse_u64("0x10", &u) && !ini_parse_u64("1.0", &u) && !ini_parse_u64("1e3", &u) && u == 1);
    i64 v = 3;
    CHECK(ini_parse_i64("9223372036854775807", &v) && v == INT64_MAX);
    CHECK(ini_parse_i64("-9223372036854775807", &v) && v == -INT64_MAX);
    CHECK(ini_parse_i64("-9223372036854775808", &v) && v == INT64_MIN);       // what ini_put_i64 writes for it
    CHECK(ini_parse_i64("+5", &v) && v == 5 && ini_parse_i64("-0", &v) && v == 0 && ini_parse_i64("+0", &v) && v == 0);
    v = 3;
    CHECK(!ini_parse_i64("9223372036854775808", &v) && !ini_parse_i64("-9223372036854775809", &v));
    CHECK(!ini_parse_i64("+9223372036854775808", &v) && !ini_parse_i64("-18446744073709551615", &v));
    CHECK(!ini_parse_i64("-", &v) && !ini_parse_i64("+", &v) && !ini_parse_i64("+-1", &v) && !ini_parse_i64("- 1", &v));
    CHECK(!ini_parse_i64("1-", &v) && !ini_parse_i64("ï¼", &v) && v == 3);
    f32 f = 9;
    CHECK(ini_parse_f32("1.5", &f) && f == 1.5f && ini_parse_f32("-2.5e3", &f) && f == -2500.0f);
    CHECK(ini_parse_f32("1e29", &f) && ini_parse_f32("-9.9e29", &f) && ini_parse_f32("0", &f) && f == 0);
    CHECK(ini_parse_f32(".5", &f) && f == 0.5f && ini_parse_f32("5.", &f) && f == 5.0f);
    f = 9;
    CHECK(!ini_parse_f32("1e30", &f) && !ini_parse_f32("-1e30", &f) && !ini_parse_f32("1e309", &f));
    CHECK(!ini_parse_f32("nan", &f) && !ini_parse_f32("NaN", &f) && !ini_parse_f32("inf", &f) && !ini_parse_f32("-infinity", &f));
    CHECK(!ini_parse_f32("", &f) && !ini_parse_f32("1.5x", &f) && !ini_parse_f32("1.5 ", &f) && !ini_parse_f32("x", &f) && f == 9);
    // Typed getters: missing / malformed -> def, clamps at both ends.
    IniDoc d = {};
    CHECK(ini_text(&d, "[S]\nb=maybe\nt=on\ni=-50\nbig=9223372036854775807\nmin=-9223372036854775808\nu=12\nf=2.5\n"
                       "neg=-3.5\nbad=12a\n"));
    CHECK(ini_get_bool(&d, 0, "b", true) && !ini_get_bool(&d, 0, "b", false) && ini_get_bool(&d, 0, "t", false));
    CHECK(ini_get_bool(&d, 0, "missing", true) && !ini_get_bool(&d, INI_NONE, "t", false));
    CHECK(ini_get_i64(&d, 0, "i", 0, -10, 10) == -10 && ini_get_i64(&d, 0, "i", 0, -100, 100) == -50);
    CHECK(ini_get_i64(&d, 0, "big", 0, 0, 1000) == 1000 && ini_get_i64(&d, 0, "big", 0, INT64_MIN, INT64_MAX) == INT64_MAX);
    CHECK(ini_get_i64(&d, 0, "min", 0, INT64_MIN, INT64_MAX) == INT64_MIN && ini_get_i64(&d, 0, "min", 1, -5, 5) == -5);
    CHECK(ini_get_i64(&d, 0, "bad", 77, 0, 100) == 77 && ini_get_i64(&d, 0, "missing", 77, 0, 10) == 77);
    CHECK(ini_get_u64(&d, 0, "u", 0) == 12 && ini_get_u64(&d, 0, "i", 4) == 4 && ini_get_u64(&d, 0, "bad", 4) == 4);
    CHECK(ini_get_f32(&d, 0, "f", 0, 0, 10) == 2.5f && ini_get_f32(&d, 0, "f", 0, 3, 10) == 3.0f);
    CHECK(ini_get_f32(&d, 0, "neg", 0, -1, 1) == -1.0f && ini_get_f32(&d, 0, "bad", 1.25f, 0, 10) == 1.25f);
    CHECK(ini_get_f32(&d, 0, "missing", 1.25f, 0, 1) == 1.25f);     // def is not clamped
    ini_free(&d);
}

TEST(test_ini_more_get_str, "text: ini_get_str bounded copy on a UTF-8 boundary, missing leaves out alone") {
    IniDoc d = {};
    CHECK(ini_text(&d, "k=a\xC3\xA9z\ne=\n"));
    char out[8];
    ini_get_str(&d, 0, "k", out, 8);
    CHECK(!strcmp(out, "a\xC3\xA9z"));
    ini_get_str(&d, 0, "k", out, 5);
    CHECK(!strcmp(out, "a\xC3\xA9z"));
    memset(out, 'x', sizeof(out));
    ini_get_str(&d, 0, "k", out, 4);
    CHECK(!strcmp(out, "a\xC3\xA9"));
    ini_get_str(&d, 0, "k", out, 3);
    CHECK(!strcmp(out, "a"));               // never half a sequence
    ini_get_str(&d, 0, "k", out, 1);
    CHECK(out[0] == 0);
    strcpy(out, "keep");
    ini_get_str(&d, 0, "missing", out, sizeof(out));
    CHECK(!strcmp(out, "keep"));
    ini_get_str(&d, INI_NONE, "k", out, sizeof(out));
    CHECK(!strcmp(out, "keep"));
    ini_get_str(&d, 0, "e", out, sizeof(out));
    CHECK(out[0] == 0);
    ini_free(&d);
}

TEST(test_ini_more_writer, "text: ini writer exact output for each writer and flag") {
    Vec<char> o = {};
    CHECK(ini_put_section(&o, "First") && !strcmp(o.data, "[First]\r\n"));
    CHECK(ini_put_section(&o, "Second") && !strcmp(o.data, "[First]\r\n\r\n[Second]\r\n"));
    o.count = 0;
    struct W { const char* v; u32 flags; const char* want; };
    static const W w[] = {
        { "", 0, "K=\r\n" },
        { "plain", 0, "K=plain\r\n" },
        { " a", 0, "K=\" a\"\r\n" },
        { "a\t", 0, "K=\"a\\t\"\r\n" },
        { "\"x", 0, "K=\"\\\"x\"\r\n" },
        { "x\"", 0, "K=x\"\r\n" },
        { "a\\b", 0, "K=a\\b\r\n" },
        { "a\x01\x1F\x7F", 0, "K=\"a\\x01\\x1F\x7F\"\r\n" },
        { "l1\nl2\r", 0, "K=\"l1\\nl2\\r\"\r\n" },
        { " \\ ", 0, "K=\" \\\\ \"\r\n" },
        { "a ;b", 0, "K=a ;b\r\n" },
        { "a ;b", INI_TRAILING_COMMENTS, "K=\"a ;b\"\r\n" },
        { "a\t#b", INI_TRAILING_COMMENTS, "K=\"a\\t#b\"\r\n" },
        { "a;b#c", INI_TRAILING_COMMENTS, "K=a;b#c\r\n" },
        { ";x", INI_TRAILING_COMMENTS, "K=;x\r\n" },
        { "a\x01" "b", INI_QUOTES_VERBATIM, "K=a\x01" "b\r\n" },
        { "a\r\nb", INI_QUOTES_VERBATIM, "K=a  b\r\n" },
        { " a\nb", INI_QUOTES_VERBATIM, "K=\" a b\"\r\n" },
        { "\"q\\n\"", INI_QUOTES_VERBATIM, "K=\"\"q\\n\"\"\r\n" },
        { "x\n", INI_QUOTES_VERBATIM, "K=x \r\n" },             // decided on the original value (documented)
        { "x ;y", INI_TRAILING_COMMENTS | INI_QUOTES_VERBATIM, "K=\"x ;y\"\r\n" },
    };
    for (u32 i = 0; i < ARRAY_COUNT(w); ++i) {
        o.count = 0;
        CHECK(ini_put_ex(&o, "K", w[i].v, w[i].flags));
        CHECKF(o.count == strlen(w[i].want) && !strcmp(o.data, w[i].want), "%u: [%s]", i, o.data);
        o.count = 0;
        CHECK(ini_put_n_ex(&o, "K", w[i].v, (u32)strlen(w[i].v), w[i].flags) && !strcmp(o.data, w[i].want));
        if (!w[i].flags) {
            o.count = 0;
            CHECK(ini_put(&o, "K", w[i].v) && !strcmp(o.data, w[i].want));
        }
    }
    // Null value, ini_put_n prefix, numbers, bool, comment, verbatim.
    o.count = 0;
    CHECK(ini_put(&o, "N", nullptr) && ini_put_ex(&o, "M", nullptr, INI_QUOTES_VERBATIM));
    CHECK(ini_put_n(&o, "P", "prefix-rest", 6) && ini_put_n(&o, "Z", "abc", 0));
    CHECK(ini_put_u64(&o, "U", UINT64_MAX) && ini_put_u64(&o, "U0", 0));
    CHECK(ini_put_i64(&o, "I", INT64_MIN) && ini_put_i64(&o, "J", INT64_MAX));
    CHECK(ini_put_bool(&o, "B", false) && ini_put_bool(&o, "C", true));
    CHECK(ini_put_comment(&o, "multi\r\nline ; # \"x\"") && ini_put_comment(&o, ""));
    CHECK(ini_put_verbatim(&o, "V", "  \"keep\" ;as is \\n\r\n") && ini_put_verbatim(&o, "W", nullptr));
    const char* want = "N=\r\nM=\r\nP=prefix\r\nZ=\r\nU=18446744073709551615\r\nU0=0\r\n"
                       "I=-9223372036854775808\r\nJ=9223372036854775807\r\nB=0\r\nC=1\r\n"
                       "; multi  line ; # \"x\"\r\n; \r\nV=  \"keep\" ;as is \\n  \r\nW=\r\n";
    CHECKF(!strcmp(o.data, want), "[%s]", o.data);
    CHECK(o.data[o.count] == 0 && o.count == strlen(want));
    // A section name that is empty, and names with CR / LF.
    o.count = 0;
    CHECK(ini_put_section(&o, "") && ini_put_section(&o, nullptr) && !strcmp(o.data, "[]\r\n\r\n[]\r\n"));
    // Everything written reads back: typed values, INT64_MIN included.
    o.count = 0;
    CHECK(ini_put_i64(&o, "I", INT64_MIN) && ini_put_u64(&o, "U", UINT64_MAX) && ini_put_bool(&o, "B", true));
    IniDoc d = {};
    CHECK(ini_parse(&d, o.data, o.count));
    CHECK(ini_get_i64(&d, 0, "I", 0, INT64_MIN, INT64_MAX) == INT64_MIN);
    CHECK(ini_get_u64(&d, 0, "U", 0) == UINT64_MAX && ini_get_bool(&d, 0, "B", false));
    ini_free(&d);
    vec_free(&o);
}

TEST(test_ini_more_f32, "text: ini_put_f32 writes the shortest text that reads back as the same f32") {
    struct F { f32 v; const char* want; };
    static const F f[] = { { 0.0f, "0" }, { 1.0f, "1" }, { -1.0f, "-1" }, { 0.1f, "0.1" }, { 13.37f, "13.37" },
                           { 1e10f, "1e+10" }, { 1.0f / 3.0f, "0.33333334" }, { 123456.0f, "123456" },
                           { 16777216.0f, "16777216" }, { 1e-7f, "1e-07" } };
    Vec<char> o = {};
    IniDoc d = {};
    for (u32 i = 0; i < ARRAY_COUNT(f); ++i) {
        o.count = 0;
        CHECK(ini_put_f32(&o, "F", f[i].v));
        char want[64];
        snprintf(want, sizeof(want), "F=%s\r\n", f[i].want);
        CHECKF(!strcmp(o.data, want), "%u: %s", i, o.data);
    }
    // -0 keeps its sign; FLT_MIN / denormals read back; FLT_MAX writes but is rejected by the |x| < 1e30 rule.
    o.count = 0;
    CHECK(ini_put_f32(&o, "Z", -0.0f) && !strcmp(o.data, "Z=-0\r\n"));
    const f32 vals[] = { FLT_MIN, 1e-40f, 9.99e29f, -9.99e29f, 3.14159274f, 0.3f, 1.17549435e-38f };
    for (u32 i = 0; i < ARRAY_COUNT(vals); ++i) {
        o.count = 0;
        CHECK(ini_put_f32(&o, "F", vals[i]) && ini_parse(&d, o.data, o.count));
        CHECKF(ini_get_f32(&d, 0, "F", 7, -FLT_MAX, FLT_MAX) == vals[i], "%u: %s", i, o.data);
    }
    o.count = 0;
    CHECK(ini_put_f32(&o, "F", FLT_MAX) && ini_parse(&d, o.data, o.count));
    CHECK(ini_get_f32(&d, 0, "F", 7, -FLT_MAX, FLT_MAX) == 7);
    // NaN / infinity: written (some text), never read back as numbers.
    o.count = 0;
    const f32 inf = FLT_MAX * 2.0f;
    CHECK(ini_put_f32(&o, "N", inf - inf) && ini_put_f32(&o, "I", inf) && ini_parse(&d, o.data, o.count));
    CHECK(ini_get_f32(&d, 0, "N", 5, -10, 10) == 5 && ini_get_f32(&d, 0, "I", 5, -10, 10) == 5);
    ini_free(&d);
    vec_free(&o);
}

TEST(test_ini_more_roundtrip_bytes, "text: ini every byte value round trips through each writer / reader pair") {
    struct Pair { u32 wflags; IniDialect rd; bool crlf_ok; };
    const Pair pairs[] = {
        { 0, { 0, 0 }, true },
        { INI_TRAILING_COMMENTS, { INI_TRAILING_COMMENTS, 0 }, true },
        { INI_QUOTES_VERBATIM, { INI_QUOTES_VERBATIM, 0 }, false },
        { INI_TRAILING_COMMENTS | INI_QUOTES_VERBATIM, { INI_TRAILING_COMMENTS | INI_QUOTES_VERBATIM, 0 }, false },
    };
    Vec<char> o = {};
    IniDoc d = {};
    for (u32 p = 0; p < ARRAY_COUNT(pairs); ++p) {
        for (u32 c = 1; c < 256; ++c) {
            if (!pairs[p].crlf_ok && (c == '\r' || c == '\n')) continue;
            const char b = (char)c;
            char vals[6][8] = {};
            vals[0][0] = b;
            vals[1][0] = 'x'; vals[1][1] = b; vals[1][2] = 'y';
            vals[2][0] = b; vals[2][1] = b;
            vals[3][0] = 'x'; vals[3][1] = ' '; vals[3][2] = b;
            vals[4][0] = b; vals[4][1] = ' '; vals[4][2] = 'x';
            vals[5][0] = '"'; vals[5][1] = b; vals[5][2] = '"';
            o.count = 0;
            CHECK(ini_put_section(&o, "S"));
            for (u32 i = 0; i < 6; ++i) CHECK(ini_put_ex(&o, "K", vals[i], pairs[p].wflags));
            CHECK(ini_parse_ex(&d, o.data, o.count, &pairs[p].rd));
            u32 i = 0;
            for (u32 e = ini_next(&d, 0, "K"); e != INI_NONE; e = ini_next(&d, 0, "K", e), ++i)
                CHECKF(i < 6 && !strcmp(ini_value(&d, e), vals[i]), "pair %u byte %02x value %u: [%s]", p, c, i, ini_value(&d, e));
            CHECKF(i == 6, "pair %u byte %02x: %u values", p, c, i);
        }
    }
    ini_free(&d);
    vec_free(&o);
}
