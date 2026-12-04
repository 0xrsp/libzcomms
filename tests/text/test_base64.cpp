// Base64 (zc/base64.h).
#include "zc/test.h"
#include "zc/base64.h"
#include <string.h>

static u32 dec(const char* s, u32 flags, u8* out, u32 cap) { return base64_decode_buf(out, cap, s, (u32)strlen(s), flags); }

TEST(test_b64_rfc_vectors, "text: base64 RFC 4648 vectors, standard / url, padded / not") {
    const char* plain[] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
    const char* std[] = { "", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy" };
    const char* nopad[] = { "", "Zg", "Zm8", "Zm9v", "Zm9vYg", "Zm9vYmE", "Zm9vYmFy" };
    char b[64];
    u8 d[64];
    for (u32 i = 0; i < ARRAY_COUNT(plain); ++i) {
        const u32 n = (u32)strlen(plain[i]);
        CHECKF(base64_encode_buf(b, sizeof(b), plain[i], n, 0) == strlen(std[i]) && !strcmp(b, std[i]), "%u: %s", i, b);
        CHECK(base64_encoded_len(n, 0) == strlen(std[i]));
        CHECK(base64_encode_buf(b, sizeof(b), plain[i], n, B64_NO_PAD) == strlen(nopad[i]) && !strcmp(b, nopad[i]));
        CHECK(base64_encoded_len(n, B64_NO_PAD) == strlen(nopad[i]));
        CHECK(dec(std[i], 0, d, sizeof(d)) == n && !memcmp(d, plain[i], n));
        CHECK(dec(nopad[i], 0, d, sizeof(d)) == n && !memcmp(d, plain[i], n));
        CHECK(dec(std[i], B64_PAD_REQUIRED | B64_STRICT_BITS, d, sizeof(d)) == n);
    }
    const u8 bin[] = { 0xFB, 0xFF, 0xBF };
    CHECK(base64_encode_buf(b, sizeof(b), bin, 3, 0) == 4 && !strcmp(b, "+/+/"));
    CHECK(base64_encode_buf(b, sizeof(b), bin, 3, B64_URL) == 4 && !strcmp(b, "-_-_"));
    CHECK(dec("+/+/", 0, d, sizeof(d)) == 3 && !memcmp(d, bin, 3));
    CHECK(dec("-_-_", 0, d, sizeof(d)) == B64_ERROR);                  // url chars in standard mode
    CHECK(dec("-_-_", B64_URL, d, sizeof(d)) == 3);
    CHECK(dec("+/+/", B64_URL, d, sizeof(d)) == B64_ERROR);
    CHECK(dec("+/-_", B64_ANY_ALPHABET, d, sizeof(d)) == 3);
    CHECK(base64_encode_buf(b, 4, "foo", 3, 0) == 0 && b[0] == 0);   // no room for the NUL
    CHECK(base64_encode_buf(b, 0, "foo", 3, 0) == 0);
}

TEST(test_b64_decode_rules, "text: base64 decode padding / whitespace / strict / lenient rules") {
    u8 d[64];
    CHECK(dec("Zg=", 0, d, sizeof(d)) == B64_ERROR);                   // pad doesn't complete the group
    CHECK(dec("Zg===", 0, d, sizeof(d)) == B64_ERROR);
    CHECK(dec("Zg===", B64_PAD_ANY, d, sizeof(d)) == 1);
    CHECK(dec("Zm9v=", 0, d, sizeof(d)) == B64_ERROR);
    CHECK(dec("Zg==Zg==", 0, d, sizeof(d)) == B64_ERROR);              // data after padding
    CHECK(dec("Z", 0, d, sizeof(d)) == B64_ERROR);                     // dangling
    CHECK(dec("Zm9vY", B64_IGNORE_DANGLING, d, sizeof(d)) == 3);
    CHECK(dec("Zg", B64_PAD_REQUIRED, d, sizeof(d)) == B64_ERROR);
    CHECK(dec("Zh==", 0, d, sizeof(d)) == 1 && d[0] == 'f');           // non-zero unused bits: accepted by default
    CHECK(dec("Zh==", B64_STRICT_BITS, d, sizeof(d)) == B64_ERROR);
    CHECK(dec("Zm9=", B64_STRICT_BITS, d, sizeof(d)) == B64_ERROR);
    CHECK(dec("Zm8=", B64_STRICT_BITS, d, sizeof(d)) == 2);
    CHECK(dec("Zm9v\r\nYmFy", 0, d, sizeof(d)) == B64_ERROR);
    CHECK(dec(" Zm9v\r\n\tYmFy ", B64_SKIP_SPACE, d, sizeof(d)) == 6 && !memcmp(d, "foobar", 6));
    CHECK(dec("Zm9vYg==\n", B64_SKIP_SPACE, d, sizeof(d)) == 4);
    CHECK(dec("Zm9vYg==trailing junk", B64_STOP_AT_PAD, d, sizeof(d)) == 4);
    CHECK(dec("Zm9vYg!!!", 0, d, sizeof(d)) == B64_ERROR);
    CHECK(dec("Zm9vYg!!!", B64_STOP_AT_INVALID, d, sizeof(d)) == 4);
    CHECK(dec("Zm9vYmFy", 0, d, 5) == B64_ERROR);                      // no room
    CHECK(dec("Zm9vYmFy", B64_TRUNCATE, d, 5) == 5 && !memcmp(d, "fooba", 5));
    CHECK(dec("", 0, d, 0) == 0);
    CHECK(dec("====", B64_PAD_ANY, d, sizeof(d)) == 0);
    // Peregrine's sourcemap / wasm-in-JS decoders.
    const u32 sourcemap = B64_SKIP_SPACE | B64_STOP_AT_PAD | B64_IGNORE_DANGLING;
    CHECK(dec("AGFz\nbQ==", sourcemap, d, sizeof(d)) == 4 && !memcmp(d, "\0asm", 4));
    CHECK(dec("AGFzbQ-_", sourcemap, d, sizeof(d)) == B64_ERROR);
    const u32 wasm_js = B64_ANY_ALPHABET | B64_SKIP_SPACE | B64_STOP_AT_PAD | B64_STOP_AT_INVALID | B64_IGNORE_DANGLING | B64_TRUNCATE;
    CHECK(dec("AGFzbQ\",x", wasm_js, d, sizeof(d)) == 4);
}

TEST(test_b64_vec, "text: base64 encode / decode append to Vec, round trips") {
    Vec<char> e = {};
    Vec<u8> d = {};
    CHECK(base64_encode_append(&e, "data:", 0, 0) && e.count == 0 && e.data && e.data[0] == 0);
    for (u32 n = 0; n < 300; ++n) {
        u8 src[300];
        for (u32 i = 0; i < n; ++i) src[i] = (u8)(i * 37 + n);
        for (u32 f = 0; f < 4; ++f) {
            const u32 flags = (f & 1 ? B64_URL : 0) | (f & 2 ? B64_NO_PAD : 0);
            e.count = 0;
            d.count = 0;
            CHECK(base64_encode_append(&e, src, n, flags));
            CHECK(e.count == base64_encoded_len(n, flags) && e.data[e.count] == 0);
            CHECK(base64_decode_append(&d, e.data, e.count, flags | B64_STRICT_BITS));
            CHECKF(d.count == n && (!n || !memcmp(d.data, src, n)), "n %u flags %u", n, flags);
        }
    }
    // Appends after existing contents.
    e.count = 0;
    CHECK(base64_encode_append(&e, "ab", 2, 0) && base64_encode_append(&e, "c", 1, 0) && !strcmp(e.data, "YWI=Yw=="));
    d.count = 0;
    CHECK(base64_decode_append(&d, "YWI=", 4, 0) && base64_decode_append(&d, "Yw", 2, 0) && d.count == 3);
    CHECK(!base64_decode_append(&d, "!!", 2, 0) && d.count == 3);
    vec_free(&e);
    vec_free(&d);
}

TEST(test_b64_legacy, "text: base64_encode / base64url_encode / base64url_decode keep their behaviour") {
    char b[64];
    CHECK(base64url_encode(b, sizeof(b), "", 0) == 0 && b[0] == 0);
    CHECK(base64url_encode(b, sizeof(b), "f", 1) == 2 && !strcmp(b, "Zg"));
    CHECK(base64url_encode(b, sizeof(b), "fo", 2) == 3 && !strcmp(b, "Zm8"));
    CHECK(base64url_encode(b, sizeof(b), "foo", 3) == 4 && !strcmp(b, "Zm9v"));
    CHECK(base64url_encode(b, sizeof(b), "foob", 4) == 6 && !strcmp(b, "Zm9vYg"));
    const u8 bin[] = { 0xFB, 0xFF, 0xBF };
    CHECK(base64url_encode(b, sizeof(b), bin, 3) == 4 && !strcmp(b, "-_-_"));
    CHECK(base64url_encode(b, 4, "foo", 3) == 0 && b[0] == 0);       // no room for the NUL
    u8 d[16];
    CHECK(base64url_decode(d, sizeof(d), "-_-_", 4) == 3 && !memcmp(d, bin, 3));
    CHECK(base64url_decode(d, sizeof(d), "+/+/", 4) == 3 && !memcmp(d, bin, 3));
    CHECK(base64url_decode(d, sizeof(d), "Zm9vYg==", 8) == 4 && !memcmp(d, "foob", 4));
    CHECK(base64url_decode(d, sizeof(d), "Zm9vYg", 6) == 4);
    CHECK(base64url_decode(d, sizeof(d), "Zm9vYg===", 9) == 4);
    CHECK(base64url_decode(d, sizeof(d), "Zm9v!g", 6) == ~0u);
    CHECK(base64url_decode(d, sizeof(d), "Z", 1) == ~0u);
    CHECK(base64url_decode(d, sizeof(d), "Zm=9", 4) == ~0u);
    CHECK(base64url_decode(d, 2, "Zm9v", 4) == ~0u);
    CHECK(base64url_decode(d, sizeof(d), "Zm9v Yg", 7) == ~0u);
    Vec<char> v = {};
    const char png[] = "\x89PNG\r\n\x1a\n0123456789";
    base64_encode(png, sizeof(png) - 1, &v);
    CHECK(v.data && !strcmp(v.data, "iVBORw0KGgowMTIzNDU2Nzg5") && v.count == 24);
    base64_encode("f", 1, &v);          // replaces
    CHECK(!strcmp(v.data, "Zg==") && v.count == 4);
    base64_encode("", 0, &v);
    CHECK(v.count == 0 && v.data[0] == 0);
    vec_free(&v);
}
