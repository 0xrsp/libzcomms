// UTF-8 decode / clean (zc/text.h), FNV (zc/fnv.h).
#include "zc/test.h"
#include "zc/fnv.h"
#include "zc/hashmap.h"
#include "zc/text.h"
#include <string.h>

TEST(test_text_clean, "text: clean drops controls, bidi / format characters and invalid UTF-8") {
    char out[64];
    CHECK(text_clean(out, sizeof(out), "cmd.exe") == 7 && !strcmp(out, "cmd.exe"));
    CHECK(text_clean(out, sizeof(out), "a\x1b[31mb\x07\x7f") == 6 && !strcmp(out, "a[31mb"));
    CHECK(text_clean(out, sizeof(out), "a\xC2\x9B" "b") == 2 && !strcmp(out, "ab"));                   // C1
    CHECK(text_clean(out, sizeof(out), "x\xE2\x80\xAE" "exe.dmc") == 8 && !strcmp(out, "xexe.dmc"));  // RLO
    CHECK(text_clean(out, sizeof(out), "\xE2\x81\xA6" "a\xE2\x81\xA9") == 1 && !strcmp(out, "a"));    // isolates
    CHECK(text_clean(out, sizeof(out), "a\xE2\x80\x8E\xE2\x80\x8F\xD8\x9C" "b") == 2);                // LRM RLM ALM
    CHECK(text_clean(out, sizeof(out), "\xEF\xBB\xBF" "a\xE2\x80\x8B" "b") == 2);                     // BOM, ZWSP
    CHECK(text_clean(out, sizeof(out), "a\xF3\xA0\x80\x81" "b") == 2);                                // tag char
    CHECK(text_clean(out, sizeof(out), "a\xFF\xC3" "b\xED\xA0\x80" "c") == 3 && !strcmp(out, "abc")); // invalid
    CHECK(text_clean(out, sizeof(out), "caf\xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80") == 14);           // kept
    CHECK(text_clean(out, sizeof(out), "\xEF\xBF\xBD") == 3);       // a literal U+FFFD is valid text
    char small[5];
    CHECK(text_clean(small, sizeof(small), "ab\xE2\x82\xAC") == 2 && !strcmp(small, "ab"));   // whole sequences only
    CHECK(text_clean(small, sizeof(small), nullptr) == 0 && small[0] == 0);
    CHECK(text_clean(small, 0, "x") == 0);
}

TEST(test_text_utf8_decode, "text: utf8 decode rejects overlong, surrogate, out-of-range, truncated") {
    u32 cp;
    CHECK(text_utf8_decode("A", &cp) == 1 && cp == 'A');
    CHECK(text_utf8_decode("\xC3\xA9", &cp) == 2 && cp == 0xE9);
    CHECK(text_utf8_decode("\xE2\x82\xAC", &cp) == 3 && cp == 0x20AC);
    CHECK(text_utf8_decode("\xF0\x9F\x98\x80", &cp) == 4 && cp == 0x1F600);
    CHECK(text_utf8_decode("\xC0\xAF", &cp) == 1 && cp == 0xFFFD);      // overlong '/'
    CHECK(text_utf8_decode("\xE0\x80\xAF", &cp) == 1 && cp == 0xFFFD);  // overlong 3-byte
    CHECK(text_utf8_decode("\xED\xA0\x80", &cp) == 1 && cp == 0xFFFD);  // surrogate
    CHECK(text_utf8_decode("\xF4\x90\x80\x80", &cp) == 1 && cp == 0xFFFD);
    CHECK(text_utf8_decode("\xE2\x82", &cp) == 1 && cp == 0xFFFD);      // truncated at the NUL
    CHECK(text_utf8_decode("\x80", &cp) == 1 && cp == 0xFFFD);
    CHECK(text_is_hidden_control(0) && text_is_hidden_control(0x9F) && text_is_hidden_control(0x2066));
    CHECK(text_is_hidden_control(0x1D173) && text_is_hidden_control(0xE007F) && text_is_hidden_control(0xFFF9));
    CHECK(!text_is_hidden_control(' ') && !text_is_hidden_control(0xA0) && !text_is_hidden_control(0x1F600));
}

TEST(test_fnv_vectors, "text: fnv1a 32 / 64 reference vectors, seeds, strings, mix") {
    CHECK(fnv1a32("", 0) == 0x811C9DC5u);
    CHECK(fnv1a32("a", 1) == 0xE40C292Cu);
    CHECK(fnv1a32("foobar", 6) == 0xBF9CF968u);
    CHECK(fnv1a64("", 0) == 0xCBF29CE484222325ull);
    CHECK(fnv1a64("a", 1) == 0xAF63DC4C8601EC8Cull);
    CHECK(fnv1a64("foobar", 6) == 0x85944171F73967E8ull);
    // multi-acc-ade's on-disk ids.
    CHECK(hash_fnv1a64("", 0) == 0xCBF29CE484222325ull && hash_fnv1a64("a", 1) == 0xAF63DC4C8601EC8Cull);
    // Continuation through the seed.
    CHECK(fnv1a64_seed("bar", 3, fnv1a64("foo", 3)) == fnv1a64("foobar", 6));
    CHECK(fnv1a32_seed("bar", 3, fnv1a32("foo", 3)) == fnv1a32("foobar", 6));
    CHECK(fnv1a32_str("foobar") == 0xBF9CF968u && fnv1a64_str("foobar") == 0x85944171F73967E8ull);
    CHECK(fnv1a32_str("FooBar", FNV1A32_BASIS, true) == 0xBF9CF968u);
    CHECK(fnv1a64_str("FOOBAR", FNV1A64_BASIS, true) == 0x85944171F73967E8ull);
    CHECK(fnv1a32_str("x", 0x268C190Au) != fnv1a32_str("x"));
    CHECK(fnv1a32_str(nullptr) == FNV1A32_BASIS);
    // hash64 (core) is FNV-1a + avalanche: different from plain FNV.
    CHECK(hash64("a", 1) != fnv1a64("a", 1));
    // splitmix64: the first output of a zero-seeded generator.
    CHECK(hash_mix64(0) == 0);
    CHECK(hash_mix64(0x9E3779B97F4A7C15ull) == 0xE220A8397B1DCDAFull);
    CHECK(hash_combine64(1, 2) != hash_combine64(2, 1));
}
