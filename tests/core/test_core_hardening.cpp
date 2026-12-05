// Regression tests for the core security review: aliasing appends, JSON key / number strictness, writer depth,
// truncating converters.
#include "zc/test.h"
#include "zc/json.h"
#include "zc/str.h"
#include "zc/strpool.h"
#include "zc/vec.h"
#include <string.h>

TEST(test_vec_append_self, "core: vec_append / buf_append / strpool_add from their own storage survive a realloc") {
    Vec<u32> v = {};
    for (u32 i = 0; i < 64; ++i) CHECK(vec_push(&v, i));
    CHECK(v.count == v.cap);                        // the next append reallocates
    CHECK(vec_append(&v, v.data, 64));
    bool same = v.count == 128;
    for (u32 i = 0; i < 64 && same; ++i) same = v.data[i] == i && v.data[64 + i] == i;
    CHECK(same);
    vec_free(&v);

    Vec<char> b = {};
    char line[64];
    memset(line, 'x', 63);
    line[63] = 0;
    buf_append(&b, line, 63);
    CHECK(b.count == 63 && b.cap == 64);
    buf_append(&b, b.data, 63);
    CHECK(b.count == 126 && strspn(b.data, "x") == 126 && b.data[126] == 0);
    vec_free(&b);

    StrPool p;
    CHECK(strpool_init(&p));
    static char big[3001];
    memset(big, 'q', 3000);
    const u32 a = strpool_add(&p, big);
    CHECK(a && p.cap == 4096);
    const u32 c = strpool_add(&p, strpool_get(&p, a));     // needs more than 4096 bytes: the pool moves
    CHECK(c && !strcmp(strpool_get(&p, c), big));
    strpool_free(&p);
}

TEST(test_json_key_nul, "core: json_get matches whole keys only (an embedded \\u0000 is not a shorter key)") {
    JsonDoc d = {};
    const char* text = "{\"a\\u0000b\":1,\"a\":2,\"\":3}";
    CHECKF(json_parse(&d, text, (u32)strlen(text)), "%s", d.err);
    u64 v = 0;
    CHECK(json_u64(&d, json_get(&d, 0, "a"), &v) && v == 2);
    CHECK(json_u64(&d, json_get(&d, 0, ""), &v) && v == 3);
    CHECK(json_get(&d, 0, "ab") == JSON_NONE);
    CHECK(json_node(&d, json_node(&d, 0)->first)->klen == 3);
    CHECK(!strcmp(json_key(&d, 999), ""));        // out of range: no read past the table
    json_free(&d);
}

TEST(test_json_u64_strict, "core: json_u64 rejects signs, blanks, overflow and embedded NULs") {
    JsonDoc d = {};
    const char* text =
        "[\" 5\",\"-1\",\" -1\",\"+5\",\"0x-1\",\"0x\",\"18446744073709551616\",\"12\\u0000\",99999999999999999999,"
        "\"18446744073709551615\",\"0x10\",\"0XfF\",7,\"\"]";
    CHECKF(json_parse(&d, text, (u32)strlen(text)), "%s", d.err);
    u32 n = json_node(&d, 0)->first;
    u64 v = 0;
    for (u32 i = 0; i < 9; ++i, n = json_node(&d, n)->next) CHECKF(!json_u64(&d, n, &v), "item %u accepted", i);
    CHECK(json_u64(&d, n, &v) && v == ~0ull);
    n = json_node(&d, n)->next;
    CHECK(json_u64(&d, n, &v) && v == 16);
    n = json_node(&d, n)->next;
    CHECK(json_u64(&d, n, &v) && v == 255);
    n = json_node(&d, n)->next;
    CHECK(json_u64(&d, n, &v) && v == 7);
    n = json_node(&d, n)->next;
    CHECK(!json_u64(&d, n, &v));
    json_free(&d);
}

TEST(test_json_writer_deep, "core: json writer keeps commas deeper than its comma table") {
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    for (u32 i = 0; i < 70; ++i) jw_arr_begin(&w);
    jw_u64(&w, 1);
    jw_u64(&w, 2);
    jw_arr_end(&w);
    jw_u64(&w, 3);
    for (u32 i = 0; i < 69; ++i) jw_arr_end(&w);
    CHECKF(out.data && strstr(out.data, "[[1,2],3]"), "%s", out.data ? out.data : "");
    vec_free(&out);
}

TEST(test_path_nt_prefix, "core: path_is_network treats the \\??\\ NT prefix as possibly remote") {
    CHECK(path_is_network("\\??\\UNC\\srv\\share\\x"));
    CHECK(path_is_network("\\??\\C:\\x"));
    CHECK(!path_is_absolute("\\??\\C:\\x"));
    CHECK(!path_is_network("\\?x") && !path_is_network("\\"));
}

TEST(test_str_trunc_cap, "core: truncating converters never copy more than the converted text") {
    // A cap above INT_MAX makes the first Win32 call fail without being short: only the real length is written.
    char u[16];
    memset(u, 'z', sizeof(u));
    CHECK(utf8_from_wide_trunc(u, 0x80000000u, L"abc") == 3 && !strcmp(u, "abc") && u[4] == 'z');
    wchar_t w[16];
    for (u32 i = 0; i < 16; ++i) w[i] = L'z';
    CHECK(wide_from_utf8_trunc(w, 0x80000000u, "abc") == 3 && !wcscmp(w, L"abc") && w[4] == L'z');
}

TEST(test_json_lone_surrogates, "core: json \\u escapes: lone surrogate halves become U+FFFD, the next escape stays") {
    JsonDoc d = {};
    const char* s = "\"\\ud800\\u0041\"";       // lone high half: U+FFFD, and the next escape is still a character
    CHECK(json_parse(&d, s, (u32)strlen(s)) && !strcmp(json_str(&d, 0), "\xEF\xBF\xBD" "A"));
    s = "\"\\ud800\\ud800\\udc00\"";            // high, high, low: the second high half is taken as the partner, then a lone low half: 3 x U+FFFD
    CHECK(json_parse(&d, s, (u32)strlen(s)) && !strcmp(json_str(&d, 0), "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"));
    s = "\"\\udc00x\"";
    CHECK(json_parse(&d, s, (u32)strlen(s)) && !strcmp(json_str(&d, 0), "\xEF\xBF\xBDx"));
    s = "\"\\ud800\"";
    CHECK(json_parse(&d, s, (u32)strlen(s)) && !strcmp(json_str(&d, 0), "\xEF\xBF\xBD"));
    s = "\"\\ud83d\\ude00\"";
    CHECK(json_parse(&d, s, (u32)strlen(s)) && !strcmp(json_str(&d, 0), "\xF0\x9F\x98\x80"));
    s = "\"\\ud800\\u00";
    CHECK(!json_parse(&d, s, (u32)strlen(s)));
    json_free(&d);
}

TEST(test_json_node_cap, "core: json documents with more than JSON_MAX_NODES values fail cleanly") {
    // "[[],[],...]" with JSON_MAX_NODES - 1 children: exactly JSON_MAX_NODES nodes (cheap to parse: no numbers).
    const u32 kids = JSON_MAX_NODES - 1;
    Vec<char> s = {};
    CHECK(vec_reserve(&s, kids * 3 + 8));
    s.data[s.count++] = '[';
    for (u32 i = 0; i < kids; ++i) {
        s.data[s.count++] = '[';
        s.data[s.count++] = ']';
        s.data[s.count++] = ',';
    }
    s.data[s.count - 1] = ']';
    JsonDoc d = {};
    CHECKF(json_parse(&d, s.data, s.count), "%s", d.err);
    CHECK(d.nodes.count == JSON_MAX_NODES && d.nodes.data[0].count == kids);
    // One value more: rejected like malformed input, the table never grows past the cap.
    memcpy(s.data + s.count - 1, ",[]]", 4);
    s.count += 3;
    CHECK(!json_parse(&d, s.data, s.count));
    CHECKF(strstr(d.err, "too many values") != nullptr, "%s", d.err);
    CHECK(d.nodes.cap <= JSON_MAX_NODES);
    CHECK(json_parse(&d, "[1,{\"a\":2}]", 11) && d.nodes.count == 4);       // still usable
    json_free(&d);
    vec_free(&s);
}
