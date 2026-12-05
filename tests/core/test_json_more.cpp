// JSON reader / writer edge cases: every public function of zc/json.h and the branches of src/core/json.cpp.
#include "zc/test.h"
#include "zc/json.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// Parses a copy of s[0..len) held in an exactly-sized heap block that is scribbled over and freed right after the
// parse: an overread past `len` or a document still pointing into its input shows up.
bool parse_n(JsonDoc* d, const char* s, u32 len) {
    char* copy = (char*)malloc(len ? len : 1);
    if (!copy) return false;
    if (len) memcpy(copy, s, len);
    const bool ok = json_parse(d, copy, len);
    memset(copy, 0xA5, len ? len : 1);
    free(copy);
    return ok;
}

bool fails_with(JsonDoc* d, const char* s, u32 len, const char* err) { return !parse_n(d, s, len) && !strcmp(d->err, err); }

// String / number node whose text is exactly s[0..len) (NUL-terminated in strs).
bool text_is(const JsonDoc* d, u32 n, const char* s, u32 len) {
    const JsonNode* x = json_node(d, n);
    return x && (x->kind == JSON_STRING || x->kind == JSON_NUMBER) && x->len == len &&
           !memcmp(d->strs.data + x->str, s, len) && d->strs.data[x->str + len] == 0;
}

bool out_is(const Vec<char>* v, const char* s, u32 len) {
    if (v->count != len || (len && memcmp(v->data, s, len))) return false;
    return !v->data || v->data[v->count] == 0;      // the writer keeps the buffer NUL-terminated
}

u32 child(const JsonDoc* d, u32 n, u32 i) {
    u32 c = json_node(d, n) ? json_node(d, n)->first : JSON_NONE;
    while (i-- && c != JSON_NONE) c = json_node(d, c)->next;
    return c;
}

void push_n(Vec<char>* v, const char* s, u32 times) {
    for (u32 i = 0; i < times; ++i) buf_append(v, s, (u32)strlen(s));
}

}  // namespace

// Literals with embedded NULs keep their full length.
#define LIT(s) (s), (u32)(sizeof(s) - 1)
#define PARSE(d, s) parse_n((d), LIT(s))
#define FAILS(d, s, e) fails_with((d), LIT(s), (e))
#define TEXT_IS(d, n, s) text_is((d), (n), LIT(s))
#define OUT_IS(v, s) out_is((v), LIT(s))
#define R3 "\xEF\xBF\xBD"       // U+FFFD

// ---- reader ----

TEST(test_json_more_literals, "core: json parse: literals, whitespace, empty input, trailing bytes, NULs") {
    JsonDoc d = {};
    CHECK(PARSE(&d, "true") && json_kind(&d, 0) == JSON_TRUE && d.nodes.count == 1 && !d.err[0]);
    CHECK(PARSE(&d, "false") && json_kind(&d, 0) == JSON_FALSE && d.nodes.count == 1);
    CHECK(PARSE(&d, "null") && json_kind(&d, 0) == JSON_NULL && d.nodes.count == 1);
    CHECK(PARSE(&d, " \t\r\n null \t\r\n "));
    CHECK(PARSE(&d, " \t\r\n[ 1 ,\t2\n,\r\"x\" ] \n") && json_node(&d, 0)->count == 3);
    CHECK(PARSE(&d, "{ \"a\" : 1 , \"b\"\n:\n[ ] }") && json_node(&d, 0)->count == 2);
    CHECK(PARSE(&d, "[true,false,null]") && json_kind(&d, 1) == JSON_TRUE && json_kind(&d, 2) == JSON_FALSE &&
          json_kind(&d, 3) == JSON_NULL);

    CHECKF(FAILS(&d, "", "unexpected end at offset 0"), "%s", d.err);
    CHECK(!json_parse(&d, nullptr, 0) && !strcmp(d.err, "unexpected end at offset 0"));
    CHECKF(FAILS(&d, " \t\r\n", "unexpected end at offset 4"), "%s", d.err);

    // Literals are matched by length, never past the end of the input.
    const char* const bad_words[] = { "tru", "t", "nul", "n", "fals", "f", "True", "NULL", "nil", "undefined", "+" };
    for (const char* w : bad_words) CHECKF(fails_with(&d, w, (u32)strlen(w), "unexpected character at offset 0"), "%s: %s", w, d.err);
    CHECK(fails_with(&d, "null", 2, "unexpected character at offset 0"));
    CHECK(fails_with(&d, "true", 3, "unexpected character at offset 0"));
    CHECK(fails_with(&d, "[1, 2]", 4, "unexpected end at offset 4"));

    const char* const trailing[] = { "truefalse", "nullnull", "null x", "1 2", "[] []", "{}}", "[1]]", "\"a\"\"b\"", "0x10", "1_0", "1.5.2", "true,", "\"a\" :" };
    for (const char* t : trailing) CHECKF(fails_with(&d, t, (u32)strlen(t), "trailing characters after the value"), "%s: %s", t, d.err);

    // Whitespace is only space, tab, LF and CR: form feed, vertical tab, NBSP and a BOM are errors.
    CHECKF(FAILS(&d, "\f1", "unexpected character at offset 0"), "%s", d.err);
    CHECKF(FAILS(&d, "1\v", "trailing characters after the value"), "%s", d.err);
    CHECKF(FAILS(&d, "\xC2\xA0" "1", "unexpected character at offset 0"), "%s", d.err);
    CHECKF(FAILS(&d, "\xEF\xBB\xBF{}", "unexpected character at offset 0"), "%s", d.err);
    CHECKF(FAILS(&d, "[1,\f2]", "unexpected character at offset 3"), "%s", d.err);

    // The input is length-based: NUL bytes are ordinary (invalid) characters, never an end marker.
    CHECKF(FAILS(&d, "\0", "unexpected character at offset 0"), "%s", d.err);
    CHECKF(FAILS(&d, "1\0", "trailing characters after the value"), "%s", d.err);
    CHECKF(FAILS(&d, "[1]\0", "trailing characters after the value"), "%s", d.err);
    CHECKF(FAILS(&d, "[1\0]", "expected ',' or ']' at offset 2"), "%s", d.err);
    CHECKF(FAILS(&d, "{\"a\"\0:1}", "expected ':' at offset 4"), "%s", d.err);
    CHECKF(FAILS(&d, "\"a\0b\"", "control character in string at offset 2"), "%s", d.err);
    CHECKF(FAILS(&d, "nu\0l", "unexpected character at offset 0"), "%s", d.err);
    json_free(&d);
}

TEST(test_json_more_numbers, "core: json parse: numbers (grammar, -0, exponents, overflow, length cap, leading zeros)") {
    JsonDoc d = {};
    struct Case { const char* text; f64 v; };
    const Case ok[] = {
        { "0", 0.0 }, { "-0", -0.0 }, { "1", 1.0 }, { "-1", -1.0 }, { "12345", 12345.0 }, { "1.5", 1.5 },
        { "-1.25", -1.25 }, { "1e3", 1000.0 }, { "1E3", 1000.0 }, { "1e+3", 1000.0 }, { "1e-3", 0.001 },
        { "2.5E-1", 0.25 }, { "0.0", 0.0 }, { "0e0", 0.0 }, { "-0.0e-0", -0.0 }, { "1e0001", 10.0 },
        { "9007199254740993", 9007199254740992.0 },     // text keeps the digits a double can't hold
        { "123456789012345678901234567890", 123456789012345678901234567890.0 },
        { "1.7976931348623157e308", 1.7976931348623157e308 }, { "4.9406564584124654e-324", 4.9406564584124654e-324 },
        // Lenient: leading zeros (RFC 8259 forbids them) are read as decimal, the text is kept as written.
        { "01", 1.0 }, { "-007", -7.0 }, { "00.5", 0.5 }, { "0123", 123.0 },
    };
    for (const Case& c : ok) {
        const u32 len = (u32)strlen(c.text);
        const bool parsed = parse_n(&d, c.text, len);
        CHECKF(parsed, "%s: %s", c.text, d.err);
        if (!parsed) continue;
        CHECKF(json_kind(&d, 0) == JSON_NUMBER && text_is(&d, 0, c.text, len), "%s", c.text);
        CHECKF(json_node(&d, 0)->num == c.v && signbit(json_node(&d, 0)->num) == signbit(c.v), "%s -> %.17g", c.text, json_node(&d, 0)->num);
        CHECK(!strcmp(json_str(&d, 0), c.text));
    }
    // Out of double range: the text is kept, the value saturates / underflows like strtod.
    CHECK(PARSE(&d, "1e400") && isinf(json_node(&d, 0)->num) && json_node(&d, 0)->num > 0 && TEXT_IS(&d, 0, "1e400"));
    CHECK(PARSE(&d, "-1e400") && isinf(json_node(&d, 0)->num) && json_node(&d, 0)->num < 0);
    CHECK(PARSE(&d, "1e-400") && json_node(&d, 0)->num == 0.0);
    CHECK(PARSE(&d, "123456789e99999999999999999999") && isinf(json_node(&d, 0)->num));

    // Length cap: 64 characters (sign, dot and exponent included); one more fails.
    Vec<char> s = {};
    buf_append(&s, "1", 1);
    push_n(&s, "0", 63);
    CHECKF(parse_n(&d, s.data, s.count) && json_node(&d, 0)->len == 64 && json_node(&d, 0)->num == 1e63, "%s", d.err);
    buf_append(&s, "0", 1);
    CHECKF(fails_with(&d, s.data, s.count, "number too long at offset 65"), "%s", d.err);
    s.count = 0;
    buf_append(&s, "-0.", 3);
    push_n(&s, "1", 61);
    CHECKF(parse_n(&d, s.data, s.count), "%s", d.err);
    s.count = 0;
    buf_append(&s, "[1e", 3);
    push_n(&s, "0", 63);
    buf_append(&s, "]", 1);
    CHECKF(fails_with(&d, s.data, s.count, "number too long at offset 66"), "%s", d.err);
    vec_free(&s);

    struct Bad { const char* text; const char* err; };
    const Bad bad[] = {
        { "-", "bad number at offset 1" }, { "--1", "bad number at offset 1" }, { "-a", "bad number at offset 1" },
        { "- 1", "bad number at offset 1" }, { "-Infinity", "bad number at offset 1" },
        { "1.", "bad number at offset 2" }, { "1.e3", "bad number at offset 2" }, { "1e", "bad number at offset 2" },
        { "1ee3", "bad number at offset 2" }, { "1e+", "bad number at offset 3" }, { "1E-", "bad number at offset 3" },
        { "1e+-3", "bad number at offset 3" }, { "[-]", "bad number at offset 2" }, { "[1.]", "bad number at offset 3" },
        { ".5", "unexpected character at offset 0" }, { "+1", "unexpected character at offset 0" },
        { "NaN", "unexpected character at offset 0" }, { "Infinity", "unexpected character at offset 0" },
        { "1,", "trailing characters after the value" }, { "1.5e3.0", "trailing characters after the value" },
    };
    for (const Bad& b : bad) CHECKF(fails_with(&d, b.text, (u32)strlen(b.text), b.err), "%s: got '%s'", b.text, d.err);
    json_free(&d);
}

TEST(test_json_more_escapes, "core: json parse: simple escapes, bad escapes, unterminated strings") {
    JsonDoc d = {};
    CHECK(PARSE(&d, "\"\"") && json_kind(&d, 0) == JSON_STRING && TEXT_IS(&d, 0, "") && !strcmp(json_str(&d, 0), ""));
    CHECK(PARSE(&d, "\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"") && TEXT_IS(&d, 0, "\"\\/\b\f\n\r\t"));
    CHECK(PARSE(&d, "\"a\\nb\\tc\"") && TEXT_IS(&d, 0, "a\nb\tc"));
    CHECK(PARSE(&d, "\"/ unescaped and \\/ escaped\"") && TEXT_IS(&d, 0, "/ unescaped and / escaped"));
    const char* const bad[] = { "a", "x", "U", "'", "0", "v", " ", "e", "N", "\xC3", "\x01" };
    for (const char* e : bad) {
        char t[8];
        const int n = snprintf(t, sizeof(t), "\"\\%s\"", e);
        CHECKF(fails_with(&d, t, (u32)n, "bad escape at offset 3"), "\\%s: %s", e, d.err);
    }
    CHECKF(FAILS(&d, "\"\\x41\"", "bad escape at offset 3"), "%s", d.err);
    CHECKF(FAILS(&d, "\"\\", "unterminated escape at offset 2"), "%s", d.err);
    CHECKF(FAILS(&d, "\"ab\\", "unterminated escape at offset 4"), "%s", d.err);
    CHECKF(FAILS(&d, "\"", "unterminated string at offset 1"), "%s", d.err);
    CHECKF(FAILS(&d, "\"abc", "unterminated string at offset 4"), "%s", d.err);
    CHECKF(FAILS(&d, "\"abc\\\"", "unterminated string at offset 6"), "%s", d.err);
    CHECKF(FAILS(&d, "[\"a", "unterminated string at offset 3"), "%s", d.err);
    CHECKF(FAILS(&d, "{\"a", "unterminated string at offset 3"), "%s", d.err);
    CHECKF(FAILS(&d, "{\"a\\x\":1}", "bad escape at offset 5"), "%s", d.err);       // keys are strings too
    json_free(&d);
}

TEST(test_json_more_unicode_escapes, "core: json parse: \\u escapes, surrogate pairs and lone halves") {
    JsonDoc d = {};
    struct Case { const char* in; const char* out; u32 out_len; };
#define C(in, out) { in, out, (u32)(sizeof(out) - 1) }
    const Case ok[] = {
        C("\"\\u0041\\u0062\"", "Ab"), C("\"\\u00e9\"", "\xC3\xA9"), C("\"\\u00E9\"", "\xC3\xA9"),
        C("\"\\u0000\"", "\0"), C("\"a\\u0000b\"", "a\0b"), C("\"\\u001f\"", "\x1F"), C("\"\\u007F\"", "\x7F"),
        C("\"\\u0080\"", "\xC2\x80"), C("\"\\u07ff\"", "\xDF\xBF"), C("\"\\u0800\"", "\xE0\xA0\x80"),
        C("\"\\ud7ff\"", "\xED\x9F\xBF"), C("\"\\ue000\"", "\xEE\x80\x80"), C("\"\\uFFFD\"", R3),
        C("\"\\uffff\"", "\xEF\xBF\xBF"),
        // pairs (either case), the smallest and the largest
        C("\"\\ud83d\\ude00\"", "\xF0\x9F\x98\x80"), C("\"\\uD83D\\uDE00\"", "\xF0\x9F\x98\x80"),
        C("\"\\ud800\\udc00\"", "\xF0\x90\x80\x80"), C("\"\\udbff\\udfff\"", "\xF4\x8F\xBF\xBF"),
        C("\"x\\ud83d\\ude00y\"", "x\xF0\x9F\x98\x80y"),
        // lone halves become U+FFFD; whatever follows a lone high half is kept
        C("\"\\udc00\"", R3), C("\"\\udfff\"", R3), C("\"\\udc00\\ud800\"", R3 R3), C("\"\\ud800\"", R3),
        C("\"\\ud800x\"", R3 "x"), C("\"\\ud800\\n\"", R3 "\n"), C("\"\\ud800\\u0041\"", R3 "A"),
        C("\"\\ud800\\u00e9\"", R3 "\xC3\xA9"), C("\"\\ud800\\ud800\"", R3 R3), C("\"\\ud800\\uDBFF\"", R3 R3),
        C("\"\\ud800\\\\\"", R3 "\\"), C("\"\\ud800\\u0000\"", R3 "\0"),
        // documented quirk (tests/core/test_core_hardening.cpp): high, high, low = 3 x U+FFFD (the second high half
        // is consumed as the would-be partner of the first)
        C("\"\\ud800\\ud83d\\ude00\"", R3 R3 R3),
    };
#undef C
    for (const Case& c : ok) {
        const bool parsed = parse_n(&d, c.in, (u32)strlen(c.in));
        CHECKF(parsed && text_is(&d, 0, c.out, c.out_len), "%s: %s", c.in, d.err);
    }
    // A string with \u0000 keeps its full length; json_str (NUL-terminated) shows the part before it.
    CHECK(PARSE(&d, "\"a\\u0000b\"") && json_node(&d, 0)->len == 3 && !strcmp(json_str(&d, 0), "a"));

    struct Bad { const char* in; const char* err; };
    const Bad bad[] = {
        { "\"\\u12\"", "bad \\u escape at offset 3" }, { "\"\\u12", "bad \\u escape at offset 3" },
        { "\"\\u", "bad \\u escape at offset 3" }, { "\"\\u00e\"", "bad \\u escape at offset 3" },
        { "\"\\uGGGG\"", "bad \\u escape at offset 3" }, { "\"\\u-123\"", "bad \\u escape at offset 3" },
        { "\"\\u 123\"", "bad \\u escape at offset 3" }, { "\"\\u+123\"", "bad \\u escape at offset 3" },
        { "\"\\u0x12\"", "bad \\u escape at offset 3" },
        { "\"\\ud800\\uZZZZ\"", "bad \\u escape at offset 9" },     // the partner escape must be 4 hex digits
        { "\"\\ud800\\udc0\"", "bad \\u escape at offset 9" },
        { "\"\\ud800\\u12\"", "bad \\u escape at offset 9" },        // too short to be a partner: lone, then a bad escape
        { "\"\\ud800\\udc00", "unterminated string at offset 13" },
        { "\"\\ud800", "unterminated string at offset 7" },
    };
    for (const Bad& b : bad) CHECKF(fails_with(&d, b.in, (u32)strlen(b.in), b.err), "%s: got '%s'", b.in, d.err);
    json_free(&d);
}

TEST(test_json_more_raw_bytes, "core: json parse: control characters, DEL and non-UTF-8 bytes inside strings") {
    JsonDoc d = {};
    for (u32 c = 0; c < 0x20; ++c) {
        const char t[4] = { '"', (char)c, 'x', '"' };
        CHECKF(fails_with(&d, t, 4, "control character in string at offset 1"), "byte 0x%02X: %s", c, d.err);
    }
    CHECK(PARSE(&d, "\" \x7F~\"") && TEXT_IS(&d, 0, " \x7F~"));
    CHECK(PARSE(&d, "\"\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80\"") && TEXT_IS(&d, 0, "\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80"));
    // The reader stores bytes >= 0x80 as they are (no UTF-8 validation); the writer is what repairs them.
    CHECK(PARSE(&d, "\"\x80\xFF\xC0\xAF\xED\xA0\x80\xF4\x90\x80\x80\"") && TEXT_IS(&d, 0, "\x80\xFF\xC0\xAF\xED\xA0\x80\xF4\x90\x80\x80"));
    CHECK(PARSE(&d, "{\"\xFF\xFE\":1}") && json_get(&d, 0, "\xFF\xFE") == 1);
    CHECKF(FAILS(&d, "\x80", "unexpected character at offset 0"), "%s", d.err);
    CHECKF(FAILS(&d, "[\xFF]", "unexpected character at offset 1"), "%s", d.err);
    CHECKF(FAILS(&d, "{\"a\":1\xC3\xA9}", "expected ',' or '}' at offset 6"), "%s", d.err);

    CHECK(PARSE(&d, "\"a\x80" "b\xC3\xA9\""));
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    jw_str_n(&w, d.strs.data + json_node(&d, 0)->str, json_node(&d, 0)->len);
    CHECK(OUT_IS(&out, "\"a" R3 "b\xC3\xA9\""));
    vec_free(&out);
    json_free(&d);
}

TEST(test_json_more_containers, "core: json parse: containers, node layout, duplicate keys, escaped keys") {
    JsonDoc d = {};
    CHECK(PARSE(&d, "[]") && d.nodes.count == 1);
    const JsonNode* n = json_node(&d, 0);
    CHECK(n && n->kind == JSON_ARRAY && n->count == 0 && n->first == JSON_NONE && n->next == JSON_NONE && n->key == JSON_NONE);
    CHECK(PARSE(&d, " { } ") && json_kind(&d, 0) == JSON_OBJECT && json_node(&d, 0)->count == 0 &&
          json_node(&d, 0)->first == JSON_NONE);
    CHECK(PARSE(&d, "[[]]") && d.nodes.count == 2 && json_node(&d, 0)->first == 1 && json_kind(&d, 1) == JSON_ARRAY);

    // Nodes are numbered in document order (a container before its children); siblings are linked by `next`.
    CHECK(PARSE(&d, "[1,[2,3],4]") && d.nodes.count == 6);
    const u8 kinds[] = { JSON_ARRAY, JSON_NUMBER, JSON_ARRAY, JSON_NUMBER, JSON_NUMBER, JSON_NUMBER };
    for (u32 i = 0; i < 6; ++i) CHECKF(json_kind(&d, i) == kinds[i], "node %u", i);
    CHECK(json_node(&d, 0)->first == 1 && json_node(&d, 1)->next == 2 && json_node(&d, 2)->next == 5 &&
          json_node(&d, 5)->next == JSON_NONE);
    CHECK(json_node(&d, 2)->first == 3 && json_node(&d, 2)->count == 2 && json_node(&d, 3)->next == 4 &&
          json_node(&d, 4)->next == JSON_NONE);
    CHECK(json_node(&d, 0)->count == 3 && json_node(&d, 1)->key == JSON_NONE && !strcmp(json_key(&d, 1), ""));
    for (u32 i = 0; i < 6; ++i)
        if (json_kind(&d, i) == JSON_NUMBER) CHECK(json_node(&d, i)->first == JSON_NONE && json_node(&d, i)->count == 0);

    CHECK(PARSE(&d, "{\"a\":{\"b\":[1,2,{\"c\":null}]},\"d\":\"e\"}"));
    const u32 a = json_get(&d, 0, "a");
    const u32 b = json_get(&d, a, "b");
    CHECK(json_kind(&d, a) == JSON_OBJECT && json_kind(&d, b) == JSON_ARRAY && json_node(&d, b)->count == 3);
    const u32 c = json_get(&d, child(&d, b, 2), "c");
    CHECK(c != JSON_NONE && json_kind(&d, c) == JSON_NULL && !strcmp(json_key(&d, c), "c"));
    CHECK(!strcmp(json_str(&d, json_get(&d, 0, "d")), "e") && !strcmp(json_key(&d, json_get(&d, 0, "d")), "d"));
    CHECK(json_get(&d, 0, "b") == JSON_NONE && json_get(&d, 0, "c") == JSON_NONE);     // only direct members

    // Duplicate keys are all kept, in order; json_get finds the first.
    CHECK(PARSE(&d, "{\"a\":1,\"b\":2,\"a\":3}") && json_node(&d, 0)->count == 3);
    u64 v = 0;
    CHECK(json_u64(&d, json_get(&d, 0, "a"), &v) && v == 1);
    const u32 third = child(&d, 0, 2);
    CHECK(!strcmp(json_key(&d, third), "a") && json_u64(&d, third, &v) && v == 3);

    // Keys are unescaped like strings; klen counts every byte.
    CHECK(PARSE(&d, "{\"a\\nb\":1,\"\\u00e9\":2,\"\":3,\"a\\u0000b\":4,\"\\ud83d\\ude00\":5}"));
    CHECK(json_u64(&d, json_get(&d, 0, "a\nb"), &v) && v == 1);
    CHECK(json_u64(&d, json_get(&d, 0, "\xC3\xA9"), &v) && v == 2);
    CHECK(json_u64(&d, json_get(&d, 0, ""), &v) && v == 3);
    CHECK(json_node(&d, child(&d, 0, 3))->klen == 3 && json_get(&d, 0, "a") == JSON_NONE);
    CHECK(json_u64(&d, json_get(&d, 0, "\xF0\x9F\x98\x80"), &v) && v == 5);
    CHECK(json_node(&d, child(&d, 0, 2))->klen == 0 && !strcmp(json_key(&d, child(&d, 0, 2)), ""));

    // A wide array: every element reachable through `next`.
    Vec<char> s = {};
    buf_append(&s, "[", 1);
    for (u32 i = 0; i < 1000; ++i) buf_printf(&s, i ? ",%u" : "%u", i);
    buf_append(&s, "]", 1);
    CHECKF(parse_n(&d, s.data, s.count), "%s", d.err);
    u32 i = 0;
    for (u32 e = json_node(&d, 0)->first; e != JSON_NONE; e = json_node(&d, e)->next, ++i)
        CHECKF(json_u64(&d, e, &v) && v == i, "element %u", i);
    CHECK(i == 1000 && json_node(&d, 0)->count == 1000);
    vec_free(&s);
    json_free(&d);
}

TEST(test_json_more_malformed, "core: json parse: malformed containers and their error messages") {
    JsonDoc d = {};
    struct Bad { const char* in; const char* err; };
    const Bad bad[] = {
        { "[1,]", "unexpected character at offset 3" }, { "[,1]", "unexpected character at offset 1" },
        { "[,]", "unexpected character at offset 1" }, { "[1 2]", "expected ',' or ']' at offset 3" },
        { "[1;2]", "expected ',' or ']' at offset 2" }, { "[1", "expected ',' or ']' at offset 2" },
        { "[1,", "unexpected end at offset 3" }, { "[", "unexpected end at offset 1" },
        { "[}", "unexpected character at offset 1" }, { "[\"a\":1]", "expected ',' or ']' at offset 4" },
        { "{", "expected a key at offset 1" }, { "{]", "expected a key at offset 1" },
        { "{1:2}", "expected a key at offset 1" }, { "{'a':1}", "expected a key at offset 1" },
        { "{a:1}", "expected a key at offset 1" }, { "{,}", "expected a key at offset 1" },
        { "{\"a\"", "expected ':' at offset 4" }, { "{\"a\" 1}", "expected ':' at offset 5" },
        { "{\"a\",1}", "expected ':' at offset 4" }, { "{\"a\":", "unexpected end at offset 5" },
        { "{\"a\":}", "unexpected character at offset 5" }, { "{\"a\"::1}", "unexpected character at offset 5" },
        { "{\"a\":1,}", "expected a key at offset 7" }, { "{\"a\":1,,\"b\":2}", "expected a key at offset 7" },
        { "{\"a\":1 \"b\":2}", "expected ',' or '}' at offset 7" }, { "{\"a\":1:2}", "expected ',' or '}' at offset 6" },
        { "{\"a\":1]", "expected ',' or '}' at offset 6" }, { "{\"a\":1", "expected ',' or '}' at offset 6" },
        { "]", "unexpected character at offset 0" }, { "}", "unexpected character at offset 0" },
        { ":", "unexpected character at offset 0" }, { ",", "unexpected character at offset 0" },
        { "[1]]", "trailing characters after the value" }, { "{\"a\":1}}", "trailing characters after the value" },
        { "[[1,2],[3,]]", "unexpected character at offset 10" },
    };
    for (const Bad& b : bad) {
        CHECKF(fails_with(&d, b.in, (u32)strlen(b.in), b.err), "%s: got '%s'", b.in, d.err);
        CHECK(strlen(d.err) < sizeof(d.err));
    }
    json_free(&d);
}

TEST(test_json_more_depth, "core: json parse: JSON_MAX_DEPTH nesting cap (arrays, objects, mixed, unclosed)") {
    JsonDoc d = {};
    Vec<char> s = {};
    for (u32 k = 1; k <= JSON_MAX_DEPTH + 2; ++k) {
        s.count = 0;
        push_n(&s, "[", k);
        push_n(&s, "]", k);
        const bool ok = parse_n(&d, s.data, s.count);
        if (k <= JSON_MAX_DEPTH) CHECKF(ok && d.nodes.count == k, "arrays %u: %s", k, d.err);
        else CHECKF(!ok && !strcmp(d.err, "nesting too deep at offset 64"), "arrays %u: %s", k, d.err);

        s.count = 0;
        push_n(&s, "{\"k\":", k - 1);
        buf_append(&s, "{}", 2);
        push_n(&s, "}", k - 1);
        const bool ok2 = parse_n(&d, s.data, s.count);
        char want[64];
        snprintf(want, sizeof(want), "nesting too deep at offset %u", 5 * JSON_MAX_DEPTH);
        if (k <= JSON_MAX_DEPTH) CHECKF(ok2 && d.nodes.count == k, "objects %u: %s", k, d.err);
        else CHECKF(!ok2 && !strcmp(d.err, want), "objects %u: %s", k, d.err);
    }
    // Scalars at the deepest level are fine: only containers count.
    s.count = 0;
    push_n(&s, "[", JSON_MAX_DEPTH);
    buf_append(&s, "1,\"s\",true,null", 15);
    push_n(&s, "]", JSON_MAX_DEPTH);
    CHECKF(parse_n(&d, s.data, s.count) && d.nodes.count == JSON_MAX_DEPTH + 4, "%s", d.err);
    // Depth is per path, not per document: many 64-deep siblings.
    s.count = 0;
    buf_append(&s, "[", 1);
    for (u32 i = 0; i < 5; ++i) {
        if (i) buf_append(&s, ",", 1);
        push_n(&s, "{\"a\":[", (JSON_MAX_DEPTH - 1) / 2);
        buf_append(&s, "0", 1);
        push_n(&s, "]}", (JSON_MAX_DEPTH - 1) / 2);
    }
    buf_append(&s, "]", 1);
    CHECKF(parse_n(&d, s.data, s.count), "%s", d.err);
    // Huge unclosed nesting fails at the cap, without recursing further.
    s.count = 0;
    push_n(&s, "[", 1u << 20);
    CHECKF(fails_with(&d, s.data, s.count, "nesting too deep at offset 64"), "%s", d.err);
    s.count = 0;
    push_n(&s, "{\"\":", 1u << 18);
    CHECK(!parse_n(&d, s.data, s.count) && strstr(d.err, "nesting too deep"));
    vec_free(&s);
    json_free(&d);
}

TEST(test_json_more_doc_reuse, "core: json parse: a JsonDoc is reusable after success, failure and json_free") {
    JsonDoc d = {};
    json_free(&d);      // never used: fine
    CHECK(PARSE(&d, "{\"a\":[\"long string value\",2,3],\"b\":\"x\"}") && d.nodes.count == 6);
    CHECK(PARSE(&d, "7") && d.nodes.count == 1 && TEXT_IS(&d, 0, "7") && d.strs.count == 2);
    CHECK(!PARSE(&d, "[1,") && d.err[0]);
    CHECK(PARSE(&d, "\"s\"") && !d.err[0] && d.nodes.count == 1 && TEXT_IS(&d, 0, "s"));
    CHECK(!PARSE(&d, "x") && !strcmp(d.err, "unexpected character at offset 0"));
    CHECK(!PARSE(&d, "[x") && !strcmp(d.err, "unexpected character at offset 1"));      // a fresh message each time
    json_free(&d);
    json_free(&d);
    CHECK(d.nodes.data == nullptr && d.strs.data == nullptr && d.nodes.count == 0);
    CHECK(PARSE(&d, "[true]") && d.nodes.count == 2);
    json_free(&d);
}

TEST(test_json_more_lookup, "core: json lookup helpers on bad ids, wrong kinds and empty keys") {
    JsonDoc d = {};
    CHECK(json_node(&d, 0) == nullptr && json_kind(&d, 0) == JSON_NULL && !strcmp(json_str(&d, 0), "") &&
          !strcmp(json_key(&d, 0), "") && json_get(&d, 0, "a") == JSON_NONE);
    CHECK(PARSE(&d, "{\"n\":12.5,\"s\":\"str\",\"t\":true,\"z\":null,\"arr\":[1],\"o\":{\"x\":1}}"));
    const u32 none = JSON_NONE;
    CHECK(json_node(&d, none) == nullptr && json_node(&d, d.nodes.count) == nullptr && json_node(&d, 0) == &d.nodes.data[0]);
    CHECK(json_kind(&d, none) == JSON_NULL && json_kind(&d, d.nodes.count) == JSON_NULL && json_kind(&d, 0) == JSON_OBJECT);
    CHECK(!strcmp(json_str(&d, none), "") && !strcmp(json_key(&d, none), "") && !strcmp(json_key(&d, 0), ""));
    CHECK(json_get(&d, none, "n") == JSON_NONE && json_get(&d, d.nodes.count, "n") == JSON_NONE);
    CHECK(!strcmp(json_str(&d, json_get(&d, 0, "n")), "12.5") && !strcmp(json_str(&d, json_get(&d, 0, "s")), "str"));
    CHECK(!strcmp(json_str(&d, json_get(&d, 0, "t")), "") && !strcmp(json_str(&d, json_get(&d, 0, "z")), "") &&
          !strcmp(json_str(&d, json_get(&d, 0, "arr")), "") && !strcmp(json_str(&d, json_get(&d, 0, "o")), "") &&
          !strcmp(json_str(&d, 0), ""));
    // json_get only looks into objects.
    CHECK(json_get(&d, json_get(&d, 0, "arr"), "0") == JSON_NONE && json_get(&d, json_get(&d, 0, "s"), "str") == JSON_NONE);
    CHECK(json_get(&d, json_get(&d, 0, "o"), "x") != JSON_NONE && json_get(&d, 0, "x") == JSON_NONE);
    // Whole-key matches only: no prefixes, no case folding, no empty key unless present.
    CHECK(json_get(&d, 0, "ar") == JSON_NONE && json_get(&d, 0, "arr ") == JSON_NONE && json_get(&d, 0, "N") == JSON_NONE &&
          json_get(&d, 0, "") == JSON_NONE);
    for (u32 c = json_node(&d, 0)->first; c != JSON_NONE; c = json_node(&d, c)->next)
        CHECKF(json_get(&d, 0, json_key(&d, c)) == c, "%s", json_key(&d, c));
    json_free(&d);
}

TEST(test_json_more_u64_bool, "core: json_u64 / json_bool accept exactly what they document") {
    JsonDoc d = {};
    CHECK(PARSE(&d, "[0,00,42,007,18446744073709551615,18446744073709551616,99999999999999999999,-1,-0,1.0,1e3,"
                    "\"0\",\"0x0\",\"0X1f\",\"0xFFFFFFFFFFFFFFFF\",\"0x10000000000000000\",\"0x0001\",\"0xabcDEF\","
                    "\"0x\",\"0X\",\"0xg\",\"\",\" 1\",\"1 \",\"+1\",\"12a\",\"0b1\",\"1_0\",\"x10\",\"00x1\","
                    "\"18446744073709551615\",\"18446744073709551616\",\"\\u0031\","
                    "true,false,null,[],{}]"));
    struct Want { bool ok; u64 v; };
    const Want want[] = {
        { true, 0 }, { true, 0 }, { true, 42 }, { true, 7 }, { true, ~0ull }, { false, 0 }, { false, 0 }, { false, 0 },
        { false, 0 }, { false, 0 }, { false, 0 },
        { true, 0 }, { true, 0 }, { true, 31 }, { true, ~0ull }, { false, 0 }, { true, 1 }, { true, 0xABCDEF },
        { false, 0 }, { false, 0 }, { false, 0 }, { false, 0 }, { false, 0 }, { false, 0 }, { false, 0 }, { false, 0 },
        { false, 0 }, { false, 0 }, { false, 0 }, { false, 0 },
        { true, ~0ull }, { false, 0 }, { true, 1 },
        { false, 0 }, { false, 0 }, { false, 0 }, { false, 0 }, { false, 0 },
    };
    CHECKF(json_node(&d, 0)->count == ARRAY_COUNT(want), "%u", json_node(&d, 0)->count);
    u32 i = 0;
    for (u32 c = json_node(&d, 0)->first; c != JSON_NONE && i < ARRAY_COUNT(want); c = json_node(&d, c)->next, ++i) {
        u64 v = 0x5A5A5A5A5A5A5A5Aull;
        const bool ok = json_u64(&d, c, &v);
        CHECKF(ok == want[i].ok, "item %u ('%s'): %d", i, json_str(&d, c), ok);
        if (ok) CHECKF(v == want[i].v, "item %u: %llu", i, (unsigned long long)v);
        else CHECKF(v == 0x5A5A5A5A5A5A5A5Aull, "item %u: output written on failure", i);      // untouched on failure
    }
    u64 v = 5;
    CHECK(!json_u64(&d, JSON_NONE, &v) && !json_u64(&d, d.nodes.count, &v) && v == 5);

    CHECK(PARSE(&d, "[true,false,null,1,0,\"true\",[],{}]"));
    bool b = false;
    CHECK(json_bool(&d, 1, &b) && b);
    CHECK(json_bool(&d, 2, &b) && !b);
    for (u32 n = 3; n < d.nodes.count; ++n) {
        b = true;
        CHECKF(!json_bool(&d, n, &b) && b, "node %u", n);
    }
    CHECK(!json_bool(&d, 0, &b) && !json_bool(&d, JSON_NONE, &b) && !json_bool(&d, d.nodes.count, &b) && b);
    json_free(&d);
}

// ---- writer ----

TEST(test_json_more_writer_scalars, "core: json writer: every scalar writer, NaN / inf, extremes") {
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    jw_arr_begin(&w);
    jw_u64(&w, 0);
    jw_u64(&w, 1);
    jw_u64(&w, ~0ull);
    jw_i64(&w, 0);
    jw_i64(&w, -1);
    jw_i64(&w, -9223372036854775807ll - 1);
    jw_i64(&w, 9223372036854775807ll);
    jw_f64(&w, 0.0);
    jw_f64(&w, -0.0);
    jw_f64(&w, 0.1);
    jw_f64(&w, 1e300);
    jw_f64(&w, 4.9406564584124654e-324);
    jw_f64(&w, NAN);
    jw_f64(&w, INFINITY);
    jw_f64(&w, -INFINITY);
    jw_f64(&w, 1.5);
    jw_f64(&w, -2.0);
    jw_f64(&w, 123456789.0);
    jw_bool(&w, true);
    jw_bool(&w, false);
    jw_null(&w);
    jw_hex(&w, 0);
    jw_hex(&w, 0x1400010A0ull);
    jw_hex(&w, ~0ull);
    jw_str(&w, "");
    jw_str(&w, nullptr);
    jw_str_n(&w, "abc", 0);
    jw_raw(&w, "{\"x\":[]}", 8);
    jw_arr_end(&w);
    CHECKF(OUT_IS(&out, "[0,1,18446744073709551615,0,-1,-9223372036854775808,9223372036854775807,0,-0,"
                        "0.10000000000000001,1.0000000000000001e+300,4.9406564584124654e-324,null,null,null,1.5,-2,"
                        "123456789,true,false,null,\"0x0\",\"0x1400010A0\",\"0xFFFFFFFFFFFFFFFF\",\"\",\"\",\"\","
                        "{\"x\":[]}]"),
           "%.*s", (int)out.count, out.data);
    CHECK(w.depth == 0);

    // Everything reads back: f64 bit-exact, u64 / hex through json_u64.
    JsonDoc d = {};
    CHECKF(json_parse(&d, out.data, out.count), "%s", d.err);
    const f64 fv[] = { 0.0, -0.0, 0.1, 1e300, 4.9406564584124654e-324 };
    for (u32 i = 0; i < ARRAY_COUNT(fv); ++i) {
        const f64 got = json_node(&d, child(&d, 0, 7 + i))->num;
        CHECKF(!memcmp(&got, &fv[i], sizeof(f64)), "f64 %u: %.17g", i, got);
    }
    u64 v = 0;
    CHECK(json_u64(&d, child(&d, 0, 2), &v) && v == ~0ull);
    CHECK(json_u64(&d, child(&d, 0, 22), &v) && v == 0x1400010A0ull);
    CHECK(json_u64(&d, child(&d, 0, 23), &v) && v == ~0ull);
    CHECK(json_node(&d, child(&d, 0, 5))->num == -9223372036854775808.0);
    for (u32 i = 12; i < 15; ++i) CHECK(json_kind(&d, child(&d, 0, i)) == JSON_NULL);
    json_free(&d);

    // A bare scalar is a whole document.
    out.count = 0;
    jw_init(&w, &out);
    jw_str(&w, "x");
    CHECK(OUT_IS(&out, "\"x\""));
    vec_free(&out);
}

TEST(test_json_more_writer_escape, "core: json writer: escaping of control chars, quotes, backslashes, non-ASCII") {
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    jw_str_n(&w, LIT("\x00\x01\x07\x08\x09\x0a\x0b\x0c\x0d\x1f\x20\x21\x22\x2f\x5c\x7f"));
    CHECKF(OUT_IS(&out, "\"\\u0000\\u0001\\u0007\\u0008\\t\\n\\u000b\\u000c\\r\\u001f !\\\"/\\\\\x7f\""), "%.*s",
           (int)out.count, out.data);
    // Every byte below 0x20: a short escape for \t \n \r, \u00xx (lower-case hex) for the rest.
    for (u32 c = 0; c < 0x20; ++c) {
        out.count = 0;
        const char in = (char)c;
        json_escape(&out, &in, 1);
        char want[8];
        if (c == '\t') snprintf(want, sizeof(want), "\\t");
        else if (c == '\n') snprintf(want, sizeof(want), "\\n");
        else if (c == '\r') snprintf(want, sizeof(want), "\\r");
        else snprintf(want, sizeof(want), "\\u%04x", c);
        CHECKF(out_is(&out, want, (u32)strlen(want)), "byte 0x%02X", c);
    }
    // Printable ASCII other than " and \ is copied.
    for (u32 c = 0x20; c < 0x80; ++c) {
        out.count = 0;
        const char in = (char)c;
        json_escape(&out, &in, 1);
        if (c == '"') CHECK(OUT_IS(&out, "\\\""));
        else if (c == '\\') CHECK(OUT_IS(&out, "\\\\"));
        else CHECKF(out.count == 1 && out.data[0] == (char)c, "byte 0x%02X", c);
    }

    // Valid UTF-8 passes; every byte that doesn't start a valid sequence becomes one U+FFFD.
    struct Case { const char* in; u32 in_len; const char* out; u32 out_len; };
    const Case utf[] = {
        { LIT("\xC3\xA9"), LIT("\xC3\xA9") }, { LIT("\xE2\x82\xAC"), LIT("\xE2\x82\xAC") },
        { LIT("\xF0\x9F\x98\x80"), LIT("\xF0\x9F\x98\x80") }, { LIT("\xE2\x80\xA8"), LIT("\xE2\x80\xA8") },
        { LIT("\xED\x9F\xBF"), LIT("\xED\x9F\xBF") }, { LIT("\xEE\x80\x80"), LIT("\xEE\x80\x80") },
        { LIT("\xF4\x8F\xBF\xBF"), LIT("\xF4\x8F\xBF\xBF") }, { LIT("\xEF\xBF\xBF"), LIT("\xEF\xBF\xBF") },
        { LIT("\xC2\x80"), LIT("\xC2\x80") }, { LIT("\xF0\x90\x80\x80"), LIT("\xF0\x90\x80\x80") },
        { LIT("\x80"), LIT(R3) }, { LIT("\xBF"), LIT(R3) }, { LIT("\xC0\x80"), LIT(R3 R3) },
        { LIT("\xC1\xBF"), LIT(R3 R3) }, { LIT("\xC2"), LIT(R3) }, { LIT("\xC2\x41"), LIT(R3 "A") },
        { LIT("\xC2\xC3\xA9"), LIT(R3 "\xC3\xA9") }, { LIT("\xE0\x80\x80"), LIT(R3 R3 R3) },
        { LIT("\xE0\x9F\xBF"), LIT(R3 R3 R3) }, { LIT("\xED\xA0\x80"), LIT(R3 R3 R3) },
        { LIT("\xED\xBF\xBF"), LIT(R3 R3 R3) }, { LIT("\xE2\x82"), LIT(R3 R3) },
        { LIT("\xF0\x8F\xBF\xBF"), LIT(R3 R3 R3 R3) }, { LIT("\xF4\x90\x80\x80"), LIT(R3 R3 R3 R3) },
        { LIT("\xF5\x80\x80\x80"), LIT(R3 R3 R3 R3) }, { LIT("\xF7\xBF\xBF\xBF"), LIT(R3 R3 R3 R3) },
        { LIT("\xF8\x88\x80\x80\x80"), LIT(R3 R3 R3 R3 R3) }, { LIT("\xFE"), LIT(R3) }, { LIT("\xFF"), LIT(R3) },
        { LIT("\xF0\x9F\x98"), LIT(R3 R3 R3) }, { LIT("a\xFF" "b"), LIT("a" R3 "b") },
        { LIT("\xC3\xA9\xC3"), LIT("\xC3\xA9" R3) }, { LIT("\xE2\x22"), LIT(R3 "\\\"") },
        { LIT("\xC3\x0a"), LIT(R3 "\\n") }, { LIT("\x7F\x80"), LIT("\x7F" R3) },
    };
    for (u32 i = 0; i < ARRAY_COUNT(utf); ++i) {
        out.count = 0;
        json_escape(&out, utf[i].in, utf[i].in_len);
        CHECKF(out_is(&out, utf[i].out, utf[i].out_len), "case %u", i);
    }

    // json_escape appends (never clears), and an empty input adds nothing.
    out.count = 0;
    buf_append(&out, "pre:", 4);
    json_escape(&out, "a\"b", 3);
    json_escape(&out, "zzz", 0);
    CHECK(OUT_IS(&out, "pre:a\\\"b"));

    // Keys are escaped the same way; jw_str stops at the first NUL, jw_str_n doesn't.
    out.count = 0;
    jw_init(&w, &out);
    jw_obj_begin(&w);
    jw_key(&w, "q\"\\\n\x01\xFF");
    jw_str(&w, "a\0b");
    jw_key(&w, "");
    jw_str_n(&w, LIT("a\0b"));
    jw_obj_end(&w);
    CHECKF(OUT_IS(&out, "{\"q\\\"\\\\\\n\\u0001" R3 "\":\"a\",\"\":\"a\\u0000b\"}"), "%.*s", (int)out.count, out.data);
    JsonDoc d = {};
    CHECKF(json_parse(&d, out.data, out.count), "%s", d.err);
    CHECK(json_get(&d, 0, "q\"\\\n\x01" R3) != JSON_NONE && TEXT_IS(&d, json_get(&d, 0, ""), "a\0b"));
    json_free(&d);
    vec_free(&out);
}

TEST(test_json_more_writer_structure, "core: json writer: commas, empty containers, keys, raw values, re-init") {
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    jw_obj_begin(&w);
    jw_key(&w, "a");
    jw_u64(&w, 1);
    jw_key(&w, "b");
    jw_arr_begin(&w);
    jw_u64(&w, 1);
    jw_u64(&w, 2);
    jw_arr_begin(&w);
    jw_arr_end(&w);
    jw_obj_begin(&w);
    jw_obj_end(&w);
    jw_arr_end(&w);
    jw_key(&w, "c");
    jw_obj_begin(&w);
    jw_key(&w, "d");
    jw_null(&w);
    jw_key(&w, "e");
    jw_arr_begin(&w);
    jw_bool(&w, true);
    jw_arr_end(&w);
    jw_obj_end(&w);
    jw_key(&w, "r");
    jw_raw(&w, "[2]", 3);
    jw_key(&w, "s");
    jw_str(&w, "t");
    jw_obj_end(&w);
    CHECKF(OUT_IS(&out, "{\"a\":1,\"b\":[1,2,[],{}],\"c\":{\"d\":null,\"e\":[true]},\"r\":[2],\"s\":\"t\"}"), "%.*s",
           (int)out.count, out.data);
    CHECK(w.depth == 0 && !w.after_key);

    out.count = 0;
    jw_init(&w, &out);
    jw_arr_begin(&w);
    for (u32 i = 0; i < 3; ++i) {
        jw_arr_begin(&w);
        for (u32 j = 0; j < i; ++j) jw_i64(&w, -(i64)j);
        jw_arr_end(&w);
    }
    jw_raw(&w, "1", 1);
    jw_raw(&w, "{}", 2);
    jw_hex(&w, 255);
    jw_f64(&w, 0.5);
    jw_arr_end(&w);
    CHECKF(OUT_IS(&out, "[[],[0],[0,-1],1,{},\"0xFF\",0.5]"), "%.*s", (int)out.count, out.data);

    // jw_init resets the comma state and appends after whatever the buffer already holds.
    Vec<char> out2 = {};
    buf_append(&out2, "x", 1);
    jw_arr_begin(&w);
    jw_u64(&w, 9);      // the first writer is left mid-array
    jw_init(&w, &out2);
    jw_arr_begin(&w);
    jw_u64(&w, 3);
    jw_arr_end(&w);
    CHECK(OUT_IS(&out2, "x[3]"));
    CHECK(w.out == &out2 && w.depth == 0);
    vec_free(&out2);
    vec_free(&out);
}

namespace {
// Objects {"a":i,"n":<next level>,"z":true} nested `levels` deep (innermost "n" is null), written with the writer.
void write_deep_objects(JsonWriter* w, u32 levels) {
    for (u32 i = 0; i < levels; ++i) {
        jw_obj_begin(w);
        jw_key(w, "a");
        jw_u64(w, i);
        jw_key(w, "n");
    }
    jw_null(w);
    for (u32 i = 0; i < levels; ++i) {
        jw_key(w, "z");
        jw_bool(w, true);
        jw_obj_end(w);
    }
}
void expect_deep_objects(Vec<char>* e, u32 levels) {
    for (u32 i = 0; i < levels; ++i) buf_printf(e, "{\"a\":%u,\"n\":", i);
    buf_append(e, "null", 4);
    for (u32 i = 0; i < levels; ++i) buf_append(e, ",\"z\":true}", 10);
}
// Arrays [i,<next level>,"s"] nested `levels` deep; the innermost holds 1,2 in place of the next level.
void write_deep_arrays(JsonWriter* w, u32 levels) {
    for (u32 i = 0; i < levels; ++i) {
        jw_arr_begin(w);
        jw_u64(w, i);
    }
    jw_u64(w, 1);
    jw_u64(w, 2);
    for (u32 i = 0; i < levels; ++i) {
        jw_str(w, "s");
        jw_arr_end(w);
    }
}
void expect_deep_arrays(Vec<char>* e, u32 levels) {
    for (u32 i = 0; i < levels; ++i) buf_printf(e, "[%u,", i);
    buf_append(e, "1,2", 3);
    for (u32 i = 0; i < levels; ++i) buf_append(e, ",\"s\"]", 5);
}
}  // namespace

TEST(test_json_more_writer_deep, "core: json writer: nesting around and past the comma table, read back up to the cap") {
    Vec<char> out = {}, want = {};
    JsonDoc d = {};
    const u32 levels[] = { 1, 2, JSON_MAX_DEPTH - 1, JSON_MAX_DEPTH, JSON_MAX_DEPTH + 1, JSON_MAX_DEPTH + 2, 100, 300 };
    for (u32 k : levels) {
        for (u32 kind = 0; kind < 2; ++kind) {
            JsonWriter w;
            out.count = want.count = 0;
            jw_init(&w, &out);
            if (kind) {
                write_deep_arrays(&w, k);
                expect_deep_arrays(&want, k);
            } else {
                write_deep_objects(&w, k);
                expect_deep_objects(&want, k);
            }
            CHECKF(out.count == want.count && !memcmp(out.data, want.data, out.count), "%s %u", kind ? "arrays" : "objects", k);
            CHECK(w.depth == 0);
            const bool ok = json_parse(&d, out.data, out.count);
            CHECKF(ok == (k <= JSON_MAX_DEPTH), "%u: %s", k, d.err);
            if (!ok) continue;
            // Walk down: every level holds its index.
            u32 n = 0;
            for (u32 i = 0; i < k; ++i) {
                u64 v = ~0ull;
                const u32 idx = kind ? child(&d, n, 0) : json_get(&d, n, "a");
                CHECKF(json_u64(&d, idx, &v) && v == i, "level %u", i);
                n = kind ? child(&d, n, 1) : json_get(&d, n, "n");
            }
            CHECK(kind ? json_kind(&d, n) == JSON_NUMBER : json_kind(&d, n) == JSON_NULL);
        }
    }
    json_free(&d);
    vec_free(&want);
    vec_free(&out);
}

TEST(test_json_more_writer_growth, "core: json writer: big documents grow the buffer and read back") {
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    jw_arr_begin(&w);
    const u32 n = 20000;
    char name[32];
    for (u32 i = 0; i < n; ++i) {
        jw_obj_begin(&w);
        jw_key(&w, "i");
        jw_u64(&w, i);
        jw_key(&w, "s");
        snprintf(name, sizeof(name), "item \"%u\"\n", i);
        jw_str(&w, name);
        jw_key(&w, "f");
        jw_f64(&w, i * 0.25);
        jw_obj_end(&w);
    }
    jw_arr_end(&w);
    CHECK(out.count > n * 30 && out.cap > out.count && out.data[out.count] == 0);
    JsonDoc d = {};
    CHECKF(json_parse(&d, out.data, out.count), "%s", d.err);
    CHECK(json_node(&d, 0)->count == n && d.nodes.count == 1 + n * 4);
    u32 i = 0;
    for (u32 c = json_node(&d, 0)->first; c != JSON_NONE; c = json_node(&d, c)->next, ++i) {
        u64 v = ~0ull;
        snprintf(name, sizeof(name), "item \"%u\"\n", i);
        const bool good = json_u64(&d, json_get(&d, c, "i"), &v) && v == i && !strcmp(json_str(&d, json_get(&d, c, "s")), name) &&
                          json_node(&d, json_get(&d, c, "f"))->num == i * 0.25;
        CHECKF(good, "item %u", i);
        if (!good) break;
    }
    CHECK(i == n);
    json_free(&d);
    vec_free(&out);
}

// ---- buffers ----

TEST(test_json_more_buf_append, "core: json buf_append: empty appends, NUL terminator, growth, self-append, overflow guard") {
    Vec<char> b = {};
    buf_append(&b, nullptr, 0);
    CHECK(b.count == 0 && b.data && b.data[0] == 0);
    buf_append(&b, "abc", 3);
    CHECK(OUT_IS(&b, "abc"));
    buf_append(&b, "zzz", 0);
    CHECK(OUT_IS(&b, "abc"));
    buf_append(&b, "\0x", 2);       // bytes, not a C string
    CHECK(OUT_IS(&b, "abc\0x"));

    // Lengths that would overflow the u32 count are refused without touching the source.
    const u32 before = b.count;
    buf_append(&b, "x", 0xFFFFFFFFu);
    buf_append(&b, "x", 0xFFFFFFFFu - b.count);
    CHECK(b.count == before && OUT_IS(&b, "abc\0x"));

    // Growth across many reallocations keeps the content.
    b.count = 0;
    for (u32 i = 0; i < 5000; ++i) {
        char t[16];
        const int n = snprintf(t, sizeof(t), "%u,", i);
        buf_append(&b, t, (u32)n);
    }
    CHECK(b.cap > b.count && b.data[b.count] == 0 && !memcmp(b.data, "0,1,2,", 6) && !memcmp(b.data + b.count - 5, "4999,", 5));

    // Doubling from its own storage (the source moves with each reallocation).
    b.count = 0;
    buf_append(&b, "0123456789", 10);
    for (u32 i = 0; i < 12; ++i) buf_append(&b, b.data, b.count);
    bool same = b.count == 10u << 12;
    for (u32 i = 0; same && i < b.count; ++i) same = b.data[i] == (char)('0' + i % 10);
    CHECK(same && b.data[b.count] == 0);
    b.count = 10;
    buf_append(&b, b.data + 3, 4);
    CHECK(OUT_IS(&b, "01234567893456"));
    vec_free(&b);
}

TEST(test_json_more_buf_printf, "core: json buf_printf: short / long output around the 512-byte stack buffer, own-buffer args") {
    Vec<char> b = {};
    buf_printf(&b, "%s", "");
    CHECK(b.count == 0);
    buf_printf(&b, "%d-%s-%%-%c", -12, "ab", 'z');
    CHECK(OUT_IS(&b, "-12-ab-%-z"));
    b.count = 0;
    buf_printf(&b, "a%cb", 0);      // an embedded NUL is part of the output
    CHECK(OUT_IS(&b, "a\0b"));

    const u32 lens[] = { 1, 100, 510, 511, 512, 513, 1000, 4096, 70000 };
    char* big = (char*)malloc(70001);
    CHECK(big != nullptr);
    if (!big) return;
    for (u32 i = 0; i < 70000; ++i) big[i] = (char)('a' + i % 26);
    for (u32 len : lens) {
        b.count = 0;
        buf_append(&b, "pre", 3);
        const char saved = big[len];
        big[len] = 0;
        buf_printf(&b, "%s", big);
        buf_printf(&b, "<%u>", len);
        big[len] = saved;
        char tail[16];
        const int tn = snprintf(tail, sizeof(tail), "<%u>", len);
        const bool ok = b.count == 3 + len + (u32)tn && !memcmp(b.data, "pre", 3) && !memcmp(b.data + 3, big, len) &&
                        !memcmp(b.data + 3 + len, tail, (u32)tn) && b.data[b.count] == 0;
        CHECKF(ok, "len %u: count %u", len, b.count);
    }

    // Arguments pointing into the buffer itself: short (formatted on the stack) and long (the buffer grows while the
    // argument is still to be read). Blocks allocated after the buffer make the growth move it; 600000 bytes is past
    // the heap's direct-VirtualAlloc threshold, so a read of the old block after the move faults instead of passing.
    const u32 own[] = { 1, 100, 510, 511, 512, 513, 1000, 4096, 600000 };
    for (u32 len : own) {
        vec_free(&b);
        for (u32 i = 0; i < len; ++i) buf_append(&b, &big[i % 26], 1);
        void* blockers[8];
        for (void*& p : blockers) p = malloc(b.cap);
        buf_printf(&b, "%s|", b.data);
        for (void* p : blockers) free(p);
        bool ok = b.count == 2 * len + 1 && b.data[2 * len] == '|' && b.data[b.count] == 0;
        for (u32 i = 0; ok && i < len; ++i) ok = b.data[i] == big[i % 26] && b.data[len + i] == big[i % 26];
        CHECKF(ok, "own-buffer arg, len %u: count %u", len, b.count);
    }
    free(big);
    vec_free(&b);
}
