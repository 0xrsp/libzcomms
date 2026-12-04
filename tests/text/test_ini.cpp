// Ini reader / writer (zc/ini.h): multi-acc-ade's tests plus the dialect used by sane-win-term.
#include "zc/test.h"
#include "zc/ini.h"
#include "zc/json.h"
#include <stdlib.h>
#include <string.h>

static bool parse(IniDoc* d, const char* text) { return ini_parse(d, text, strlen(text)); }

// The flags that reproduce sane-win-term's config_ini.cpp (docs/migration/text.md).
static const IniDialect TRAILING_DIALECT = {
    INI_TRAILING_COMMENTS | INI_QUOTES_VERBATIM | INI_KEEP_RAW | INI_CUT_LONG_LINES | INI_BAD_HEADER_SKIPS |
        INI_KEEP_LEADING_CR,
    4096,
};
static bool parse_t(IniDoc* d, const char* text) { return ini_parse_ex(d, text, strlen(text), &TRAILING_DIALECT); }

TEST(test_ini_basic, "text: ini sections, keys, comments, BOM, CRLF") {
    IniDoc d = {};
    const char* text = "\xEF\xBB\xBF; comment\r\n"
                       "top=level\r\n"
                       "[General]\r\n"
                       "  Name = Value with spaces  \r\n"
                       "# another comment\n"
                       "Cmd=cmd /c echo a;b # not a comment\n"
                       "Empty=\n"
                       "no equals sign here\n"
                       "=no key\n"
                       "[ Other ]\n"
                       "x=1\n";
    CHECK(parse(&d, text));
    CHECK(d.sections.count == 3);
    CHECK(!strcmp(ini_get(&d, ini_section(&d, ""), "top"), "level"));
    const u32 g = ini_section(&d, "general");     // case-insensitive
    CHECK(g != INI_NONE);
    CHECK(!strcmp(ini_get(&d, g, "NAME"), "Value with spaces"));
    CHECK(!strcmp(ini_get(&d, g, "Cmd"), "cmd /c echo a;b # not a comment"));
    CHECK(!strcmp(ini_get_raw(&d, g, "Cmd"), "cmd /c echo a;b # not a comment"));     // raw == value by default
    CHECK(ini_has(&d, g, "Empty") && !strcmp(ini_get(&d, g, "Empty", "def"), ""));
    CHECK(!strcmp(ini_get(&d, g, "missing", "def"), "def"));
    CHECK(ini_get_i64(&d, ini_section(&d, "Other"), "x", 0, 0, 10) == 1);
    CHECK(ini_section(&d, "Nope") == INI_NONE);
    CHECK(!strcmp(ini_get(&d, INI_NONE, "x", "d"), "d"));
    ini_free(&d);
}

TEST(test_ini_duplicates, "text: ini duplicate keys and repeated sections") {
    IniDoc d = {};
    CHECK(parse(&d, "[A]\nk=1\nk=2\nList=a\nList=b\nList=c\n[S]\nn=x\n[S]\nn=y\n[A]\nk=3\n"));
    const u32 a = ini_section(&d, "A");
    CHECK(!strcmp(ini_get(&d, a, "k"), "2"));            // last one wins inside a section
    u32 count = 0;
    char all[16] = {};
    for (u32 e = ini_next(&d, a, "list"); e != INI_NONE; e = ini_next(&d, a, "list", e)) all[count++] = ini_value(&d, e)[0];
    CHECK(count == 3 && !strcmp(all, "abc"));
    const u32 s1 = ini_section(&d, "S"), s2 = ini_section(&d, "S", s1);
    CHECK(s1 != INI_NONE && s2 != INI_NONE && ini_section(&d, "S", s2) == INI_NONE);
    CHECK(!strcmp(ini_get(&d, s1, "n"), "x") && !strcmp(ini_get(&d, s2, "n"), "y"));
    CHECK(!strcmp(ini_get(&d, ini_section(&d, "A", a), "k"), "3"));
    ini_free(&d);
}

TEST(test_ini_malformed, "text: ini malformed headers and values") {
    IniDoc d = {};
    CHECK(parse(&d, "[Good]\nk=1\n[Broken\nk=2\n[]\nk=3\n\"=\n[Good]x\nb=maybe\nn=12x\nf=nan\nbig=99999999999999999999\n"));
    CHECK(!strcmp(ini_get(&d, ini_section(&d, "Good"), "k"), "1"));      // the broken header's key didn't leak
    CHECK(!strcmp(ini_get(&d, ini_section(&d, "Broken"), "k"), "2"));    // default: named after the rest of the line
    const u32 g2 = ini_section(&d, "Good", ini_section(&d, "Good"));
    CHECK(g2 != INI_NONE);
    CHECK(ini_get_bool(&d, g2, "b", true) == true);
    CHECK(ini_get_i64(&d, g2, "n", 7, 0, 100) == 7);
    CHECK(ini_get_f32(&d, g2, "f", 2.0f, 0, 10) == 2.0f);
    CHECK(ini_get_u64(&d, g2, "big", 5) == 5);
    i64 v;
    CHECK(ini_parse_i64("-42", &v) && v == -42);
    CHECK(!ini_parse_i64("--1", &v) && !ini_parse_i64("", &v) && !ini_parse_i64("1 ", &v));
    CHECK(ini_get_i64(&d, ini_section(&d, "Good"), "k", 0, 5, 10) == 5);   // clamped
    ini_free(&d);
    CHECK(ini_parse(&d, nullptr, 0) && d.sections.count == 0);
    ini_free(&d);
}

TEST(test_ini_roundtrip, "text: ini writer round trips odd values") {
    const char* values[] = {
        "plain", "", "  leading and trailing  ", "\"starts with a quote", "ends with a quote\"", "C:\\path\\to\\file.txt",
        "multi\nline\r\nvalue", "tab\there", "ctl\x01\x1f", "back\\slash \"quoted\"", "a=b=c", "; not a comment",
        "\xC3\xA9t\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC \xF0\x9F\x98\x80", "\\x41 stays", "[not a section]",
    };
    Vec<char> out = {};
    CHECK(ini_put_comment(&out, "header\ncomment"));
    CHECK(ini_put_section(&out, "S"));
    for (u32 i = 0; i < ARRAY_COUNT(values); ++i) CHECK(ini_put(&out, "K", values[i]));
    CHECK(ini_put_u64(&out, "U", 18446744073709551615ull));
    CHECK(ini_put_i64(&out, "I", -9223372036854775807ll));
    CHECK(ini_put_bool(&out, "B", true));
    CHECK(ini_put_f32(&out, "F", 13.37f));
    CHECK(out.data[out.count] == 0);
    IniDoc d = {};
    CHECK(ini_parse(&d, out.data, out.count));
    const u32 s = ini_section(&d, "S");
    u32 i = 0;
    for (u32 e = ini_next(&d, s, "K"); e != INI_NONE; e = ini_next(&d, s, "K", e), ++i)
        CHECKF(i < ARRAY_COUNT(values) && !strcmp(ini_value(&d, e), values[i]), "value %u: [%s]", i, ini_value(&d, e));
    CHECK(i == ARRAY_COUNT(values));
    CHECK(ini_get_u64(&d, s, "U", 0) == 18446744073709551615ull);
    CHECK(ini_get_i64(&d, s, "I", 0, INT64_MIN, INT64_MAX) == -9223372036854775807ll);
    CHECK(ini_get_bool(&d, s, "B", false));
    CHECK(ini_get_f32(&d, s, "F", 0, 0, 100) == 13.37f);
    // Plain paths are written unquoted.
    CHECK(strstr(out.data, "K=C:\\path\\to\\file.txt\r\n") != nullptr);
    CHECK(strstr(out.data, "; header comment\r\n\r\n[S]\r\n") == out.data);
    ini_free(&d);
    vec_free(&out);
}

TEST(test_ini_long_lines, "text: ini very long lines") {
    const u32 ok_len = 200 * 1024, bad_len = INI_LINE_MAX + 10;
    Vec<char> text = {};
    buf_append(&text, "[S]\nbefore=1\nlong=", 18);
    for (u32 i = 0; i < ok_len; ++i) buf_append(&text, "x", 1);
    buf_append(&text, "\ntoo_long=", 10);
    for (u32 i = 0; i < bad_len; ++i) buf_append(&text, "y", 1);
    buf_append(&text, "\nafter=2", 8);       // no final newline
    IniDoc d = {};
    CHECK(ini_parse(&d, text.data, text.count));
    const u32 s = ini_section(&d, "S");
    CHECK(strlen(ini_get(&d, s, "long")) == ok_len);
    CHECK(!ini_has(&d, s, "too_long"));
    CHECK(!strcmp(ini_get(&d, s, "before"), "1") && !strcmp(ini_get(&d, s, "after"), "2"));
    char small[8] = "keep";
    ini_get_str(&d, s, "long", small, sizeof(small));
    CHECK(!strcmp(small, "xxxxxxx"));
    ini_get_str(&d, s, "missing", small, sizeof(small));
    CHECK(!strcmp(small, "xxxxxxx"));
    // Cut instead of skipped, at a custom limit.
    CHECK(ini_parse_ex(&d, text.data, text.count, &TRAILING_DIALECT));
    const u32 t = ini_section(&d, "S");
    CHECK(strlen(ini_get(&d, t, "long")) == 4096 - 5 && strlen(ini_get(&d, t, "too_long")) == 4096 - 9);
    CHECK(!strcmp(ini_get(&d, t, "after"), "2"));
    ini_free(&d);
    vec_free(&text);
}

TEST(test_ini_garbage, "text: ini survives random bytes (both dialects)") {
    u32 seed = 12345;
    char buf[4096];
    for (u32 round = 0; round < 200; ++round) {
        for (u32 i = 0; i < sizeof(buf); ++i) {
            seed = seed * 1103515245u + 12345u;
            const char alphabet[] = "[]=\";#\\\r\nabcK x\x01\xC3\xFF";
            buf[i] = alphabet[(seed >> 16) % (sizeof(alphabet) - 1)];
        }
        IniDoc d = {};
        CHECK(ini_parse_ex(&d, buf, sizeof(buf), (round & 1) ? &TRAILING_DIALECT : nullptr));
        for (u32 e = 0; e < d.entries.count; ++e) CHECK(ini_key(&d, e)[0] != 0);
        ini_free(&d);
    }
}

TEST(test_ini_dialect_values, "text: ini trailing comments, verbatim quotes, raw values") {
    IniDoc d = {};
    CHECK(parse_t(&d,
                  "\xEF\xBB\xBF; leading comment\r\n"
                  "# another\r\n"
                  "  [ general ]  \r\n"
                  "  fontsize  =  20  \r\n"
                  "DEFAULTDIR = K:\\source # trailing\r\n"
                  "Dir2=C:\\Users\\me          ; empty = %USERPROFILE%\r\n"
                  "Semi=;x\r\n"
                  "Blank= ;x\r\n"
                  "Q=\"  a ; b # c \"  ; note\r\n"
                  "Q2=\"a\\nb\"\r\n"
                  "Q3=\"unterminated ; cut\r\n"
                  "Q4=\"\"\r\n"
                  "[BOOKMARK]\r\n"
                  "path = C:\\a#b;c\r\n"
                  "[Profile]\r\n"
                  "COMMAND = bash -c \"echo a ; echo b\" # not a comment  \r\n"
                  "Quoted = \"x\" y\r\n"));
    const u32 g = ini_section(&d, "General");
    CHECK(!strcmp(ini_get(&d, g, "FontSize"), "20"));
    CHECKF(!strcmp(ini_get(&d, g, "DefaultDir"), "K:\\source"), "[%s]", ini_get(&d, g, "DefaultDir"));
    CHECK(!strcmp(ini_get(&d, g, "Dir2"), "C:\\Users\\me"));
    CHECK(!strcmp(ini_get(&d, g, "Semi"), ";x"));                   // not preceded by a blank
    CHECK(!strcmp(ini_get(&d, g, "Blank"), ""));                    // the blank after '=' counts
    CHECK(!strcmp(ini_get(&d, g, "Q"), "  a ; b # c "));            // verbatim up to the last quote
    CHECK(!strcmp(ini_get(&d, g, "Q2"), "a\\nb"));                  // no escapes
    CHECK(!strcmp(ini_get(&d, g, "Q3"), "\"unterminated"));
    CHECK(!strcmp(ini_get(&d, g, "Q4"), ""));
    CHECK(!strcmp(ini_get_raw(&d, g, "DefaultDir"), "K:\\source # trailing"));
    CHECK(!strcmp(ini_get(&d, ini_section(&d, "Bookmark"), "Path"), "C:\\a#b;c"));
    const u32 p = ini_section(&d, "profile");
    CHECK(!strcmp(ini_get_raw(&d, p, "Command"), "bash -c \"echo a ; echo b\" # not a comment"));
    CHECK(!strcmp(ini_get(&d, p, "Command"), "bash -c \"echo a"));     // why it is read raw
    CHECK(!strcmp(ini_get(&d, p, "Quoted"), "x"));
    CHECK(!strcmp(ini_get_raw(&d, p, "Quoted"), "\"x\" y"));
    // The default dialect keeps ';' / '#' and unescapes quotes.
    CHECK(parse(&d, "[G]\nD=K:\\src # x\nQ=\"a\\nb\"\nR=\"x\" y\n"));
    CHECK(!strcmp(ini_get(&d, 0, "D"), "K:\\src # x") && !strcmp(ini_get(&d, 0, "Q"), "a\nb"));
    CHECK(!strcmp(ini_get(&d, 0, "R"), "\"x\" y"));
    // Escapes with trailing comments (no verbatim): quote ends at the last '"'.
    const IniDialect esc = { INI_TRAILING_COMMENTS, 0 };
    const char* t = "[G]\nQ=\"a\\tb\"  # note\nP=x # y\n";
    CHECK(ini_parse_ex(&d, t, strlen(t), &esc));
    CHECK(!strcmp(ini_get(&d, 0, "Q"), "a\tb") && !strcmp(ini_get(&d, 0, "P"), "x"));
    ini_free(&d);
}

TEST(test_ini_dialect_headers, "text: ini bad headers and leading CR in the trailing-comment dialect") {
    IniDoc d = {};
    CHECK(parse_t(&d, "[Good]\nk=1\n[Good\nk=2\n[Other]\nk=3\n"));
    CHECK(d.sections.count == 3 && d.sections.data[1].bad_header);
    const u32 g = ini_section(&d, "Good");
    CHECK(g == 0 && ini_section(&d, "Good", g) == INI_NONE);         // "[Good" isn't found
    CHECK(!strcmp(ini_get(&d, g, "k"), "1"));
    CHECK(!strcmp(ini_get(&d, ini_section(&d, "Other"), "k"), "3"));
    // '\r' at the start of a line / value is not trimmed (only blanks are).
    CHECK(parse_t(&d, "[S]\n\r[T]\nk=\rv\n"));
    CHECK(ini_section(&d, "T") == INI_NONE);
    CHECK(!strcmp(ini_get(&d, ini_section(&d, "S"), "k"), "\rv"));
    CHECK(parse(&d, "[S]\n\r[T]\nk=\rv\n"));
    CHECK(!strcmp(ini_get(&d, ini_section(&d, "T"), "k"), "v"));
    ini_free(&d);
}

TEST(test_ini_dialect_writer, "text: ini writer with trailing comments / verbatim quotes round trips") {
    const u32 wf = INI_TRAILING_COMMENTS | INI_QUOTES_VERBATIM;
    const char* values[] = { "plain", "", "  a ; b # c ", "\"quoted\"", "C:\\odd ;dir #x", "C:\\a#b;c", "tab\tin",
                             "D:\\\xC3\x89t\xC3\xA9 ; # x", "x\\ny" };
    Vec<char> out = {};
    CHECK(ini_put_section(&out, "S"));
    for (u32 i = 0; i < ARRAY_COUNT(values); ++i) CHECK(ini_put_ex(&out, "K", values[i], wf));
    CHECK(ini_put_ex(&out, "L", "multi\r\nline", wf));
    CHECK(ini_put_verbatim(&out, "Command", "bash -c \"echo ; x\" # y\nz"));
    CHECK(strstr(out.data, "K=\"  a ; b # c \"\r\n") && strstr(out.data, "K=C:\\a#b;c\r\n"));
    CHECK(strstr(out.data, "K=\"C:\\odd ;dir #x\"\r\n") && strstr(out.data, "K=tab\tin\r\n"));
    CHECK(strstr(out.data, "L=multi  line\r\n"));
    CHECK(strstr(out.data, "Command=bash -c \"echo ; x\" # y z\r\n"));
    IniDoc d = {};
    CHECK(ini_parse_ex(&d, out.data, out.count, &TRAILING_DIALECT));
    const u32 s = ini_section(&d, "S");
    u32 i = 0;
    for (u32 e = ini_next(&d, s, "K"); e != INI_NONE; e = ini_next(&d, s, "K", e), ++i)
        CHECKF(i < ARRAY_COUNT(values) && !strcmp(ini_value(&d, e), values[i]), "value %u: [%s]", i, ini_value(&d, e));
    CHECK(i == ARRAY_COUNT(values));
    CHECK(!strcmp(ini_get_raw(&d, s, "Command"), "bash -c \"echo ; x\" # y z"));
    // The default writer escapes inside quotes and quotes control characters.
    out.count = 0;
    CHECK(ini_put(&out, "K", "tab\tin") && !strcmp(out.data, "K=\"tab\\tin\"\r\n"));
    vec_free(&out);
    ini_free(&d);
}
