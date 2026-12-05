// Branch coverage for the net area's pure parsing / formatting code: URL / form encoding and the plain-http check,
// the SSE parser, line framing, JSON-RPC ids / re-serialization / message shapes / dispatch, MCP tool results, the
// stderr log ring and the HTTP header / error-text helpers. Fuzz tests for the same code: test_fuzz_net.cpp.
#include "zc/http.h"
#include "zc/jsonrpc.h"
#include "zc/lines.h"
#include "zc/log_ring.h"
#include "zc/mcp_result.h"
#include "zc/sse.h"
#include "zc/str.h"
#include "zc/test.h"
#include "zc/url.h"
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <string.h>

namespace {

bool np_vec_is(const Vec<char>* v, const char* want) {
    const u32 n = (u32)strlen(want);
    return v->count == n && (n == 0 || !memcmp(v->data, want, n));
}

const char* np_vec_str(const Vec<char>* v) { return v->data && v->count ? v->data : ""; }

}  // namespace

// ---- URL ----

TEST(test_np_url_encode_bytes, "net: url encode every byte, exact capacities") {
    for (u32 c = 1; c < 256; ++c) {
        const char s[2] = { (char)c, 0 };
        char b[8];
        CHECK(url_encode(b, sizeof(b), s));
        const bool keep = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
                          c == '.' || c == '_' || c == '~';
        char want[8];
        if (keep) snprintf(want, sizeof(want), "%c", (char)c);
        else snprintf(want, sizeof(want), "%%%02X", c);
        CHECKF(!strcmp(b, want), "byte %u -> %s", c, b);
        // Exactly enough room fits; one byte less fails with an empty (never half-escaped) prefix.
        const u32 need = (u32)strlen(want) + 1;
        char t[8];
        memset(t, '#', sizeof(t));
        CHECK(url_encode(t, need, s) && !strcmp(t, want) && t[need] == '#');
        memset(t, '#', sizeof(t));
        CHECK(!url_encode(t, need - 1, s) && t[0] == 0 && t[need - 1] == '#');
        // The append form gives the same text.
        Vec<char> v = {};
        CHECK(url_encode_append(&v, s, 1) && np_vec_is(&v, want));
        vec_free(&v);
    }
    char b[32];
    memset(b, '#', sizeof(b));
    CHECK(!url_encode(b, 1, "a") && b[0] == 0 && b[1] == '#');
    CHECK(url_encode(b, 1, "") && b[0] == 0);
    memset(b, '#', sizeof(b));
    CHECK(!url_encode(b, 7, "ab cd") && !strcmp(b, "ab%20c") && b[7] == '#');   // stops before the escape that doesn't fit
    // Append keeps what is there and adds nothing for an empty input.
    Vec<char> v = {};
    CHECK(url_encode_append(&v, "a", 1) && url_encode_append(&v, "", 0) && url_encode_append(&v, "/\xFF", 2));
    CHECK(np_vec_is(&v, "a%2F%FF"));
    vec_free(&v);
}

TEST(test_np_url_decode, "net: url decode escapes, plus, malformed, capacities") {
    char b[64];
    CHECK(url_decode(b, sizeof(b), "%aF%Af%4a", 9, false) && !strcmp(b, "\xAF\xAFJ"));
    CHECK(url_decode(b, sizeof(b), "%g1%1g%%41", 10, false) && !strcmp(b, "%g1%1g%A"));
    CHECK(url_decode(b, sizeof(b), "%2B+%20", 7, true) && !strcmp(b, "+  "));       // only a literal '+' is a space
    CHECK(url_decode(b, sizeof(b), "%FF%80", 6, false) && !strcmp(b, "\xFF\x80"));  // bytes, not checked as UTF-8
    CHECK(url_decode(b, sizeof(b), "a%", 2, false) && !strcmp(b, "a%"));
    CHECK(url_decode(b, sizeof(b), "a%4", 3, false) && !strcmp(b, "a%4"));
    CHECK(url_decode(b, sizeof(b), "abcdef", 3, false) && !strcmp(b, "abc"));       // the length bounds the input
    // NUL: escaped or literal, never in the result; out is emptied.
    strcpy(b, "junk");
    CHECK(!url_decode(b, sizeof(b), "ab%00", 5, false) && b[0] == 0);
    strcpy(b, "junk");
    CHECK(!url_decode(b, sizeof(b), "a\0b", 3, false) && b[0] == 0);
    // Capacity: result + NUL must fit.
    CHECK(url_decode(b, 2, "%41", 3, false) && !strcmp(b, "A"));
    CHECK(!url_decode(b, 1, "%41", 3, false) && b[0] == 0);
    CHECK(url_decode(b, 1, "", 0, false) && b[0] == 0);
    CHECK(!url_decode(b, 0, "", 0, false));
    memset(b, '#', sizeof(b));
    CHECK(!url_decode(b, 4, "abcd", 4, false) && b[0] == 0 && b[4] == '#');
}

TEST(test_np_url_query, "net: url query names, fragments, separators, key limits") {
    char b[64];
    CHECK(url_query_get("a=b=c", "a", b, sizeof(b)) && !strcmp(b, "b=c"));
    CHECK(url_query_get("x=1&a=%26%3D", "a", b, sizeof(b)) && !strcmp(b, "&="));
    CHECK(url_query_get("a+b=1", "a b", b, sizeof(b)) && !strcmp(b, "1"));
    CHECK(url_query_get("=x&a=2", "a", b, sizeof(b)) && !strcmp(b, "2"));      // empty name skipped
    CHECK(!url_query_get("=x", "", b, sizeof(b)));
    CHECK(!url_query_get("A=1", "a", b, sizeof(b)));                             // case-sensitive
    CHECK(url_query_get("??a=1", "?a", b, sizeof(b)) && !strcmp(b, "1"));       // only one '?' is skipped
    CHECK(!url_query_get("#a=1", "a", b, sizeof(b)));
    CHECK(!url_query_get("?", "a", b, sizeof(b)));
    CHECK(url_query_get("a=1#", "a", b, sizeof(b)) && !strcmp(b, "1"));
    CHECK(url_query_get("a=1&", "a", b, sizeof(b)) && !strcmp(b, "1"));
    CHECK(url_query_get("&&a", "a", b, sizeof(b)) && b[0] == 0);
    CHECK(url_query_get("a=%zz", "a", b, sizeof(b)) && !strcmp(b, "%zz"));
    CHECK(!url_query_get("a=1", nullptr, b, sizeof(b)));
    b[0] = 'x';
    CHECK(!url_query_get("a=1", "a", b, 0) && b[0] == 'x');                     // cap 0: nothing written
    CHECK(!url_query_get("a=12", "a", b, 2) && b[0] == 0);
    // Names decode into 256 bytes: a 255-byte name is found, a 256-byte one is not.
    char q[600], name[300];
    memset(name, 'n', 255);
    name[255] = 0;
    snprintf(q, sizeof(q), "%s=ok", name);
    CHECK(url_query_get(q, name, b, sizeof(b)) && !strcmp(b, "ok"));
    memset(name, 'n', 256);
    name[256] = 0;
    snprintf(q, sizeof(q), "%s=ok", name);
    CHECK(!url_query_get(q, name, b, sizeof(b)));
    // An encoded name decodes before the limit applies: 255 escapes = 765 bytes of query.
    Vec<char> big = {};
    for (u32 i = 0; i < 255; ++i) buf_append(&big, "%6E", 3);
    buf_append(&big, "=v", 2);
    memset(name, 'n', 255);
    name[255] = 0;
    CHECK(url_query_get(big.data, name, b, sizeof(b)) && !strcmp(b, "v"));
    vec_free(&big);
}

TEST(test_np_url_form_roundtrip, "net: url form fields read back through url_query_get") {
    static const char* const PAIRS[][2] = { { "a b", "c d" }, { "x&y", "1=2" }, { "\xC3\xA9", "~-._" }, { "plus+", "+" },
                                            { "pct", "100%" }, { "empty", "" }, { "slash/q?", "#frag" } };
    Vec<char> f = {};
    for (const auto& p : PAIRS) CHECK(url_form_add(&f, p[0], p[1]));
    buf_append(&f, "", 0);
    for (const auto& p : PAIRS) {
        char v[64];
        CHECKF(url_query_get(f.data, p[0], v, sizeof(v)) && !strcmp(v, p[1]), "%s -> %s", p[0], v);
    }
    CHECK(!strchr(f.data, ' ') && !strchr(f.data, '+') && !strchr(f.data, '#'));
    vec_free(&f);
    // The first field has no '&'; a name and value that are both empty still give "=".
    Vec<char> g = {};
    CHECK(url_form_add(&g, "", "") && url_form_add(&g, "", ""));
    CHECK(np_vec_is(&g, "=&="));
    vec_free(&g);
}

TEST(test_np_url_plain_http, "net: url plain-http check: schemes, hosts, ports, IPv6, userinfo, whitespace") {
    struct Case {
        const char* url;
        bool remote;
    };
    static const Case CASES[] = {
        { " \thttp://example.com", true },          // leading blanks skipped
        { "\thttp://localhost", false },
        { "\nhttp://example.com", false },          // only spaces / tabs are skipped: not an http URL
        { "http://localhost:0", false },
        { "http://localhost:65535/x", false },
        { "http://localhost:65536", false },        // the port isn't validated here (WinHTTP rejects it)
        { "http://localhost:abc", false },
        { "http://127.0.0.1:99999", false },
        { "http://127.1", false },                  // 127/8 written short
        { "http://127.255.255.255", false },
        { "http://127..", false },                  // digits and dots only: still "127."
        { "http://127.", true },                    // too short to be an address
        { "http://127", true },
        { "http://128.0.0.1", true },
        { "http://127.0.0.1.nip.io", true },
        { "http://127.0.0.1x", true },
        { "http://0.0.0.0", true },
        { "http://localhost.", true },
        { "http://localhostx", true },
        { "http://local", true },
        { "http://LocalHost:80/", false },
        { "HtTp://127.0.0.1/", false },
        { "http://", true },                        // no host: not known to be loopback
        { "http:///path", true },
        { "http:/localhost", false },               // not "http://"
        { "http:", false },
        { "https://127.0.0.1", false },
        { "ftp://example.com", false },
        { "ws://example.com", false },
        { "httpx://example.com", false },
        { "http://[::1]", false },
        { "http://[::1]/", false },
        { "http://[::1]:65536", false },
        { "http://[::1", false },                   // unterminated literal: treated like [::1] (WinHTTP rejects it)
        { "http://[::2]", true },
        { "http://[::ffff:127.0.0.1]", true },      // only "[::1]" is recognized
        { "http://[0:0:0:0:0:0:0:1]", true },
        { "http://[]", true },
        { "http://[::1]@evil.com", true },
        { "http://user@localhost", true },          // any userinfo: don't guess
        { "http://@localhost", true },
        { "http://localhost/@x", false },           // '@' in the path / query / fragment / after '\'
        { "http://localhost?@x", false },
        { "http://localhost#@x", false },
        { "http://localhost\\@evil.com", false },
        { "http://example.com\\x", true },
        { "http://%6c%6f%63%61%6c%68%6f%73%74", true },     // percent-encoded host: not decoded, not loopback
    };
    for (const Case& c : CASES) CHECKF(url_plain_http_remote(c.url) == c.remote, "%s", c.url);
    // Very long hosts / authorities.
    Vec<char> u = {};
    buf_append(&u, "http://", 7);
    for (u32 i = 0; i < 20000; ++i) buf_append(&u, "a", 1);
    CHECK(url_plain_http_remote(u.data));
    u.count = 0;
    buf_append(&u, "http://127.", 11);
    for (u32 i = 0; i < 20000; ++i) buf_append(&u, i & 1 ? "." : "1", 1);
    CHECK(!url_plain_http_remote(u.data));
    buf_append(&u, "@x", 2);
    CHECK(url_plain_http_remote(u.data));
    vec_free(&u);
}

// ---- SSE ----

namespace {

struct NpSse {
    Vec<char> log;          // "[event|data|id]" per event
    u32 n;
    u32 bad_nul;            // data[data_len] != 0
};

void np_sse_fn(void* user, const SseEvent* ev) {
    NpSse* g = (NpSse*)user;
    ++g->n;
    if (ev->data[ev->data_len] != 0) ++g->bad_nul;
    buf_append(&g->log, "[", 1);
    buf_append(&g->log, ev->event, (u32)strlen(ev->event));
    buf_append(&g->log, "|", 1);
    buf_append(&g->log, ev->data, ev->data_len);
    buf_append(&g->log, "|", 1);
    buf_append(&g->log, ev->id, (u32)strlen(ev->id));
    buf_append(&g->log, "]", 1);
}

// Feeds s[0..n) split at the given cut positions (ascending), finishes; returns the parser's retry / dropped.
void np_sse_run(const char* s, u32 n, const u32* cuts, u32 ncuts, NpSse* g, u32* retry = nullptr, u32* dropped = nullptr) {
    SseParser p;
    sse_init(&p);
    u32 at = 0;
    for (u32 k = 0; k <= ncuts; ++k) {
        const u32 end = k < ncuts ? cuts[k] : n;
        sse_feed(&p, s + at, end - at, np_sse_fn, g);
        at = end;
    }
    sse_finish(&p, np_sse_fn, g);
    if (retry) *retry = p.retry_ms;
    if (dropped) *dropped = p.dropped;
    sse_free(&p);
}

void np_sse_free(NpSse* g) {
    vec_free(&g->log);
    *g = {};
}

}  // namespace

TEST(test_np_sse_fields, "net: SSE fields: event, id persistence, retry, unknown fields, value spaces") {
    static const char s[] = "event: a\ndata: 1\n\n"
                    "data: 2\n\n"                       // event type resets after dispatch
                    "id: 42\ndata:3\n\n"
                    "data:  4\n\n"                      // one leading space removed
                    "data: 5\nid\n\n"                   // "id" alone: id = ""
                    "id: x\0y\ndata: 6\n\n"             // id with NUL ignored (keeps "")
                    "id: k\nData: no\nevent\ndata: a:b\n\n"   // field names are case-sensitive; "event" alone = ""
                    "event: lost\n\n"                   // no data: nothing, the type resets
                    "data: 7\n\n"
                    "foo: bar\ndata\ndata\n\n"          // two empty data lines: "\n"
                    "retry: 1500\nretry: x\nretry: -1\nretry:\nretry:  9\nretry: 9 \n";
    const u32 n = sizeof(s) - 1;
    NpSse g = {};
    u32 retry = 0;
    np_sse_run(s, n, nullptr, 0, &g, &retry);
    buf_append(&g.log, "", 0);
    const char* want = "[a|1|][|2|][|3|42][| 4|42][|5|][|6|][|a:b|k][|7|k][|\n|k]";
    CHECKF(np_vec_is(&g.log, want), "%s", np_vec_str(&g.log));
    CHECK(retry == 1500 && g.bad_nul == 0);
    np_sse_free(&g);

    // Long event / id values are cut to their buffers (63 / 127 bytes).
    Vec<char> v = {};
    buf_append(&v, "event: ", 7);
    for (u32 i = 0; i < 100; ++i) buf_append(&v, "e", 1);
    buf_append(&v, "\nid: ", 5);
    for (u32 i = 0; i < 200; ++i) buf_append(&v, "i", 1);
    buf_append(&v, "\ndata: d\n\n", 10);
    SseParser p;
    sse_init(&p);
    struct Lens {
        u32 ev, id;
    } lens = {};
    sse_feed(&p, v.data, v.count, [](void* u, const SseEvent* ev) {
        ((Lens*)u)->ev = (u32)strlen(ev->event);
        ((Lens*)u)->id = (u32)strlen(ev->id);
    }, &lens);
    CHECKF(lens.ev == 63 && lens.id == 127, "event %u id %u", lens.ev, lens.id);
    sse_free(&p);
    vec_free(&v);
}

TEST(test_np_sse_retry, "net: SSE retry bounds") {
    struct Case {
        const char* line;
        u32 want;       // 0 = rejected (retry_ms stays 0)
    };
    static const Case CASES[] = { { "retry: 0\n", 0 },          { "retry: 1\n", 1 },
                                  { "retry: 100000000\n", 100000000 }, { "retry: 1000000009\n", 1000000009 },
                                  { "retry: 1000000010\n", 0 }, { "retry: 4294967295\n", 0 },
                                  { "retry: 99999999999\n", 0 }, { "retry: 0007\n", 7 },
                                  { "retry: 1e3\n", 0 },        { "retry: +5\n", 0 } };
    for (const Case& c : CASES) {
        NpSse g = {};
        u32 retry = 0;
        np_sse_run(c.line, (u32)strlen(c.line), nullptr, 0, &g, &retry);
        CHECKF(retry == c.want && g.n == 0, "%s -> %u", c.line, retry);
        np_sse_free(&g);
    }
    // A later invalid value keeps the earlier one.
    NpSse g = {};
    u32 retry = 0;
    const char* s = "retry: 30\nretry: 30x\n";
    np_sse_run(s, (u32)strlen(s), nullptr, 0, &g, &retry);
    CHECK(retry == 30);
    np_sse_free(&g);
}

TEST(test_np_sse_split_everywhere, "net: SSE line endings CR / LF / CRLF / LF CR, split at every pair of positions") {
    const char* s = "\xEF\xBB\xBF" "data: a\r\n\r\nevent: e1\rdata:b\rdata:  c\nid: 7\n\n: comment\r\nretry: 250\r\n"
                    "data\n\nid\ndata: z\r\rdata: q\n\rdata: tail";
    const u32 n = (u32)strlen(s);
    NpSse ref = {};
    u32 ref_retry = 0;
    np_sse_run(s, n, nullptr, 0, &ref, &ref_retry);
    buf_append(&ref.log, "", 0);
    CHECKF(np_vec_is(&ref.log, "[|a|][e1|b\n c|7][||7][|z|][|q|]"), "%s", np_vec_str(&ref.log));
    CHECK(ref_retry == 250);
    u32 bad = 0;
    for (u32 a = 0; a <= n; ++a) {
        for (u32 b = a; b <= n; ++b) {
            const u32 cuts[2] = { a, b };
            NpSse g = {};
            u32 retry = 0;
            np_sse_run(s, n, cuts, 2, &g, &retry);
            buf_append(&g.log, "", 0);
            if (!np_vec_is(&g.log, ref.log.data) || retry != ref_retry) {
                if (!bad++) CHECKF(false, "split %u/%u: %s", a, b, np_vec_str(&g.log));
            }
            np_sse_free(&g);
        }
    }
    CHECKF(bad == 0, "%u splits differ", bad);
    // Byte by byte.
    u32 cuts[256];
    for (u32 i = 0; i < n; ++i) cuts[i] = i + 1;
    NpSse g = {};
    np_sse_run(s, n, cuts, n - 1, &g);
    buf_append(&g.log, "", 0);
    CHECK(np_vec_is(&g.log, ref.log.data));
    np_sse_free(&g);
    np_sse_free(&ref);
}

TEST(test_np_sse_bom, "net: SSE BOM: skipped once at the start however it is split, kept elsewhere") {
    const char* s = "\xEF\xBB\xBF" "data: x\n\n";
    const u32 n = (u32)strlen(s);
    for (u32 a = 0; a <= n; ++a) {
        for (u32 b = a; b <= n; ++b) {
            const u32 cuts[2] = { a, b };
            NpSse g = {};
            np_sse_run(s, n, cuts, 2, &g);
            buf_append(&g.log, "", 0);
            CHECKF(np_vec_is(&g.log, "[|x|]"), "split %u/%u: %s", a, b, np_vec_str(&g.log));
            np_sse_free(&g);
        }
    }
    // A second BOM is part of the first line's field name (unknown field: ignored).
    const char* two = "\xEF\xBB\xBF\xEF\xBB\xBF" "data: x\n\ndata: y\n\n";
    NpSse g = {};
    np_sse_run(two, (u32)strlen(two), nullptr, 0, &g);
    buf_append(&g.log, "", 0);
    CHECK(np_vec_is(&g.log, "[|y|]"));
    np_sse_free(&g);
    // A partial BOM is not a BOM, however it is split.
    const char* part = "\xEF\xBB" "data: x\n\ndata: y\n\n";
    for (u32 a = 0; a <= 4; ++a) {
        const u32 cuts[1] = { a };
        np_sse_run(part, (u32)strlen(part), cuts, 1, &g);
        buf_append(&g.log, "", 0);
        CHECKF(np_vec_is(&g.log, "[|y|]"), "split %u: %s", a, np_vec_str(&g.log));
        np_sse_free(&g);
    }
    // A stream that is only a BOM (or part of one) gives nothing; mid-stream BOM bytes are data.
    const char* lone[] = { "\xEF", "\xEF\xBB", "\xEF\xBB\xBF" };
    for (const char* l : lone) {
        np_sse_run(l, (u32)strlen(l), nullptr, 0, &g);
        CHECK(g.n == 0);
        np_sse_free(&g);
    }
    const char* mid = "data: \xEF\xBB\xBFz\n\n";
    np_sse_run(mid, (u32)strlen(mid), nullptr, 0, &g);
    buf_append(&g.log, "", 0);
    CHECK(np_vec_is(&g.log, "[|\xEF\xBB\xBFz|]"));
    np_sse_free(&g);
}

TEST(test_np_sse_binary, "net: SSE data with NUL and high bytes, finish semantics") {
    const char s[] = "data: a\0b\xFF\ndata:\0\n\n";
    NpSse g = {};
    np_sse_run(s, sizeof(s) - 1, nullptr, 0, &g);
    CHECK(g.n == 1 && g.bad_nul == 0);
    const char want[] = "[|a\0b\xFF\n\0|]";
    CHECK(g.log.count == sizeof(want) - 1 && !memcmp(g.log.data, want, g.log.count));
    np_sse_free(&g);
    // finish: an unterminated last line is processed (retry / id) but its event is not dispatched.
    SseParser p;
    sse_init(&p);
    sse_feed(&p, "data: a\nretry: 77", 17, np_sse_fn, &g);
    sse_finish(&p, np_sse_fn, &g);
    CHECK(g.n == 0 && p.retry_ms == 77);
    sse_free(&p);
    // A stream that ends with CR: no extra line, nothing dispatched without the blank line.
    sse_init(&p);
    sse_feed(&p, "data: a\r", 8, np_sse_fn, &g);
    sse_finish(&p, np_sse_fn, &g);
    CHECK(g.n == 0);
    sse_free(&p);
    // Empty feeds change nothing.
    sse_init(&p);
    sse_feed(&p, "", 0, np_sse_fn, &g);
    sse_feed(&p, "data: q\r", 8, np_sse_fn, &g);
    sse_feed(&p, "", 0, np_sse_fn, &g);
    sse_feed(&p, "\n\n", 2, np_sse_fn, &g);
    CHECK(g.n == 1);
    sse_finish(&p, np_sse_fn, &g);
    sse_free(&p);
    np_sse_free(&g);
}

TEST(test_np_sse_caps, "net: SSE event over SSE_MAX_EVENT dropped and counted, the next one delivered") {
    const u32 MB = 1u << 20;
    char* x = (char*)malloc(MB + 8);
    CHECK(x != nullptr);
    if (!x) return;
    memcpy(x, "data: ", 6);
    memset(x + 6, 'x', MB);
    x[6 + MB] = '\n';
    SseParser p;
    sse_init(&p);
    NpSse g = {};
    // 33 complete 1 MiB data lines: the event passes the limit at the 32nd and is dropped at its blank line.
    for (u32 i = 0; i < 33; ++i) sse_feed(&p, x, MB + 7, np_sse_fn, &g);
    sse_feed(&p, "\n", 1, np_sse_fn, &g);
    CHECK(g.n == 0 && p.dropped == 1);
    // Data of exactly SSE_MAX_EVENT bytes is delivered: 31 lines of 1 MiB, 31 '\n' joins and a last line up to the limit.
    struct Big {
        u32 n, len;
        char first[8];
    } big = {};
    auto big_fn = [](void* u, const SseEvent* ev) {
        Big* b = (Big*)u;
        ++b->n;
        b->len = ev->data_len;
        strncpy_s(b->first, ev->data, _TRUNCATE);
    };
    const u32 last = SSE_MAX_EVENT - 31 * MB - 31;
    for (u32 i = 0; i < 31; ++i) sse_feed(&p, x, MB + 7, big_fn, &big);
    sse_feed(&p, x, 6 + last, big_fn, &big);
    sse_feed(&p, "\n\n", 2, big_fn, &big);
    CHECKF(big.n == 1 && big.len == SSE_MAX_EVENT && p.dropped == 1, "events %u len %u dropped %u", big.n, big.len, p.dropped);
    // One more byte and it is dropped; the next event is fine.
    for (u32 i = 0; i < 31; ++i) sse_feed(&p, x, MB + 7, big_fn, &big);
    sse_feed(&p, x, 6 + last + 1, big_fn, &big);
    sse_feed(&p, "\n\ndata: ok\n\n", 12, big_fn, &big);
    CHECKF(big.n == 2 && big.len == 2 && !strcmp(big.first, "ok") && p.dropped == 2, "events %u dropped %u", big.n, p.dropped);
    sse_free(&p);
    np_sse_free(&g);
    free(x);
}

// ---- line framing ----

namespace {

struct NpLines {
    Vec<char> log;      // each line + '\x01'
    u32 n;
};

void np_line_fn(void* user, const char* line, u32 len) {
    NpLines* g = (NpLines*)user;
    ++g->n;
    buf_append(&g->log, line, len);
    buf_append(&g->log, "\x01", 1);
}

void np_lines_run(const char* s, u32 n, u32 max, u32 flags, const u32* cuts, u32 ncuts, NpLines* g, u32* dropped) {
    LineSplitter l = {};
    l.max = max;
    l.flags = flags;
    u32 at = 0;
    for (u32 k = 0; k <= ncuts; ++k) {
        const u32 end = k < ncuts ? cuts[k] : n;
        lines_feed(&l, s + at, end - at, np_line_fn, g);
        at = end;
    }
    lines_finish(&l, np_line_fn, g);
    if (dropped) *dropped = l.dropped;
    lines_free(&l);
}

bool np_lines_is(const NpLines* g, const char* want, u32 want_len) {
    return g->log.count == want_len && (!want_len || !memcmp(g->log.data, want, want_len));
}

}  // namespace

TEST(test_np_lines_endings, "net: lines CR handling, CRLF across chunks, NUL bytes") {
    const char s[] = "a\r\nb\rc\nd\r\r\n\0x\0\n\r\n\r";
    const u32 n = sizeof(s) - 1;
    const char want[] = "a\x01" "b\rc\x01" "d\r\x01" "\0x\0\x01" "\x01" "\x01";     // a lone CR at the end is an empty line
    for (u32 a = 0; a <= n; ++a) {
        const u32 cuts[1] = { a };
        NpLines g = {};
        u32 dropped = 0;
        np_lines_run(s, n, 0, 0, cuts, 1, &g, &dropped);
        CHECKF(np_lines_is(&g, want, sizeof(want) - 1) && dropped == 0, "split %u: %u lines", a, g.n);
        vec_free(&g.log);
    }
}

TEST(test_np_lines_max, "net: lines exactly max, max + 1, CR counted, truncate + skip-blank") {
    struct Case {
        const char* in;
        u32 flags;
        const char* want;
        u32 dropped;
    };
    static const Case CASES[] = {
        { "abcd\n", 0, "abcd\x01", 0 },
        { "abcde\nxy\n", 0, "xy\x01", 1 },
        { "abcd\r\n", 0, "", 1 },                                       // the CR counts toward the limit
        { "abcd\r\n", LINES_TRUNCATE_LONG, "abcd\x01", 1 },
        { "abc\r\r\n", LINES_TRUNCATE_LONG, "abc\x01", 1 },             // head "abc\r": its CR is stripped too
        { "    abcdef\nz\n", LINES_SKIP_BLANK | LINES_TRUNCATE_LONG, "z\x01", 1 },     // the head is blank
        { "  ab\n\t\t\t\t\t\n", LINES_SKIP_BLANK, "ab\x01", 1 },
        { "abcdefgh", 0, "", 1 },                                       // finish counts an overlong tail
        { "abcdefgh", LINES_TRUNCATE_LONG, "abcd\x01", 1 },
        { "\n\n", 0, "\x01\x01", 0 },
        { "\n \n", LINES_SKIP_BLANK, "", 0 },
    };
    for (const Case& c : CASES) {
        const u32 n = (u32)strlen(c.in);
        for (u32 a = 0; a <= n; ++a) {
            const u32 cuts[1] = { a };
            NpLines g = {};
            u32 dropped = 0;
            np_lines_run(c.in, n, 4, c.flags, cuts, 1, &g, &dropped);
            buf_append(&g.log, "", 0);
            CHECKF(np_lines_is(&g, c.want, (u32)strlen(c.want)) && dropped == c.dropped, "'%s' flags %u split %u: '%s' dropped %u",
                   c.in, c.flags, a, np_vec_str(&g.log), dropped);
            vec_free(&g.log);
        }
    }
}

TEST(test_np_lines_reuse, "net: lines finish resets the splitter, jrpc_lines_feed sets max / flags per call") {
    LineSplitter l = {};
    l.max = 3;
    NpLines g = {};
    lines_feed(&l, "abcdef", 6, np_line_fn, &g);         // overflowing partial line
    lines_finish(&l, np_line_fn, &g);
    CHECK(g.n == 0 && l.dropped == 1 && !l.overflow && l.line.count == 0);
    lines_feed(&l, "ok\n", 3, np_line_fn, &g);
    lines_finish(&l, np_line_fn, &g);
    CHECK(g.n == 1 && l.dropped == 1);
    lines_free(&l);
    CHECK(l.line.data == nullptr && l.max == 0 && l.dropped == 0);
    vec_free(&g.log);

    JrpcLines j = {};
    g = {};
    jrpc_lines_feed(&j, "  {\"a\":1}\r\n\n", 12, np_line_fn, &g);
    CHECK(j.flags == LINES_SKIP_BLANK && j.max == 0);
    jrpc_lines_feed(&j, "0123456789\nshort\n", 17, np_line_fn, &g, 8);
    CHECK(j.max == 8 && j.dropped == 1);
    buf_append(&g.log, "", 0);
    CHECK(np_vec_is(&g.log, "{\"a\":1}\x01short\x01"));
    jrpc_lines_free(&j);
    CHECK(j.line.data == nullptr);
    vec_free(&g.log);
}

TEST(test_np_read_lines_opts, "net: read_lines with truncate / max, write_all of nothing") {
    HANDLE r, w;
    CHECK(CreatePipe(&r, &w, nullptr, 0));
    const char* s = "0123456789\nab\r\n\nlong-tail";
    CHECK(write_all(w, s, (u32)strlen(s)));
    CHECK(write_all(w, "", 0));
    CloseHandle(w);
    NpLines g = {};
    read_lines(r, np_line_fn, &g, LINES_TRUNCATE_LONG, 4);
    CloseHandle(r);
    buf_append(&g.log, "", 0);
    CHECKF(np_vec_is(&g.log, "0123\x01" "ab\x01" "\x01" "long\x01"), "%s", np_vec_str(&g.log));
    vec_free(&g.log);
    // An invalid handle reads nothing (the loop ends at once).
    g = {};
    read_lines(INVALID_HANDLE_VALUE, np_line_fn, &g);
    CHECK(g.n == 0);
}

// ---- JSON-RPC ----

TEST(test_np_jrpc_ids, "net: JSON-RPC ids: numbers, strings, other kinds, length limit, NUL, writing") {
    char a71[80], a72[80];
    memset(a71, 'a', 71);
    a71[71] = 0;
    memset(a72, 'a', 72);
    a72[72] = 0;
    char src[400];
    snprintf(src, sizeof(src), "[1,-1.5e3,\"s\",null,true,{},[],\"%s\",\"%s\",\"a\\u0000b\",\"q\\\"\\\\\",1e400,\"\"]", a71, a72);
    JsonDoc d = {};
    CHECK(json_parse(&d, src, (u32)strlen(src)));
    struct Want {
        bool ok;
        bool is_string;
        const char* text;
        const char* written;
    };
    const Want WANT[] = { { true, false, "1", "1" },     { true, false, "-1.5e3", "-1.5e3" }, { true, true, "s", "\"s\"" },
                          { false, false, "", "null" },  { false, false, "", "null" },        { false, false, "", "null" },
                          { false, false, "", "null" },  { true, true, a71, nullptr },        { false, false, "", "null" },
                          { false, false, "", "null" },  { true, true, "q\"\\", "\"q\\\"\\\\\"" },
                          { true, false, "1e400", "1e400" }, { true, true, "", "\"\"" } };
    u32 i = 0;
    for (u32 c = d.nodes.data[0].first; c != JSON_NONE; c = d.nodes.data[c].next, ++i) {
        if (i >= ARRAY_COUNT(WANT)) break;
        JrpcId id;
        memset(&id, 0x55, sizeof(id));
        const bool ok = jrpc_id_from(&d, c, &id);
        CHECKF(ok == WANT[i].ok && id.valid == ok, "element %u", i);
        if (ok) CHECKF(id.is_string == WANT[i].is_string && !strcmp(id.text, WANT[i].text), "element %u: %s", i, id.text);
        else CHECK(!id.valid);
        if (WANT[i].written) {
            Vec<char> out = {};
            JsonWriter w;
            jw_init(&w, &out);
            jrpc_write_id(&w, &id);
            CHECKF(np_vec_is(&out, WANT[i].written), "element %u written %s", i, np_vec_str(&out));
            vec_free(&out);
        }
    }
    CHECK(i == ARRAY_COUNT(WANT));
    JrpcId id;
    CHECK(!jrpc_id_from(&d, JSON_NONE, &id) && !jrpc_id_from(&d, d.nodes.count, &id) && !id.valid);
    json_free(&d);
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    jrpc_write_id(&w, nullptr);
    CHECK(np_vec_is(&out, "null"));
    vec_free(&out);
}

TEST(test_np_jrpc_write_value, "net: JSON-RPC re-serialization: every kind, unicode, depth limit, want_kind") {
    const char* src = " { \"n\" : null , \"t\":true,\"f\":false,\"num\":-1.25E+2,\"s\":\"\\u00e9\\ud83d\\ude00\\t\\\"\","
                      "\"a\":[ ],\"o\":{ },\"\":[[1],{\"k\":[]}]}\r\n";
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    CHECK(jrpc_write_json(&w, src, (u32)strlen(src)));
    const char* want = "{\"n\":null,\"t\":true,\"f\":false,\"num\":-1.25E+2,\"s\":\"\xC3\xA9\xF0\x9F\x98\x80\\t\\\"\","
                       "\"a\":[],\"o\":{},\"\":[[1],{\"k\":[]}]}";
    CHECKF(np_vec_is(&out, want), "%s", np_vec_str(&out));
    // want_kind and invalid input write nothing.
    static const struct {
        const char* json;
        u8 kind;
        bool ok;
    } KINDS[] = { { "[1]", JSON_ARRAY, true },    { "[1]", JSON_OBJECT, false }, { "\"x\"", JSON_STRING, true },
                  { "1", JSON_NUMBER, true },     { "null", JSON_NULL, true },   { "true", JSON_TRUE, true },
                  { "true", JSON_FALSE, false },  { "", 0xFF, false },           { "   ", 0xFF, false },
                  { "{} {}", 0xFF, false },       { "[1,]", 0xFF, false },       { "\"\xFF\"", 0xFF, true } };
    for (const auto& k : KINDS) {
        out.count = 0;
        jw_init(&w, &out);
        CHECKF(jrpc_write_json(&w, k.json, (u32)strlen(k.json), k.kind) == k.ok && (k.ok || out.count == 0), "%s", k.json);
    }
    CHECK(!jrpc_write_json(&w, nullptr, 0));
    // Nested inside what the writer already holds, containers past its depth become null.
    Vec<char> deep = {};
    for (u32 i = 0; i < 64; ++i) buf_append(&deep, "[", 1);
    for (u32 i = 0; i < 64; ++i) buf_append(&deep, "]", 1);
    JsonDoc d = {};
    CHECK(json_parse(&d, deep.data, deep.count));
    out.count = 0;
    jw_init(&w, &out);
    jw_obj_begin(&w);
    jw_key(&w, "x");
    jrpc_write_value(&w, &d, 0);
    jw_obj_end(&w);
    JsonDoc back = {};
    CHECKF(json_parse(&back, out.data, out.count), "%s", back.err);
    CHECK(strstr(out.data, "null") != nullptr && !strstr(out.data, "[]"));
    json_free(&back);
    out.count = 0;
    jw_init(&w, &out);
    jrpc_write_value(&w, &d, 0);        // at depth 0 the deepest document fits whole
    CHECK(out.count == deep.count && !memcmp(out.data, deep.data, deep.count));
    out.count = 0;
    jrpc_write_value(&w, &d, JSON_NONE);
    CHECK(np_vec_is(&out, "null"));
    json_free(&d);
    vec_free(&deep);
    vec_free(&out);
}

namespace {

struct NpRpc {
    Vec<char> sent;             // every message, '\n'-terminated
    u32 sends, notes, requests, replies;
    char last_method[512];
    const void* last_hint;
    u64 last_out_id;
    bool last_is_request;
    bool fail_send;
    bool answer;                // answer requests with {"ok":1}
    JrpcId last_id;
    u32 last_params;
    u8 status;
    i64 code;
    char message[512];
    u32 error_data_kind;        // JSON kind of error.data, 0xFF = absent
    u32 abandoned;
};

bool np_rpc_send(void* user, const JrpcOutMsg* m) {
    NpRpc* r = (NpRpc*)user;
    if (r->fail_send) return false;
    ++r->sends;
    CHECK(m->json[m->len] == '\n' && !memchr(m->json, '\n', m->len) && !memchr(m->json, '\r', m->len));
    buf_append(&r->sent, m->json, m->len + 1);
    r->last_hint = m->hint;
    r->last_out_id = m->id;
    r->last_is_request = m->is_request;
    strncpy_s(r->last_method, m->method ? m->method : "(null)", _TRUNCATE);
    return true;
}

void np_rpc_note(void* user, const char* method, const JsonDoc*, u32 params) {
    NpRpc* r = (NpRpc*)user;
    ++r->notes;
    strncpy_s(r->last_method, method, _TRUNCATE);
    r->last_params = params;
}

void np_rpc_request(void* user, JrpcConn* c, const JrpcId* id, const char* method, const JsonDoc*, u32 params) {
    NpRpc* r = (NpRpc*)user;
    ++r->requests;
    r->last_id = *id;
    r->last_params = params;
    strncpy_s(r->last_method, method, _TRUNCATE);
    if (r->answer) jrpc_respond(c, id, "{\"ok\":1}", 8);
}

void np_rpc_abandon(void* user, u64, bool) { ++((NpRpc*)user)->abandoned; }

void np_rpc_reply(void* user, JrpcReply* rep) {
    NpRpc* r = (NpRpc*)user;
    ++r->replies;
    r->status = rep->status;
    r->code = rep->code;
    strncpy_s(r->message, rep->message, _TRUNCATE);
    r->error_data_kind = rep->error_data == JSON_NONE ? 0xFF : json_kind(&rep->doc, rep->error_data);
}

JrpcConn* np_rpc_open(NpRpc* r, bool handlers = true) {
    *r = {};
    JrpcHandlers h = {};
    h.user = r;
    h.send = np_rpc_send;
    if (handlers) {
        h.on_notification = np_rpc_note;
        h.on_request = np_rpc_request;
        h.on_abandon = np_rpc_abandon;
    }
    return jrpc_open(&h);
}

void np_rpc_recv(JrpcConn* c, const char* s) { jrpc_receive(c, s, (u32)strlen(s)); }

}  // namespace

TEST(test_np_jrpc_build, "net: JSON-RPC message shapes: request, notification, result, error, hints, send failure") {
    NpRpc r;
    JrpcConn* c = np_rpc_open(&r);
    int hint = 0;
    const u64 id = jrpc_request(c, "m", "{\"a\":1}", 7, 0, np_rpc_reply, &r, &hint);
    CHECK(id == 1 && r.last_hint == &hint && r.last_out_id == 1 && r.last_is_request && !strcmp(r.last_method, "m"));
    CHECKF(np_vec_is(&r.sent, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\",\"params\":{\"a\":1}}\n"), "%s", np_vec_str(&r.sent));
    r.sent.count = 0;
    CHECK(jrpc_request(c, "x\"\n/y", "[1]", 0, 0, np_rpc_reply, &r) == 2);     // params_len 0: no params
    CHECKF(np_vec_is(&r.sent, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"x\\\"\\n/y\"}\n"), "%s", np_vec_str(&r.sent));
    r.sent.count = 0;
    CHECK(jrpc_notify(c, "n", "[\n1\r\n]", 6));
    CHECK(!r.last_is_request && r.last_out_id == 0 && r.last_hint == nullptr);
    CHECKF(np_vec_is(&r.sent, "{\"jsonrpc\":\"2.0\",\"method\":\"n\",\"params\":[ 1  ]}\n"), "%s", np_vec_str(&r.sent));
    r.sent.count = 0;
    CHECK(jrpc_notify(c, "n", nullptr, 5));
    CHECK(np_vec_is(&r.sent, "{\"jsonrpc\":\"2.0\",\"method\":\"n\"}\n"));
    // Responses: id kinds, empty result, error data valid / invalid / empty.
    JrpcId sid = {};
    strcpy(sid.text, "a\"b");
    sid.is_string = sid.valid = true;
    JrpcId nid = {};
    strcpy(nid.text, "17");
    nid.valid = true;
    JrpcId bad = {};
    r.sent.count = 0;
    CHECK(jrpc_respond(c, &sid, nullptr, 0));
    CHECK(!strcmp(r.last_method, "(null)") && !r.last_is_request);
    CHECK(jrpc_respond(c, &nid, "[1,2]", 5));
    CHECK(jrpc_respond(c, &bad, "7", 1));
    CHECK(jrpc_respond(c, nullptr, "", 0));
    CHECKF(np_vec_is(&r.sent, "{\"jsonrpc\":\"2.0\",\"id\":\"a\\\"b\",\"result\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":17,\"result\":[1,2]}\n"
                              "{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":7}\n{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":{}}\n"),
           "%s", np_vec_str(&r.sent));
    r.sent.count = 0;
    CHECK(jrpc_respond_error(c, &nid, JRPC_INVALID_PARAMS, "bad \"x\"", "{\n\"k\": [1]\n}"));
    CHECK(jrpc_respond_error(c, &nid, JRPC_INTERNAL_ERROR, nullptr, "{oops"));
    CHECK(jrpc_respond_error(c, &nid, -1, "m", ""));
    CHECKF(np_vec_is(&r.sent, "{\"jsonrpc\":\"2.0\",\"id\":17,\"error\":{\"code\":-32602,\"message\":\"bad \\\"x\\\"\",\"data\":{\"k\":[1]}}}\n"
                              "{\"jsonrpc\":\"2.0\",\"id\":17,\"error\":{\"code\":-32603,\"message\":\"\",\"data\":null}}\n"
                              "{\"jsonrpc\":\"2.0\",\"id\":17,\"error\":{\"code\":-1,\"message\":\"m\"}}\n"),
           "%s", np_vec_str(&r.sent));
    // A failing transport: every send reports false; a request completes with JRPC_FAILED and is not pending.
    r.fail_send = true;
    CHECK(!jrpc_notify(c, "n", nullptr, 0) && !jrpc_respond(c, &nid, "1", 1) && !jrpc_respond_error(c, &nid, 1, "x"));
    const u32 replies = r.replies;
    CHECK(jrpc_request(c, "m", nullptr, 0, 0, np_rpc_reply, &r) == 0);
    CHECK(r.replies == replies + 1 && r.status == JRPC_FAILED && !strcmp(r.message, "could not send the request"));
    CHECK(!jrpc_pending(c, 3));
    r.fail_send = false;
    jrpc_free(c);
    CHECK(r.replies == replies + 3 && r.status == JRPC_CLOSED);     // ids 1 and 2 closed by jrpc_free
    vec_free(&r.sent);
    // No send handler at all.
    JrpcHandlers h = {};
    c = jrpc_open(&h);
    CHECK(!jrpc_notify(c, "n", nullptr, 0));
    jrpc_free(c);
}

TEST(test_np_jrpc_dispatch, "net: JSON-RPC dispatch of every message shape") {
    struct Case {
        const char* msg;
        u32 notes, requests, malformed, unmatched;
    };
    static const Case CASES[] = {
        { "{\"jsonrpc\":\"2.0\",\"method\":\"n\"}", 1, 0, 0, 0 },
        { "{\"method\":\"n\",\"id\":null,\"params\":[1]}", 1, 0, 0, 0 },     // id null: a notification
        { "{\"method\":\"r\",\"id\":0}", 0, 1, 0, 0 },
        { "{\"method\":\"r\",\"id\":\"\"}", 0, 1, 0, 0 },
        { "{\"method\":\"r\",\"id\":-2.5}", 0, 1, 0, 0 },
        { "{\"method\":\"r\",\"id\":1,\"result\":1}", 0, 1, 0, 0 },        // method wins over result
        { "{\"method\":5,\"id\":1}", 0, 0, 1, 0 },
        { "{\"method\":null}", 0, 0, 1, 0 },
        { "{\"method\":\"r\",\"id\":true}", 0, 0, 1, 0 },
        { "{\"method\":\"r\",\"id\":[1]}", 0, 0, 1, 0 },
        { "{\"method\":\"r\",\"id\":\"a\\u0000\"}", 0, 0, 1, 0 },
        { "{\"id\":1}", 0, 0, 1, 0 },
        { "{\"id\":null,\"error\":{\"code\":1}}", 0, 0, 1, 0 },
        { "{\"error\":{\"code\":1}}", 0, 0, 1, 0 },
        { "{}", 0, 0, 1, 0 },
        { "5", 0, 0, 1, 0 },
        { "\"x\"", 0, 0, 1, 0 },
        { "null", 0, 0, 1, 0 },
        { "{bad", 0, 0, 1, 0 },
        { "", 0, 0, 1, 0 },
        { "{\"id\":7,\"result\":1}", 0, 0, 0, 1 },
        { "{\"id\":\"abc\",\"result\":1}", 0, 0, 0, 1 },
        { "{\"id\":0,\"result\":1}", 0, 0, 0, 1 },
        { "{\"id\":-1,\"result\":1}", 0, 0, 0, 1 },
        { "{\"id\":1.0,\"result\":1}", 0, 0, 0, 1 },
        { "{\"id\":true,\"result\":1}", 0, 0, 0, 1 },
        { "{\"id\":\"\",\"error\":null}", 0, 0, 0, 1 },
        { "{\"id\":99999999999999999999,\"result\":1}", 0, 0, 0, 1 },
        { "[]", 0, 0, 0, 0 },                                             // empty batch: nothing to do
        { "[1,\"x\",[{\"method\":\"n\"}]]", 0, 0, 3, 0 },
        { "[{\"method\":\"n\"},{\"method\":\"r\",\"id\":3},{\"id\":5,\"result\":0},null]", 1, 1, 1, 1 },
    };
    for (const Case& k : CASES) {
        NpRpc r;
        JrpcConn* c = np_rpc_open(&r);
        np_rpc_recv(c, k.msg);
        const JrpcStats s = jrpc_stats(c);
        CHECKF(r.notes == k.notes && r.requests == k.requests && s.malformed == k.malformed && s.unmatched == k.unmatched &&
                   s.oversized == 0 && r.sends == 0,
               "%s: notes %u requests %u malformed %u unmatched %u", k.msg, r.notes, r.requests, s.malformed, s.unmatched);
        jrpc_free(c);
        vec_free(&r.sent);
    }
    // Params reach the handlers (JSON_NONE when absent); the request id is kept as received.
    NpRpc r;
    JrpcConn* c = np_rpc_open(&r);
    np_rpc_recv(c, "{\"method\":\"r\",\"id\":\"x-1\",\"params\":{\"a\":1}}");
    CHECK(r.requests == 1 && r.last_id.valid && r.last_id.is_string && !strcmp(r.last_id.text, "x-1") && r.last_params != JSON_NONE);
    np_rpc_recv(c, "{\"method\":\"n\"}");
    CHECK(r.notes == 1 && r.last_params == JSON_NONE);
    jrpc_receive(c, nullptr, 0);
    CHECK(jrpc_stats(c).malformed == 1);
    jrpc_free(c);
    vec_free(&r.sent);
}

TEST(test_np_jrpc_responses, "net: JSON-RPC response fields: error shapes, numeric-string ids, message limits") {
    NpRpc r;
    JrpcConn* c = np_rpc_open(&r);
    char msg[1200];
    struct Case {
        const char* body;           // after "id":N,
        u8 status;
        i64 code;
        const char* message;
        u32 data_kind;
    };
    static const Case CASES[] = {
        { "\"result\":5,\"error\":null", JRPC_OK, 0, "", 0xFF },
        { "\"error\":5", JRPC_ERROR, 0, "error", 0xFF },
        { "\"error\":{}", JRPC_ERROR, 0, "error", 0xFF },
        { "\"error\":{\"code\":\"x\",\"message\":7,\"data\":null}", JRPC_ERROR, 0, "error", JSON_NULL },
        { "\"error\":{\"code\":-32000.9,\"message\":\"m\\u0000cut\"}", JRPC_ERROR, -32000, "m", 0xFF },
        { "\"error\":{\"code\":9.2e18,\"message\":\"\"}", JRPC_ERROR, (i64)9.2e18, "", 0xFF },
        { "\"error\":{\"code\":-9.2e18,\"message\":\"x\",\"data\":{\"d\":1}}", JRPC_ERROR, (i64)-9.2e18, "x", JSON_OBJECT },
        { "\"result\":null", JRPC_OK, 0, "", 0xFF },
    };
    for (const Case& k : CASES) {
        const u64 id = jrpc_request(c, "m", nullptr, 0, 0, np_rpc_reply, &r);
        const u32 before = r.replies;
        snprintf(msg, sizeof(msg), "{\"jsonrpc\":\"2.0\",\"id\":%llu,%s}", (unsigned long long)id, k.body);
        np_rpc_recv(c, msg);
        CHECKF(r.replies == before + 1 && r.status == k.status && r.code == k.code && !strcmp(r.message, k.message) &&
                   r.error_data_kind == k.data_kind,
               "%s: status %u code %lld message '%s' data %u", k.body, r.status, (long long)r.code, r.message, r.error_data_kind);
    }
    // Numeric strings with leading zeros match; a second reply to the same id is unmatched.
    const u64 id = jrpc_request(c, "m", nullptr, 0, 0, np_rpc_reply, &r);
    snprintf(msg, sizeof(msg), "{\"id\":\"%019llu\",\"result\":{}}", (unsigned long long)id);
    u32 before = r.replies;
    np_rpc_recv(c, msg);
    CHECK(r.replies == before + 1 && r.status == JRPC_OK);
    np_rpc_recv(c, msg);
    CHECK(r.replies == before + 1 && jrpc_stats(c).unmatched == 1);
    snprintf(msg, sizeof(msg), "{\"id\":\"0%019llu\",\"result\":{}}", (unsigned long long)id + 1);     // 20 digits: refused
    jrpc_request(c, "m", nullptr, 0, 0, np_rpc_reply, &r);
    np_rpc_recv(c, msg);
    CHECK(jrpc_stats(c).unmatched == 2 && jrpc_pending(c, id + 1));
    // A long error message is cut to the reply's buffer.
    char longmsg[900];
    memset(longmsg, 'm', 800);
    longmsg[800] = 0;
    snprintf(msg, sizeof(msg), "{\"id\":%llu,\"error\":{\"code\":1,\"message\":\"%s\"}}", (unsigned long long)id + 1, longmsg);
    before = r.replies;
    np_rpc_recv(c, msg);
    CHECK(r.replies == before + 1 && strlen(r.message) == 511);
    jrpc_free(c);
    vec_free(&r.sent);
}

TEST(test_np_jrpc_batch_limits, "net: JSON-RPC batch limit, oversized messages, method-not-found text bounded") {
    NpRpc r;
    JrpcConn* c = np_rpc_open(&r);
    Vec<char> b = {};
    const u32 sizes[2] = { JRPC_MAX_BATCH, JRPC_MAX_BATCH + 1 };
    for (u32 n : sizes) {
        b.count = 0;
        buf_append(&b, "[", 1);
        for (u32 i = 0; i < n; ++i) buf_append(&b, i ? ",{\"method\":\"n\"}" : "{\"method\":\"n\"}", i ? 15 : 14);
        buf_append(&b, "]", 1);
        r.notes = 0;
        const u32 mal = jrpc_stats(c).malformed;
        jrpc_receive(c, b.data, b.count);
        CHECKF(n == JRPC_MAX_BATCH ? r.notes == n && jrpc_stats(c).malformed == mal : r.notes == 0 && jrpc_stats(c).malformed == mal + 1,
               "batch %u: notes %u", n, r.notes);
    }
    vec_free(&b);
    // Exactly JRPC_MAX_MESSAGE bytes is accepted, one more is oversized (whitespace padding).
    char* big = (char*)malloc(JRPC_MAX_MESSAGE + 1);
    CHECK(big != nullptr);
    if (big) {
        memset(big, ' ', JRPC_MAX_MESSAGE + 1);
        memcpy(big, "{\"method\":\"n\"}", 14);
        r.notes = 0;
        jrpc_receive(c, big, JRPC_MAX_MESSAGE);
        CHECK(r.notes == 1 && jrpc_stats(c).oversized == 0);
        jrpc_receive(c, big, JRPC_MAX_MESSAGE + 1);
        CHECK(r.notes == 1 && jrpc_stats(c).oversized == 1);
        // A framed line over the limit is dropped by the framing and counted the same way.
        jrpc_feed(c, big, JRPC_MAX_MESSAGE + 1);
        jrpc_feed(c, "\n{\"method\":\"after\"}\n", 20);
        CHECK(r.notes == 2 && !strcmp(r.last_method, "after") && jrpc_stats(c).oversized == 2);
        free(big);
    }
    jrpc_free(c);
    vec_free(&r.sent);
    // Without a request handler the answer quotes at most 100 bytes of the method.
    c = np_rpc_open(&r, false);
    char m[400];
    memset(m, 'q', 300);
    m[300] = 0;
    char msg[500];
    snprintf(msg, sizeof(msg), "{\"id\":\"i\",\"method\":\"%s\"}", m);
    np_rpc_recv(c, msg);
    JsonDoc d = {};
    CHECK(r.sends == 1 && json_parse(&d, r.sent.data, r.sent.count));
    const u32 e = json_get(&d, 0, "error");
    CHECK(json_kind(&d, json_get(&d, e, "code")) == JSON_NUMBER && d.nodes.data[json_get(&d, e, "code")].num == (f64)JRPC_METHOD_NOT_FOUND);
    CHECK(strlen(json_str(&d, json_get(&d, e, "message"))) == strlen("Method not found: ") + 100);
    CHECK(!strcmp(json_str(&d, json_get(&d, 0, "id")), "i"));
    json_free(&d);
    jrpc_free(c);
    vec_free(&r.sent);
}

TEST(test_np_jrpc_pending, "net: JSON-RPC pending table full, fail, cancel, close reasons") {
    NpRpc r;
    JrpcConn* c = np_rpc_open(&r);
    for (u32 i = 0; i < JRPC_MAX_PENDING; ++i) CHECK(jrpc_request(c, "m", nullptr, 0, 0, np_rpc_reply, &r) == i + 1);
    CHECK(r.replies == 0);
    CHECK(jrpc_request(c, "m", nullptr, 0, 0, np_rpc_reply, &r) == 0);
    CHECK(r.replies == 1 && r.status == JRPC_FAILED && !strcmp(r.message, "too many requests in flight"));
    CHECK(jrpc_fail(c, 5, "http 500") && r.replies == 2 && r.status == JRPC_FAILED && !strcmp(r.message, "http 500"));
    CHECK(!jrpc_fail(c, 5, "again") && !jrpc_cancel(c, 5) && !jrpc_pending(c, 5));
    CHECK(jrpc_fail(c, 6, nullptr) && r.message[0] == 0);
    CHECK(jrpc_cancel(c, 7) && r.status == JRPC_CANCELLED && r.abandoned == 1);
    CHECK(!jrpc_cancel(c, 0) && !jrpc_cancel(c, 100000));
    // A freed slot takes a new id.
    CHECK(jrpc_request(c, "m", nullptr, 0, 0, np_rpc_reply, &r) == JRPC_MAX_PENDING + 1);
    CHECK(!jrpc_closed(c));
    const u32 before = r.replies;
    jrpc_close(c, "");
    CHECK(jrpc_closed(c) && r.replies == before + JRPC_MAX_PENDING - 2 && r.status == JRPC_CLOSED &&
          !strcmp(r.message, "connection closed"));
    jrpc_close(c, "second reason");     // the first reason stays
    CHECK(jrpc_request(c, "m", nullptr, 0, 0, np_rpc_reply, &r) == 0 && !strcmp(r.message, "connection closed"));
    CHECK(!jrpc_notify(c, "n", nullptr, 0));
    jrpc_free(c);
    vec_free(&r.sent);
    jrpc_free(nullptr);
}

// ---- MCP tool results ----

TEST(test_np_mcp_text_limits, "net: mcp_result text limit: exact fill, UTF-8 safe cut, unlimited, note once") {
    McpToolResult r = {};
    r.text_max = 10;
    mcp_result_text(&r, "12345", 5);
    mcp_result_text(&r, "67890", 5);
    CHECK(r.text.count == 10 && !strcmp(r.text.data, "1234567890"));
    mcp_result_text(&r, "", 0);         // nothing to add: no note
    CHECK(r.text.count == 10);
    mcp_result_text(&r, "x", 1);
    CHECKF(!strcmp(r.text.data, "1234567890\n... [output truncated at 10 bytes]"), "%s", r.text.data);
    const u32 n = r.text.count;
    mcp_result_text(&r, "more", 4);
    mcp_result_printf(&r, "%s", "more");
    CHECK(r.text.count == n);
    mcp_result_free(&r);
    CHECK(r.text.data == nullptr && r.text_max == 0);
    // The cut never splits a UTF-8 sequence.
    struct Case {
        u32 max;
        const char* want;
    };
    static const Case CASES[] = { { 4, "ab\xC3\xA9" }, { 3, "ab" }, { 2, "ab" }, { 1, "a" }, { 5, "ab\xC3\xA9" },
                                  { 6, "ab\xC3\xA9\xC3\xA9" } };
    for (const Case& k : CASES) {
        r = {};
        r.text_max = k.max;
        mcp_result_text(&r, "ab\xC3\xA9\xC3\xA9!", 7);
        char want[128];
        snprintf(want, sizeof(want), "%s\n... [output truncated at %u bytes]", k.want, k.max);
        CHECKF(!strcmp(r.text.data, want), "max %u: %s", k.max, r.text.data);
        mcp_result_free(&r);
    }
    // A 4-byte sequence straddling the limit; a lone continuation run longer than a sequence.
    r = {};
    r.text_max = 2;
    mcp_result_text(&r, "a\xF0\x9F\x98\x80", 5);
    CHECK(!strncmp(r.text.data, "a\n...", 5));
    mcp_result_free(&r);
    r = {};
    r.text_max = 3;
    mcp_result_text(&r, "\x80\x80\x80\x80\x80", 5);
    CHECK(!strncmp(r.text.data, "\n...", 4));
    mcp_result_free(&r);
    // Unlimited; default limit.
    r = {};
    r.text_max = MCP_RESULT_TEXT_UNLIMITED;
    for (u32 i = 0; i < 3; ++i) {
        Vec<char> chunk = {};
        vec_reserve(&chunk, MCP_RESULT_TEXT_MAX);
        memset(chunk.data, 'u', MCP_RESULT_TEXT_MAX);
        mcp_result_text(&r, chunk.data, MCP_RESULT_TEXT_MAX);
        vec_free(&chunk);
    }
    CHECK(r.text.count == 3 * MCP_RESULT_TEXT_MAX && r.text.data[r.text.count] == 0);
    mcp_result_free(&r);
    r = {};
    char* one = (char*)malloc(MCP_RESULT_TEXT_MAX + 1);
    if (one) {
        memset(one, 'd', MCP_RESULT_TEXT_MAX + 1);
        mcp_result_text(&r, one, MCP_RESULT_TEXT_MAX + 1);
        CHECK(r.text.count > MCP_RESULT_TEXT_MAX && strstr(r.text.data + MCP_RESULT_TEXT_MAX, "[output truncated at 1048576 bytes]"));
        free(one);
    }
    mcp_result_free(&r);
}

TEST(test_np_mcp_printf_error, "net: mcp_result printf / error: long output, replace, empty") {
    McpToolResult r = {};
    char big[3000];
    memset(big, 'p', sizeof(big) - 1);
    big[sizeof(big) - 1] = 0;
    mcp_result_printf(&r, "%s", big);
    CHECK(r.text.count == 2047);
    mcp_result_printf(&r, "%s", "");    // nothing
    CHECK(r.text.count == 2047 && !r.is_error);
    mcp_result_error(&r, "failed: %d", 42);
    CHECK(r.is_error && !strcmp(r.text.data, "failed: 42"));
    mcp_result_error(&r, "%s", "");
    CHECK(r.is_error && r.text.count == 0 && r.text.data && r.text.data[0] == 0);
    mcp_result_free(&r);
    r = {};
    mcp_result_error(&r, "%s", "");     // a fresh result gets a non-null empty text
    CHECK(r.text.data && r.text.data[0] == 0 && r.is_error);
    mcp_result_free(&r);
    // The error replaces text that was over the limit (and its note).
    r = {};
    r.text_max = 4;
    mcp_result_text(&r, "123456", 6);
    mcp_result_error(&r, "e");
    CHECK(!strcmp(r.text.data, "e"));
    mcp_result_free(&r);
}

TEST(test_np_mcp_images, "net: mcp_result images: limit of 8, empty, mime default / cut, summary text") {
    McpToolResult r = {};
    for (u32 i = 0; i < MCP_RESULT_IMAGES; ++i) CHECK(mcp_result_image(&r, "QUJD", 4, i ? "image/jpeg" : nullptr));
    CHECK(r.image_count == MCP_RESULT_IMAGES && !strcmp(r.images[0].mime, "image/png") && !strcmp(r.images[1].mime, "image/jpeg"));
    CHECK(r.images[3].b64.count == 4 && !strcmp(r.images[3].b64.data, "QUJD"));
    CHECK(r.text.count == 0);
    CHECK(!mcp_result_image(&r, "QUJD", 4, "image/gif"));
    CHECKF(!strcmp(r.text.data, "[image image/gif, 4 base64 bytes: not shown]"), "%s", r.text.data);
    mcp_result_free(&r);
    CHECK(r.image_count == 0);
    r = {};
    CHECK(!mcp_result_image(&r, "", 0, ""));
    CHECKF(!strcmp(r.text.data, "[image ?, 0 base64 bytes: not shown]"), "%s", r.text.data);
    char mime[100];
    memset(mime, 'm', 99);
    mime[99] = 0;
    CHECK(mcp_result_image(&r, "QQ==", 4, mime) && strlen(r.images[0].mime) == 63);
    mcp_result_free(&r);
    // Over MCP_RESULT_IMAGE_MAX: summarized, not copied.
    char* big = (char*)malloc(MCP_RESULT_IMAGE_MAX + 1);
    if (big) {
        memset(big, 'A', MCP_RESULT_IMAGE_MAX + 1);
        r = {};
        CHECK(mcp_result_image(&r, big, MCP_RESULT_IMAGE_MAX, "image/png") && r.image_count == 1);
        CHECK(!mcp_result_image(&r, big, MCP_RESULT_IMAGE_MAX + 1, "image/png") && r.image_count == 1);
        CHECKF(!strcmp(r.text.data, "[image image/png, 16777217 base64 bytes: not shown]"), "%s", r.text.data);
        mcp_result_free(&r);
        free(big);
    }
}

namespace {
bool np_mcp_from(const char* json, McpToolResult* out) {
    JsonDoc d = {};
    *out = {};
    const bool ok = json_parse(&d, json, (u32)strlen(json));
    if (ok) mcp_result_from_json(&d, 0, out);
    json_free(&d);
    return ok;
}
}  // namespace

TEST(test_np_mcp_from_json, "net: mcp_result from CallToolResult: every block kind, separators, fallbacks") {
    const char* src =
        "{\"content\":[{\"type\":\"text\",\"text\":\"hello\"},{\"type\":\"text\",\"text\":\"world\\n\"},{\"type\":\"text\",\"text\":\"x\"},"
        "{\"type\":\"image\",\"data\":\"QUJD\",\"mimeType\":\"image/jpeg\"},{\"type\":\"image\",\"data\":5},"
        "{\"type\":\"audio\",\"data\":\"AAAA\",\"mimeType\":\"audio/wav\"},{\"type\":\"audio\"},"
        "{\"type\":\"resource_link\",\"name\":\"n\",\"uri\":\"file:///a\"},{\"type\":\"resource_link\",\"name\":\"n\",\"uri\":\"u\",\"description\":\"d\"},"
        "{\"type\":\"resource\",\"resource\":{\"uri\":\"file:///r\",\"text\":\"body\"}},"
        "{\"type\":\"resource\",\"resource\":{\"uri\":\"file:///b\",\"blob\":\"AAAA\",\"mimeType\":\"application/zip\"}},"
        "{\"type\":\"resource\",\"resource\":{\"uri\":\"u2\"}},{\"type\":\"resource\"},"
        "{\"type\":\"weird\"},{\"text\":\"no type\"},{\"type\":\"text\"},7,\"str\",null],"
        "\"isError\":true,\"structuredContent\":{\"a\":1}}";
    McpToolResult r;
    CHECK(np_mcp_from(src, &r));
    const char* want = "hello\nworld\nx\n[audio audio/wav, 4 base64 bytes]\n[audio ?, 0 base64 bytes]\n"
                       "[resource link: n <file:///a>]\n[resource link: n <u> d]\n[resource file:///r]\nbody\n"
                       "[resource file:///b: application/zip, 4 base64 bytes]\n[resource u2: binary, 0 base64 bytes]\n"
                       "[resource : binary, 0 base64 bytes]\n[unsupported content block: weird]\n[unsupported content block: ]";
    CHECKF(r.text.data && !strcmp(r.text.data, want), "%s", r.text.data ? r.text.data : "(null)");
    CHECK(r.is_error && r.image_count == 1 && !strcmp(r.images[0].mime, "image/jpeg") && !strcmp(r.images[0].b64.data, "QUJD"));
    mcp_result_free(&r);
    // structuredContent stands in for missing text (compact JSON); images keep the default mime.
    CHECK(np_mcp_from("{\"content\":[{\"type\":\"image\",\"data\":\"QQ==\"}],\"structuredContent\":{ \"b\" : [1, \"x\"] }}", &r));
    CHECKF(!strcmp(r.text.data, "{\"b\":[1,\"x\"]}") && r.image_count == 1 && !strcmp(r.images[0].mime, "image/png") && !r.is_error,
           "%s", r.text.data);
    mcp_result_free(&r);
    CHECK(np_mcp_from("{\"structuredContent\":null}", &r) && !strcmp(r.text.data, "null"));
    mcp_result_free(&r);
    // Wrong shapes: text stays a non-null empty string.
    static const char* const ODD[] = { "{\"content\":\"nope\",\"isError\":\"yes\"}", "[]", "7", "{}", "{\"content\":[]}" };
    for (const char* o : ODD) {
        CHECK(np_mcp_from(o, &r) && r.text.data && r.text.count == 0 && !r.is_error && r.image_count == 0);
        mcp_result_free(&r);
    }
    // Text with a NUL is kept by length; an unsupported type name is cut at 60 bytes.
    CHECK(np_mcp_from("{\"content\":[{\"type\":\"text\",\"text\":\"a\\u0000b\"}]}", &r));
    CHECK(r.text.count == 3 && !memcmp(r.text.data, "a\0b", 3));
    mcp_result_free(&r);
    char t[300];
    char name[100];
    memset(name, 't', 99);
    name[99] = 0;
    snprintf(t, sizeof(t), "{\"content\":[{\"type\":\"%s\"}]}", name);
    CHECK(np_mcp_from(t, &r) && r.text.count == strlen("[unsupported content block: ]") + 60);
    mcp_result_free(&r);
    // A JSON_NONE result node.
    JsonDoc d = {};
    CHECK(json_parse(&d, "{}", 2));
    r = {};
    mcp_result_from_json(&d, JSON_NONE, &r);
    CHECK(r.text.data && r.text.count == 0);
    mcp_result_free(&r);
    json_free(&d);
}

TEST(test_np_mcp_to_json, "net: mcp_result to CallToolResult JSON and back") {
    McpToolResult r = {};
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    mcp_result_to_json(&r, &w);
    CHECKF(np_vec_is(&out, "{\"content\":[{\"type\":\"text\",\"text\":\"\"}],\"isError\":false}"), "%s", np_vec_str(&out));
    mcp_result_image(&r, "QUJD", 4, nullptr);
    out.count = 0;
    jw_init(&w, &out);
    mcp_result_to_json(&r, &w);
    CHECKF(np_vec_is(&out, "{\"content\":[{\"type\":\"image\",\"data\":\"QUJD\",\"mimeType\":\"image/png\"}],\"isError\":false}"), "%s",
           np_vec_str(&out));
    mcp_result_text(&r, "a\"\n\0b", 5);
    r.is_error = true;
    buf_append(&r.structured, "{\"x\":1}", 7);
    out.count = 0;
    jw_init(&w, &out);
    mcp_result_to_json(&r, &w);
    CHECKF(np_vec_is(&out, "{\"content\":[{\"type\":\"text\",\"text\":\"a\\\"\\n\\u0000b\"},{\"type\":\"image\",\"data\":\"QUJD\","
                           "\"mimeType\":\"image/png\"}],\"structuredContent\":{\"x\":1},\"isError\":true}"),
           "%s", np_vec_str(&out));
    // Back through from_json: same text (NUL included), image, flag.
    JsonDoc d = {};
    CHECK(json_parse(&d, out.data, out.count));
    McpToolResult b = {};
    mcp_result_from_json(&d, 0, &b);
    CHECK(b.text.count == 5 && !memcmp(b.text.data, "a\"\n\0b", 5) && b.is_error && b.image_count == 1 &&
          !strcmp(b.images[0].b64.data, "QUJD"));
    mcp_result_free(&b);
    json_free(&d);
    mcp_result_free(&r);
    vec_free(&out);
}

// ---- log ring ----

namespace {

// Reference: the last LOG_RING_CAP bytes added.
void np_ring_model_add(Vec<char>* m, const char* s, u32 n) {
    buf_append(m, s, n);
    if (m->count > LOG_RING_CAP) {
        memmove(m->data, m->data + m->count - LOG_RING_CAP, LOG_RING_CAP);
        m->count = LOG_RING_CAP;
    }
}

bool np_ring_matches(LogRing* l, const Vec<char>* model) {
    Vec<char> got = {};
    log_ring_copy(l, &got);
    u32 skip = 0;
    if (model->count == LOG_RING_CAP)
        while (skip < 3 && ((u8)model->data[skip] & 0xC0) == 0x80) ++skip;
    const bool ok = got.count == model->count - skip && !memcmp(got.data, model->data + skip, got.count) && got.data[got.count] == 0;
    vec_free(&got);
    return ok;
}

}  // namespace

TEST(test_np_log_ring, "net: log ring wraparound, exact capacity, UTF-8 start, last line") {
    LogRing l = {};
    log_ring_add(&l, "x", 1);           // not initialized: ignored
    Vec<char> got = {};
    log_ring_copy(&l, &got);
    CHECK(got.count == 0 && got.data && got.data[0] == 0);
    vec_free(&got);
    char last[32] = "junk";
    log_ring_last_line(&l, last, sizeof(last));
    CHECK(last[0] == 0);
    log_ring_last_line(&l, nullptr, 10);
    log_ring_last_line(&l, last, 0);
    log_ring_free(&l);

    CHECK(log_ring_init(&l));
    Vec<char> model = {};
    // Fill exactly to capacity with uneven pieces, then one byte more.
    char piece[1000];
    u32 total = 0, k = 0;
    while (total < LOG_RING_CAP) {
        u32 n = 1 + (k * 7919) % 999;
        if (n > LOG_RING_CAP - total) n = LOG_RING_CAP - total;
        for (u32 i = 0; i < n; ++i) piece[i] = (char)('a' + (total + i) % 26);
        log_ring_add(&l, piece, n);
        np_ring_model_add(&model, piece, n);
        total += n;
        ++k;
    }
    CHECK(np_ring_matches(&l, &model) && l.len == LOG_RING_CAP && l.pos == 0);
    log_ring_add(&l, "!", 1);
    np_ring_model_add(&model, "!", 1);
    CHECK(np_ring_matches(&l, &model) && l.pos == 1);
    // Many small wrapping adds.
    for (u32 i = 0; i < 3000; ++i) {
        const u32 n = (i * 31) % 97;
        for (u32 j = 0; j < n; ++j) piece[j] = (char)('A' + (i + j) % 26);
        log_ring_add(&l, piece, n);
        np_ring_model_add(&model, piece, n);
    }
    CHECK(np_ring_matches(&l, &model));
    log_ring_add(&l, piece, 0);
    CHECK(np_ring_matches(&l, &model));
    // UTF-8: a wrapped ring never starts inside a sequence (euro sign: 3 bytes; 65536 = 3 * 21845 + 1).
    for (u32 i = 0; i < 21846; ++i) {
        log_ring_add(&l, "\xE2\x82\xAC", 3);
        np_ring_model_add(&model, "\xE2\x82\xAC", 3);
    }
    log_ring_copy(&l, &got);
    CHECK(got.count == LOG_RING_CAP - 1 && (u8)got.data[0] == 0xE2);
    vec_free(&got);
    CHECK(np_ring_matches(&l, &model));
    // One add of more than the capacity keeps its tail.
    char* big = (char*)malloc(LOG_RING_CAP * 2 + 5);
    if (big) {
        for (u32 i = 0; i < LOG_RING_CAP * 2 + 5; ++i) big[i] = (char)('0' + i % 10);
        log_ring_add(&l, big, LOG_RING_CAP * 2 + 5);
        np_ring_model_add(&model, big, LOG_RING_CAP * 2 + 5);
        CHECK(np_ring_matches(&l, &model) && l.pos == 0);
        log_ring_add(&l, big, LOG_RING_CAP);
        np_ring_model_add(&model, big, LOG_RING_CAP);
        CHECK(np_ring_matches(&l, &model));
        free(big);
    }
    vec_free(&model);
    log_ring_free(&l);
    CHECK(l.buf == nullptr);

    // Last line: trailing CR / LF / spaces trimmed, cut to cap.
    struct Case {
        const char* text;
        u32 cap;
        const char* want;
    };
    static const Case CASES[] = { { "line1\r\n  \r\n", 32, "line1" }, { "a\nb c \n", 32, "b c" }, { "a\nb c \n", 3, "b " },
                                  { "solo", 32, "solo" },             { "\n\n\n", 32, "" },     { "", 32, "" },
                                  { "x\n\ty\t\n", 32, "\ty\t" },      { "p\rq\n", 32, "p\rq" } };
    for (const Case& c : CASES) {
        CHECK(log_ring_init(&l));
        log_ring_add(&l, c.text, (u32)strlen(c.text));
        char out[32];
        memset(out, '#', sizeof(out));
        log_ring_last_line(&l, out, c.cap);
        CHECKF(!strcmp(out, c.want), "'%s' -> '%s'", c.text, out);
        log_ring_free(&l);
    }
}

namespace {
struct NpRingArg {
    LogRing* l;
    u32 tag;
};
DWORD WINAPI np_ring_writer(void* p) {
    NpRingArg* a = (NpRingArg*)p;
    char line[64];
    for (u32 i = 0; i < 4000; ++i) {
        const int n = snprintf(line, sizeof(line), "writer %u line %u\n", a->tag, i);
        log_ring_add(a->l, line, (u32)n);
    }
    return 0;
}
}  // namespace

TEST(test_np_log_ring_threads, "net: log ring concurrent writers and readers") {
    LogRing l;
    CHECK(log_ring_init(&l));
    NpRingArg args[4];
    HANDLE t[4];
    for (u32 i = 0; i < 4; ++i) {
        args[i] = { &l, i };
        t[i] = CreateThread(nullptr, 0, np_ring_writer, &args[i], 0, nullptr);
    }
    u32 reads = 0;
    while (WaitForMultipleObjects(4, t, TRUE, 0) == WAIT_TIMEOUT && reads < 100000) {
        Vec<char> got = {};
        log_ring_copy(&l, &got);
        CHECK(got.count <= LOG_RING_CAP && got.data[got.count] == 0);
        vec_free(&got);
        char last[64];
        log_ring_last_line(&l, last, sizeof(last));
        ++reads;
    }
    WaitForMultipleObjects(4, t, TRUE, INFINITE);
    for (HANDLE h : t) CloseHandle(h);
    // Every complete line in the ring is one a writer produced.
    Vec<char> got = {};
    log_ring_copy(&l, &got);
    CHECK(got.count == LOG_RING_CAP);
    u32 lines = 0, bad = 0;
    const char* p = (const char*)memchr(got.data, '\n', got.count);      // skip the first, partial line
    while (p && p + 1 < got.data + got.count) {
        const char* s = p + 1;
        p = (const char*)memchr(s, '\n', got.count - (u32)(s - got.data));
        if (!p) break;
        unsigned a, b;
        if (sscanf(s, "writer %u line %u\n", &a, &b) != 2 || a > 3 || b >= 4000) ++bad;
        ++lines;
    }
    CHECKF(lines > 1000 && bad == 0, "lines %u bad %u", lines, bad);
    vec_free(&got);
    log_ring_free(&l);
}

// ---- HTTP helpers ----

TEST(test_np_http_header_get, "net: http_header_get separators, whitespace, prefixes, capacities") {
    char v[32];
    struct Case {
        const char* headers;
        const char* name;
        bool found;
        const char* want;
    };
    static const Case CASES[] = {
        { "A:b", "a", true, "b" },
        { "A : b", "a", false, "" },                    // no space before the colon
        { "A:  b  c \t", "A", true, "b  c" },
        { "X:1\r\rY:2\r\r\n", "y", true, "2" },         // CR-only line ends
        { "X:1\nY:2", "Y", true, "2" },
        { "X:Y:3\r\nY:4", "Y", true, "4" },             // a value is not a name
        { "XY:1\r\nY:2", "Y", true, "2" },
        { "Y\r\nY:", "Y", true, "" },
        { "Yy:1", "Y", false, "" },
        { "Y", "Y", false, "" },
        { ":v", ":", false, "" },
        { "\r\n\r\n", "a", false, "" },
        { "", "a", false, "" },
        { "Content-Length: \t\t", "content-length", true, "" },
        { "N:\xC3\xA9", "n", true, "\xC3\xA9" },
    };
    for (const Case& c : CASES) {
        memset(v, '#', sizeof(v));
        CHECKF(http_header_get(c.headers, c.name, v, sizeof(v)) == c.found && !strcmp(v, c.want), "%s / %s -> %s", c.headers,
               c.name, v);
    }
    v[0] = '#';
    CHECK(http_header_get("A: 1", "a", v, 0) && v[0] == '#');          // cap 0: found, nothing written
    memset(v, '#', sizeof(v));
    CHECK(http_header_get("A: 123", "a", v, 1) && v[0] == 0 && v[1] == '#');
    CHECK(http_header_get("A: 123", "a", v, 3) && !strcmp(v, "12") && v[3] == '#');
    CHECK(!http_header_get("A: 1", nullptr, v, sizeof(v)) && v[0] == 0);
    // Very long header block.
    Vec<char> h = {};
    for (u32 i = 0; i < 5000; ++i) buf_printf(&h, "X-%u: %u\r\n", i, i);
    buf_append(&h, "Last: yes", 9);
    CHECK(http_header_get(h.data, "last", v, sizeof(v)) && !strcmp(v, "yes"));
    CHECK(http_header_get(h.data, "x-4999", v, sizeof(v)) && !strcmp(v, "4999"));
    vec_free(&h);
}

TEST(test_np_http_credentials, "net: credential header names and secret redaction edge cases") {
    struct Name {
        const char* name;
        bool cred;
    };
    static const Name NAMES[] = { { "COOKIE", true },       { "Proxy-Authorization", true }, { "X-Session-Id", true },
                                  { "keyboard", true },     { "X-Monkey", true },            { "Set-Cookie", false },
                                  { "Accept-Language", false }, { "Content-Length", false }, { "", false },
                                  { "Authorizatio", true } };   // "auth" in it
    for (const Name& n : NAMES) CHECKF(http_header_is_credential(n.name, (u32)strlen(n.name)) == n.cred, "%s", n.name);
    CHECK(!http_header_is_credential(nullptr, 5));
    CHECK(!http_header_is_credential("Cookie", 5) && !http_header_is_credential("Authorization", 0));
    CHECK(http_header_is_credential("tokenizer", 5));       // "token" within the length

    struct Case {
        const char* headers;
        const char* text;
        const char* want;
    };
    static const Case CASES[] = {
        { "Authorization: Basic dXNlcjpwYXNz", "got dXNlcjpwYXNz back", "got *** back" },
        { "Authorization: bearer   ABCDEFGH  ", "ABCDEFGH ABCDEFGH", "*** ***" },
        { "x-api-key: 12345678", "k=12345678;", "k=***;" },             // exactly 8: redacted
        { "x-api-key: 1234567", "k=1234567;", "k=1234567;" },           // 7: left alone
        { "x-api-key: XXXXXXXX", "XXXXXXXXXXXXXXXXX", "******X" },       // repeated, non-overlapping
        { "Cookie: s=abcdefgh12", "cookie s=abcdefgh12", "cookie ***" },
        { "Authorization: Bearer ", "Bearer x", "Bearer x" },            // nothing after the scheme
        { "Authorization: Bearer", "Bearer", "Bearer" },
        { "Authorization:Basic", "Basic", "Basic" },
        { "Accept: application/json", "application/json", "application/json" },
        { "no colon line 12345678", "12345678", "12345678" },
        { "X-Token: \tSECRETVALUE\t\r\nX-Other: SECRETVALUE", "SECRETVALUE", "***" },
        { "\r\n\r\nX-Key: QWERTYUIOP\n", "aQWERTYUIOPb", "a***b" },
    };
    for (const Case& c : CASES) {
        char t[128];
        str_copy(t, sizeof(t), c.text);
        http_redact_secrets(t, c.headers);
        CHECKF(!strcmp(t, c.want), "%s: '%s'", c.headers, t);
    }
}

TEST(test_np_http_error_text, "net: http_error_text: known codes, system / WinHTTP fallback, capacities") {
    char b[256];
    http_error_text(ERROR_WINHTTP_TIMEOUT, b, sizeof(b));
    CHECK(!strcmp(b, "timed out (12002)"));
    http_error_text(ERROR_BUFFER_OVERFLOW, b, sizeof(b));
    CHECK(!strcmp(b, "response too large (111)"));
    http_error_text(ERROR_WINHTTP_INVALID_URL, b, sizeof(b));
    CHECK(!strcmp(b, "invalid URL (12005)"));
    // System messages: trailing ". \r\n" trimmed, code appended.
    const u32 codes[] = { (u32)ERROR_FILE_NOT_FOUND, (u32)ERROR_ACCESS_DENIED, (u32)ERROR_WINHTTP_INCORRECT_HANDLE_TYPE,
                          0xDEADBEEFu, 0u };
    for (u32 code : codes) {
        memset(b, '#', sizeof(b));
        http_error_text(code, b, sizeof(b));
        char tail[24];
        snprintf(tail, sizeof(tail), " (%u)", code);
        const size_t n = strlen(b), t = strlen(tail);
        CHECKF(n > t && !strcmp(b + n - t, tail) && b[n - t - 1] != '.' && !strchr(b, '\r') && !strchr(b, '\n'), "%u: %s", code, b);
    }
    // Small buffers: cut, NUL-terminated, nothing past cap.
    memset(b, '#', sizeof(b));
    http_error_text(ERROR_WINHTTP_TIMEOUT, b, 5);
    CHECK(!strcmp(b, "time") && b[5] == '#');
    memset(b, '#', sizeof(b));
    http_error_text(ERROR_FILE_NOT_FOUND, b, 1);
    CHECK(b[0] == 0 && b[1] == '#');
    b[0] = '#';
    http_error_text(ERROR_WINHTTP_TIMEOUT, b, 0);
    CHECK(b[0] == '#');
}
