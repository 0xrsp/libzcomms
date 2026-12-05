// Fuzz tests for the net area's parsers / formatters (url, sse, lines, jsonrpc, mcp_result, log_ring, http helpers).
// Inputs and output buffers sit flush against a PAGE_NOACCESS guard page, so any read or write past their end faults
// at once. Each test checks invariants that hold for any input: no crash / hang / overrun, chunking never changes the
// result, round trips, agreement with small reference models written from the documented rules.
#include "fuzz.h"
#include "zc/http.h"
#include "zc/jsonrpc.h"
#include "zc/lines.h"
#include "zc/log_ring.h"
#include "zc/mcp_result.h"
#include "zc/sse.h"
#include "zc/url.h"
#include <winhttp.h>

namespace {

// ---- shared helpers ----

constexpr u32 FZ_PAGE = 4096;

// `size` usable bytes followed by a no-access page.
struct FzGuard {
    u8* base;
    u32 size;
};

FzGuard fz_guard_new(u32 size) {
    FzGuard g = {};
    const u32 usable = (size + FZ_PAGE - 1) / FZ_PAGE * FZ_PAGE;
    g.base = (u8*)VirtualAlloc(nullptr, (SIZE_T)usable + FZ_PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g.base) return g;
    DWORD old;
    VirtualProtect(g.base + usable, FZ_PAGE, PAGE_NOACCESS, &old);
    g.size = usable;
    return g;
}

void fz_guard_free(FzGuard* g) {
    if (g->base) VirtualFree(g->base, 0, MEM_RELEASE);
    *g = {};
}

// `len` bytes ending right at the guard page (data copied in when given).
u8* fz_tail(FzGuard* g, const void* data, u32 len) {
    u8* at = g->base + g->size - len;
    if (data && len) memcpy(at, data, len);
    return at;
}

// Copies s[0..len) plus a NUL so that the NUL is the last readable byte.
char* fz_tail_str(FzGuard* g, const void* s, u32 len) {
    char* at = (char*)fz_tail(g, nullptr, len + 1);
    if (len) memcpy(at, s, len);
    at[len] = 0;
    return at;
}

bool fz_utf8_ok(const char* s, u32 n) {
    for (u32 i = 0; i < n;) {
        const u8 c = (u8)s[i];
        u32 k, cp;
        if (c < 0x80) { ++i; continue; }
        if (c >= 0xC2 && c <= 0xDF) { k = 1; cp = c & 0x1F; }
        else if (c >= 0xE0 && c <= 0xEF) { k = 2; cp = c & 0x0F; }
        else if (c >= 0xF0 && c <= 0xF4) { k = 3; cp = c & 0x07; }
        else return false;
        if (n - i <= k) return false;
        for (u32 j = 1; j <= k; ++j) {
            if (((u8)s[i + j] & 0xC0) != 0x80) return false;
            cp = cp << 6 | ((u8)s[i + j] & 0x3F);
        }
        if ((k == 2 && cp < 0x800) || (k == 3 && (cp < 0x10000 || cp > 0x10FFFF)) || (cp >= 0xD800 && cp <= 0xDFFF))
            return false;
        i += k + 1;
    }
    return true;
}

// Appends one random valid UTF-8 character (ASCII-heavy).
void fz_utf8_char(FuzzRng* r, Vec<char>* out) {
    u32 cp;
    switch (fuzz_below(r, 6)) {
        case 0: cp = fuzz_range(r, 0x80, 0x7FF); break;
        case 1: cp = fuzz_range(r, 0x800, 0xFFFF); if (cp >= 0xD800 && cp <= 0xDFFF) cp = 0xE9; break;
        case 2: cp = fuzz_range(r, 0x10000, 0x10FFFF); break;
        default: cp = fuzz_range(r, 0x20, 0x7E); break;
    }
    char b[4];
    u32 n;
    if (cp < 0x80) { b[0] = (char)cp; n = 1; }
    else if (cp < 0x800) { b[0] = (char)(0xC0 | cp >> 6); b[1] = (char)(0x80 | (cp & 0x3F)); n = 2; }
    else if (cp < 0x10000) { b[0] = (char)(0xE0 | cp >> 12); b[1] = (char)(0x80 | (cp >> 6 & 0x3F)); b[2] = (char)(0x80 | (cp & 0x3F)); n = 3; }
    else { b[0] = (char)(0xF0 | cp >> 18); b[1] = (char)(0x80 | (cp >> 12 & 0x3F)); b[2] = (char)(0x80 | (cp >> 6 & 0x3F)); b[3] = (char)(0x80 | (cp & 0x3F)); n = 4; }
    buf_append(out, b, n);
}

bool fz_same(const Vec<char>* a, const Vec<char>* b) {
    return a->count == b->count && (!a->count || !memcmp(a->data, b->data, a->count));
}

// Feeds `n` bytes in random chunks (0..max_chunk bytes; each chunk copied to the guard tail first).
template <class F> void fz_chunks(FuzzRng* r, FzGuard* g, const u8* s, u32 n, u32 max_chunk, F&& feed) {
    u32 at = 0;
    while (at < n) {
        u32 k = fuzz_chance(r, 8) ? 0 : fuzz_range(r, 1, max_chunk);
        if (k > n - at) k = n - at;
        feed((const char*)fz_tail(g, s + at, k), k);
        at += k;
    }
}

// Picks a seed into buf and mutates it (dict tokens spliced in); returns the length.
u32 fz_seed_mutate(FuzzRng* r, u8* buf, u32 cap, const char* const* seeds, u32 nseeds, const char* const* dict, u32 ndict) {
    const char* s = seeds[fuzz_below(r, nseeds)];
    u32 len = (u32)strlen(s);
    if (len > cap) len = cap;
    memcpy(buf, s, len);
    return fuzz_mutate(r, buf, len, cap, dict, ndict);
}

}  // namespace

// ---- URL ----

namespace {
bool fz_unreserved(u8 c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' ||
           c == '~';
}

int fz_hex(u8 c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Reference decoder from the documented rules.
bool fz_ref_decode(const u8* s, u32 len, bool plus, Vec<char>* out) {
    out->count = 0;
    for (u32 i = 0; i < len; ++i) {
        u8 c = s[i];
        if (c == '%' && i + 2 < len && fz_hex(s[i + 1]) >= 0 && fz_hex(s[i + 2]) >= 0) {
            c = (u8)(fz_hex(s[i + 1]) * 16 + fz_hex(s[i + 2]));
            i += 2;
        } else if (c == '+' && plus) {
            c = ' ';
        }
        if (!c) return false;
        vec_push(out, (char)c);
    }
    return true;
}
}  // namespace

TEST(test_fuzz_url_roundtrip, "fuzz: url encode / decode round trip, exact capacities") {
    FuzzRng r = fuzz_rng("fuzz: url encode / decode round trip");
    FuzzWatchdog wd(30);
    FzGuard in = fz_guard_new(8192), out = fz_guard_new(8192);
    Vec<char> enc = {};
    u8 src[600];
    for (u32 it = 0, n = fuzz_iters(10000); it < n; ++it) {
        const u32 len = fuzz_below(&r, 200);
        for (u32 i = 0; i < len; ++i) {
            const u8 c = fuzz_chance(&r, 2) ? (u8)"aZ09-._~ %+&=/?#"[fuzz_below(&r, 16)] : (u8)fuzz_next(&r);
            src[i] = c ? c : 'x';
        }
        const char* s = fz_tail_str(&in, src, len);
        u32 need = 1;
        for (u32 i = 0; i < len; ++i) need += fz_unreserved(src[i]) ? 1 : 3;
        // Exactly enough room.
        char* o = (char*)fz_tail(&out, nullptr, need);
        FUZZ_CHECK(url_encode(o, need, s) && strlen(o) == need - 1, it, src, len);
        bool shape = true;
        for (u32 i = 0; i + 1 < need; ++i) {
            const u8 c = (u8)o[i];
            if (c == '%') shape = shape && i + 3 < need && fz_hex((u8)o[i + 1]) >= 0 && fz_hex((u8)o[i + 2]) >= 0 &&
                                  !(o[i + 1] >= 'a' && o[i + 1] <= 'f') && !(o[i + 2] >= 'a' && o[i + 2] <= 'f');
            else shape = shape && fz_unreserved(c);
        }
        FUZZ_CHECK(shape, it, src, len);
        enc.count = 0;
        buf_append(&enc, o, need - 1);
        // Append form: same bytes.
        Vec<char> app = {};
        FUZZ_CHECK(url_encode_append(&app, (const char*)src, len) && app.count == need - 1 &&
                       (!app.count || !memcmp(app.data, enc.data, app.count)),
                   it, src, len);
        vec_free(&app);
        // Too small by any amount: false, a NUL-terminated prefix that never ends inside an escape.
        if (need > 1) {
            const u32 cap = fuzz_range(&r, 1, need - 1);
            o = (char*)fz_tail(&out, nullptr, cap);
            const bool ok = url_encode(o, cap, s);
            const u32 got = (u32)strnlen(o, cap);
            u32 at = 0;     // token boundary at or after `got`
            while (at < got) at += enc.data[at] == '%' ? 3 : 1;
            const u32 next = at < enc.count && enc.data[at] == '%' ? 3 : 1;
            FUZZ_CHECK(!ok && got < cap && !memcmp(o, enc.data, got) && at == got && got + next >= cap, it, src, len);
        }
        // Decode back: exact room, with and without plus_space (the encoding has no '+').
        const char* e = (const char*)fz_tail(&in, enc.data, enc.count);
        for (u32 plus = 0; plus < 2; ++plus) {
            o = (char*)fz_tail(&out, nullptr, len + 1);
            FUZZ_CHECK(url_decode(o, len + 1, e, enc.count, plus != 0) && !memcmp(o, src, len) && o[len] == 0, it, src, len);
        }
        if (len) {
            o = (char*)fz_tail(&out, nullptr, len);
            FUZZ_CHECK(!url_decode(o, len, e, enc.count, false) && o[0] == 0, it, src, len);
        }
    }
    vec_free(&enc);
    fz_guard_free(&in);
    fz_guard_free(&out);
}

TEST(test_fuzz_url_decode, "fuzz: url decode of mutated input matches the reference decoder") {
    static const char* const SEEDS[] = { "a%20b+c%2", "%41%42%43", "%C3%A9%e2%82%ac", "plain", "%%%", "+++%2B%2b", "%0", "" };
    static const char* const DICT[] = { "%", "%2", "%41", "%00", "+", "%zz", "%%", "%C3%A9", "%fF", "%g0", "\0" };
    FuzzRng r = fuzz_rng("fuzz: url decode of mutated input");
    FuzzWatchdog wd(30);
    FzGuard in = fz_guard_new(4096), out = fz_guard_new(4096);
    Vec<char> ref = {};
    u8 buf[512];
    for (u32 it = 0, n = fuzz_iters(20000); it < n; ++it) {
        const u32 len = fz_seed_mutate(&r, buf, sizeof(buf), SEEDS, ARRAY_COUNT(SEEDS), DICT, ARRAY_COUNT(DICT));
        const bool plus = fuzz_chance(&r, 2);
        const char* s = (const char*)fz_tail(&in, buf, len);
        const bool ref_ok = fz_ref_decode(buf, len, plus, &ref);
        const u32 cap = fuzz_below(&r, len + 3);
        char* o = (char*)fz_tail(&out, nullptr, cap ? cap : 1);
        const bool ok = url_decode(o, cap, s, len, plus);
        const bool want = ref_ok && cap > ref.count;
        FUZZ_CHECK(ok == want, it, buf, len);
        if (ok) FUZZ_CHECK(!memcmp(o, ref.data, ref.count) && o[ref.count] == 0, it, buf, len);
        else if (cap) FUZZ_CHECK(o[0] == 0, it, buf, len);
    }
    vec_free(&ref);
    fz_guard_free(&in);
    fz_guard_free(&out);
}

TEST(test_fuzz_url_query, "fuzz: url form fields read back by name, mutated queries stay in bounds") {
    FuzzRng r = fuzz_rng("fuzz: url form fields read back by name");
    FuzzWatchdog wd(30);
    FzGuard in = fz_guard_new(16384), out = fz_guard_new(4096);
    static const char* const DICT[] = { "&", "=", "#", "?", "%", "%26", "%3D", "+", "%00", "&&", "==" };
    char names[8][24], values[8][40];
    u32 vlen[8];
    u8 mut[2048];
    for (u32 it = 0, n = fuzz_iters(5000); it < n; ++it) {
        // Distinct random names (no NUL), random values; a field added twice keeps its first value.
        const u32 k = fuzz_range(&r, 1, 8);
        Vec<char> form = {};
        if (fuzz_chance(&r, 3)) buf_append(&form, "?", 1);
        for (u32 i = 0; i < k; ++i) {
            const u32 nl = fuzz_range(&r, 1, 20);
            for (u32 j = 0; j < nl; ++j) {
                const u8 c = fuzz_chance(&r, 2) ? (u8)"ab=&+% #?"[fuzz_below(&r, 9)] : (u8)fuzz_next(&r);
                names[i][j] = c ? (char)c : 'n';
            }
            names[i][nl] = (char)('0' + i);        // distinct
            names[i][nl + 1] = 0;
            vlen[i] = fuzz_below(&r, 38);
            for (u32 j = 0; j < vlen[i]; ++j) {
                const u8 c = (u8)fuzz_next(&r);
                values[i][j] = c ? (char)c : 'v';
            }
            values[i][vlen[i]] = 0;
            Vec<char> field = {};
            url_form_add(&field, names[i], values[i]);
            if (form.count && form.data[form.count - 1] != '?') buf_append(&form, "&", 1);
            buf_append(&form, field.data, field.count);
            vec_free(&field);
        }
        if (fuzz_chance(&r, 2)) {
            Vec<char> dup = {};
            url_form_add(&dup, names[0], "second");
            buf_append(&form, "&", 1);
            buf_append(&form, dup.data, dup.count);
            vec_free(&dup);
        }
        if (fuzz_chance(&r, 3)) buf_append(&form, "#a=b&c", 6);
        const char* q = fz_tail_str(&in, form.data, form.count);
        for (u32 i = 0; i < k; ++i) {
            char* o = (char*)fz_tail(&out, nullptr, vlen[i] + 1);
            FUZZ_CHECK(url_query_get(q, names[i], o, vlen[i] + 1) && !strcmp(o, values[i]), it, form.data, form.count);
            if (vlen[i]) {
                o = (char*)fz_tail(&out, nullptr, vlen[i]);
                FUZZ_CHECK(!url_query_get(q, names[i], o, vlen[i]), it, form.data, form.count);
            }
        }
        // Mutated: any name, any capacity, stays in bounds and NUL-terminated.
        u32 ml = form.count < sizeof(mut) ? form.count : (u32)sizeof(mut);
        memcpy(mut, form.data, ml);
        ml = fuzz_mutate(&r, mut, ml, sizeof(mut) - 1, DICT, ARRAY_COUNT(DICT));
        for (u32 i = 0; i < ml; ++i)
            if (!mut[i]) mut[i] = '0';
        q = fz_tail_str(&in, mut, ml);
        const u32 cap = fuzz_range(&r, 1, 48);
        char* o = (char*)fz_tail(&out, nullptr, cap);
        const bool found = url_query_get(q, names[fuzz_below(&r, k)], o, cap);
        FUZZ_CHECK(strnlen(o, cap) < cap && (found || o[0] == 0), it, mut, ml);
        vec_free(&form);
    }
    fz_guard_free(&in);
    fz_guard_free(&out);
}

TEST(test_fuzz_url_plain_http, "fuzz: url plain-http check invariants on mutated URLs") {
    static const char* const SEEDS[] = { "http://localhost:8080/v1", "http://127.0.0.1:1234/x?y#z", "http://[::1]:80/",
                                         "http://example.com/a", "HTTP://LOCALHOST", "  http://127.1",
                                         "http://user:pw@localhost/", "https://example.com" };
    static const char* const DICT[] = { "http://", "HTTP://", "https://", "localhost", "127.0.0.1", "127.", "[::1]", "[::1",
                                        "@", ":", "/", "\\", "?", "#", "[", "]", " ", "\t", "evil.com", "." };
    FuzzRng r = fuzz_rng("fuzz: url plain-http check");
    FuzzWatchdog wd(30);
    FzGuard in = fz_guard_new(4096);
    u8 buf[512], up[520];
    for (u32 it = 0, n = fuzz_iters(20000); it < n; ++it) {
        u32 len = fz_seed_mutate(&r, buf, sizeof(buf) - 1, SEEDS, ARRAY_COUNT(SEEDS), DICT, ARRAY_COUNT(DICT));
        for (u32 i = 0; i < len; ++i)
            if (!buf[i]) buf[i] = ' ';
        const bool remote = url_plain_http_remote(fz_tail_str(&in, buf, len));
        u32 i = 0;
        while (i < len && (buf[i] == ' ' || buf[i] == '\t')) ++i;
        const bool http = len - i >= 7 && !_strnicmp((const char*)buf + i, "http://", 7);
        FUZZ_CHECK(http || !remote, it, buf, len);
        if (http) {
            const u8* a = buf + i + 7;
            u32 alen = 0;
            while (i + 7 + alen < len && a[alen] != '/' && a[alen] != '\\' && a[alen] != '?' && a[alen] != '#') ++alen;
            if (!remote) {
                const bool at = memchr(a, '@', alen) != nullptr;
                const bool loop = (alen >= 9 && !_strnicmp((const char*)a, "localhost", 9)) ||
                                  (alen >= 4 && !memcmp(a, "127.", 4)) || (alen >= 4 && !memcmp(a, "[::1", 4));
                FUZZ_CHECK(!at && loop, it, buf, len);
            }
            // Userinfo makes any http URL remote.
            memcpy(up, buf, i + 7);
            memcpy(up + i + 7, "x@", 2);
            memcpy(up + i + 9, buf + i + 7, len - i - 7);
            FUZZ_CHECK(url_plain_http_remote(fz_tail_str(&in, up, len + 2)), it, buf, len);
        }
        // ASCII case never matters.
        for (u32 k = 0; k < len; ++k) up[k] = buf[k] >= 'a' && buf[k] <= 'z' ? (u8)(buf[k] - 32) : buf[k];
        FUZZ_CHECK(url_plain_http_remote(fz_tail_str(&in, up, len)) == remote, it, buf, len);
    }
    fz_guard_free(&in);
}

// ---- SSE ----

namespace {

struct FzSse {
    Vec<char> log;      // "[event|data|id]" per event
    u32 bad;            // data not NUL-terminated
};

void fz_sse_fn(void* user, const SseEvent* ev) {
    FzSse* g = (FzSse*)user;
    if (ev->data[ev->data_len] != 0 || strlen(ev->event) > 63 || strlen(ev->id) > 127) ++g->bad;
    buf_append(&g->log, "[", 1);
    buf_append(&g->log, ev->event, (u32)strlen(ev->event));
    buf_append(&g->log, "|", 1);
    buf_append(&g->log, ev->data, ev->data_len);
    buf_append(&g->log, "|", 1);
    buf_append(&g->log, ev->id, (u32)strlen(ev->id));
    buf_append(&g->log, "]", 1);
}

// Reference parser written from the WHATWG rules (plus the documented caps: event 63 bytes, id 127 bytes, retry up
// to 1000000009 ms, an id containing NUL ignored).
struct FzRefSse {
    Vec<char> data;
    bool have;
    char event[64];
    char id[128];
    u32 retry;
};

void fz_ref_sse_emit(FzRefSse* st, Vec<char>* log) {
    if (st->have) {
        buf_append(log, "[", 1);
        buf_append(log, st->event, (u32)strlen(st->event));
        buf_append(log, "|", 1);
        buf_append(log, st->data.data, st->data.count);
        buf_append(log, "|", 1);
        buf_append(log, st->id, (u32)strlen(st->id));
        buf_append(log, "]", 1);
    }
    st->data.count = 0;
    st->have = false;
    st->event[0] = 0;
}

void fz_ref_sse_line(FzRefSse* st, const u8* s, u32 n, Vec<char>* log) {
    if (!n) {
        fz_ref_sse_emit(st, log);
        return;
    }
    if (s[0] == ':') return;
    u32 c = 0;
    while (c < n && s[c] != ':') ++c;
    const u8* v = c < n ? s + c + 1 : s + n;
    u32 vn = c < n ? n - c - 1 : 0;
    if (vn && v[0] == ' ') {
        ++v;
        --vn;
    }
    auto field = [&](const char* f) { return c == strlen(f) && !memcmp(s, f, c); };
    if (field("data")) {
        if (st->have) vec_push(&st->data, '\n');
        vec_append(&st->data, (const char*)v, vn);
        st->have = true;
    } else if (field("event")) {
        const u32 k = vn < 63 ? vn : 63;
        memcpy(st->event, v, k);
        st->event[k] = 0;
    } else if (field("id")) {
        if (!memchr(v, 0, vn)) {
            const u32 k = vn < 127 ? vn : 127;
            memcpy(st->id, v, k);
            st->id[k] = 0;
        }
    } else if (field("retry")) {
        u64 val = 0;
        bool ok = vn > 0;
        for (u32 i = 0; i < vn && ok; ++i) {
            ok = v[i] >= '0' && v[i] <= '9';
            if (val < 100000000000ull) val = val * 10 + (u64)(v[i] - '0');
        }
        if (ok && val <= 1000000009ull) st->retry = (u32)val;
    }
}

void fz_ref_sse(const u8* s, u32 n, Vec<char>* log, u32* retry) {
    FzRefSse st = {};
    u32 i = 0;
    if (n >= 3 && s[0] == 0xEF && s[1] == 0xBB && s[2] == 0xBF) i = 3;
    while (i < n) {
        u32 j = i;
        while (j < n && s[j] != '\r' && s[j] != '\n') ++j;
        fz_ref_sse_line(&st, s + i, j - i, log);       // the last, unterminated line: processed, never dispatched
        if (j == n) break;
        if (s[j] == '\r' && j + 1 < n && s[j + 1] == '\n') ++j;
        i = j + 1;
    }
    *retry = st.retry;
    vec_free(&st.data);
}

const char* const FZ_SSE_TOKENS[] = { "data:", "data: ", "event:", "event: ", "id:", "id: ", "retry:", "retry: ", ":",
                                      "\n", "\r", "\r\n", "\n\n", "\r\r", "\xEF\xBB\xBF", " ", "x", "42", "\0", "\xFF",
                                      "message", "data", "Data:", "ping" };

// A stream: random tokens, a mutated seed, or raw bytes.
u32 fz_sse_stream(FuzzRng* r, u8* buf, u32 cap) {
    static const char* const SEEDS[] = { ("\xEF\xBB\xBF" "event: a\r\ndata: 1\r\n\r\n"),"data: x\ndata: y\n\nid: 5\nretry: 300\n\n",
                                         ": hi\rdata:z\r\r", "data\n\nevent: e\n\n" };
    u32 len = 0;
    switch (fuzz_below(r, 3)) {
        case 0: {
            const u32 k = fuzz_range(r, 1, 40);
            for (u32 i = 0; i < k; ++i) {
                const u32 t = fuzz_below(r, ARRAY_COUNT(FZ_SSE_TOKENS));
                const u32 tl = t == 18 ? 1 : (u32)strlen(FZ_SSE_TOKENS[t]);   // "\0" is one byte
                if (len + tl > cap) break;
                memcpy(buf + len, FZ_SSE_TOKENS[t], tl);
                len += tl;
            }
            break;
        }
        case 1: len = fz_seed_mutate(r, buf, cap, SEEDS, ARRAY_COUNT(SEEDS), FZ_SSE_TOKENS, ARRAY_COUNT(FZ_SSE_TOKENS)); break;
        default:
            len = fuzz_below(r, cap < 300 ? cap : 300);
            fuzz_bytes_from(r, buf, len, "ad:\r\n \xEF\xBB\xBF" "eitry0");
            break;
    }
    return len;
}

}  // namespace

TEST(test_fuzz_sse, "fuzz: sse any chunking == one-shot == reference model") {
    FuzzRng r = fuzz_rng("fuzz: sse any chunking");
    FuzzWatchdog wd(30);
    FzGuard in = fz_guard_new(4096);
    u8 buf[1024];
    for (u32 it = 0, n = fuzz_iters(15000); it < n; ++it) {
        const u32 len = fz_sse_stream(&r, buf, sizeof(buf));
        Vec<char> ref = {};
        u32 ref_retry = 0;
        fz_ref_sse(buf, len, &ref, &ref_retry);
        // One shot, then two random chunkings (one byte-sized).
        for (u32 pass = 0; pass < 3; ++pass) {
            FzSse g = {};
            SseParser p;
            sse_init(&p);
            if (pass == 0) sse_feed(&p, (const char*)fz_tail(&in, buf, len), len, fz_sse_fn, &g);
            else
                fz_chunks(&r, &in, buf, len, pass == 1 ? 1 : 1 + fuzz_below(&r, 16),
                          [&](const char* b, u32 k) { sse_feed(&p, b, k, fz_sse_fn, &g); });
            sse_finish(&p, fz_sse_fn, &g);
            FUZZ_CHECK(fz_same(&g.log, &ref) && p.retry_ms == ref_retry && p.dropped == 0 && g.bad == 0, it, buf, len);
            sse_free(&p);
            vec_free(&g.log);
        }
        vec_free(&ref);
    }
    fz_guard_free(&in);
}

// ---- line framing ----

namespace {

void fz_line_fn(void* user, const char* line, u32 len) {
    Vec<char>* log = (Vec<char>*)user;
    buf_append(log, line, len);
    buf_append(log, "\x01", 1);
}

// Reference framing from the lines.h contract.
void fz_ref_lines(const u8* s, u32 n, u32 max, u32 flags, Vec<char>* log, u32* dropped) {
    if (!max) max = LINES_MAX_DEFAULT;
    *dropped = 0;
    u32 i = 0;
    while (i < n) {
        u32 j = i;
        while (j < n && s[j] != '\n') ++j;
        if (j == n && j == i) break;               // nothing after the last newline
        u32 len = j - i;
        bool deliver = true;
        if (len > max) {
            ++*dropped;
            deliver = (flags & LINES_TRUNCATE_LONG) != 0;
            len = max;
        }
        if (deliver) {
            if (len && s[i + len - 1] == '\r') --len;
            u32 b = 0;
            if (flags & LINES_SKIP_BLANK) {
                while (b < len && (s[i + b] == ' ' || s[i + b] == '\t')) ++b;
                deliver = b < len;
            }
            if (deliver) {
                buf_append(log, (const char*)s + i + b, len - b);
                buf_append(log, "\x01", 1);
            }
        }
        i = j + 1;
    }
}

}  // namespace

TEST(test_fuzz_lines, "fuzz: lines any chunking == reference model (every flag, small limits)") {
    FuzzRng r = fuzz_rng("fuzz: lines any chunking");
    FuzzWatchdog wd(30);
    FzGuard in = fz_guard_new(4096);
    u8 buf[700];
    for (u32 it = 0, n = fuzz_iters(8000); it < n; ++it) {
        const u32 len = fuzz_below(&r, sizeof(buf));
        static const char ALPHA[] = "ab \t\r\n\n\0";
        for (u32 i = 0; i < len; ++i) buf[i] = (u8)ALPHA[fuzz_below(&r, sizeof(ALPHA) - 1)];
        const u32 flags = fuzz_below(&r, 4);
        const u32 max = fuzz_chance(&r, 4) ? 0 : fuzz_range(&r, 1, 24);
        Vec<char> ref = {};
        u32 ref_dropped = 0;
        fz_ref_lines(buf, len, max, flags, &ref, &ref_dropped);
        for (u32 pass = 0; pass < 2; ++pass) {
            LineSplitter l = {};
            l.max = max;
            l.flags = flags;
            Vec<char> got = {};
            if (pass == 0) lines_feed(&l, (const char*)fz_tail(&in, buf, len), len, fz_line_fn, &got);
            else fz_chunks(&r, &in, buf, len, 1 + fuzz_below(&r, 32), [&](const char* b, u32 k) { lines_feed(&l, b, k, fz_line_fn, &got); });
            lines_finish(&l, fz_line_fn, &got);
            FUZZ_CHECK(fz_same(&got, &ref) && l.dropped == ref_dropped && (max == 0 || l.line.cap <= 64), it, buf, len);
            lines_free(&l);
            vec_free(&got);
        }
        // jrpc_lines_feed = skip-blank framing with the limit given per call.
        JrpcLines j = {};
        Vec<char> got = {};
        fz_chunks(&r, &in, buf, len, 1 + fuzz_below(&r, 32),
                  [&](const char* b, u32 k) { jrpc_lines_feed(&j, b, k, fz_line_fn, &got, max); });
        lines_finish(&j, fz_line_fn, &got);
        ref.count = 0;
        fz_ref_lines(buf, len, max, LINES_SKIP_BLANK, &ref, &ref_dropped);
        FUZZ_CHECK(fz_same(&got, &ref) && j.dropped == ref_dropped, it, buf, len);
        jrpc_lines_free(&j);
        vec_free(&got);
        vec_free(&ref);
    }
    fz_guard_free(&in);
}

// ---- JSON-RPC ----

namespace {

struct FzRpc {
    Vec<char> log;
    Vec<char> sent;
    u32 notes, requests, replies, bad;
};

bool fz_rpc_send(void* user, const JrpcOutMsg* m) {
    FzRpc* r = (FzRpc*)user;
    if (m->json[m->len] != '\n' || memchr(m->json, '\n', m->len) || memchr(m->json, '\r', m->len)) ++r->bad;
    buf_append(&r->sent, m->json, m->len + 1);
    return true;
}

void fz_rpc_note(void* user, const char* method, const JsonDoc*, u32) {
    FzRpc* r = (FzRpc*)user;
    ++r->notes;
    buf_printf(&r->log, "N%s\x01", method);
}

// Requests are answered at once; the id must survive writing and reading back.
void fz_rpc_request(void* user, JrpcConn* c, const JrpcId* id, const char* method, const JsonDoc*, u32) {
    FzRpc* r = (FzRpc*)user;
    ++r->requests;
    buf_printf(&r->log, "Q%s%c%s\x01", id->text, id->is_string ? 's' : 'n', method);
    if (!id->valid || strlen(id->text) >= sizeof(id->text)) ++r->bad;
    Vec<char> w = {};
    JsonWriter jw;
    jw_init(&jw, &w);
    jrpc_write_id(&jw, id);
    JsonDoc d = {};
    JrpcId back;
    if (!json_parse(&d, w.data, w.count) || !jrpc_id_from(&d, 0, &back) || back.is_string != id->is_string ||
        (fz_utf8_ok(id->text, (u32)strlen(id->text)) && strcmp(back.text, id->text)))
        ++r->bad;
    json_free(&d);
    vec_free(&w);
    const u32 before = r->sent.count;
    jrpc_respond(c, id, "{\"ok\":1}", 8);
    // The answer is one valid line carrying the same id.
    d = {};
    if (r->sent.count <= before || !json_parse(&d, r->sent.data + before, r->sent.count - before) ||
        !jrpc_id_from(&d, json_get(&d, 0, "id"), &back) || back.is_string != id->is_string)
        ++r->bad;
    json_free(&d);
}

void fz_rpc_reply(void* user, JrpcReply* rep) {
    FzRpc* r = (FzRpc*)user;
    ++r->replies;
    if (strnlen(rep->message, sizeof(rep->message)) >= sizeof(rep->message)) ++r->bad;
    if (rep->status == JRPC_OK && rep->result == JSON_NONE && json_get(&rep->doc, 0, "result") != JSON_NONE) ++r->bad;
    buf_printf(&r->log, "P%u|%lld|%s\x01", rep->status, (long long)rep->code, rep->message);
}

JrpcConn* fz_rpc_open(FzRpc* r) {
    *r = {};
    JrpcHandlers h = {};
    h.user = r;
    h.send = fz_rpc_send;
    h.on_notification = fz_rpc_note;
    h.on_request = fz_rpc_request;
    JrpcConn* c = jrpc_open(&h);
    if (c) {
        jrpc_request(c, "a", nullptr, 0, 0, fz_rpc_reply, r);      // ids 1 and 2 pending
        jrpc_request(c, "b", "{\"p\":1}", 7, 0, fz_rpc_reply, r);
        r->sent.count = 0;
    }
    return c;
}

void fz_rpc_close(JrpcConn* c, FzRpc* r) {
    jrpc_free(c);
    vec_free(&r->log);
    vec_free(&r->sent);
}

const char* const FZ_RPC_SEEDS[] = {
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"v\":[1,2]}}",
    "{\"jsonrpc\":\"2.0\",\"id\":\"2\",\"error\":{\"code\":-32601,\"message\":\"no\",\"data\":{\"x\":null}}}",
    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":0.5}}",
    "{\"jsonrpc\":\"2.0\",\"id\":\"req-7\",\"method\":\"sampling/createMessage\",\"params\":[]}",
    "{\"jsonrpc\":\"2.0\",\"id\":-3e2,\"method\":\"ping\"}",
    "[{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1},{\"method\":\"n\"},7,{\"id\":9,\"method\":\"m\"}]",
    "{\"id\":2,\"error\":5}",
    "[]",
};
const char* const FZ_RPC_DICT[] = { "\"jsonrpc\"", "\"2.0\"", "\"id\"", "\"method\"", "\"params\"", "\"result\"", "\"error\"",
                                    "\"code\"", "\"message\"", "\"data\"", "null", "true", "false", "{", "}", "[", "]", ",",
                                    ":", "\"", "\\u0000", "1", "2", "\"1\"", "-32600", "1e999", "\\ud800", "{\"method\":\"x\"}" };

}  // namespace

TEST(test_fuzz_jsonrpc_messages, "fuzz: jsonrpc mutated messages: one outcome each, ids round trip, answers valid") {
    FuzzRng r = fuzz_rng("fuzz: jsonrpc mutated messages");
    FuzzWatchdog wd(60);
    FzGuard in = fz_guard_new(8192);
    u8 buf[2048];
    for (u32 it = 0, n = fuzz_iters(8000); it < n; ++it) {
        const u32 len = fz_seed_mutate(&r, buf, sizeof(buf), FZ_RPC_SEEDS, ARRAY_COUNT(FZ_RPC_SEEDS), FZ_RPC_DICT,
                                       ARRAY_COUNT(FZ_RPC_DICT));
        FzRpc rec;
        JrpcConn* c = fz_rpc_open(&rec);
        if (!c) {
            CHECK(c != nullptr);
            break;
        }
        jrpc_receive(c, (const char*)fz_tail(&in, buf, len), len);
        // What the message should produce: one outcome per message (or per batch element).
        JsonDoc d = {};
        u32 expect;
        if (!json_parse(&d, (const char*)buf, len)) expect = 1;
        else if (json_kind(&d, 0) == JSON_ARRAY) expect = d.nodes.data[0].count > JRPC_MAX_BATCH ? 1 : d.nodes.data[0].count;
        else expect = 1;
        json_free(&d);
        const JrpcStats s = jrpc_stats(c);
        const u32 got = rec.notes + rec.requests + rec.replies + s.malformed + s.unmatched + s.oversized;
        FUZZ_CHECK(got == expect && rec.bad == 0 && rec.replies <= 2, it, buf, len);
        jrpc_free(c);
        FUZZ_CHECK(rec.replies == 2, it, buf, len);       // each of our requests completed exactly once
        vec_free(&rec.log);
        vec_free(&rec.sent);
    }
    fz_guard_free(&in);
}

TEST(test_fuzz_jsonrpc_stream, "fuzz: jsonrpc newline stream: any chunking == one shot") {
    FuzzRng r = fuzz_rng("fuzz: jsonrpc newline stream");
    FuzzWatchdog wd(60);
    FzGuard in = fz_guard_new(16384);
    u8 msg[1024];
    Vec<char> stream = {};
    for (u32 it = 0, n = fuzz_iters(3000); it < n; ++it) {
        stream.count = 0;
        const u32 k = fuzz_range(&r, 1, 6);
        for (u32 i = 0; i < k; ++i) {
            const u32 seed = fuzz_below(&r, ARRAY_COUNT(FZ_RPC_SEEDS));
            u32 ml = (u32)strlen(FZ_RPC_SEEDS[seed]);
            memcpy(msg, FZ_RPC_SEEDS[seed], ml);
            if (fuzz_chance(&r, 2)) ml = fuzz_mutate(&r, msg, ml, sizeof(msg), FZ_RPC_DICT, ARRAY_COUNT(FZ_RPC_DICT), 3);
            if (fuzz_chance(&r, 4)) buf_append(&stream, " \t", 2);
            buf_append(&stream, (const char*)msg, ml);
            const bool crlf = fuzz_chance(&r, 2);
            buf_append(&stream, crlf ? "\r\n" : "\n", crlf ? 2 : 1);
            if (fuzz_chance(&r, 4)) buf_append(&stream, "\n  \n", 4);
        }
        if (fuzz_chance(&r, 3)) buf_append(&stream, "{\"method\":\"unterminated\"}", 25);    // never delivered
        FzRpc a, b;
        JrpcConn* ca = fz_rpc_open(&a);
        JrpcConn* cb = fz_rpc_open(&b);
        if (!ca || !cb) {
            CHECK(false);
            break;
        }
        jrpc_feed(ca, (const char*)fz_tail(&in, stream.data, stream.count), stream.count);
        fz_chunks(&r, &in, (const u8*)stream.data, stream.count, 1 + fuzz_below(&r, 64), [&](const char* p, u32 len) { jrpc_feed(cb, p, len); });
        const JrpcStats sa = jrpc_stats(ca), sb = jrpc_stats(cb);
        FUZZ_CHECK(fz_same(&a.log, &b.log) && fz_same(&a.sent, &b.sent) && sa.malformed == sb.malformed && sa.unmatched == sb.unmatched &&
                       sa.oversized == sb.oversized && a.bad == 0 && b.bad == 0 && !strstr(a.log.data ? a.log.data : "", "unterminated"),
                   it, stream.data, stream.count);
        fz_rpc_close(ca, &a);
        fz_rpc_close(cb, &b);
    }
    vec_free(&stream);
    fz_guard_free(&in);
}

namespace {
// Same shape: kinds, child counts, number text (strings may differ: invalid UTF-8 becomes U+FFFD).
bool fz_same_shape(const JsonDoc* a, u32 na, const JsonDoc* b, u32 nb) {
    const JsonNode* x = json_node(a, na);
    const JsonNode* y = json_node(b, nb);
    if (!x || !y || x->kind != y->kind) return false;
    if (x->kind == JSON_NUMBER) return x->len == y->len && !memcmp(a->strs.data + x->str, b->strs.data + y->str, x->len);
    if (x->kind != JSON_ARRAY && x->kind != JSON_OBJECT) return true;
    if (x->count != y->count) return false;
    for (u32 c = x->first, e = y->first; c != JSON_NONE; c = a->nodes.data[c].next, e = b->nodes.data[e].next)
        if (e == JSON_NONE || !fz_same_shape(a, c, b, e)) return false;
    return true;
}
}  // namespace

TEST(test_fuzz_jsonrpc_write_value, "fuzz: jsonrpc re-serialization is valid, one line, same shape, idempotent") {
    static const char* const SEEDS[] = { "{\"a\":[1,2.5e3,-0,\"x\\ny\"],\"b\":{\"c\":null,\"d\":true}}", "[[[[[]]]],{},\"\\u00e9\"]",
                                         "{\"k\\u0000\":\"v\",\"\":\"\"}", "\"\\ud83d\\ude00\"", "123", "[{\"a\":{\"b\":[{}]}}]" };
    static const char* const DICT[] = { "[", "]", "{", "}", "\"", "\\", "\\u0000", "\\ud800", ":", ",", "\n", "\r", "\xC3",
                                        "\xFF", "null", "1e400", "-", "[[[[[[[[", "]]]]]]]]" };
    FuzzRng r = fuzz_rng("fuzz: jsonrpc re-serialization");
    FuzzWatchdog wd(30);
    FzGuard in = fz_guard_new(8192);
    u8 buf[2048];
    Vec<char> o1 = {}, o2 = {};
    u32 parsed = 0;
    for (u32 it = 0, n = fuzz_iters(20000); it < n; ++it) {
        const u32 len = fz_seed_mutate(&r, buf, sizeof(buf), SEEDS, ARRAY_COUNT(SEEDS), DICT, ARRAY_COUNT(DICT));
        const char* s = (const char*)fz_tail(&in, buf, len);
        JsonDoc d = {};
        const bool ok = json_parse(&d, s, len);
        o1.count = 0;
        JsonWriter w;
        jw_init(&w, &o1);
        const u8 want = fuzz_chance(&r, 2) ? (u8)0xFF : (u8)fuzz_below(&r, 7);
        const bool wrote = jrpc_write_json(&w, s, len, want);
        FUZZ_CHECK(wrote == (ok && (want == 0xFF || json_kind(&d, 0) == want)) && (wrote || o1.count == 0), it, buf, len);
        if (ok) {
            ++parsed;
            o1.count = 0;
            jw_init(&w, &o1);
            jrpc_write_value(&w, &d, 0);
            JsonDoc e = {};
            const bool back = json_parse(&e, o1.data, o1.count);
            FUZZ_CHECK(back && !memchr(o1.data, '\n', o1.count) && !memchr(o1.data, '\r', o1.count) && fz_same_shape(&d, 0, &e, 0),
                       it, buf, len);
            o2.count = 0;
            jw_init(&w, &o2);
            if (back) jrpc_write_value(&w, &e, 0);
            FUZZ_CHECK(fz_same(&o1, &o2), it, buf, len);
            // Every node that is a valid id reads back the same after writing.
            for (u32 k = 0; k < d.nodes.count; ++k) {
                JrpcId id, id2;
                if (!jrpc_id_from(&d, k, &id) || !fz_utf8_ok(id.text, (u32)strlen(id.text))) continue;   // U+FFFD grows it
                Vec<char> t = {};
                JsonWriter tw;
                jw_init(&tw, &t);
                jrpc_write_id(&tw, &id);
                JsonDoc f = {};
                FUZZ_CHECK(json_parse(&f, t.data, t.count) && jrpc_id_from(&f, 0, &id2) && id2.is_string == id.is_string &&
                               (!fz_utf8_ok(id.text, (u32)strlen(id.text)) || !strcmp(id.text, id2.text)),
                           it, buf, len);
                json_free(&f);
                vec_free(&t);
            }
            json_free(&e);
        }
        json_free(&d);
    }
    CHECKF(parsed > fuzz_iters(20000) / 20, "only %u inputs parsed", parsed);
    vec_free(&o1);
    vec_free(&o2);
    fz_guard_free(&in);
}

// ---- MCP tool results ----

TEST(test_fuzz_mcp_from_json, "fuzz: mcp_result from mutated CallToolResult JSON stays bounded and round-trips") {
    static const char* const SEEDS[] = {
        "{\"content\":[{\"type\":\"text\",\"text\":\"hi\"},{\"type\":\"image\",\"data\":\"QUJD\",\"mimeType\":\"image/png\"}],\"isError\":false}",
        "{\"content\":[{\"type\":\"resource\",\"resource\":{\"uri\":\"file:///x\",\"text\":\"t\"}},{\"type\":\"audio\",\"data\":\"AA\"}]}",
        "{\"content\":[{\"type\":\"resource_link\",\"name\":\"n\",\"uri\":\"u\",\"description\":\"d\"}],\"structuredContent\":{\"a\":[1]}}",
        "{\"structuredContent\":{\"k\":\"v\"},\"isError\":true}",
    };
    static const char* const DICT[] = { "\"type\"", "\"text\"", "\"image\"", "\"audio\"", "\"resource\"", "\"resource_link\"",
                                        "\"data\"", "\"mimeType\"", "\"uri\"", "\"blob\"", "\"content\"", "\"isError\"",
                                        "\"structuredContent\"", "{", "}", "[", "]", ",", ":", "true", "\\u0000", "\"\"" };
    FuzzRng r = fuzz_rng("fuzz: mcp_result from mutated");
    FuzzWatchdog wd(30);
    u8 buf[2048];
    for (u32 it = 0, n = fuzz_iters(15000); it < n; ++it) {
        const u32 len = fz_seed_mutate(&r, buf, sizeof(buf), SEEDS, ARRAY_COUNT(SEEDS), DICT, ARRAY_COUNT(DICT));
        JsonDoc d = {};
        if (!json_parse(&d, (const char*)buf, len)) {
            json_free(&d);
            continue;
        }
        McpToolResult res = {};
        mcp_result_from_json(&d, fuzz_chance(&r, 8) ? fuzz_below(&r, d.nodes.count + 1) : 0, &res);
        bool ok = res.text.data && res.text.data[res.text.count] == 0 && res.image_count <= MCP_RESULT_IMAGES &&
                  res.text.count <= MCP_RESULT_TEXT_MAX + 64;
        for (u32 i = 0; i < res.image_count; ++i)
            ok = ok && res.images[i].b64.count && res.images[i].b64.count <= MCP_RESULT_IMAGE_MAX && strnlen(res.images[i].mime, 64) < 64;
        FUZZ_CHECK(ok, it, buf, len);
        // Back to JSON and in again: valid JSON; with valid UTF-8 the same text, images and flag.
        Vec<char> out = {};
        JsonWriter w;
        jw_init(&w, &out);
        mcp_result_to_json(&res, &w);
        JsonDoc e = {};
        FUZZ_CHECK(json_parse(&e, out.data, out.count), it, buf, len);
        bool utf8 = fz_utf8_ok(res.text.data, res.text.count);
        for (u32 i = 0; i < res.image_count; ++i)
            utf8 = utf8 && fz_utf8_ok(res.images[i].b64.data, res.images[i].b64.count) && fz_utf8_ok(res.images[i].mime, (u32)strlen(res.images[i].mime));
        if (utf8) {
            McpToolResult b = {};
            mcp_result_from_json(&e, 0, &b);
            bool same = b.text.count == res.text.count && !memcmp(b.text.data, res.text.data, b.text.count) &&
                        b.is_error == res.is_error && b.image_count == res.image_count;
            for (u32 i = 0; same && i < b.image_count; ++i)
                same = b.images[i].b64.count == res.images[i].b64.count &&
                       !memcmp(b.images[i].b64.data, res.images[i].b64.data, b.images[i].b64.count) && !strcmp(b.images[i].mime, res.images[i].mime);
            FUZZ_CHECK(same, it, buf, len);
            mcp_result_free(&b);
        }
        json_free(&e);
        vec_free(&out);
        mcp_result_free(&res);
        json_free(&d);
    }
}

TEST(test_fuzz_mcp_text_ops, "fuzz: mcp_result text / printf / image sequences keep the documented limit and UTF-8") {
    FuzzRng r = fuzz_rng("fuzz: mcp_result text ops");
    FuzzWatchdog wd(30);
    Vec<char> all = {}, piece = {};
    for (u32 it = 0, n = fuzz_iters(10000); it < n; ++it) {
        McpToolResult res = {};
        const u32 pick = fuzz_below(&r, 4);
        res.text_max = pick == 0 ? 0 : pick == 1 ? MCP_RESULT_TEXT_UNLIMITED : fuzz_range(&r, 1, 80);
        const u32 max = res.text_max == 0 ? MCP_RESULT_TEXT_MAX : res.text_max;
        all.count = 0;
        const u32 ops = fuzz_range(&r, 1, 12);
        for (u32 o = 0; o < ops; ++o) {
            piece.count = 0;
            const u32 chars = fuzz_below(&r, 20);
            for (u32 i = 0; i < chars; ++i) fz_utf8_char(&r, &piece);
            buf_append(&piece, "", 0);
            switch (fuzz_below(&r, 3)) {
                case 0: mcp_result_text(&res, piece.data, piece.count); break;
                case 1: mcp_result_printf(&res, "%s", piece.data); break;
                default:
                    if (res.image_count < MCP_RESULT_IMAGES) mcp_result_image(&res, "QUJD", 4, fuzz_chance(&r, 2) ? "image/webp" : nullptr);
                    piece.count = 0;
                    break;
            }
            buf_append(&all, piece.data, piece.count);
        }
        // Either everything (fits) or a prefix cut on a character boundary at most 3 bytes short of the limit + the note.
        bool ok;
        const u32 tc = res.text.count;
        if (all.count <= max) {
            ok = tc == all.count && (!tc || !memcmp(res.text.data, all.data, tc));
        } else {
            char note[64];
            const int nn = snprintf(note, sizeof(note), "\n... [output truncated at %u bytes]", max);
            const u32 k = tc >= (u32)nn ? tc - (u32)nn : 0;
            ok = tc >= (u32)nn && !memcmp(res.text.data + k, note, (u32)nn) && k <= max && k + 3 >= max &&
                 !memcmp(res.text.data, all.data, k) && ((u8)all.data[k] & 0xC0) != 0x80;
        }
        ok = ok && fz_utf8_ok(res.text.data ? res.text.data : "", tc) && (!res.text.data || res.text.data[tc] == 0);
        FUZZ_CHECK(ok, it, all.data, all.count);
        // Through CallToolResult JSON and back (default limit on the reading side).
        Vec<char> out = {};
        JsonWriter w;
        jw_init(&w, &out);
        mcp_result_to_json(&res, &w);
        JsonDoc d = {};
        McpToolResult b = {};
        FUZZ_CHECK(json_parse(&d, out.data, out.count), it, all.data, all.count);
        mcp_result_from_json(&d, 0, &b);
        FUZZ_CHECK(b.text.count == tc && (!tc || !memcmp(b.text.data, res.text.data, tc)) && b.image_count == res.image_count,
                   it, all.data, all.count);
        mcp_result_free(&b);
        json_free(&d);
        vec_free(&out);
        mcp_result_free(&res);
    }
    vec_free(&all);
    vec_free(&piece);
}

// ---- log ring ----

TEST(test_fuzz_log_ring, "fuzz: log ring copy / last line == model of the last LOG_RING_CAP bytes") {
    FuzzRng r = fuzz_rng("fuzz: log ring");
    FuzzWatchdog wd(30);
    FzGuard out = fz_guard_new(4096);
    LogRing l;
    CHECK(log_ring_init(&l));
    Vec<char> model = {}, got = {}, piece = {};
    for (u32 it = 0, n = fuzz_iters(2000); it < n; ++it) {
        const u32 len = fuzz_chance(&r, 50) ? fuzz_range(&r, LOG_RING_CAP - 2, LOG_RING_CAP + 3000) : fuzz_below(&r, 3000);
        vec_reserve(&piece, len + 1);
        static const char ALPHA[] = "ab \r\n\n\x80\xBF\xC3\xE2\0";
        for (u32 i = 0; i < len; ++i) piece.data[i] = ALPHA[fuzz_below(&r, sizeof(ALPHA))];
        log_ring_add(&l, piece.data, len);
        buf_append(&model, piece.data, len);
        if (model.count > LOG_RING_CAP) {
            memmove(model.data, model.data + model.count - LOG_RING_CAP, LOG_RING_CAP);
            model.count = LOG_RING_CAP;
        }
        u32 skip = 0;
        if (model.count == LOG_RING_CAP)
            while (skip < 3 && ((u8)model.data[skip] & 0xC0) == 0x80) ++skip;
        got.count = 0;
        log_ring_copy(&l, &got);
        FUZZ_CHECK(got.count == model.count - skip && !memcmp(got.data, model.data + skip, got.count) && got.data[got.count] == 0,
                   it, piece.data, len);
        // Last line: trailing CR / LF / spaces trimmed, then the text after the last LF, cut at cap (and at a NUL).
        u32 e = got.count;
        while (e && (got.data[e - 1] == '\n' || got.data[e - 1] == '\r' || got.data[e - 1] == ' ')) --e;
        u32 b = e;
        while (b && got.data[b - 1] != '\n') --b;
        const u32 cap = fuzz_range(&r, 1, 64);
        u32 want = e - b < cap - 1 ? e - b : cap - 1;
        const char* nul = (const char*)memchr(got.data + b, 0, want);
        if (nul) want = (u32)(nul - (got.data + b));
        char* o = (char*)fz_tail(&out, nullptr, cap);
        log_ring_last_line(&l, o, cap);
        FUZZ_CHECK(strlen(o) == want && !memcmp(o, got.data + b, want), it, piece.data, len);
    }
    vec_free(&model);
    vec_free(&got);
    vec_free(&piece);
    log_ring_free(&l);
    fz_guard_free(&out);
}

// ---- HTTP helpers ----

TEST(test_fuzz_http_headers, "fuzz: http header lookup, credential names, redaction on mutated input") {
    static const char* const SEEDS[] = { "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nRetry-After: 5\r\n\r\n",
                                         "Authorization: Bearer abcdefghijk\r\nX-Api-Key:  zzzzzzzzzz \r\n", "A:b\nB: c\r\r\n:\n" };
    static const char* const DICT[] = { "\r\n", "\n", "\r", ":", " ", "\t", "Authorization", "Bearer ", "Basic ", "Cookie",
                                        "x-api-key", "Retry-After", "content-type" };
    static const char* const NAMES[] = { "content-type", "retry-after", "authorization", "x-api-key", "a", "b", "zz-probe",
                                         "http/1.1 200 ok", "" };
    FuzzRng r = fuzz_rng("fuzz: http header lookup");
    FuzzWatchdog wd(30);
    FzGuard in = fz_guard_new(8192), out = fz_guard_new(4096);
    u8 buf[1024];
    char hdr[1200], text[600];
    for (u32 it = 0, n = fuzz_iters(15000); it < n; ++it) {
        u32 len = fz_seed_mutate(&r, buf, sizeof(buf), SEEDS, ARRAY_COUNT(SEEDS), DICT, ARRAY_COUNT(DICT));
        for (u32 i = 0; i < len; ++i)
            if (!buf[i]) buf[i] = 'z';
        // A known first line is always found whatever follows.
        const int hl = snprintf(hdr, sizeof(hdr), "Zz-Probe: value \r\n%.*s", (int)len, (const char*)buf);
        const char* h = fz_tail_str(&in, hdr, (u32)hl);
        const u32 cap = fuzz_below(&r, 40);
        char* o = (char*)fz_tail(&out, nullptr, cap ? cap : 1);
        const char* name = NAMES[fuzz_below(&r, ARRAY_COUNT(NAMES))];
        const bool found = http_header_get(h, name, o, cap);
        if (cap) {
            const u32 ol = (u32)strnlen(o, cap);
            FUZZ_CHECK(ol < cap && !strpbrk(o, "\r\n") && (!ol || (o[0] != ' ' && o[0] != '\t')) && (found || !ol), it, buf, len);
            if (found && ol + 1 < cap) FUZZ_CHECK(!ol || (o[ol - 1] != ' ' && o[ol - 1] != '\t'), it, buf, len);
        }
        if (!strcmp(name, "zz-probe")) FUZZ_CHECK(found && (cap < 6 || !strcmp(o, "value")), it, buf, len);
        // Credential names: exact list or a word inside the first `len` bytes (no NUL, nothing read past len).
        const u32 nl = fuzz_below(&r, len + 1);
        const char* nm = (const char*)fz_tail(&in, buf, nl);
        bool want = false;
        static const char* const EXACT[] = { "authorization", "proxy-authorization", "cookie" };
        static const char* const WORDS[] = { "key", "token", "secret", "auth", "session", "password" };
        for (const char* x : EXACT) want = want || (nl == strlen(x) && !_strnicmp((const char*)buf, x, nl));
        for (const char* wd2 : WORDS)
            for (u32 i = 0; !want && i + strlen(wd2) <= nl; ++i) want = !_strnicmp((const char*)buf + i, wd2, strlen(wd2));
        FUZZ_CHECK(http_header_is_credential(nm, nl) == want, it, buf, nl);
    }
    // Redaction: alphanumeric secrets in credential headers never survive in the text; the text never grows.
    for (u32 it = 0, n = fuzz_iters(8000); it < n; ++it) {
        char secrets[3][24];
        Vec<char> hv = {};
        for (u32 i = 0; i < 3; ++i) {
            const u32 sl = fuzz_range(&r, 1, 20);
            fuzz_bytes_from(&r, secrets[i], sl, "abcXYZ019");
            secrets[i][sl] = 0;
            static const char* const H[] = { "Authorization: Bearer ", "x-api-key: ", "Cookie: ", "Authorization: Basic ", "X-Token:\t" };
            buf_printf(&hv, "%s%s%s", H[fuzz_below(&r, ARRAY_COUNT(H))], secrets[i], fuzz_chance(&r, 2) ? "\r\n" : "\n");
        }
        u32 tl = 0;
        while (tl < 400) {
            const u32 pick = fuzz_below(&r, 5);
            const char* t = pick < 3 ? secrets[pick] : pick == 3 ? " (" : "ab*";
            const u32 k = (u32)strlen(t);
            if (tl + k >= 400 || fuzz_chance(&r, 12)) break;
            memcpy(text + tl, t, k);
            tl += k;
        }
        char* t = fz_tail_str(&in, text, tl);
        http_redact_secrets(t, hv.data);
        bool ok = strlen(t) <= tl;
        for (u32 i = 0; i < 3; ++i)
            if (strlen(secrets[i]) >= 8) ok = ok && !strstr(t, secrets[i]);
        FUZZ_CHECK(ok, it, text, tl);
        vec_free(&hv);
    }
    // Error text: any code, any capacity, NUL-terminated inside.
    for (u32 it = 0, n = fuzz_iters(300); it < n; ++it) {
        static const u32 CODES[] = { ERROR_WINHTTP_TIMEOUT, ERROR_WINHTTP_SECURE_FAILURE, 12175, 2, 5, 87, 0 };
        const u32 code = fuzz_chance(&r, 2) ? CODES[fuzz_below(&r, ARRAY_COUNT(CODES))] : (u32)fuzz_next(&r);
        const u32 cap = fuzz_range(&r, 1, 80);
        char* o = (char*)fz_tail(&out, nullptr, cap);
        http_error_text(code, o, cap);
        FUZZ_CHECK(strnlen(o, cap) < cap, it, &code, 4);
    }
    fz_guard_free(&in);
    fz_guard_free(&out);
}
