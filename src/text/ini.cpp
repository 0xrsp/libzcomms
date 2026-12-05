// Ini text <-> IniDoc (format and dialect flags in zc/ini.h). Pure: no Win32, unit-tested with strings.
#include "zc/ini.h"
#include "zc/str.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct Span {
    const char* p;
    u32 n;
};
}  // namespace

static bool is_blank(char ch) { return ch == ' ' || ch == '\t'; }

static Span trim(Span s, u32 flags) {
    const bool lead_cr = !(flags & INI_KEEP_LEADING_CR);
    while (s.n && (is_blank(s.p[0]) || (lead_cr && s.p[0] == '\r'))) ++s.p, --s.n;
    while (s.n && (is_blank(s.p[s.n - 1]) || s.p[s.n - 1] == '\r')) --s.n;
    return s;
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Appends s + NUL to the doc's string buffer; returns its offset (INI_NONE when out of memory).
static u32 add_str(IniDoc* d, const char* s, u32 n) {
    const u32 off = d->strs.count;
    if (!vec_append(&d->strs, s, n) || !vec_push(&d->strs, '\0')) return INI_NONE;
    return off;
}

// The inside of a quoted value, unescaped (see ini.h), appended to the string buffer.
static u32 add_unescaped(IniDoc* d, const char* p, u32 n) {
    const u32 off = d->strs.count;
    for (u32 i = 0; i < n; ++i) {
        char ch = p[i];
        if (ch == '\\' && i + 1 < n) {
            const char e = p[i + 1];
            int h1, h2;
            if (e == '\\' || e == '"') { ch = e; ++i; }
            else if (e == 'n') { ch = '\n'; ++i; }
            else if (e == 'r') { ch = '\r'; ++i; }
            else if (e == 't') { ch = '\t'; ++i; }
            else if (e == 'x' && i + 3 < n && (h1 = hex_digit(p[i + 2])) >= 0 && (h2 = hex_digit(p[i + 3])) >= 0 && (h1 | h2)) {
                ch = (char)(h1 * 16 + h2);
                i += 3;
            }
        }
        if (!vec_push(&d->strs, ch)) return INI_NONE;
    }
    if (!vec_push(&d->strs, '\0')) return INI_NONE;
    return off;
}

// The value after '=' (`raw`, untrimmed) appended to the string buffer.
static u32 add_value(IniDoc* d, Span raw, u32 flags) {
    const Span v = trim(raw, flags);
    if (v.n >= 2 && v.p[0] == '"') {
        u32 close = 0;
        if (flags & INI_TRAILING_COMMENTS) {
            u32 last = v.n - 1;
            while (last > 0 && v.p[last] != '"') --last;
            close = last;
        } else if (v.p[v.n - 1] == '"') {
            close = v.n - 1;
        }
        if (close > 0) {
            if (flags & INI_QUOTES_VERBATIM) return add_str(d, v.p + 1, close - 1);
            return add_unescaped(d, v.p + 1, close - 1);
        }
    }
    if (flags & INI_TRAILING_COMMENTS) {
        for (u32 i = 1; i < raw.n; ++i)
            if ((raw.p[i] == ';' || raw.p[i] == '#') && is_blank(raw.p[i - 1])) {
                raw.n = i;
                break;
            }
        const Span cut = trim(raw, flags);
        return add_str(d, cut.p, cut.n);
    }
    return add_str(d, v.p, v.n);
}

static bool add_section(IniDoc* d, Span name, bool bad) {
    const u32 off = add_str(d, name.p, name.n);
    IniSection* s = off == INI_NONE ? nullptr : vec_push(&d->sections);
    if (!s) return false;
    s->name = off;
    s->first = d->entries.count;
    s->bad_header = bad;
    return true;
}

static bool parse_line(IniDoc* d, Span line, u32 flags) {
    line = trim(line, flags);
    if (!line.n || line.p[0] == ';' || line.p[0] == '#') return true;
    if (line.p[0] == '[') {
        u32 close = 1;
        while (close < line.n && line.p[close] != ']') ++close;
        const bool bad = close == line.n && (flags & INI_BAD_HEADER_SKIPS);
        return add_section(d, trim(Span{ line.p + 1, close - 1 }, flags), bad);
    }
    u32 eq = 0;
    while (eq < line.n && line.p[eq] != '=') ++eq;
    if (eq == line.n) return true;
    const Span key = trim(Span{ line.p, eq }, flags);
    if (!key.n) return true;
    if (!d->sections.count && !add_section(d, Span{ "", 0 }, false)) return false;
    const Span raw = { line.p + eq + 1, line.n - eq - 1 };
    const u32 k = add_str(d, key.p, key.n);
    const u32 v = k == INI_NONE ? INI_NONE : add_value(d, raw, flags);
    u32 r = v;
    if (v != INI_NONE && (flags & INI_KEEP_RAW)) {
        const Span t = trim(raw, flags);
        r = add_str(d, t.p, t.n);
    }
    IniEntry* e = r == INI_NONE ? nullptr : vec_push(&d->entries);
    if (!e) return false;
    e->key = k;
    e->value = v;
    e->raw = r;
    ++d->sections.data[d->sections.count - 1].count;
    return true;
}

bool ini_parse_ex(IniDoc* d, const char* text, u64 len, const IniDialect* dialect) {
    const u32 flags = dialect ? dialect->flags : 0;
    const u64 line_max = dialect && dialect->line_max ? dialect->line_max : INI_LINE_MAX;
    d->sections.count = 0;
    d->entries.count = 0;
    d->strs.count = 0;
    d->flags = flags;
    if (!text) return true;
    if (len >= 3 && (u8)text[0] == 0xEF && (u8)text[1] == 0xBB && (u8)text[2] == 0xBF) {
        text += 3;
        len -= 3;
    }
    u64 start = 0;
    for (u64 i = 0; i <= len; ++i) {
        if (i < len && text[i] != '\n') continue;
        u64 n = i - start;
        if (n > line_max && (flags & INI_CUT_LONG_LINES)) n = line_max;
        if (n <= line_max && !parse_line(d, Span{ text + start, (u32)n }, flags)) return false;
        start = i + 1;
    }
    return true;
}

bool ini_parse(IniDoc* d, const char* text, u64 len) { return ini_parse_ex(d, text, len, nullptr); }

void ini_free(IniDoc* d) {
    vec_free(&d->sections);
    vec_free(&d->entries);
    vec_free(&d->strs);
    d->flags = 0;
}

u32 ini_section(const IniDoc* d, const char* name, u32 after) {
    for (u32 i = after == INI_NONE ? 0 : after + 1; i < d->sections.count; ++i)
        if (!d->sections.data[i].bad_header && str_ieq(ini_section_name(d, i), name)) return i;
    return INI_NONE;
}

u32 ini_next(const IniDoc* d, u32 sec, const char* key, u32 after) {
    if (sec >= d->sections.count) return INI_NONE;
    const IniSection* s = &d->sections.data[sec];
    u32 i = after == INI_NONE || after < s->first ? s->first : after + 1;
    for (; i < s->first + s->count; ++i)
        if (str_ieq(ini_key(d, i), key)) return i;
    return INI_NONE;
}

static u32 find_last(const IniDoc* d, u32 sec, const char* key) {
    if (sec >= d->sections.count) return INI_NONE;
    const IniSection* s = &d->sections.data[sec];
    for (u32 i = s->first + s->count; i-- > s->first;)
        if (str_ieq(ini_key(d, i), key)) return i;
    return INI_NONE;
}

bool ini_has(const IniDoc* d, u32 sec, const char* key) { return find_last(d, sec, key) != INI_NONE; }

const char* ini_get(const IniDoc* d, u32 sec, const char* key, const char* def) {
    const u32 e = find_last(d, sec, key);
    return e == INI_NONE ? def : ini_value(d, e);
}

const char* ini_get_raw(const IniDoc* d, u32 sec, const char* key, const char* def) {
    const u32 e = find_last(d, sec, key);
    return e == INI_NONE ? def : ini_value_raw(d, e);
}

bool ini_parse_bool(const char* v, bool* out) {
    if (str_ieq(v, "1") || str_ieq(v, "true") || str_ieq(v, "yes") || str_ieq(v, "on")) { *out = true; return true; }
    if (str_ieq(v, "0") || str_ieq(v, "false") || str_ieq(v, "no") || str_ieq(v, "off")) { *out = false; return true; }
    return false;
}

bool ini_parse_u64(const char* v, u64* out) {
    if (!*v) return false;
    u64 x = 0;
    for (; *v; ++v) {
        if (*v < '0' || *v > '9') return false;
        const u64 digit = (u64)(*v - '0');
        if (x > (UINT64_MAX - digit) / 10) return false;
        x = x * 10 + digit;
    }
    *out = x;
    return true;
}

bool ini_parse_i64(const char* v, i64* out) {
    u32 i = 0;
    bool neg = false;
    if (v[i] == '-' || v[i] == '+') neg = v[i++] == '-';
    u64 x;
    if (v[i] == '-' || v[i] == '+' || !ini_parse_u64(v + i, &x) || x > (u64)INT64_MAX + neg) return false;
    *out = neg ? (i64)(0 - x) : (i64)x;       // INT64_MIN too (what ini_put_i64 writes for it)
    return true;
}

bool ini_parse_f32(const char* v, f32* out) {
    if (!*v) return false;
    char* end = nullptr;
    const f64 x = strtod(v, &end);
    if (!end || *end || !(x > -1e30 && x < 1e30)) return false;      // also rejects NaN / inf
    *out = (f32)x;
    return true;
}

bool ini_get_bool(const IniDoc* d, u32 sec, const char* key, bool def) {
    bool b;
    return ini_parse_bool(ini_get(d, sec, key), &b) ? b : def;
}

i64 ini_get_i64(const IniDoc* d, u32 sec, const char* key, i64 def, i64 lo, i64 hi) {
    i64 x;
    if (!ini_parse_i64(ini_get(d, sec, key), &x)) return def;
    return x < lo ? lo : x > hi ? hi : x;
}

u64 ini_get_u64(const IniDoc* d, u32 sec, const char* key, u64 def) {
    u64 x;
    return ini_parse_u64(ini_get(d, sec, key), &x) ? x : def;
}

f32 ini_get_f32(const IniDoc* d, u32 sec, const char* key, f32 def, f32 lo, f32 hi) {
    f32 x;
    if (!ini_parse_f32(ini_get(d, sec, key), &x)) return def;
    return x < lo ? lo : x > hi ? hi : x;
}

void ini_get_str(const IniDoc* d, u32 sec, const char* key, char* out, u32 cap) {
    const u32 e = find_last(d, sec, key);
    if (e != INI_NONE) str_copy(out, cap, ini_value(d, e));
}

// ---- writer ----

static bool put_n(Vec<char>* out, const char* s, u32 n) {
    if (n >= 0xFFFFFFF0u - out->count || !vec_reserve(out, out->count + n + 1)) return false;
    if (n) memcpy(out->data + out->count, s, n);
    out->count += n;
    out->data[out->count] = 0;
    return true;
}

static bool put(Vec<char>* out, const char* s) { return put_n(out, s, (u32)strlen(s)); }

// One value byte; CR / LF become spaces when `single_line`.
static bool put_byte(Vec<char>* out, char ch, bool single_line) {
    if (single_line && (ch == '\r' || ch == '\n')) ch = ' ';
    return put_n(out, &ch, 1);
}

// A key or section name: CR / LF become spaces so a name can never start a line of its own (an injected
// "[Section]" or "Key=Value").
static bool put_name(Vec<char>* out, const char* s) {
    bool ok = true;
    for (const char* p = s ? s : ""; *p && ok; ++p) ok = put_byte(out, *p, true);
    return ok;
}

static bool needs_quotes(const char* v, u32 n, u32 flags) {
    if (!n) return false;
    if (is_blank(v[0]) || is_blank(v[n - 1]) || v[0] == '"') return true;
    if (!(flags & INI_QUOTES_VERBATIM))
        for (u32 i = 0; i < n; ++i)
            if ((u8)v[i] < 0x20) return true;
    if (flags & INI_TRAILING_COMMENTS)
        for (u32 i = 1; i < n; ++i)
            if ((v[i] == ';' || v[i] == '#') && is_blank(v[i - 1])) return true;
    return false;
}

bool ini_put_section(Vec<char>* out, const char* name) {
    bool ok = true;
    if (out->count) ok = put(out, "\r\n");
    return ok && put(out, "[") && put_name(out, name) && put(out, "]\r\n");
}

bool ini_put_n_ex(Vec<char>* out, const char* key, const char* v, u32 n, u32 flags) {
    bool ok = put_name(out, key) && put(out, "=");
    const bool verbatim = (flags & INI_QUOTES_VERBATIM) != 0;
    if (!needs_quotes(v, n, flags)) {
        if (verbatim)
            for (u32 i = 0; i < n && ok; ++i) ok = put_byte(out, v[i], true);
        else
            ok = ok && put_n(out, v, n);
    } else if (verbatim) {
        ok = ok && put(out, "\"");
        for (u32 i = 0; i < n && ok; ++i) ok = put_byte(out, v[i], true);
        ok = ok && put(out, "\"");
    } else {
        ok = ok && put(out, "\"");
        for (u32 i = 0; i < n && ok; ++i) {
            const u8 ch = (u8)v[i];
            if (ch == '\\') ok = put(out, "\\\\");
            else if (ch == '"') ok = put(out, "\\\"");
            else if (ch == '\n') ok = put(out, "\\n");
            else if (ch == '\r') ok = put(out, "\\r");
            else if (ch == '\t') ok = put(out, "\\t");
            else if (ch < 0x20) {
                char hex[8];
                snprintf(hex, sizeof(hex), "\\x%02X", ch);
                ok = put(out, hex);
            } else {
                ok = put_n(out, v + i, 1);
            }
        }
        ok = ok && put(out, "\"");
    }
    return ok && put(out, "\r\n");
}

bool ini_put_ex(Vec<char>* out, const char* key, const char* v, u32 flags) {
    if (!v) v = "";
    return ini_put_n_ex(out, key, v, (u32)strlen(v), flags);
}

bool ini_put_n(Vec<char>* out, const char* key, const char* v, u32 n) { return ini_put_n_ex(out, key, v, n, 0); }
bool ini_put(Vec<char>* out, const char* key, const char* v) { return ini_put_ex(out, key, v, 0); }

bool ini_put_verbatim(Vec<char>* out, const char* key, const char* v) {
    bool ok = put_name(out, key) && put(out, "=");
    for (const char* p = v ? v : ""; *p && ok; ++p) ok = put_byte(out, *p, true);
    return ok && put(out, "\r\n");
}

static bool put_num(Vec<char>* out, const char* key, const char* num) {
    return put_name(out, key) && put(out, "=") && put(out, num) && put(out, "\r\n");
}

bool ini_put_u64(Vec<char>* out, const char* key, u64 v) {
    char num[32];
    snprintf(num, sizeof(num), "%llu", (unsigned long long)v);
    return put_num(out, key, num);
}

bool ini_put_i64(Vec<char>* out, const char* key, i64 v) {
    char num[32];
    snprintf(num, sizeof(num), "%lld", (long long)v);
    return put_num(out, key, num);
}

bool ini_put_bool(Vec<char>* out, const char* key, bool v) { return put_num(out, key, v ? "1" : "0"); }

bool ini_put_f32(Vec<char>* out, const char* key, f32 v) {
    char buf[64];
    for (int prec = 1; prec <= 9; ++prec) {
        snprintf(buf, sizeof(buf), "%.*g", prec, (f64)v);
        if ((f32)strtod(buf, nullptr) == v) break;
    }
    return ini_put(out, key, buf);
}

bool ini_put_comment(Vec<char>* out, const char* text) {
    bool ok = put(out, "; ");
    for (const char* p = text; *p && ok; ++p) ok = put_byte(out, *p, true);
    return ok && put(out, "\r\n");
}
