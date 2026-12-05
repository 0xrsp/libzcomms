// Fuzz tests of the JSON reader / writer (zc/json.h):
//   mutation    valid seeds mutated with a JSON token dictionary: the parser agrees with an independent reference
//               parser (accept / reject and the whole node table), and an accepted document written back with the
//               writer reads back to the same tree, byte-identical on the second round
//   generative  random trees written with every jw_* call, read back and compared value by value
//   soup        random bytes / JSON-alphabet bytes / token soup against the reference parser
//   escape      json_escape against a reference escaper on random bytes
//   limits      nesting around JSON_MAX_DEPTH (writer past its comma table too), multi-MB strings, long numbers
// Inputs sit flush against an inaccessible page (or right after one), so a read past either end faults.
#include "fuzz.h"
#include "zc/json.h"
#include <math.h>

namespace {

// ---- guarded input buffers ----

constexpr u32 PAGE = 4096;

// [no access page][size committed bytes][no access page]: place_end puts data flush against the trailing guard,
// place_start right after the leading one.
struct GuardBuf {
    u8* base;
    u32 size;
};

bool guard_init(GuardBuf* g, u32 size) {
    g->size = (size + PAGE - 1) / PAGE * PAGE;
    g->base = (u8*)VirtualAlloc(nullptr, (size_t)g->size + 2 * PAGE, MEM_RESERVE, PAGE_NOACCESS);
    if (!g->base) return false;
    return VirtualAlloc(g->base + PAGE, g->size, MEM_COMMIT, PAGE_READWRITE) != nullptr;
}

void guard_free(GuardBuf* g) {
    if (g->base) VirtualFree(g->base, 0, MEM_RELEASE);
    *g = {};
}

const char* guard_place(GuardBuf* g, const void* p, u32 len, bool at_end) {
    if (len > g->size) return nullptr;
    u8* at = g->base + PAGE + (at_end ? g->size - len : 0);
    if (len) memmove(at, p, len);
    return (const char*)at;
}

// ---- reference model ----

// One value in document order (the reader's node order: a container before its children).
struct RefNode {
    u8 kind;
    bool has_key;
    u32 key, klen;      // offsets into the model's strs
    u32 str, len;       // string bytes / number text
    u32 count;
};

struct Model {
    Vec<RefNode> nodes;
    Vec<char> strs;
};

void model_reset(Model* m) {
    m->nodes.count = 0;
    m->strs.count = 0;
}

void model_free(Model* m) {
    vec_free(&m->nodes);
    vec_free(&m->strs);
}

u32 model_push(Model* m, u8 kind) {
    RefNode* n = vec_push(&m->nodes);
    if (!n) return JSON_NONE;
    n->kind = kind;
    return m->nodes.count - 1;
}

// Appends bytes + NUL to strs; returns the offset.
u32 model_str(Model* m, const void* s, u32 len) {
    const u32 off = m->strs.count;
    vec_append(&m->strs, (const char*)s, len);
    vec_push(&m->strs, (char)0);
    return off;
}

u32 encode_cp(u8* b, u32 c) {
    if (c < 0x80) {
        b[0] = (u8)c;
        return 1;
    }
    if (c < 0x800) {
        b[0] = (u8)(0xC0 | (c >> 6));
        b[1] = (u8)(0x80 | (c & 0x3F));
        return 2;
    }
    if (c < 0x10000) {
        b[0] = (u8)(0xE0 | (c >> 12));
        b[1] = (u8)(0x80 | ((c >> 6) & 0x3F));
        b[2] = (u8)(0x80 | (c & 0x3F));
        return 3;
    }
    b[0] = (u8)(0xF0 | (c >> 18));
    b[1] = (u8)(0x80 | ((c >> 12) & 0x3F));
    b[2] = (u8)(0x80 | ((c >> 6) & 0x3F));
    b[3] = (u8)(0x80 | (c & 0x3F));
    return 4;
}

void put_cp(Vec<char>* s, u32 c) {
    u8 b[4];
    vec_append(s, (const char*)b, encode_cp(b, c));
}

// Length of a well-formed UTF-8 sequence at s (Unicode table 3-7), 0 if none.
u32 wf_utf8(const u8* s, u32 left) {
    const u8 c = s[0];
    if (c < 0x80) return 1;
    u32 n;
    u8 lo = 0x80, hi = 0xBF;
    if (c >= 0xC2 && c <= 0xDF) n = 2;
    else if (c == 0xE0) n = 3, lo = 0xA0;
    else if (c >= 0xE1 && c <= 0xEC) n = 3;
    else if (c == 0xED) n = 3, hi = 0x9F;
    else if (c == 0xEE || c == 0xEF) n = 3;
    else if (c == 0xF0) n = 4, lo = 0x90;
    else if (c >= 0xF1 && c <= 0xF3) n = 4;
    else if (c == 0xF4) n = 4, hi = 0x8F;
    else return 0;
    if (left < n || s[1] < lo || s[1] > hi) return 0;
    for (u32 i = 2; i < n; ++i)
        if ((s[i] & 0xC0) != 0x80) return 0;
    return n;
}

// What the writer makes of arbitrary bytes: well-formed sequences kept, every other byte -> U+FFFD.
void sanitize(Vec<char>* out, const u8* s, u32 len) {
    for (u32 i = 0; i < len;) {
        const u32 n = wf_utf8(s + i, len - i);
        if (n) vec_append(out, (const char*)s + i, n);
        else vec_append(out, "\xEF\xBF\xBD", 3);
        i += n ? n : 1;
    }
}

// Reference escaper: sanitize, then escape " \ and bytes below 0x20.
void ref_escape(Vec<char>* out, const u8* s, u32 len) {
    Vec<char> clean = {};
    sanitize(&clean, s, len);
    for (u32 i = 0; i < clean.count; ++i) {
        const u8 c = (u8)clean.data[i];
        char t[8];
        if (c == '"') vec_append(out, "\\\"", 2);
        else if (c == '\\') vec_append(out, "\\\\", 2);
        else if (c == '\n') vec_append(out, "\\n", 2);
        else if (c == '\r') vec_append(out, "\\r", 2);
        else if (c == '\t') vec_append(out, "\\t", 2);
        else if (c < 0x20) vec_append(out, t, (u32)snprintf(t, sizeof(t), "\\u%04x", c));
        else vec_push(out, (char)c);
    }
    vec_free(&clean);
}

// Reference parser: the reader's grammar written independently (RFC 8259 plus the documented leniencies: leading
// zeros, raw bytes >= 0x80 unchecked, numbers up to 64 characters, containers up to max_depth deep).
struct RefParser {
    const u8* p;
    const u8* end;
    u32 max_depth;
    Model* m;
};

bool is_ws(u8 c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
bool is_digit(u8 c) { return c >= '0' && c <= '9'; }

void ref_ws(RefParser* r) {
    while (r->p < r->end && is_ws(*r->p)) ++r->p;
}

int hexval(u8 c) {
    if (is_digit(c)) return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool ref_hex4(RefParser* r, u32* out) {
    if (r->end - r->p < 4) return false;
    u32 v = 0;
    for (u32 i = 0; i < 4; ++i) {
        const int h = hexval(r->p[i]);
        if (h < 0) return false;
        v = v * 16 + (u32)h;
    }
    r->p += 4;
    *out = v;
    return true;
}

bool is_hi(u32 u) { return u >= 0xD800 && u <= 0xDBFF; }
bool is_lo(u32 u) { return u >= 0xDC00 && u <= 0xDFFF; }

// String at r->p (on the quote): unescaped bytes appended to strs (+ NUL).
bool ref_string(RefParser* r, u32* off, u32* len) {
    Vec<char>* s = &r->m->strs;
    const u32 start = s->count;
    ++r->p;
    for (;;) {
        if (r->p >= r->end) return false;
        const u8 c = *r->p++;
        if (c == '"') break;
        if (c < 0x20) return false;
        if (c != '\\') {
            vec_push(s, (char)c);
            continue;
        }
        if (r->p >= r->end) return false;
        const u8 e = *r->p++;
        static const char esc[] = "\"\\/bfnrt", map[] = "\"\\/\b\f\n\r\t";
        const char* simple = e ? strchr(esc, e) : nullptr;
        if (simple) {
            vec_push(s, map[simple - esc]);
            continue;
        }
        if (e != 'u') return false;
        u32 u;
        if (!ref_hex4(r, &u)) return false;
        if (is_lo(u)) {
            put_cp(s, 0xFFFD);
        } else if (!is_hi(u)) {
            put_cp(s, u);
        } else if (r->end - r->p >= 6 && r->p[0] == '\\' && r->p[1] == 'u') {
            // A \u escape right after a high half is its partner: a low half makes the pair; anything else leaves
            // the high half lone (U+FFFD) and stands for itself (a surrogate half of either kind: U+FFFD too).
            r->p += 2;
            u32 v;
            if (!ref_hex4(r, &v)) return false;
            if (is_lo(v)) {
                put_cp(s, 0x10000 + ((u - 0xD800) << 10) + (v - 0xDC00));
            } else {
                put_cp(s, 0xFFFD);
                put_cp(s, is_hi(v) ? 0xFFFD : v);
            }
        } else {
            put_cp(s, 0xFFFD);
        }
    }
    *off = start;
    *len = s->count - start;
    vec_push(s, (char)0);
    return true;
}

u32 ref_value(RefParser* r, u32 depth);

u32 ref_container(RefParser* r, u32 depth, bool object) {
    if (depth >= r->max_depth) return JSON_NONE;
    const u32 me = model_push(r->m, object ? JSON_OBJECT : JSON_ARRAY);
    const u8 close = object ? '}' : ']';
    ++r->p;
    ref_ws(r);
    if (r->p < r->end && *r->p == close) {
        ++r->p;
        return me;
    }
    for (;;) {
        ref_ws(r);
        u32 koff = 0, klen = 0;
        if (object) {
            if (r->p >= r->end || *r->p != '"' || !ref_string(r, &koff, &klen)) return JSON_NONE;
            ref_ws(r);
            if (r->p >= r->end || *r->p != ':') return JSON_NONE;
            ++r->p;
        }
        const u32 kid = ref_value(r, depth + 1);
        if (kid == JSON_NONE) return JSON_NONE;
        RefNode* k = &r->m->nodes.data[kid];
        k->has_key = object;
        k->key = koff;
        k->klen = klen;
        ++r->m->nodes.data[me].count;
        ref_ws(r);
        if (r->p >= r->end) return JSON_NONE;
        const u8 c = *r->p++;
        if (c == close) return me;
        if (c != ',') return JSON_NONE;
    }
}

u32 ref_number(RefParser* r) {
    const u8* s = r->p;
    if (*r->p == '-') ++r->p;
    const u8* d = r->p;
    while (r->p < r->end && is_digit(*r->p)) ++r->p;
    if (r->p == d) return JSON_NONE;
    if (r->p < r->end && *r->p == '.') {
        d = ++r->p;
        while (r->p < r->end && is_digit(*r->p)) ++r->p;
        if (r->p == d) return JSON_NONE;
    }
    if (r->p < r->end && (*r->p == 'e' || *r->p == 'E')) {
        ++r->p;
        if (r->p < r->end && (*r->p == '+' || *r->p == '-')) ++r->p;
        d = r->p;
        while (r->p < r->end && is_digit(*r->p)) ++r->p;
        if (r->p == d) return JSON_NONE;
    }
    const u32 len = (u32)(r->p - s);
    if (len > 64) return JSON_NONE;
    const u32 me = model_push(r->m, JSON_NUMBER);
    const u32 off = model_str(r->m, s, len);
    r->m->nodes.data[me].str = off;
    r->m->nodes.data[me].len = len;
    return me;
}

u32 ref_value(RefParser* r, u32 depth) {
    ref_ws(r);
    if (r->p >= r->end) return JSON_NONE;
    const u8 c = *r->p;
    if (c == '[' || c == '{') return ref_container(r, depth, c == '{');
    if (c == '"') {
        u32 off, len;
        if (!ref_string(r, &off, &len)) return JSON_NONE;
        const u32 me = model_push(r->m, JSON_STRING);
        r->m->nodes.data[me].str = off;
        r->m->nodes.data[me].len = len;
        return me;
    }
    if (c == '-' || is_digit(c)) return ref_number(r);
    static const char* const words[] = { "null", "false", "true" };
    static const u8 kinds[] = { JSON_NULL, JSON_FALSE, JSON_TRUE };
    for (u32 i = 0; i < 3; ++i) {
        const u32 n = (u32)strlen(words[i]);
        if ((u32)(r->end - r->p) >= n && !memcmp(r->p, words[i], n)) {
            r->p += n;
            return model_push(r->m, kinds[i]);
        }
    }
    return JSON_NONE;
}

bool ref_parse(Model* m, const void* text, u32 len, u32 max_depth = JSON_MAX_DEPTH) {
    model_reset(m);
    RefParser r = { (const u8*)text, (const u8*)text + len, max_depth, m };
    if (ref_value(&r, 0) == JSON_NONE) return false;
    ref_ws(&r);
    return r.p == r.end;
}

// ---- comparisons ----

bool bytes_eq(const char* a, u32 alen, const char* b, u32 blen) { return alen == blen && (!alen || !memcmp(a, b, alen)); }

// Structure of a parsed document: links form a tree in node order, counts match, every offset is inside strs and
// NUL-terminated, numbers' values match their text for small integers.
bool doc_sane(const JsonDoc* d, char* why, u32 cap) {
    if (d->nodes.count == 0) return snprintf(why, cap, "no nodes"), false;
    u32 next_id = 0, sp = 0;
    // Iterative preorder walk: node ids must come out 0, 1, 2, ...
    struct Frame {
        u32 node, child, seen;
    };
    Frame fr[JSON_MAX_DEPTH + 2];
    fr[sp++] = { 0, JSON_NONE, 0 };
    if (d->nodes.data[0].key != JSON_NONE) return snprintf(why, cap, "root has a key"), false;
    ++next_id;
    while (sp) {
        Frame* f = &fr[sp - 1];
        const JsonNode& n = d->nodes.data[f->node];
        const bool container = n.kind == JSON_ARRAY || n.kind == JSON_OBJECT;
        if (n.kind > JSON_OBJECT) return snprintf(why, cap, "node %u: kind %u", f->node, n.kind), false;
        if (n.kind == JSON_STRING || n.kind == JSON_NUMBER) {
            if ((u64)n.str + n.len >= d->strs.count || d->strs.data[n.str + n.len] != 0)
                return snprintf(why, cap, "node %u: text out of strs", f->node), false;
        }
        if (!container) {
            if (n.first != JSON_NONE || n.count) return snprintf(why, cap, "node %u: scalar with children", f->node), false;
            --sp;
            continue;
        }
        const u32 c = f->child == JSON_NONE ? n.first : d->nodes.data[f->child].next;
        if (c == JSON_NONE) {
            if (f->seen != n.count) return snprintf(why, cap, "node %u: %u children, count %u", f->node, f->seen, n.count), false;
            --sp;
            continue;
        }
        if (c != next_id) return snprintf(why, cap, "node %u: child %u, expected %u", f->node, c, next_id), false;
        if (c >= d->nodes.count) return snprintf(why, cap, "child %u out of range", c), false;
        ++next_id;
        const JsonNode& k = d->nodes.data[c];
        if ((n.kind == JSON_OBJECT) != (k.key != JSON_NONE)) return snprintf(why, cap, "node %u: key presence", c), false;
        if (k.key != JSON_NONE && ((u64)k.key + k.klen >= d->strs.count || d->strs.data[k.key + k.klen] != 0))
            return snprintf(why, cap, "node %u: key out of strs", c), false;
        f->child = c;
        ++f->seen;
        if (sp >= ARRAY_COUNT(fr)) return snprintf(why, cap, "deeper than the cap"), false;
        fr[sp++] = { c, JSON_NONE, 0 };
    }
    if (next_id != d->nodes.count) return snprintf(why, cap, "%u nodes reachable of %u", next_id, d->nodes.count), false;
    // Small integers: num is exact.
    for (u32 i = 0; i < d->nodes.count; ++i) {
        const JsonNode& n = d->nodes.data[i];
        const char* t = d->strs.data + n.str;
        const bool neg = n.kind == JSON_NUMBER && t[0] == '-';
        if (n.kind != JSON_NUMBER || n.len - neg > 15) continue;     // up to 15 digits: exact in a double
        f64 v = 0;
        bool simple = true;
        for (u32 j = neg; j < n.len && simple; ++j) {
            if (!is_digit((u8)t[j])) simple = false;
            else v = v * 10 + (t[j] - '0');
        }
        if (simple && n.num != (neg ? -v : v)) return snprintf(why, cap, "node %u: %s read as %.17g", i, t, n.num), false;
    }
    return true;
}

// The document equals the model, node by node.
bool doc_matches(const JsonDoc* d, const Model* m, char* why, u32 cap) {
    if (d->nodes.count != m->nodes.count) return snprintf(why, cap, "%u nodes, model %u", d->nodes.count, m->nodes.count), false;
    for (u32 i = 0; i < m->nodes.count; ++i) {
        const JsonNode& n = d->nodes.data[i];
        const RefNode& e = m->nodes.data[i];
        if (n.kind != e.kind) return snprintf(why, cap, "node %u: kind %u, model %u", i, n.kind, e.kind), false;
        if ((n.kind == JSON_ARRAY || n.kind == JSON_OBJECT) && n.count != e.count)
            return snprintf(why, cap, "node %u: count %u, model %u", i, n.count, e.count), false;
        if ((n.key != JSON_NONE) != e.has_key) return snprintf(why, cap, "node %u: key presence", i), false;
        if (e.has_key && !bytes_eq(d->strs.data + n.key, n.klen, m->strs.data + e.key, e.klen))
            return snprintf(why, cap, "node %u: key '%s', model '%s'", i, d->strs.data + n.key, m->strs.data + e.key), false;
        if ((n.kind == JSON_STRING || n.kind == JSON_NUMBER) && !bytes_eq(d->strs.data + n.str, n.len, m->strs.data + e.str, e.len))
            return snprintf(why, cap, "node %u: text '%s', model '%s'", i, d->strs.data + n.str, m->strs.data + e.str), false;
    }
    return true;
}

// Two models are equal node by node (the reference parser's reading of a generated document vs the generator's).
bool doc_matches_model(const Model* a, const Model* b, char* why, u32 cap) {
    if (a->nodes.count != b->nodes.count) return snprintf(why, cap, "%u nodes, model %u", a->nodes.count, b->nodes.count), false;
    for (u32 i = 0; i < a->nodes.count; ++i) {
        const RefNode& x = a->nodes.data[i];
        const RefNode& y = b->nodes.data[i];
        const bool text = x.kind == JSON_STRING || x.kind == JSON_NUMBER;
        if (x.kind != y.kind || x.count != y.count || x.has_key != y.has_key ||
            (x.has_key && !bytes_eq(a->strs.data + x.key, x.klen, b->strs.data + y.key, y.klen)) ||
            (text && !bytes_eq(a->strs.data + x.str, x.len, b->strs.data + y.str, y.len)))
            return snprintf(why, cap, "node %u differs", i), false;
    }
    return true;
}

// Writes a parsed tree back: numbers as their text, strings / keys escaped (keys stop at an embedded NUL: jw_key takes
// a C string).
void write_tree(JsonWriter* w, const JsonDoc* d, u32 id) {
    const JsonNode* n = json_node(d, id);
    switch (n->kind) {
    case JSON_NULL: jw_null(w); break;
    case JSON_FALSE: jw_bool(w, false); break;
    case JSON_TRUE: jw_bool(w, true); break;
    case JSON_NUMBER: jw_raw(w, d->strs.data + n->str, n->len); break;
    case JSON_STRING: jw_str_n(w, d->strs.data + n->str, n->len); break;
    default:
        if (n->kind == JSON_OBJECT) jw_obj_begin(w);
        else jw_arr_begin(w);
        for (u32 c = n->first; c != JSON_NONE; c = d->nodes.data[c].next) {
            if (n->kind == JSON_OBJECT) jw_key(w, json_key(d, c));
            write_tree(w, d, c);
        }
        if (n->kind == JSON_OBJECT) jw_obj_end(w);
        else jw_arr_end(w);
    }
}

// What a document reads as after write_tree: strings and keys sanitized, keys cut at their first NUL.
void model_from_written(Model* m, const JsonDoc* d) {
    model_reset(m);
    for (u32 i = 0; i < d->nodes.count; ++i) {
        const JsonNode& n = d->nodes.data[i];
        const u32 me = model_push(m, n.kind);
        RefNode e = m->nodes.data[me];
        e.count = n.count;
        if (n.key != JSON_NONE) {
            const char* k = d->strs.data + n.key;
            const u32 off = m->strs.count;
            sanitize(&m->strs, (const u8*)k, (u32)strlen(k));
            e.has_key = true;
            e.key = off;
            e.klen = m->strs.count - off;
            vec_push(&m->strs, (char)0);
        }
        if (n.kind == JSON_STRING || n.kind == JSON_NUMBER) {
            const u32 off = m->strs.count;
            if (n.kind == JSON_STRING) sanitize(&m->strs, (const u8*)d->strs.data + n.str, n.len);
            else vec_append(&m->strs, d->strs.data + n.str, n.len);
            e.str = off;
            e.len = m->strs.count - off;
            vec_push(&m->strs, (char)0);
        }
        m->nodes.data[me] = e;
    }
}

// json_get finds the first member whose whole key equals the (NUL-terminated) key of every member.
bool lookups_ok(const JsonDoc* d, char* why, u32 cap) {
    for (u32 o = 0; o < d->nodes.count; ++o) {
        if (d->nodes.data[o].kind != JSON_OBJECT) continue;
        for (u32 c = d->nodes.data[o].first; c != JSON_NONE; c = d->nodes.data[c].next) {
            const char* k = json_key(d, c);
            const u32 klen = (u32)strlen(k);
            u32 want = JSON_NONE;
            for (u32 x = d->nodes.data[o].first; x != JSON_NONE && want == JSON_NONE; x = d->nodes.data[x].next)
                if (bytes_eq(d->strs.data + d->nodes.data[x].key, d->nodes.data[x].klen, k, klen)) want = x;
            if (json_get(d, o, k) != want) return snprintf(why, cap, "json_get(%u, '%s') != %u", o, k, want), false;
        }
    }
    return true;
}

// ---- one input through everything ----

struct Ctx {
    GuardBuf g;
    JsonDoc d, d2;
    Model ref, ref2;
    Vec<char> out, out2;
    u32 accepted;
};

bool ctx_init(Ctx* c, u32 max_input) {
    *c = {};
    return guard_init(&c->g, max_input);
}

void ctx_free(Ctx* c) {
    guard_free(&c->g);
    json_free(&c->d);
    json_free(&c->d2);
    model_free(&c->ref);
    model_free(&c->ref2);
    vec_free(&c->out);
    vec_free(&c->out2);
}

// Parses `in` (guarded at either end), checks it against the reference parser and, when accepted, the write-back round
// trip. Returns whether the input was accepted.
bool check_input(Ctx* c, u32 it, const void* in, u32 len) {
    const char* text = guard_place(&c->g, in, len, (it & 1) == 0);
    if (!text) return false;
    char why[256] = "";
    const bool ok = json_parse(&c->d, text, len);
    const bool want = ref_parse(&c->ref, in, len);
    FUZZ_CHECK(ok == want, it, in, len);
    if (ok != want) fprintf(stderr, "  parser %d (%s), reference %d\n", ok, c->d.err, want);
    if (!ok) {
        const size_t el = strnlen(c->d.err, sizeof(c->d.err));
        FUZZ_CHECK(el > 0 && el < sizeof(c->d.err), it, in, len);
        return false;
    }
    ++c->accepted;
    bool good = doc_sane(&c->d, why, sizeof(why));
    if (good && !doc_matches(&c->d, &c->ref, why, sizeof(why))) good = false;
    if (good && !lookups_ok(&c->d, why, sizeof(why))) good = false;
    FUZZ_CHECK(good, it, in, len);
    if (!good) {
        fprintf(stderr, "  %s\n", why);
        return true;
    }
    // Write back, read again: the same tree (modulo the writer's UTF-8 repair and keys cut at NUL), and writing that
    // again gives the same bytes.
    JsonWriter w;
    c->out.count = 0;
    jw_init(&w, &c->out);
    write_tree(&w, &c->d, 0);
    FUZZ_CHECK(w.depth == 0 && !w.after_key, it, in, len);
    const bool ok2 = json_parse(&c->d2, c->out.data, c->out.count);
    FUZZ_CHECK(ok2, it, in, len);
    if (!ok2) {
        fprintf(stderr, "  written back: %.*s\n  error: %s\n", (int)(c->out.count < 400 ? c->out.count : 400), c->out.data, c->d2.err);
        return true;
    }
    model_from_written(&c->ref2, &c->d);
    good = doc_matches(&c->d2, &c->ref2, why, sizeof(why));
    FUZZ_CHECK(good, it, in, len);
    if (!good) fprintf(stderr, "  round trip: %s\n", why);
    c->out2.count = 0;
    jw_init(&w, &c->out2);
    write_tree(&w, &c->d2, 0);
    FUZZ_CHECK(bytes_eq(c->out.data, c->out.count, c->out2.data, c->out2.count), it, in, len);
    return true;
}

// ---- corpus and dictionary ----

const char* const k_seeds[] = {
    "null", "true", "false", "0", "-0", "-12.5e+3", "1E-7", "\"\"", "[]", "{}", "[[]]", "{\"\":{}}",
    "\"a\\\"b\\\\c\\/d\\b\\f\\n\\r\\t\"",
    "\"\\u0000\\u001f\\u0041\\u00e9\\u20ac\\ud83d\\ude00\\udc00\\ud800x\\ud800\\u0041\"",
    "\"raw \xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80 \x7F\"",
    "[1,2.5,-3e2,true,false,null,\"s\",[],{}]",
    "{\"a\":1,\"b\":[1,2,{\"c\":null}],\"d\":{\"e\":\"f\"},\"a\":2}",
    " \t\r\n{ \"k\" : [ 1 , { } , [ ] ] } \n",
    "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"x\",\"arguments\":{\"path\":\"C:\\\\a\\\\b\"}}}",
    "[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]",
    "{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":[1,[2,[3]]]}}}}}}",
    "[18446744073709551615,18446744073709551616,9007199254740993,1e308,1e309,-1e-400,0.1]",
    "{\"\\u0000\":1,\"a\\u0000b\":2,\"\":3,\"\\ud83d\\ude00\":4}",
    "[\"0x1F\",\"0xffffffffffffffff\",\"12\",\" 1\",\"0x\"]",
};

const char* const k_dict[] = {
    "{", "}", "[", "]", ":", ",", "\"", "\\", "\\u", "\\ud800", "\\udc00", "\\ud83d\\ude00", "\\u0000", "\\uDBFF",
    "\\n", "\\\"", "\\\\", "\\/", "true", "false", "null", "-", "e+", "E-", ".", "0", "\"\":", "{\"a\":", "[[[[",
    "]]]]", "}}}}", " ", "\t", "\r\n", "\xC3\xA9", "\xED\xA0\x80", "\xF4\x90\x80\x80", "\xEF\xBB\xBF", "\x80", "\xFF",
    "\"k\":[", "],", "},{", "1e999", "-0.0e-0",
};

}  // namespace

// ---- tests ----

TEST(test_fuzz_json_mutate, "fuzz: json mutation (reader vs reference parser, write-back round trip)") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng(test_current());
    constexpr u32 CAP = 4096;
    Ctx c;
    CHECK(ctx_init(&c, CAP));
    u8* buf = (u8*)malloc(CAP);
    // Accepted mutants become seeds too (a small rolling pool), so mutations stack on valid structure.
    constexpr u32 POOL = 32;
    u8* pool = (u8*)malloc(POOL * CAP);
    u32 pool_len[POOL] = {};
    u32 pool_n = 0;
    const u32 n = fuzz_iters(150000);
    for (u32 it = 0; it < n && buf && pool; ++it) {
        u32 len;
        if (pool_n && fuzz_chance(&r, 2)) {
            const u32 k = fuzz_below(&r, pool_n);
            len = pool_len[k];
            memcpy(buf, pool + (size_t)k * CAP, len);
        } else {
            const char* s = k_seeds[fuzz_below(&r, ARRAY_COUNT(k_seeds))];
            len = (u32)strlen(s);
            memcpy(buf, s, len);
            if (fuzz_chance(&r, 4)) {       // splice a second seed in somewhere
                const char* t = k_seeds[fuzz_below(&r, ARRAY_COUNT(k_seeds))];
                const u32 tl = (u32)strlen(t), at = fuzz_below(&r, len + 1);
                if (len + tl <= CAP) {
                    memmove(buf + at + tl, buf + at, len - at);
                    memcpy(buf + at, t, tl);
                    len += tl;
                }
            }
        }
        len = fuzz_mutate(&r, buf, len, CAP, k_dict, ARRAY_COUNT(k_dict));
        if (check_input(&c, it, buf, len) && len && fuzz_chance(&r, 4)) {
            const u32 k = pool_n < POOL ? pool_n++ : fuzz_below(&r, POOL);
            memcpy(pool + (size_t)k * CAP, buf, len);
            pool_len[k] = len;
        }
    }
    CHECKF(c.accepted > n / 50, "only %u of %u mutants parsed", c.accepted, n);
    if (g_verbose) printf("     %u of %u mutants parsed\n", c.accepted, n);
    free(pool);
    free(buf);
    ctx_free(&c);
}

TEST(test_fuzz_json_soup, "fuzz: json byte soup (random bytes, JSON alphabet, token soup)") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng(test_current());
    constexpr u32 CAP = 1024;
    Ctx c;
    CHECK(ctx_init(&c, CAP));
    u8 buf[CAP];
    const u32 n = fuzz_iters(150000);
    for (u32 it = 0; it < n; ++it) {
        u32 len = fuzz_chance(&r, 8) ? fuzz_below(&r, CAP + 1) : fuzz_below(&r, 48);
        switch (it % 3) {
        case 0: fuzz_bytes(&r, buf, len); break;
        case 1: fuzz_bytes_from(&r, buf, len, "{}[]:,\"\\/0123456789-+.eEtrufalsn \t\r\nubx"); break;
        default: {
            u32 at = 0;
            while (at < len) {
                const char* t = fuzz_chance(&r, 3) ? k_seeds[fuzz_below(&r, ARRAY_COUNT(k_seeds))] : k_dict[fuzz_below(&r, ARRAY_COUNT(k_dict))];
                const u32 tl = (u32)strlen(t);
                if (at + tl > CAP) break;
                memcpy(buf + at, t, tl);
                at += tl;
            }
            len = at;
        }
        }
        check_input(&c, it, buf, len);
    }
    CHECKF(c.accepted > 0, "no soup parsed");
    if (g_verbose) printf("     %u of %u soups parsed\n", c.accepted, n);
    ctx_free(&c);
}

namespace {

// ---- generator: random trees written with the writer, and the model of what must read back ----

struct GenCheck {
    u32 node;
    u8 what;        // 0: json_u64 gives v, 1: num has the bits of v (an f64), 2: num == (f64)(i64)v
    u64 v;
};

struct Gen {
    FuzzRng* r;
    Model* m;
    Vec<GenCheck>* checks;
    i32 budget;             // nodes left
    u32 deepest;            // deepest container nesting written
};

// Random bytes: ASCII, specials, controls, valid UTF-8, stray high bytes and (when allowed) NULs.
u32 gen_bytes(FuzzRng* r, u8* buf, u32 cap, bool nul_ok) {
    const u32 len = fuzz_chance(r, 16) ? fuzz_below(r, cap + 1) : fuzz_below(r, (cap < 24 ? cap : 24) + 1);
    u32 i = 0;
    while (i < len) {
        const u32 kind = fuzz_below(r, 10);
        if (kind < 4) {
            buf[i++] = (u8)fuzz_range(r, 0x20, 0x7E);
        } else if (kind == 4) {
            buf[i++] = (u8)"\"\\/\b\f\n\r\t"[fuzz_below(r, 8)];
        } else if (kind == 5) {
            const u8 b = (u8)fuzz_below(r, 0x20);
            buf[i++] = b == 0 && !nul_ok ? 'z' : b;
        } else if (kind <= 7) {
            u32 cp;
            switch (fuzz_below(r, 3)) {
            case 0: cp = fuzz_range(r, 0x80, 0x7FF); break;
            case 1: cp = fuzz_range(r, 0x800, 0xFFFF); break;      // surrogates included: invalid as UTF-8
            default: cp = fuzz_range(r, 0x10000, 0x10FFFF); break;
            }
            u8 t[4];
            const u32 n = encode_cp(t, cp);
            for (u32 j = 0; j < n && i < len; ++j) buf[i++] = t[j];     // may be cut short at the end: invalid
        } else if (kind == 8) {
            buf[i++] = (u8)(fuzz_interesting_byte(r) | 0x80);
        } else {
            const u8 b = (u8)fuzz_next(r);
            buf[i++] = b == 0 && !nul_ok ? 'y' : b;
        }
    }
    return len;
}

f64 gen_f64(FuzzRng* r) {
    static const f64 special[] = { 0.0, -0.0, 0.1, 1e300, -1e-300, 4.9406564584124654e-324, 2.2250738585072014e-308,
                                   1.7976931348623157e308, 9007199254740993.0, 0.5, -1.0, 1e21, 1e-7, NAN, INFINITY, -INFINITY };
    switch (fuzz_below(r, 5)) {
    case 0: return special[fuzz_below(r, ARRAY_COUNT(special))];
    case 1: return (f64)(i32)fuzz_next(r) / (f64)(1u << fuzz_below(r, 20));
    case 2: return (f64)(i64)fuzz_next(r);
    default: {
        const u64 bits = fuzz_next(r);
        f64 v;
        memcpy(&v, &bits, sizeof(v));
        return v;       // NaN / inf included: written as null
    }
    }
}

// Pushes the model node of the value about to be written; a member's key (already written) goes on it.
u32 gen_node(Gen* g, u8 kind, const u8* key, u32 klen, bool has_key) {
    const u32 me = model_push(g->m, kind);
    --g->budget;
    if (has_key) {
        const u32 off = g->m->strs.count;
        sanitize(&g->m->strs, key, klen);
        RefNode* n = &g->m->nodes.data[me];
        n->has_key = true;
        n->key = off;
        n->klen = g->m->strs.count - off;
        vec_push(&g->m->strs, (char)0);
    }
    return me;
}

void gen_text(Gen* g, u32 me, const void* s, u32 len) {
    const u32 off = model_str(g->m, s, len);
    g->m->nodes.data[me].str = off;
    g->m->nodes.data[me].len = len;
}

void gen_check(Gen* g, u32 node, u8 what, u64 v) {
    GenCheck* c = vec_push(g->checks);
    c->node = node;
    c->what = what;
    c->v = v;
}

// One value at `depth` (containers above it); the first child of every container keeps nesting while depth <
// force_depth. One value in ~12 is written to a separate buffer by a fresh writer and spliced in with jw_raw.
void gen_value(Gen* g, JsonWriter* w, u32 depth, u32 max_depth, u32 force_depth, const u8* key, u32 klen, bool has_key) {
    FuzzRng* r = g->r;
    if (fuzz_chance(r, 12)) {
        Vec<char> sub = {};
        JsonWriter w2;
        jw_init(&w2, &sub);
        gen_value(g, &w2, depth, max_depth, force_depth, key, klen, has_key);
        jw_raw(w, sub.data, sub.count);
        vec_free(&sub);
        return;
    }
    u32 pick = depth < force_depth ? 13 + fuzz_below(r, 2) : fuzz_below(r, 15);
    if (pick >= 13 && (depth >= max_depth || g->budget <= 0)) pick = fuzz_below(r, 13);
    char t[64];
    switch (pick) {
    case 0: gen_node(g, JSON_NULL, key, klen, has_key); jw_null(w); return;
    case 1: {
        const bool b = fuzz_chance(r, 2);
        gen_node(g, b ? JSON_TRUE : JSON_FALSE, key, klen, has_key);
        jw_bool(w, b);
        return;
    }
    case 2:
    case 3: {
        const u64 v = fuzz_next(r) >> fuzz_below(r, 64);
        const u32 me = gen_node(g, JSON_NUMBER, key, klen, has_key);
        gen_text(g, me, t, (u32)snprintf(t, sizeof(t), "%llu", (unsigned long long)v));
        gen_check(g, me, 0, v);
        jw_u64(w, v);
        return;
    }
    case 4: {
        i64 v = (i64)(fuzz_next(r) >> fuzz_below(r, 64));
        if (fuzz_chance(r, 16)) v = -9223372036854775807ll - 1;
        const u32 me = gen_node(g, JSON_NUMBER, key, klen, has_key);
        gen_text(g, me, t, (u32)snprintf(t, sizeof(t), "%lld", (long long)v));
        gen_check(g, me, 2, (u64)v);
        jw_i64(w, v);
        return;
    }
    case 5:
    case 6: {
        const f64 v = gen_f64(r);
        if (isnan(v) || isinf(v)) {
            gen_node(g, JSON_NULL, key, klen, has_key);
        } else {
            const u32 me = gen_node(g, JSON_NUMBER, key, klen, has_key);
            gen_text(g, me, t, (u32)snprintf(t, sizeof(t), "%.17g", v));
            u64 bits;
            memcpy(&bits, &v, sizeof(bits));
            gen_check(g, me, 1, bits);
        }
        jw_f64(w, v);
        return;
    }
    case 7: {
        const u64 v = fuzz_next(r) >> fuzz_below(r, 64);
        const u32 me = gen_node(g, JSON_STRING, key, klen, has_key);
        gen_text(g, me, t, (u32)snprintf(t, sizeof(t), "0x%llX", (unsigned long long)v));
        gen_check(g, me, 0, v);
        jw_hex(w, v);
        return;
    }
    case 13:
    case 14: {
        const bool obj = pick == 14;
        const u32 me = gen_node(g, obj ? JSON_OBJECT : JSON_ARRAY, key, klen, has_key);
        if (depth + 1 > g->deepest) g->deepest = depth + 1;
        obj ? jw_obj_begin(w) : jw_arr_begin(w);
        u32 n = fuzz_chance(r, 8) ? fuzz_range(r, 0, 30) : fuzz_range(r, 0, 4);
        if (depth < force_depth && n == 0) n = 1;
        u32 written = 0;
        for (u32 i = 0; i < n && (i == 0 || g->budget > 0); ++i, ++written) {
            u8 k[40];
            u32 kl = 0;
            if (obj) {
                if (fuzz_chance(r, 3)) k[kl++] = (u8)('a' + fuzz_below(r, 3));     // a small key set: duplicates
                else kl = gen_bytes(r, k, sizeof(k) - 1, false);
                k[kl] = 0;
                jw_key(w, (const char*)k);
            }
            gen_value(g, w, depth + 1, max_depth, i == 0 ? force_depth : 0, k, kl, obj);
        }
        g->m->nodes.data[me].count = written;
        obj ? jw_obj_end(w) : jw_arr_end(w);
        return;
    }
    default: {      // 8..12: strings
        const u32 cap = fuzz_chance(r, 64) ? 3000 : 64;
        u8* b = (u8*)malloc(cap + 1);
        if (!b) return;
        const u32 len = gen_bytes(r, b, cap, true);
        const u32 me = gen_node(g, JSON_STRING, key, klen, has_key);
        const u32 off = g->m->strs.count;
        sanitize(&g->m->strs, b, len);
        g->m->nodes.data[me].str = off;
        g->m->nodes.data[me].len = g->m->strs.count - off;
        vec_push(&g->m->strs, (char)0);
        if (!memchr(b, 0, len) && fuzz_chance(r, 2)) {
            b[len] = 0;
            jw_str(w, (const char*)b);
            free(b);
            return;
        }
        // An exactly-sized copy: a read past `len` lands outside the block.
        u8* exact = (u8*)malloc(len ? len : 1);
        if (exact) {
            memcpy(exact, b, len);
            jw_str_n(w, (const char*)exact, len);
            free(exact);
        }
        free(b);
        return;
    }
    }
}

bool checks_ok(const JsonDoc* d, const Vec<GenCheck>* cs, char* why, u32 cap) {
    for (u32 i = 0; i < cs->count; ++i) {
        const GenCheck& c = cs->data[i];
        const JsonNode* n = json_node(d, c.node);
        if (!n) return snprintf(why, cap, "check %u: no node %u", i, c.node), false;
        u64 v = 0;
        if (c.what == 0 && (!json_u64(d, c.node, &v) || v != c.v))
            return snprintf(why, cap, "node %u: json_u64 %llu, wrote %llu", c.node, (unsigned long long)v, (unsigned long long)c.v), false;
        if (c.what == 1 && memcmp(&n->num, &c.v, sizeof(f64)))
            return snprintf(why, cap, "node %u: f64 %.17g did not round-trip", c.node, n->num), false;
        if (c.what == 2 && n->num != (f64)(i64)c.v)
            return snprintf(why, cap, "node %u: i64 %lld read as %.17g", c.node, (long long)(i64)c.v, n->num), false;
    }
    return true;
}

// Generates one document (max nesting max_depth, forced down to force_depth) into out / m / checks.
void generate(FuzzRng* r, Vec<char>* out, Model* m, Vec<GenCheck>* checks, u32 max_depth, u32 force_depth, i32 budget,
              u32* deepest) {
    out->count = 0;
    model_reset(m);
    checks->count = 0;
    Gen g = { r, m, checks, budget, 0 };
    JsonWriter w;
    jw_init(&w, out);
    gen_value(&g, &w, 0, max_depth, force_depth, nullptr, 0, false);
    *deepest = g.deepest;
    CHECK(w.depth == 0 && !w.after_key);
}

}  // namespace

TEST(test_fuzz_json_generate, "fuzz: json generative (random trees through every jw_* call, read back value by value)") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng(test_current());
    GuardBuf g = {};
    CHECK(guard_init(&g, 4u << 20));
    Model m = {};
    Vec<GenCheck> checks = {};
    Vec<char> out = {}, out2 = {};
    JsonDoc d = {};
    const u32 n = fuzz_iters(15000);
    for (u32 it = 0; it < n; ++it) {
        const u32 max_depth = fuzz_chance(&r, 4) ? JSON_MAX_DEPTH : fuzz_range(&r, 0, 8);
        const u32 force = fuzz_chance(&r, 3) ? max_depth : 0;
        u32 deepest = 0;
        generate(&r, &out, &m, &checks, max_depth, force, (i32)fuzz_range(&r, 1, 400), &deepest);
        const char* text = guard_place(&g, out.data, out.count, (it & 1) == 0);
        const bool ok = json_parse(&d, text ? text : out.data, out.count);
        FUZZ_CHECK(ok, it, out.data, out.count);
        if (!ok) {
            fprintf(stderr, "  %s\n", d.err);
            continue;
        }
        char why[256] = "";
        const bool good = doc_sane(&d, why, sizeof(why)) && doc_matches(&d, &m, why, sizeof(why)) &&
                          checks_ok(&d, &checks, why, sizeof(why)) && lookups_ok(&d, why, sizeof(why));
        FUZZ_CHECK(good, it, out.data, out.count);
        if (!good) fprintf(stderr, "  %s\n", why);
        // The writer's output is canonical: reading it and writing it back gives the same bytes.
        JsonWriter w;
        out2.count = 0;
        jw_init(&w, &out2);
        write_tree(&w, &d, 0);
        FUZZ_CHECK(bytes_eq(out.data, out.count, out2.data, out2.count), it, out.data, out.count);
    }
    json_free(&d);
    vec_free(&out2);
    vec_free(&out);
    vec_free(&checks);
    model_free(&m);
    guard_free(&g);
}

TEST(test_fuzz_json_escape, "fuzz: json_escape / jw_str_n / jw_str against a reference escaper") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng(test_current());
    GuardBuf g = {};
    CHECK(guard_init(&g, 4096));
    Vec<char> out = {}, want = {}, clean = {};
    JsonDoc d = {};
    u8 buf[600];
    const u32 n = fuzz_iters(40000);
    for (u32 it = 0; it < n; ++it) {
        u32 len;
        if (it % 3 == 0) {
            len = fuzz_below(&r, 64);
            fuzz_bytes(&r, buf, len);
        } else {
            len = gen_bytes(&r, buf, sizeof(buf) - 1, true);
        }
        const char* s = guard_place(&g, buf, len, (it & 1) == 0);
        out.count = want.count = 0;
        buf_append(&out, "pre", 3);
        vec_append(&want, "pre", 3);
        json_escape(&out, s, len);
        ref_escape(&want, buf, len);
        FUZZ_CHECK(bytes_eq(out.data, out.count, want.data, want.count), it, buf, len);

        // jw_str_n quotes the same text; it reads back as the sanitized bytes. jw_str matches when there is no NUL.
        out.count = 0;
        JsonWriter w;
        jw_init(&w, &out);
        jw_str_n(&w, s, len);
        FUZZ_CHECK(out.count == want.count - 3 + 2 && out.data[0] == '"' && out.data[out.count - 1] == '"' &&
                       !memcmp(out.data + 1, want.data + 3, want.count - 3),
                   it, buf, len);
        clean.count = 0;
        sanitize(&clean, buf, len);
        const bool ok = json_parse(&d, out.data, out.count);
        FUZZ_CHECK(ok && json_kind(&d, 0) == JSON_STRING && bytes_eq(d.strs.data + d.nodes.data[0].str, d.nodes.data[0].len, clean.data, clean.count),
                   it, buf, len);
        if (!memchr(buf, 0, len)) {
            buf[len] = 0;
            const char* z = guard_place(&g, buf, len + 1, true);      // the NUL is the last readable byte
            const u32 before = out.count;
            jw_init(&w, &out);
            jw_str(&w, z);
            FUZZ_CHECK(out.count == 2 * before && !memcmp(out.data, out.data + before, before), it, buf, len);
        }
    }
    json_free(&d);
    vec_free(&clean);
    vec_free(&want);
    vec_free(&out);
    guard_free(&g);
}

TEST(test_fuzz_json_limits, "fuzz: json limits (nesting around JSON_MAX_DEPTH, deep writer, multi-MB strings, long numbers)") {
    FuzzWatchdog wd(60);
    FuzzRng r = fuzz_rng(test_current());
    Ctx c;
    CHECK(ctx_init(&c, 8u << 20));
    Model m = {}, deep = {};
    Vec<GenCheck> checks = {};
    Vec<char> out = {};

    // Random trees forced to nest 55..90 deep: the writer stays correct past its comma table (the reference parser
    // without a depth cap reads it as generated), and the reader accepts exactly the documents within the cap.
    const u32 n = fuzz_iters(300);
    for (u32 it = 0; it < n; ++it) {
        const u32 target = fuzz_range(&r, 55, 90);
        u32 deepest = 0;
        generate(&r, &out, &m, &checks, target, target, (i32)fuzz_range(&r, 100, 600), &deepest);
        const bool ref_ok = ref_parse(&deep, out.data, out.count, 1000);
        char why[256] = "";
        FUZZ_CHECK(ref_ok, it, out.data, out.count);
        if (ref_ok && !doc_matches_model(&deep, &m, why, sizeof(why))) {
            FUZZ_CHECK(false, it, out.data, out.count);
            fprintf(stderr, "  writer at depth %u: %s\n", deepest, why);
        }
        const char* text = guard_place(&c.g, out.data, out.count, (it & 1) == 0);
        const bool ok = json_parse(&c.d, text, out.count);
        FUZZ_CHECK(ok == (deepest <= JSON_MAX_DEPTH), it, out.data, out.count);
        if (!ok) FUZZ_CHECK(strstr(c.d.err, "nesting too deep") != nullptr, it, out.data, out.count);
        else FUZZ_CHECK(doc_matches(&c.d, &m, why, sizeof(why)) && checks_ok(&c.d, &checks, why, sizeof(why)), it, out.data, out.count);
    }

    // Unclosed nesting of random brackets / members, far past the cap: fails fast, no deep recursion.
    for (u32 it = 0; it < 8; ++it) {
        out.count = 0;
        const u32 levels = fuzz_range(&r, 65, 200000);
        for (u32 i = 0; i < levels; ++i) {
            if (fuzz_chance(&r, 2)) buf_append(&out, "[", 1);
            else buf_append(&out, "{\"k\":", 5);
        }
        const char* text = guard_place(&c.g, out.data, out.count, true);
        CHECK(!json_parse(&c.d, text, out.count) && strstr(c.d.err, "nesting too deep"));
    }

    // Multi-MB strings: raw bytes through the writer and back, and escape-heavy text against the reference parser.
    for (u32 it = 0; it < 3; ++it) {
        const u32 len = fuzz_range(&r, 1u << 20, 1u << 21);
        u8* b = (u8*)malloc(len);
        if (!b) break;
        for (u32 at = 0; at < len;) at += gen_bytes(&r, b + at, len - at < 512 ? len - at : 512, true);
        out.count = 0;
        JsonWriter w;
        jw_init(&w, &out);
        jw_str_n(&w, (const char*)b, len);
        Vec<char> clean = {};
        sanitize(&clean, b, len);
        const char* text = guard_place(&c.g, out.data, out.count, true);
        const bool ok = text && json_parse(&c.d, text, out.count);
        CHECKF(ok && bytes_eq(json_str(&c.d, 0), c.d.nodes.data[0].len, clean.data, clean.count), "string of %u bytes", len);
        vec_free(&clean);
        free(b);

        static const char* const esc[] = { "\\n", "\\\"", "\\\\", "\\u00e9", "\\ud83d\\ude00", "\\udc00", "\\ud800",
                                            "\\u0000", "a", "\xC3\xA9", "\xFF", " " };
        out.count = 0;
        buf_append(&out, "[\"", 2);
        while (out.count < (1u << 20)) {
            const char* e = esc[fuzz_below(&r, ARRAY_COUNT(esc))];
            buf_append(&out, e, (u32)strlen(e));
        }
        buf_append(&out, "\"]", 2);
        CHECK(check_input(&c, it, out.data, out.count));
    }

    // Numbers of every shape up to and past the 64-character cap, alone and in arrays.
    char t[160];
    for (u32 it = 0, k = fuzz_iters(3000); it < k; ++it) {
        u32 len = 0;
        if (fuzz_chance(&r, 2)) t[len++] = '-';
        const u32 a = fuzz_range(&r, 1, 40);
        for (u32 i = 0; i < a; ++i) t[len++] = (char)('0' + fuzz_below(&r, 10));
        if (fuzz_chance(&r, 2)) {
            t[len++] = '.';
            for (u32 i = 0, f = fuzz_range(&r, 1, 30); i < f; ++i) t[len++] = (char)('0' + fuzz_below(&r, 10));
        }
        if (fuzz_chance(&r, 2)) {
            t[len++] = fuzz_chance(&r, 2) ? 'e' : 'E';
            if (fuzz_chance(&r, 2)) t[len++] = fuzz_chance(&r, 2) ? '+' : '-';
            for (u32 i = 0, e = fuzz_range(&r, 1, 6); i < e; ++i) t[len++] = (char)('0' + fuzz_below(&r, 10));
        }
        const bool accepted = check_input(&c, it, t, len);
        FUZZ_CHECK(accepted == (len <= 64), it, t, len);
        if (accepted) {
            char z[80];
            memcpy(z, t, len);
            z[len] = 0;
            const f64 want = strtod(z, nullptr);
            FUZZ_CHECK(!memcmp(&want, &c.d.nodes.data[0].num, sizeof(f64)), it, t, len);
        }
    }
    vec_free(&out);
    vec_free(&checks);
    model_free(&deep);
    model_free(&m);
    ctx_free(&c);
}
