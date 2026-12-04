// Selection helpers: text of a range (stream / block), word and logical-line bounds for double / triple click.
#include "zc/term.h"
#include "zc/str.h"
#include <string.h>

namespace {

// Stored line at absolute index `abs`, or null when it was evicted / doesn't exist yet.
const Cell* abs_line(const Term* t, u64 abs, u8* flags) {
    const u64 first = term_first_abs(t);
    if (abs < first || abs - first >= term_line_count(t)) return nullptr;
    return term_line(t, (u32)(abs - first), flags);
}

struct TextOut {
    char* buf;
    u32 cap;
    u32 len;        // full length (what would be written with unlimited room)
    u32 written;
    bool full;      // stopped writing (never splits a code point)
};

void out_bytes(TextOut* o, const char* s, u32 n) {
    if (!o->full && (u64)o->written + n < o->cap) {
        memcpy(o->buf + o->written, s, n);
        o->written += n;
    } else {
        o->full = true;
    }
    o->len += n;
}

// Concealed (SGR 8) cells count as blanks: they aren't drawn, so they aren't copied either (`conceal` =
// ATTR_HIDDEN; 0 with opts.copy_concealed).
bool is_blank(const Cell& c, u32 conceal) {
    return c.ch == 0 || c.ch == ' ' || (c.attr & conceal);
}

bool is_word_char(u32 cp, const char* extra) {
    if (cp == 0 || cp == CELL_WIDE_TAIL) return cp == CELL_WIDE_TAIL;   // a tail belongs to its (word) head
    if (cp >= 0x80) return cp != 0xA0 && cp != 0x3000 && cp != 0xFFFD;
    if ((cp >= '0' && cp <= '9') || (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z')) return true;
    return extra && strchr(extra, (int)cp) != nullptr;
}

} // namespace

u32 term_text(const Term* t, TermPos a, TermPos b, bool block, char* out, u32 cap) {
    if (b.line < a.line || (b.line == a.line && b.col < a.col)) {
        const TermPos s = a;
        a = b;
        b = s;
    }
    const u32 cols = t->cols;
    const u32 bc0 = (a.col < b.col ? a.col : b.col), bc1 = (a.col < b.col ? b.col : a.col);
    const u32 conceal = t->opts.copy_concealed ? 0u : (u32)ATTR_HIDDEN;
    TextOut o = { out, cap, 0, 0, false };
    const u64 first = term_first_abs(t);
    const u64 last_stored = first + term_line_count(t) - 1;
    const u64 l0 = a.line > first ? a.line : first;
    const u64 l1 = b.line < last_stored ? b.line : last_stored;
    for (u64 l = l0; l <= l1 && l0 <= l1; ++l) {
        u8 flags = 0;
        const Cell* line = abs_line(t, l, &flags);
        if (!line) continue;
        u32 lo = block ? bc0 : (l == a.line ? a.col : 0);
        u32 hi = block ? bc1 : (l == b.line ? b.col : cols - 1);
        if (hi >= cols) hi = cols - 1;
        if (lo > hi) lo = hi + 1;
        if (lo <= hi && lo > 0 && line[lo].ch == CELL_WIDE_TAIL) --lo;
        // A wrapped line selected up to its end continues on the next one: no trim, no line break.
        const bool joined = !block && (flags & LINE_WRAPPED) && hi == cols - 1 && l != l1;
        u32 end = hi + 1;
        if (!joined)
            while (end > lo && is_blank(line[end - 1], conceal)) --end;
        for (u32 x = lo; x < end; ++x) {
            const u32 ch = line[x].ch;
            if (ch == CELL_WIDE_TAIL) continue;
            if (line[x].attr & conceal) {
                out_bytes(&o, "  ", (line[x].attr & ATTR_WIDE) && x + 1 < end ? 2 : 1);
                continue;
            }
            char enc[4] = { ' ' };
            const u32 n = ch ? utf8_encode(ch, enc) : 1;
            out_bytes(&o, enc, n);
        }
        if (!joined && l != l1) out_bytes(&o, "\r\n", 2);
    }
    if (cap) out[o.written] = 0;
    return o.len;
}

void term_word_at(const Term* t, TermPos p, const char* extra, TermPos* a, TermPos* b) {
    *a = *b = p;
    const u32 cols = t->cols;
    const Cell* line = abs_line(t, p.line, nullptr);
    if (!line) return;
    u32 col = p.col < cols ? p.col : cols - 1;
    if (col > 0 && line[col].ch == CELL_WIDE_TAIL) --col;
    a->col = b->col = col;
    if (!is_word_char(line[col].ch, extra) || line[col].ch == CELL_WIDE_TAIL) {
        if (line[col].attr & ATTR_WIDE && col + 1 < cols) b->col = col + 1;
        return;
    }
    // Left, continuing into the previous line when it wrapped onto this one.
    TermPos l = { p.line, col };
    const Cell* cur = line;
    for (;;) {
        if (l.col > 0) {
            if (!is_word_char(cur[l.col - 1].ch, extra)) break;
            --l.col;
            continue;
        }
        u8 pf = 0;
        const Cell* prev = l.line ? abs_line(t, l.line - 1, &pf) : nullptr;
        if (!prev || !(pf & LINE_WRAPPED) || !is_word_char(prev[cols - 1].ch, extra)) break;
        --l.line;
        l.col = cols - 1;
        cur = prev;
    }
    if (l.col > 0 && cur[l.col].ch == CELL_WIDE_TAIL) --l.col;
    // Right, continuing into the next line when this one wrapped.
    TermPos r = { p.line, col };
    cur = line;
    for (;;) {
        if (r.col + 1 < cols) {
            if (!is_word_char(cur[r.col + 1].ch, extra)) break;
            ++r.col;
            continue;
        }
        u8 f = 0;
        abs_line(t, r.line, &f);
        const Cell* next = (f & LINE_WRAPPED) ? abs_line(t, r.line + 1, nullptr) : nullptr;
        if (!next || !is_word_char(next[0].ch, extra)) break;
        ++r.line;
        r.col = 0;
        cur = next;
    }
    *a = l;
    *b = r;
}

void term_line_at(const Term* t, TermPos p, TermPos* a, TermPos* b) {
    *a = *b = p;
    if (!abs_line(t, p.line, nullptr)) return;
    u64 top = p.line;
    u8 f = 0;
    while (top > 0 && abs_line(t, top - 1, &f) && (f & LINE_WRAPPED)) --top;
    u64 bottom = p.line;
    while (abs_line(t, bottom, &f) && (f & LINE_WRAPPED) && abs_line(t, bottom + 1, nullptr)) ++bottom;
    *a = { top, 0 };
    *b = { bottom, t->cols - 1 };
}
