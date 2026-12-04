// Screen operations: printing, wrapping, scrolling (ring + scrollback), erase / insert / delete, cursor.
#include "term_internal.h"
#include <string.h>

namespace {

// DEC special graphics for 0x5F..0x7E (ESC ( 0).
const u16 dec_graphics[32] = {
    0x00A0, 0x25C6, 0x2592, 0x2409, 0x240C, 0x240D, 0x240A, 0x00B0,     // _ ` a b c d e f
    0x00B1, 0x2424, 0x240B, 0x2518, 0x2510, 0x250C, 0x2514, 0x253C,     // g h i j k l m n
    0x23BA, 0x23BB, 0x2500, 0x23BC, 0x23BD, 0x251C, 0x2524, 0x2534,     // o p q r s t u v
    0x252C, 0x2502, 0x2264, 0x2265, 0x03C0, 0x2260, 0x00A3, 0x00B7,     // w x y z { | } ~
};

void blank_half(Cell* c) {
    c->ch = 0;
    c->attr = c->attr & ~(u32)ATTR_WIDE;
}

// Cells [a, b) of `row` are about to be replaced: blank the halves of wide characters cut by the range edges.
void break_wide(Cell* row, u32 cols, u32 a, u32 b) {
    if (a < cols && a > 0 && row[a].ch == CELL_WIDE_TAIL) blank_half(&row[a - 1]);
    if (b < cols && row[b].ch == CELL_WIDE_TAIL) blank_half(&row[b]);
}

void blank_row(Term* t, u32 y) {
    fill_cells(term_row(t, y), t->cols, blank_cell(t));
    *term_row_flags(t, y) = 0;
}

void copy_row(Term* t, u32 dst, u32 src) {
    memcpy(term_row(t, dst), term_row(t, src), (size_t)t->cols * sizeof(Cell));
    *term_row_flags(t, dst) = *term_row_flags(t, src);
}

// Main screen, full-height region: the top row goes to scrollback (or is evicted when the ring is full).
void push_line(Term* t) {
    if (t->sb_count + t->rows < t->ring_cap) {
        ++t->sb_count;
    } else {
        t->ring_head = t->ring_head + 1 == t->ring_cap ? 0 : t->ring_head + 1;
        ++t->dropped;
    }
    blank_row(t, t->rows - 1);
}

void wrap_now(Term* t) {
    *term_row_flags(t, t->cursor.y) |= LINE_WRAPPED;
    t->cursor.x = 0;
    t->cursor.pending_wrap = false;
    scr_index(t);
}

} // namespace

void scr_print(Term* t, u32 cp) {
    TermCursor* c = &t->cursor;
    if (c->charset_g0 == 1 && cp >= 0x5F && cp <= 0x7E) cp = dec_graphics[cp - 0x5F];
    u32 w = char_width(cp);
    if (w == 0) return;     // combining / zero-width: no grapheme clusters
    if (w == 2 && t->cols < 2) {
        cp = 0xFFFD;
        w = 1;
    }
    t->vt.last_printed = cp;
    const u32 cols = t->cols;
    if (c->pending_wrap) wrap_now(t);
    if (w == 2 && c->x + 1 >= cols) {
        if (t->modes & MODE_AUTOWRAP) wrap_now(t);
        else c->x = cols - 2;
    }
    Cell* row = term_row(t, c->y);
    if (t->modes & MODE_INSERT) scr_insert_chars(t, w);
    break_wide(row, cols, c->x, c->x + w);
    Cell v;
    v.ch = cp;
    v.attr = (c->pen.attr & ~(u32)ATTR_WIDE) | (w == 2 ? ATTR_WIDE : 0);
    v.fg = c->pen.fg;
    v.bg = c->pen.bg;
    row[c->x] = v;
    if (w == 2) {
        v.ch = CELL_WIDE_TAIL;
        v.attr &= ~(u32)ATTR_WIDE;
        row[c->x + 1] = v;
    }
    c->x += w;
    if (c->x >= cols) {
        c->x = cols - 1;
        c->pending_wrap = (t->modes & MODE_AUTOWRAP) != 0;
    }
}

// One line segment at a time; in insert mode (IRM) the segment is inserted with a single shift, which leaves the line
// exactly as character-by-character insertion would (linear instead of O(n × cols)).
void scr_print_ascii(Term* t, const u8* s, u32 n) {
    TermCursor* c = &t->cursor;
    const u32 cols = t->cols;
    const bool insert = (t->modes & MODE_INSERT) != 0;
    Cell v;
    v.ch = 0;
    v.attr = c->pen.attr & ~(u32)ATTR_WIDE;
    v.fg = c->pen.fg;
    v.bg = c->pen.bg;
    t->vt.last_printed = s[n - 1];
    while (n) {
        if (c->pending_wrap) wrap_now(t);
        Cell* row = term_row(t, c->y);
        const u32 x = c->x;
        const u32 k = n < cols - x ? n : cols - x;
        if (insert) scr_insert_chars(t, k);
        break_wide(row, cols, x, x + k);
        Cell* d = row + x;
        for (u32 i = 0; i < k; ++i) {
            v.ch = s[i];
            d[i] = v;
        }
        s += k;
        n -= k;
        if (x + k >= cols) {
            c->x = cols - 1;
            c->pending_wrap = true;
        } else {
            c->x = x + k;
        }
    }
}

// REP: `count` copies of `cp`, with the same result as `count` scr_print calls but linear work: whole line segments
// at once (one shift per segment in insert mode), and the scrolls a run needs at the bottom of the scroll region
// done in one step. Lines that would scroll out of a region without scrollback are never drawn.
void scr_repeat(Term* t, u32 cp, u32 count) {
    TermCursor* c = &t->cursor;
    if (c->charset_g0 == 1 && cp >= 0x5F && cp <= 0x7E) cp = dec_graphics[cp - 0x5F];
    u32 w = char_width(cp);
    if (w == 0) return;
    if (w == 2 && t->cols < 2) {
        cp = 0xFFFD;
        w = 1;
    }
    t->vt.last_printed = cp;
    const u32 cols = t->cols, per_line = cols / w;
    const bool autowrap = (t->modes & MODE_AUTOWRAP) != 0, insert = (t->modes & MODE_INSERT) != 0;
    Cell v;
    v.ch = cp;
    v.attr = (c->pen.attr & ~(u32)ATTR_WIDE) | (w == 2 ? ATTR_WIDE : 0);
    v.fg = c->pen.fg;
    v.bg = c->pen.bg;
    Cell tail = v;
    tail.ch = CELL_WIDE_TAIL;
    tail.attr &= ~(u32)ATTR_WIDE;
    while (count) {
        const bool wide_wrap = w == 2 && c->x + 1 >= cols;
        if (c->pending_wrap || (wide_wrap && autowrap)) {
            if (c->y == t->scroll_bottom) {
                // Every remaining line starts with a scroll: do them together, into blank rows.
                const u32 top = t->scroll_top, bottom = t->scroll_bottom, h = bottom - top + 1;
                const bool to_scrollback = !(t->modes & MODE_ALT_SCREEN) && top == 0 && bottom == t->rows - 1;
                const u32 lines = (count + per_line - 1) / per_line;
                const u32 n = lines < h ? lines : h;
                if (lines > h && !to_scrollback) count -= (lines - h) * per_line;
                *term_row_flags(t, c->y) |= LINE_WRAPPED;
                scr_scroll_up(t, top, bottom, n, true);
                c->y = bottom + 1 - n;
                c->x = 0;
                c->pending_wrap = false;
            } else {
                wrap_now(t);
            }
        } else if (wide_wrap) {
            c->x = cols - 2;
        }
        Cell* row = term_row(t, c->y);
        const u32 fit = (cols - c->x) / w;
        const u32 k = count < fit ? count : fit;
        const u32 span = k * w;
        if (insert) scr_insert_chars(t, span);
        break_wide(row, cols, c->x, c->x + span);
        Cell* d = row + c->x;
        if (w == 1) {
            fill_cells(d, k, v);
        } else {
            for (u32 i = 0; i < k; ++i) {
                d[2 * i] = v;
                d[2 * i + 1] = tail;
            }
        }
        c->x += span;
        count -= k;
        if (c->x >= cols) {
            c->x = cols - 1;
            c->pending_wrap = autowrap;
        }
        if (!autowrap && count > 1) count = 1;      // the rest overwrite the last cell(s) of this full line again
    }
}

void scr_index(Term* t) {
    TermCursor* c = &t->cursor;
    if (c->y == t->scroll_bottom) scr_scroll_up(t, t->scroll_top, t->scroll_bottom, 1, true);
    else if (c->y + 1 < t->rows) ++c->y;
}

void scr_reverse_index(Term* t) {
    TermCursor* c = &t->cursor;
    c->pending_wrap = false;
    if (c->y == t->scroll_top) scr_scroll_down(t, t->scroll_top, t->scroll_bottom, 1);
    else if (c->y > 0) --c->y;
}

void scr_newline(Term* t) {
    t->cursor.pending_wrap = false;
    if (t->modes & MODE_NEWLINE) t->cursor.x = 0;
    scr_index(t);
}

void scr_scroll_up(Term* t, u32 top, u32 bottom, u32 n, bool to_scrollback) {
    if (top > bottom || bottom >= t->rows || n == 0) return;
    const u32 h = bottom - top + 1;
    if (n > h) n = h;
    const bool alt = (t->modes & MODE_ALT_SCREEN) != 0;
    if (to_scrollback && !alt && top == 0 && bottom == t->rows - 1) {
        for (u32 i = 0; i < n; ++i) push_line(t);
        return;
    }
    if (alt) {
        const size_t cols = t->cols;
        memmove(t->alt + top * cols, t->alt + (top + n) * cols, (size_t)(h - n) * cols * sizeof(Cell));
        memmove(t->alt_flags + top, t->alt_flags + top + n, h - n);
    } else {
        for (u32 y = top; y + n <= bottom; ++y) copy_row(t, y, y + n);
    }
    for (u32 y = bottom + 1 - n; y <= bottom; ++y) blank_row(t, y);
}

void scr_scroll_down(Term* t, u32 top, u32 bottom, u32 n) {
    if (top > bottom || bottom >= t->rows || n == 0) return;
    const u32 h = bottom - top + 1;
    if (n > h) n = h;
    if (t->modes & MODE_ALT_SCREEN) {
        const size_t cols = t->cols;
        memmove(t->alt + (top + n) * cols, t->alt + top * cols, (size_t)(h - n) * cols * sizeof(Cell));
        memmove(t->alt_flags + top + n, t->alt_flags + top, h - n);
    } else {
        for (u32 y = bottom; y >= top + n; --y) copy_row(t, y, y - n);
    }
    for (u32 y = top; y < top + n; ++y) blank_row(t, y);
}

// ---- erase / insert / delete ----

namespace {

void erase_range(Term* t, u32 y, u32 a, u32 b) {     // [a, b) of row y
    Cell* row = term_row(t, y);
    if (b > t->cols) b = t->cols;
    if (a >= b) return;
    break_wide(row, t->cols, a, b);
    fill_cells(row + a, b - a, blank_cell(t));
}

} // namespace

void scr_erase_line(Term* t, u32 mode) {
    TermCursor* c = &t->cursor;
    c->pending_wrap = false;
    switch (mode) {
    case 0:
        erase_range(t, c->y, c->x, t->cols);
        *term_row_flags(t, c->y) &= (u8)~LINE_WRAPPED;
        break;
    case 1: erase_range(t, c->y, 0, c->x + 1); break;
    case 2: blank_row(t, c->y); break;
    default: break;
    }
}

void scr_erase_display(Term* t, u32 mode) {
    TermCursor* c = &t->cursor;
    switch (mode) {
    case 0:
        scr_erase_line(t, 0);
        for (u32 y = c->y + 1; y < t->rows; ++y) blank_row(t, y);
        break;
    case 1:
        for (u32 y = 0; y < c->y; ++y) blank_row(t, y);
        scr_erase_line(t, 1);
        break;
    case 2:
        c->pending_wrap = false;
        for (u32 y = 0; y < t->rows; ++y) blank_row(t, y);
        break;
    case 3: scr_clear_scrollback(t); break;
    default: break;
    }
}

void scr_erase_chars(Term* t, u32 n) {
    TermCursor* c = &t->cursor;
    c->pending_wrap = false;
    const u64 end = (u64)c->x + (n ? n : 1);
    erase_range(t, c->y, c->x, end > t->cols ? t->cols : (u32)end);
}

void scr_insert_chars(Term* t, u32 n) {
    TermCursor* c = &t->cursor;
    const u32 cols = t->cols, x = c->x;
    c->pending_wrap = false;
    if (n > cols - x) n = cols - x;
    if (n == 0) return;
    Cell* row = term_row(t, c->y);
    break_wide(row, cols, x, x);
    memmove(row + x + n, row + x, (size_t)(cols - x - n) * sizeof(Cell));
    if (row[cols - 1].attr & ATTR_WIDE) blank_half(&row[cols - 1]);    // its tail was pushed off the line
    fill_cells(row + x, n, blank_cell(t));
}

void scr_delete_chars(Term* t, u32 n) {
    TermCursor* c = &t->cursor;
    const u32 cols = t->cols, x = c->x;
    c->pending_wrap = false;
    if (n > cols - x) n = cols - x;
    if (n == 0) return;
    Cell* row = term_row(t, c->y);
    break_wide(row, cols, x, x + n);
    memmove(row + x, row + x + n, (size_t)(cols - x - n) * sizeof(Cell));
    fill_cells(row + cols - n, n, blank_cell(t));
}

void scr_insert_lines(Term* t, u32 n) {
    TermCursor* c = &t->cursor;
    if (c->y < t->scroll_top || c->y > t->scroll_bottom) return;
    scr_scroll_down(t, c->y, t->scroll_bottom, n);
    c->x = 0;
    c->pending_wrap = false;
}

void scr_delete_lines(Term* t, u32 n) {
    TermCursor* c = &t->cursor;
    if (c->y < t->scroll_top || c->y > t->scroll_bottom) return;
    scr_scroll_up(t, c->y, t->scroll_bottom, n, false);
    c->x = 0;
    c->pending_wrap = false;
}

// ---- cursor ----

void scr_move_to(Term* t, i64 x, i64 y) {
    TermCursor* c = &t->cursor;
    c->x = x < 0 ? 0 : x >= (i64)t->cols ? t->cols - 1 : (u32)x;
    c->y = y < 0 ? 0 : y >= (i64)t->rows ? t->rows - 1 : (u32)y;
    c->pending_wrap = false;
}

void scr_move_origin(Term* t, i64 x, i64 y) {
    if (t->modes & MODE_ORIGIN) {
        y += t->scroll_top;
        if (y > (i64)t->scroll_bottom) y = t->scroll_bottom;
    }
    scr_move_to(t, x, y);
}

void scr_tab_forward(Term* t, u32 n) {
    TermCursor* c = &t->cursor;
    c->pending_wrap = false;
    while (n-- && c->x + 1 < t->cols) {
        ++c->x;
        while (c->x + 1 < t->cols && !t->tabstops[c->x]) ++c->x;
    }
}

void scr_tab_backward(Term* t, u32 n) {
    TermCursor* c = &t->cursor;
    c->pending_wrap = false;
    while (n-- && c->x > 0) {
        --c->x;
        while (c->x > 0 && !t->tabstops[c->x]) --c->x;
    }
}

void scr_reset_tabs(Term* t, u32 from) {
    for (u32 x = from; x < t->cols; ++x) t->tabstops[x] = (x % 8 == 0 && x) ? 1 : 0;
}

void scr_save_cursor(Term* t) {
    TermCursor* s = (t->modes & MODE_ALT_SCREEN) ? &t->saved_alt : &t->saved_main;
    *s = t->cursor;
    s->origin = (t->modes & MODE_ORIGIN) != 0;
}

void scr_restore_cursor(Term* t) {
    const TermCursor* s = (t->modes & MODE_ALT_SCREEN) ? &t->saved_alt : &t->saved_main;
    t->cursor = *s;
    if (s->origin) t->modes |= MODE_ORIGIN;
    else t->modes &= ~(u32)MODE_ORIGIN;
    const bool wrap = t->cursor.pending_wrap && t->cursor.x < t->cols;
    scr_move_to(t, t->cursor.x, t->cursor.y);
    t->cursor.pending_wrap = wrap && (t->modes & MODE_AUTOWRAP);
}

void scr_set_alt(Term* t, bool on, bool clear) {
    if (on) t->modes |= MODE_ALT_SCREEN;
    else t->modes &= ~(u32)MODE_ALT_SCREEN;
    if (on && clear)
        for (u32 y = 0; y < t->rows; ++y) blank_row(t, y);
}

void scr_clear_scrollback(Term* t) {
    t->ring_head = ring_slot(t, t->sb_count);
    t->dropped += t->sb_count;
    t->sb_count = 0;
}

void scr_soft_reset(Term* t) {
    t->modes |= MODE_CURSOR_VISIBLE | MODE_AUTOWRAP;
    t->modes &= ~(u32)(MODE_ORIGIN | MODE_INSERT | MODE_APP_CURSOR | MODE_APP_KEYPAD);
    t->scroll_top = 0;
    t->scroll_bottom = t->rows - 1;
    t->cursor.pen = TermPen{};
    t->cursor.charset_g0 = 0;
    t->cursor.pending_wrap = false;
    TermCursor home = {};
    t->saved_main = home;
    t->saved_alt = home;
}

void scr_alignment_test(Term* t) {
    t->scroll_top = 0;
    t->scroll_bottom = t->rows - 1;
    t->modes &= ~(u32)MODE_ORIGIN;
    Cell e;
    e.ch = 'E';
    e.attr = 0;
    e.fg = COLOR_DEFAULT;
    e.bg = COLOR_DEFAULT;
    for (u32 y = 0; y < t->rows; ++y) {
        fill_cells(term_row(t, y), t->cols, e);
        *term_row_flags(t, y) = 0;
    }
    scr_move_to(t, 0, 0);
}

void scr_reply(Term* t, const char* s, u32 n) {
    if (t->reply.count + n > TERM_REPLY_MAX) return;    // the child isn't reading its replies: drop
    vec_append(&t->reply, (const u8*)s, n);
}
