// Term lifetime, resize (no reflow), clear / reset, line access for drawing and selection, reply queue.
#include "term_internal.h"
#include "zc/str.h"
#include <stdlib.h>
#include <string.h>

namespace {

u32 clamp_u32(u32 v, u32 lo, u32 hi) {
    return v < lo ? lo : v > hi ? hi : v;
}

void reset_state(Term* t) {
    t->cursor = TermCursor{};
    t->saved_main = TermCursor{};
    t->saved_alt = TermCursor{};
    t->scroll_top = 0;
    t->scroll_bottom = t->rows - 1;
    t->modes = MODE_AUTOWRAP | MODE_CURSOR_VISIBLE;
    t->cursor_shape = CURSOR_BLOCK;
    scr_reset_tabs(t, 0);
    t->vt = VtParser{};
}

// Copies one line into a buffer of another width: cut (blanking a wide char split at the edge) or pad.
void copy_line(Cell* dst, u32 dst_cols, const Cell* src, u32 src_cols) {
    const u32 n = dst_cols < src_cols ? dst_cols : src_cols;
    memcpy(dst, src, (size_t)n * sizeof(Cell));
    if (n < dst_cols) memset(dst + n, 0, (size_t)(dst_cols - n) * sizeof(Cell));
    if (dst_cols < src_cols && (dst[n - 1].attr & ATTR_WIDE)) {
        dst[n - 1].ch = 0;
        dst[n - 1].attr &= ~(u32)ATTR_WIDE;
    }
}

void clamp_cursor(TermCursor* c, u32 cols, u32 rows, i64 shift) {
    const i64 y = (i64)c->y - shift;
    c->y = y < 0 ? 0 : y >= (i64)rows ? rows - 1 : (u32)y;
    if (c->x >= cols) c->x = cols - 1;
    c->pending_wrap = false;
}

} // namespace

bool term_init(Term* t, u32 cols, u32 rows, u32 scrollback) {
    memset(t, 0, sizeof(*t));
    t->cols = clamp_u32(cols, 1, 1000);
    t->rows = clamp_u32(rows, 1, 1000);
    t->scrollback_max = clamp_u32(scrollback, 0, 100000);
    t->ring_cap = t->rows + t->scrollback_max;
    t->ring = (Cell*)calloc((size_t)t->ring_cap * t->cols, sizeof(Cell));
    t->ring_flags = (u8*)calloc(t->ring_cap, 1);
    t->alt = (Cell*)calloc((size_t)t->rows * t->cols, sizeof(Cell));
    t->alt_flags = (u8*)calloc(t->rows, 1);
    t->tabstops = (u8*)calloc(t->cols, 1);
    if (!t->ring || !t->ring_flags || !t->alt || !t->alt_flags || !t->tabstops) {
        term_free(t);
        return false;
    }
    term_set_options(t, nullptr);
    reset_state(t);
    return true;
}

void term_set_options(Term* t, const TermOptions* o) {
    t->opts = o ? *o : TermOptions{};
    if (t->opts.mouse_x10_max > TERM_MOUSE_X10_LIMIT) t->opts.mouse_x10_max = TERM_MOUSE_X10_LIMIT;
    const char* host = t->opts.host ? t->opts.host : getenv("COMPUTERNAME");
    t->host[0] = 0;
    if (host) str_copy(t->host, TERM_HOST_MAX, host);
    t->opts.host = nullptr;
}

void term_free(Term* t) {
    free(t->ring);
    free(t->ring_flags);
    free(t->alt);
    free(t->alt_flags);
    free(t->tabstops);
    vec_free(&t->reply);
    memset(t, 0, sizeof(*t));
}

void term_resize(Term* t, u32 cols, u32 rows) {
    cols = clamp_u32(cols, 1, 1000);
    rows = clamp_u32(rows, 1, 1000);
    if (cols == t->cols && rows == t->rows) return;
    const u32 old_cols = t->cols, old_rows = t->rows;
    const bool alt_active = (t->modes & MODE_ALT_SCREEN) != 0;

    // Shrinking drops rows from the top (main screen: into scrollback), but never above the cursor.
    const u32 main_cy = alt_active ? t->saved_main.y : t->cursor.y;
    const u32 alt_cy = alt_active ? t->cursor.y : t->saved_alt.y;
    const u32 cut = rows < old_rows ? old_rows - rows : 0;
    const u32 main_shift = cut < main_cy ? cut : main_cy;
    const u32 alt_shift = cut < alt_cy ? cut : alt_cy;

    const u32 cap = rows + t->scrollback_max;
    Cell* ring = (Cell*)calloc((size_t)cap * cols, sizeof(Cell));
    u8* ring_flags = (u8*)calloc(cap, 1);
    Cell* alt = (Cell*)calloc((size_t)rows * cols, sizeof(Cell));
    u8* alt_flags = (u8*)calloc(rows, 1);
    u8* tabstops = (u8*)calloc(cols, 1);
    if (!ring || !ring_flags || !alt || !alt_flags || !tabstops) {
        free(ring);
        free(ring_flags);
        free(alt);
        free(alt_flags);
        free(tabstops);
        return;
    }

    // Main: old logical lines [0, sb_count + main_shift) become scrollback (oldest dropped beyond capacity), the
    // next min(old_rows - main_shift, rows) lines the top of the new screen.
    const u32 sb_avail = t->sb_count + main_shift;
    const u32 sb_new = sb_avail < t->scrollback_max ? sb_avail : t->scrollback_max;
    const u32 skip = sb_avail - sb_new;
    const u32 keep_main = old_rows - main_shift < rows ? old_rows - main_shift : rows;
    for (u32 i = 0; i < sb_new + keep_main; ++i) {
        const u32 slot = ring_slot(t, skip + i);
        copy_line(ring + (size_t)i * cols, cols, t->ring + (size_t)slot * old_cols, old_cols);
        ring_flags[i] = t->ring_flags[slot];
    }
    const u32 keep_alt = old_rows - alt_shift < rows ? old_rows - alt_shift : rows;
    for (u32 y = 0; y < keep_alt; ++y) {
        copy_line(alt + (size_t)y * cols, cols, t->alt + (size_t)(y + alt_shift) * old_cols, old_cols);
        alt_flags[y] = t->alt_flags[y + alt_shift];
    }
    for (u32 x = 0; x < cols; ++x) tabstops[x] = x < old_cols ? t->tabstops[x] : 0;

    free(t->ring);
    free(t->ring_flags);
    free(t->alt);
    free(t->alt_flags);
    free(t->tabstops);
    t->ring = ring;
    t->ring_flags = ring_flags;
    t->alt = alt;
    t->alt_flags = alt_flags;
    t->tabstops = tabstops;
    t->ring_cap = cap;
    t->ring_head = 0;
    t->sb_count = sb_new;
    t->dropped += skip;
    t->cols = cols;
    t->rows = rows;
    if (cols > old_cols) scr_reset_tabs(t, old_cols);

    clamp_cursor(&t->cursor, cols, rows, alt_active ? alt_shift : main_shift);
    clamp_cursor(&t->saved_main, cols, rows, main_shift);
    clamp_cursor(&t->saved_alt, cols, rows, alt_shift);
    t->scroll_top = 0;
    t->scroll_bottom = rows - 1;
    ++t->seq;
}

void term_clear(Term* t, bool screen) {
    scr_clear_scrollback(t);
    if (screen) scr_erase_display(t, 2);
    ++t->seq;
}

void term_reset(Term* t) {
    t->cursor.pen = TermPen{};
    scr_clear_scrollback(t);
    for (u32 y = 0; y < t->rows; ++y) {
        memset(t->ring + (size_t)ring_slot(t, y) * t->cols, 0, (size_t)t->cols * sizeof(Cell));
        t->ring_flags[ring_slot(t, y)] = 0;
    }
    memset(t->alt, 0, (size_t)t->rows * t->cols * sizeof(Cell));
    memset(t->alt_flags, 0, t->rows);
    reset_state(t);
    ++t->seq;
}

u32 term_line_count(const Term* t) {
    return (t->modes & MODE_ALT_SCREEN) ? t->rows : t->sb_count + t->rows;
}

u64 term_first_abs(const Term* t) {
    return (t->modes & MODE_ALT_SCREEN) ? 0 : t->dropped;
}

const Cell* term_line(const Term* t, u32 i, u8* flags) {
    const u32 n = term_line_count(t);
    if (i >= n) i = n - 1;
    if (t->modes & MODE_ALT_SCREEN) {
        if (flags) *flags = t->alt_flags[i];
        return t->alt + (size_t)i * t->cols;
    }
    const u32 slot = ring_slot(t, i);
    if (flags) *flags = t->ring_flags[slot];
    return t->ring + (size_t)slot * t->cols;
}

u32 term_take_reply(Term* t, u8* out, u32 cap) {
    const u32 n = t->reply.count < cap ? t->reply.count : cap;
    if (n) {
        memcpy(out, t->reply.data, n);
        memmove(t->reply.data, t->reply.data + n, t->reply.count - n);
        t->reply.count -= n;
    }
    return n;
}
