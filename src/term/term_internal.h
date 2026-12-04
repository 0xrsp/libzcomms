#pragma once
// Private to src/term: screen operations shared by term.cpp, screen.cpp and the vt_*.cpp parser files.
#include "zc/term.h"

enum VtState : u8 {
    VT_GROUND,
    VT_ESCAPE,
    VT_ESCAPE_INTER,
    VT_CSI_ENTRY,
    VT_CSI_PARAM,
    VT_CSI_INTER,
    VT_CSI_IGNORE,
    VT_OSC,
    VT_STRING_IGNORE,   // DCS / SOS / PM / APC: everything up to ST (or CAN / SUB) is dropped
};

constexpr u32 VT_PARAM_MAX = 65535;     // numeric parameters are clamped to this
constexpr u32 TERM_REPLY_MAX = 64 * 1024;

// ---- rows of the active screen ----

// Ring slot of logical line `i` (i < ring_cap).
inline u32 ring_slot(const Term* t, u32 i) {
    const u32 s = t->ring_head + i;
    return s >= t->ring_cap ? s - t->ring_cap : s;
}
inline Cell* term_row(Term* t, u32 y) {
    if (t->modes & MODE_ALT_SCREEN) return t->alt + (size_t)y * t->cols;
    return t->ring + (size_t)ring_slot(t, t->sb_count + y) * t->cols;
}
inline u8* term_row_flags(Term* t, u32 y) {
    if (t->modes & MODE_ALT_SCREEN) return t->alt_flags + y;
    return t->ring_flags + ring_slot(t, t->sb_count + y);
}

// Erased cell: current background (BCE), default foreground, no attributes.
inline Cell blank_cell(const Term* t) {
    Cell c;
    c.ch = 0;
    c.attr = 0;
    c.fg = COLOR_DEFAULT;
    c.bg = t->cursor.pen.bg;
    return c;
}
inline void fill_cells(Cell* c, u32 n, Cell v) {
    for (u32 i = 0; i < n; ++i) c[i] = v;
}

// ---- screen.cpp ----

void scr_print(Term* t, u32 cp);
void scr_print_ascii(Term* t, const u8* s, u32 n);     // needs: ASCII charset, autowrap on (n >= 1)
void scr_repeat(Term* t, u32 cp, u32 count);            // REP: count × scr_print(cp), linear work
void scr_index(Term* t);                                // IND: down one line, scrolling the region at its bottom
void scr_reverse_index(Term* t);                        // RI
void scr_newline(Term* t);                              // LF / VT / FF (CR too in LNM)
void scr_scroll_up(Term* t, u32 top, u32 bottom, u32 n, bool to_scrollback);
void scr_scroll_down(Term* t, u32 top, u32 bottom, u32 n);
void scr_erase_display(Term* t, u32 mode);
void scr_erase_line(Term* t, u32 mode);
void scr_erase_chars(Term* t, u32 n);
void scr_insert_chars(Term* t, u32 n);
void scr_delete_chars(Term* t, u32 n);
void scr_insert_lines(Term* t, u32 n);
void scr_delete_lines(Term* t, u32 n);
void scr_move_to(Term* t, i64 x, i64 y);               // screen coordinates, clamped; clears pending wrap
void scr_move_origin(Term* t, i64 x, i64 y);           // CUP coordinates (0-based), DECOM-aware
void scr_tab_forward(Term* t, u32 n);
void scr_tab_backward(Term* t, u32 n);
void scr_save_cursor(Term* t);
void scr_restore_cursor(Term* t);
void scr_set_alt(Term* t, bool on, bool clear);
void scr_clear_scrollback(Term* t);
void scr_reset_tabs(Term* t, u32 from);
void scr_soft_reset(Term* t);
void scr_alignment_test(Term* t);                       // DECALN
void scr_reply(Term* t, const char* s, u32 n);

// ---- vt_*.cpp ----

void vt_csi_dispatch(Term* t, u8 final);
void vt_osc_dispatch(Term* t);
