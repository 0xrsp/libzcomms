// CSI dispatch: cursor movement, erase / insert / delete, scrolling, SGR, modes, reports.
#include "term_internal.h"
#include <stdio.h>

namespace {

// Parameter `i`, `def` when missing or 0 (VT convention for counts / coordinates).
u32 arg(const VtParser* p, u32 i, u32 def) {
    return i < p->n_params && p->params[i] ? p->params[i] : def;
}
// Parameter `i`, 0 when missing.
u32 arg0(const VtParser* p, u32 i) {
    return i < p->n_params ? p->params[i] : 0;
}

// Extended color (38 / 48 / 58) at params[i]: `5;n`, `2;r;g;b`, or the ':' forms `5:n`, `2:r:g:b`, `2:cs:r:g:b`.
// Returns the index of the last parameter it consumed; *color is set only when the color is complete.
u32 sgr_ext_color(const VtParser* p, u32 i, u32* color, bool* ok) {
    *ok = false;
    const u32 n = p->n_params;
    if (i + 1 < n && p->param_sub[i + 1]) {
        u32 g = i + 1;
        while (g < n && p->param_sub[g]) ++g;
        const u32* s = &p->params[i + 1];
        const u32 k = g - (i + 1);
        if (s[0] == 5 && k >= 2) {
            *color = color_index(s[1]);
            *ok = true;
        } else if (s[0] == 2 && k >= 4) {
            const u32* rgb = k >= 5 ? s + 2 : s + 1;
            *color = color_rgb(rgb[0], rgb[1], rgb[2]);
            *ok = true;
        }
        return g - 1;
    }
    const u32 mode = arg0(p, i + 1);
    if (mode == 5) {
        if (i + 2 < n) {
            *color = color_index(p->params[i + 2]);
            *ok = true;
        }
        return i + 2 < n ? i + 2 : n - 1;
    }
    if (mode == 2) {
        if (i + 4 < n) {
            *color = color_rgb(p->params[i + 2], p->params[i + 3], p->params[i + 4]);
            *ok = true;
        }
        return i + 4 < n ? i + 4 : n - 1;
    }
    return i + 1 < n ? i + 1 : i;
}

void sgr(Term* t) {
    const VtParser* p = &t->vt;
    TermPen* pen = &t->cursor.pen;
    if (p->n_params == 0) {
        *pen = TermPen{};
        return;
    }
    for (u32 i = 0; i < p->n_params; ++i) {
        const u32 v = p->params[i];
        u32 g = i + 1;      // end of this parameter's ':' group
        while (g < p->n_params && p->param_sub[g]) ++g;
        u32 next = g - 1;
        switch (v) {
        case 0: *pen = TermPen{}; break;
        case 1: pen->attr |= ATTR_BOLD; break;
        case 2: pen->attr |= ATTR_DIM; break;
        case 3: pen->attr |= ATTR_ITALIC; break;
        case 4:
            pen->attr &= ~(u32)(ATTR_UNDERLINE | ATTR_DUNDERLINE);
            if (g > i + 1) {
                const u32 style = p->params[i + 1];
                if (style == 2) pen->attr |= ATTR_DUNDERLINE;
                else if (style != 0) pen->attr |= ATTR_UNDERLINE;
            } else {
                pen->attr |= ATTR_UNDERLINE;
            }
            break;
        case 5:
        case 6: pen->attr |= ATTR_BLINK; break;
        case 7: pen->attr |= ATTR_INVERSE; break;
        case 8: pen->attr |= ATTR_HIDDEN; break;
        case 9: pen->attr |= ATTR_STRIKE; break;
        case 21:
            pen->attr &= ~(u32)ATTR_UNDERLINE;
            pen->attr |= ATTR_DUNDERLINE;
            break;
        case 22: pen->attr &= ~(u32)(ATTR_BOLD | ATTR_DIM); break;
        case 23: pen->attr &= ~(u32)ATTR_ITALIC; break;
        case 24: pen->attr &= ~(u32)(ATTR_UNDERLINE | ATTR_DUNDERLINE); break;
        case 25: pen->attr &= ~(u32)ATTR_BLINK; break;
        case 27: pen->attr &= ~(u32)ATTR_INVERSE; break;
        case 28: pen->attr &= ~(u32)ATTR_HIDDEN; break;
        case 29: pen->attr &= ~(u32)ATTR_STRIKE; break;
        case 38:
        case 48:
        case 58: {
            u32 color = 0;
            bool ok = false;
            next = sgr_ext_color(p, i, &color, &ok);
            if (ok && v == 38) pen->fg = color;
            if (ok && v == 48) pen->bg = color;
            break;      // 58 (underline color) is parsed and ignored
        }
        case 39: pen->fg = COLOR_DEFAULT; break;
        case 49: pen->bg = COLOR_DEFAULT; break;
        case 53: pen->attr |= ATTR_OVERLINE; break;
        case 55: pen->attr &= ~(u32)ATTR_OVERLINE; break;
        default:
            if (v >= 30 && v <= 37) pen->fg = color_index(v - 30);
            else if (v >= 40 && v <= 47) pen->bg = color_index(v - 40);
            else if (v >= 90 && v <= 97) pen->fg = color_index(v - 90 + 8);
            else if (v >= 100 && v <= 107) pen->bg = color_index(v - 100 + 8);
            break;
        }
        i = next;
    }
}

void set_mouse_mode(Term* t, u32 mode, bool on) {
    t->modes &= ~(u32)(on ? MODE_MOUSE_ANY : mode);     // the three tracking modes are exclusive
    if (on) t->modes |= mode;
}

void dec_mode(Term* t, u32 mode, bool on) {
    auto flag = [t, on](u32 bit) {
        if (on) t->modes |= bit;
        else t->modes &= ~bit;
    };
    switch (mode) {
    case 1: flag(MODE_APP_CURSOR); break;
    case 6:
        flag(MODE_ORIGIN);
        scr_move_origin(t, 0, 0);
        break;
    case 7:
        flag(MODE_AUTOWRAP);
        if (!on) t->cursor.pending_wrap = false;
        break;
    case 12: flag(MODE_CURSOR_BLINK); break;
    case 25: flag(MODE_CURSOR_VISIBLE); break;
    case 47:
        if (on != ((t->modes & MODE_ALT_SCREEN) != 0)) scr_set_alt(t, on, false);
        break;
    case 1047:
        if (on != ((t->modes & MODE_ALT_SCREEN) != 0)) scr_set_alt(t, on, on);
        break;
    case 1048:
        if (on) scr_save_cursor(t);
        else scr_restore_cursor(t);
        break;
    case 1049:
        if (on && !(t->modes & MODE_ALT_SCREEN)) {
            scr_save_cursor(t);
            scr_set_alt(t, true, true);
        } else if (!on && (t->modes & MODE_ALT_SCREEN)) {
            scr_set_alt(t, false, false);
            scr_restore_cursor(t);
        }
        break;
    case 1000: set_mouse_mode(t, MODE_MOUSE_X10, on); break;
    case 1002: set_mouse_mode(t, MODE_MOUSE_DRAG, on); break;
    case 1003: set_mouse_mode(t, MODE_MOUSE_MOTION, on); break;
    case 1004: flag(MODE_FOCUS_EVENTS); break;
    case 1006: flag(MODE_MOUSE_SGR); break;
    case 2004: flag(MODE_BRACKETED_PASTE); break;
    default: break;     // 9001 (win32-input-mode) stays off: ConPTY then speaks plain VT input
    }
}

// TermMode bit behind a DEC private mode number (0 = not tracked).
u32 dec_mode_bit(u32 mode) {
    switch (mode) {
    case 1: return MODE_APP_CURSOR;
    case 6: return MODE_ORIGIN;
    case 7: return MODE_AUTOWRAP;
    case 12: return MODE_CURSOR_BLINK;
    case 25: return MODE_CURSOR_VISIBLE;
    case 47:
    case 1047:
    case 1049: return MODE_ALT_SCREEN;
    case 1000: return MODE_MOUSE_X10;
    case 1002: return MODE_MOUSE_DRAG;
    case 1003: return MODE_MOUSE_MOTION;
    case 1004: return MODE_FOCUS_EVENTS;
    case 1006: return MODE_MOUSE_SGR;
    case 2004: return MODE_BRACKETED_PASTE;
    default: return 0;
    }
}

void ansi_mode(Term* t, u32 mode, bool on) {
    const u32 bit = mode == 4 ? MODE_INSERT : mode == 20 ? MODE_NEWLINE : 0;
    if (on) t->modes |= bit;
    else t->modes &= ~bit;
}

void reply_fmt(Term* t, const char* fmt, u32 a, u32 b) {
    char buf[48];
    const int n = snprintf(buf, sizeof(buf), fmt, a, b);
    if (n > 0 && n < (int)sizeof(buf)) scr_reply(t, buf, (u32)n);
}

void device_status(Term* t, u32 what) {
    if (what == 5) {
        scr_reply(t, "\x1b[0n", 4);
    } else if (what == 6) {
        u32 y = t->cursor.y;
        if ((t->modes & MODE_ORIGIN) && y >= t->scroll_top) y -= t->scroll_top;
        reply_fmt(t, "\x1b[%u;%uR", y + 1, t->cursor.x + 1);
    }
}

// DECRQM: CSI [?] Ps $ p → CSI [?] Ps ; Pm $ y (Pm: 1 set, 2 reset, 0 not recognized).
void request_mode(Term* t, u32 mode, bool dec) {
    const u32 bit = dec ? dec_mode_bit(mode) : mode == 4 ? MODE_INSERT : mode == 20 ? MODE_NEWLINE : 0;
    const u32 state = bit ? ((t->modes & bit) ? 1 : 2) : 0;
    reply_fmt(t, dec ? "\x1b[?%u;%u$y" : "\x1b[%u;%u$y", mode, state);
}

void set_margins(Term* t, u32 top, u32 bottom) {      // 1-based, 0 = default
    const u32 a = top ? top - 1 : 0;
    u32 b = bottom ? bottom - 1 : t->rows - 1;
    if (b >= t->rows) b = t->rows - 1;
    if (a >= b) return;
    t->scroll_top = a;
    t->scroll_bottom = b;
    scr_move_origin(t, 0, 0);
}

void cursor_shape(Term* t, u32 ps) {      // DECSCUSR
    static const u8 shapes[7] = { CURSOR_BLOCK, CURSOR_BLOCK, CURSOR_BLOCK, CURSOR_UNDERLINE, CURSOR_UNDERLINE, CURSOR_BAR, CURSOR_BAR };
    if (ps > 6) return;
    t->cursor_shape = shapes[ps];
    if (ps == 0 || ps % 2) t->modes |= MODE_CURSOR_BLINK;
    else t->modes &= ~(u32)MODE_CURSOR_BLINK;
}

} // namespace

void vt_csi_dispatch(Term* t, u8 final) {
    const VtParser* p = &t->vt;
    TermCursor* c = &t->cursor;
    if (p->n_intermediates > 1) return;
    if (p->n_intermediates == 1) {
        const u8 inter = p->intermediates[0];
        if (inter == ' ' && final == 'q' && !p->private_marker) cursor_shape(t, arg0(p, 0));
        else if (inter == '!' && final == 'p') scr_soft_reset(t);
        else if (inter == '$' && final == 'p' && (!p->private_marker || p->private_marker == '?'))
            request_mode(t, arg0(p, 0), p->private_marker == '?');
        return;
    }
    const u8 pm = p->private_marker;
    if (pm == '?') {
        switch (final) {
        case 'h':
        case 'l':
            for (u32 i = 0; i < p->n_params; ++i) dec_mode(t, p->params[i], final == 'h');
            break;
        case 'J': scr_erase_display(t, arg0(p, 0)); break;     // DECSED: no protected cells, same as ED
        case 'K': scr_erase_line(t, arg0(p, 0)); break;
        default: break;
        }
        return;
    }
    if (pm == '>') {
        if (final == 'c' && arg0(p, 0) == 0) scr_reply(t, "\x1b[>0;10;1c", 10);
        return;
    }
    if (pm) return;

    const i64 x = c->x, y = c->y;
    const u32 n = arg(p, 0, 1);
    switch (final) {
    case '@': scr_insert_chars(t, n); break;
    case 'A': {     // CUU / CUD stop at the margins when the cursor is inside the region
        const i64 top = y >= t->scroll_top ? t->scroll_top : 0;
        scr_move_to(t, x, y - n < top ? top : y - n);
        break;
    }
    case 'B':
    case 'e': {
        const i64 bottom = y <= t->scroll_bottom ? t->scroll_bottom : t->rows - 1;
        scr_move_to(t, x, y + n > bottom ? bottom : y + n);
        break;
    }
    case 'C':
    case 'a': scr_move_to(t, x + n, y); break;
    case 'D': scr_move_to(t, x - n, y); break;
    case 'E': {
        const i64 bottom = y <= t->scroll_bottom ? t->scroll_bottom : t->rows - 1;
        scr_move_to(t, 0, y + n > bottom ? bottom : y + n);
        break;
    }
    case 'F': {
        const i64 top = y >= t->scroll_top ? t->scroll_top : 0;
        scr_move_to(t, 0, y - n < top ? top : y - n);
        break;
    }
    case 'G':
    case '`': scr_move_to(t, (i64)n - 1, y); break;
    case 'H':
    case 'f': scr_move_origin(t, (i64)arg(p, 1, 1) - 1, (i64)n - 1); break;
    case 'd': scr_move_origin(t, x, (i64)n - 1); break;
    case 'I': scr_tab_forward(t, n); break;
    case 'Z': scr_tab_backward(t, n); break;
    case 'J': scr_erase_display(t, arg0(p, 0)); break;
    case 'K': scr_erase_line(t, arg0(p, 0)); break;
    case 'L': scr_insert_lines(t, n); break;
    case 'M': scr_delete_lines(t, n); break;
    case 'P': scr_delete_chars(t, n); break;
    case 'X': scr_erase_chars(t, n); break;
    case 'S': scr_scroll_up(t, t->scroll_top, t->scroll_bottom, n, true); break;
    case 'T':
        if (p->n_params <= 1) scr_scroll_down(t, t->scroll_top, t->scroll_bottom, n);    // more = mouse tracking
        break;
    case 'b':
        if (t->vt.last_printed) scr_repeat(t, t->vt.last_printed, n < t->cols * t->rows ? n : t->cols * t->rows);   // ≤ a screenful
        break;
    case 'c':
        if (arg0(p, 0) == 0) scr_reply(t, "\x1b[?1;2c", 7);
        break;
    case 'g':
        if (arg0(p, 0) == 0) t->tabstops[c->x] = 0;
        else if (arg0(p, 0) == 3)
            for (u32 i = 0; i < t->cols; ++i) t->tabstops[i] = 0;
        break;
    case 'h':
    case 'l':
        for (u32 i = 0; i < p->n_params; ++i) ansi_mode(t, p->params[i], final == 'h');
        break;
    case 'm': sgr(t); break;
    case 'n': device_status(t, arg0(p, 0)); break;
    case 'r': set_margins(t, arg0(p, 0), arg0(p, 1)); break;
    case 's': scr_save_cursor(t); break;
    case 'u': scr_restore_cursor(t); break;
    default: break;     // 't' window ops and the rest are ignored
    }
}
