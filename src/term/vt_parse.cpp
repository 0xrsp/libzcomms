// VT parser: Paul Williams' DEC ANSI state machine (vt100.net/emu/dec_ansi_parser) + incremental UTF-8 decoder.
// Printable ASCII runs in the ground state take a fast path straight to the screen.
#include "term_internal.h"

namespace {

void utf8_flush(Term* t) {
    if (t->vt.utf8_need) {
        t->vt.utf8_need = 0;
        scr_print(t, 0xFFFD);
    }
}

// One byte >= 0x80 in the ground state.
void utf8_byte(Term* t, u8 b) {
    VtParser* p = &t->vt;
    if (p->utf8_need) {
        if (b >= p->utf8_lo && b <= p->utf8_hi) {
            p->utf8_cp = (p->utf8_cp << 6) | (b & 0x3Fu);
            p->utf8_lo = 0x80;
            p->utf8_hi = 0xBF;
            if (--p->utf8_need == 0) scr_print(t, p->utf8_cp);
            return;
        }
        utf8_flush(t);      // truncated sequence; `b` starts over
    }
    p->utf8_lo = 0x80;
    p->utf8_hi = 0xBF;
    if (b >= 0xC2 && b <= 0xDF) {
        p->utf8_need = 1;
        p->utf8_cp = b & 0x1Fu;
    } else if (b >= 0xE0 && b <= 0xEF) {
        p->utf8_need = 2;
        p->utf8_cp = b & 0x0Fu;
        if (b == 0xE0) p->utf8_lo = 0xA0;           // overlong
        if (b == 0xED) p->utf8_hi = 0x9F;           // surrogates
    } else if (b >= 0xF0 && b <= 0xF4) {
        p->utf8_need = 3;
        p->utf8_cp = b & 0x07u;
        if (b == 0xF0) p->utf8_lo = 0x90;           // overlong
        if (b == 0xF4) p->utf8_hi = 0x8F;           // > U+10FFFF
    } else {
        scr_print(t, 0xFFFD);                       // stray continuation, C0 / C1, F5..FF
    }
}

void execute(Term* t, u8 b) {
    TermCursor* c = &t->cursor;
    switch (b) {
    case 0x07: t->bell = true; break;
    case 0x08:
        if (c->x > 0) --c->x;
        c->pending_wrap = false;
        break;
    case 0x09: scr_tab_forward(t, 1); break;
    case 0x0A:
    case 0x0B:
    case 0x0C: scr_newline(t); break;
    case 0x0D:
        c->x = 0;
        c->pending_wrap = false;
        break;
    default: break;     // NUL, SO / SI and the rest are ignored
    }
}

void clear_sequence(VtParser* p) {
    p->n_intermediates = 0;
    p->private_marker = 0;
    p->n_params = 0;
    p->param_overflow = false;
}

void collect(VtParser* p, u8 b) {
    if (p->n_intermediates < ARRAY_COUNT(p->intermediates)) p->intermediates[p->n_intermediates] = b;
    if (p->n_intermediates <= ARRAY_COUNT(p->intermediates)) ++p->n_intermediates;     // > 4 = too many: ignored
}

void param(VtParser* p, u8 b) {
    if (p->n_params == 0) {
        p->n_params = 1;
        p->params[0] = 0;
        p->param_sub[0] = 0;
    }
    if (b == ';' || b == ':') {
        if (p->n_params < VT_MAX_PARAMS) {
            p->params[p->n_params] = 0;
            p->param_sub[p->n_params] = b == ':';
            ++p->n_params;
        } else {
            p->param_overflow = true;
        }
        return;
    }
    if (p->param_overflow) return;
    u32* v = &p->params[p->n_params - 1];
    *v = *v * 10 + (b - '0');
    if (*v > VT_PARAM_MAX) *v = VT_PARAM_MAX;
}

void esc_dispatch(Term* t, u8 final) {
    VtParser* p = &t->vt;
    if (p->n_intermediates > 1) return;
    const u8 inter = p->n_intermediates ? p->intermediates[0] : 0;
    if (inter == '(') {
        t->cursor.charset_g0 = final == '0' ? 1 : 0;
        return;
    }
    if (inter == '#') {
        if (final == '8') scr_alignment_test(t);
        return;
    }
    if (inter) return;      // G1..G3 designations, S7C1T, ... ignored
    TermCursor* c = &t->cursor;
    switch (final) {
    case '7': scr_save_cursor(t); break;
    case '8': scr_restore_cursor(t); break;
    case 'D':
        c->pending_wrap = false;
        scr_index(t);
        break;
    case 'E':
        c->x = 0;
        c->pending_wrap = false;
        scr_index(t);
        break;
    case 'M': scr_reverse_index(t); break;
    case 'H': t->tabstops[c->x] = 1; break;
    case 'c': term_reset(t); break;
    case '=': t->modes |= MODE_APP_KEYPAD; break;
    case '>': t->modes &= ~(u32)MODE_APP_KEYPAD; break;
    default: break;     // '\\' (ST) and the rest: nothing to do
    }
}

void vt_byte(Term* t, u8 b) {
    VtParser* p = &t->vt;
    // "Anywhere" transitions.
    if (b == 0x18 || b == 0x1A) {      // CAN / SUB abort the sequence
        utf8_flush(t);
        p->state = VT_GROUND;
        return;
    }
    if (b == 0x1B) {
        if (p->state == VT_OSC) vt_osc_dispatch(t);
        utf8_flush(t);
        clear_sequence(p);
        p->state = VT_ESCAPE;
        return;
    }
    switch (p->state) {
    case VT_GROUND:
        if (b >= 0x80) {
            utf8_byte(t, b);
        } else {
            utf8_flush(t);
            if (b >= 0x20 && b < 0x7F) scr_print(t, b);
            else if (b < 0x20) execute(t, b);
        }
        break;

    case VT_ESCAPE:
        if (b < 0x20) execute(t, b);
        else if (b < 0x30) {
            collect(p, b);
            p->state = VT_ESCAPE_INTER;
        } else if (b == '[') {
            p->state = VT_CSI_ENTRY;
        } else if (b == ']') {
            p->osc_len = 0;
            p->osc_overflow = false;
            p->state = VT_OSC;
        } else if (b == 'P' || b == 'X' || b == '^' || b == '_') {
            p->state = VT_STRING_IGNORE;
        } else if (b < 0x7F) {
            esc_dispatch(t, b);
            p->state = VT_GROUND;
        } else if (b >= 0x80) {
            p->state = VT_GROUND;
        }
        break;

    case VT_ESCAPE_INTER:
        if (b < 0x20) execute(t, b);
        else if (b < 0x30) collect(p, b);
        else if (b < 0x7F) {
            esc_dispatch(t, b);
            p->state = VT_GROUND;
        } else if (b >= 0x80) {
            p->state = VT_GROUND;
        }
        break;

    case VT_CSI_ENTRY:
    case VT_CSI_PARAM:
        if (b < 0x20) execute(t, b);
        else if (b < 0x30) {
            collect(p, b);
            p->state = VT_CSI_INTER;
        } else if (b < 0x3C) {
            param(p, b);
            p->state = VT_CSI_PARAM;
        } else if (b < 0x40) {
            if (p->state == VT_CSI_ENTRY) {
                p->private_marker = b;
                p->state = VT_CSI_PARAM;
            } else {
                p->state = VT_CSI_IGNORE;
            }
        } else if (b < 0x7F) {
            vt_csi_dispatch(t, b);
            p->state = VT_GROUND;
        }
        break;

    case VT_CSI_INTER:
        if (b < 0x20) execute(t, b);
        else if (b < 0x30) collect(p, b);
        else if (b < 0x40) p->state = VT_CSI_IGNORE;
        else if (b < 0x7F) {
            vt_csi_dispatch(t, b);
            p->state = VT_GROUND;
        }
        break;

    case VT_CSI_IGNORE:
        if (b < 0x20) execute(t, b);
        else if (b >= 0x40 && b < 0x7F) p->state = VT_GROUND;
        break;

    case VT_OSC:
        if (b == 0x07) {
            vt_osc_dispatch(t);
            p->state = VT_GROUND;
        } else if (b >= 0x20) {
            if (p->osc_len < VT_MAX_OSC - 1) p->osc[p->osc_len++] = (char)b;
            else p->osc_overflow = true;
        }
        break;

    case VT_STRING_IGNORE:
        break;

    default:
        p->state = VT_GROUND;
        break;
    }
}

} // namespace

void term_feed(Term* t, const u8* data, u64 len) {
    const u8* s = data;
    const u8* end = data + len;
    VtParser* p = &t->vt;
    while (s < end) {
        if (p->state == VT_GROUND && p->utf8_need == 0 && *s >= 0x20 && *s < 0x7F) {
            const u8* r = s + 1;
            while (r < end && *r >= 0x20 && *r < 0x7F) ++r;
            const bool fast = t->cursor.charset_g0 == 0 && (t->modes & MODE_AUTOWRAP);
            while (s < r) {
                const u32 n = r - s > (1u << 30) ? (1u << 30) : (u32)(r - s);
                if (fast) scr_print_ascii(t, s, n);
                else
                    for (u32 i = 0; i < n; ++i) scr_print(t, s[i]);
                s += n;
            }
            continue;
        }
        vt_byte(t, *s++);
    }
    if (len) ++t->seq;
}
