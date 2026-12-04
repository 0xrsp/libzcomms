// Keyboard / paste / mouse / focus → bytes for the pty (xterm conventions). Pure: no Win32.
#include "zc/term_input.h"
#include "zc/term.h"
#include <string.h>

namespace {

// Small bounded byte builder for one key / mouse report (never more than a few dozen bytes).
struct Seq {
    char buf[48];
    u32 n;
};

void put(Seq* s, char c) {
    if (s->n < sizeof(s->buf)) s->buf[s->n++] = c;
}

void put_str(Seq* s, const char* str) {
    while (*str) put(s, *str++);
}

void put_u32(Seq* s, u32 v) {
    char tmp[10];
    u32 k = 0;
    do {
        tmp[k++] = (char)('0' + v % 10);
        v /= 10;
    } while (v && k < sizeof(tmp));
    while (k) put(s, tmp[--k]);
}

// Copies the sequence out (all or nothing). Returns the byte count written.
u32 emit(const Seq* s, char* out, u32 cap) {
    if (!out || s->n > cap || s->n == sizeof(s->buf)) return 0;
    memcpy(out, s->buf, s->n);
    return s->n;
}

u32 modes_of(const Term* t) { return t ? t->modes : 0; }

// xterm modifier parameter: 1 + (Shift 1 | Alt 2 | Ctrl 4) — KeyMods uses exactly those bits.
u32 mod_param(u8 mods) { return 1u + (mods & (KMOD_SHIFT | KMOD_ALT | KMOD_CTRL)); }

// CSI <final> unmodified (or SS3 <final> when `ss3`), CSI 1;<mod> <final> when modified.
void cursor_key(Seq* s, char final, u8 mods, bool ss3) {
    if (mods) {
        put_str(s, "\x1b[1;");
        put_u32(s, mod_param(mods));
        put(s, final);
    } else {
        put_str(s, ss3 ? "\x1bO" : "\x1b[");
        put(s, final);
    }
}

// CSI <n> ~ or CSI <n>;<mod> ~
void tilde_key(Seq* s, u32 n, u8 mods) {
    put_str(s, "\x1b[");
    put_u32(s, n);
    if (mods) {
        put(s, ';');
        put_u32(s, mod_param(mods));
    }
    put(s, '~');
}

// Control code + ESC prefix when Alt is held.
void ctrl_code(Seq* s, char code, u8 mods) {
    if (mods & KMOD_ALT) put(s, '\x1b');
    put(s, code);
}

// F5..F24 → the VT220 "CSI n ~" numbers.
const u8 kFnTilde[20] = { 15, 17, 18, 19, 20, 21, 23, 24, 25, 26, 28, 29, 31, 32, 33, 34, 42, 43, 44, 45 };

}  // namespace

u32 input_key(const Term* t, u32 vk, u8 mods, char* out, u32 cap) {
    const u32 modes = modes_of(t);
    const bool ctrl = (mods & KMOD_CTRL) != 0, alt = (mods & KMOD_ALT) != 0, shift = (mods & KMOD_SHIFT) != 0;
    const bool app = (modes & MODE_APP_CURSOR) != 0;
    Seq s = {};

    switch (vk) {
        case IVK_UP: cursor_key(&s, 'A', mods, app); return emit(&s, out, cap);
        case IVK_DOWN: cursor_key(&s, 'B', mods, app); return emit(&s, out, cap);
        case IVK_RIGHT: cursor_key(&s, 'C', mods, app); return emit(&s, out, cap);
        case IVK_LEFT: cursor_key(&s, 'D', mods, app); return emit(&s, out, cap);
        case IVK_HOME: cursor_key(&s, 'H', mods, app); return emit(&s, out, cap);
        case IVK_END: cursor_key(&s, 'F', mods, app); return emit(&s, out, cap);
        case IVK_INSERT: tilde_key(&s, 2, mods); return emit(&s, out, cap);
        case IVK_DELETE: tilde_key(&s, 3, mods); return emit(&s, out, cap);
        case IVK_PRIOR: tilde_key(&s, 5, mods); return emit(&s, out, cap);
        case IVK_NEXT: tilde_key(&s, 6, mods); return emit(&s, out, cap);

        case IVK_BACK:
            ctrl_code(&s, ctrl ? '\x08' : '\x7f', mods);
            return emit(&s, out, cap);
        case IVK_TAB:
            if (shift) put_str(&s, "\x1b[Z");
            else ctrl_code(&s, '\t', mods);
            return emit(&s, out, cap);
        case IVK_RETURN:
            if (alt) put(&s, '\x1b');
            put(&s, '\r');
            if (modes & MODE_NEWLINE) put(&s, '\n');
            return emit(&s, out, cap);
        case IVK_ESCAPE:
            ctrl_code(&s, '\x1b', mods);
            return emit(&s, out, cap);
        case IVK_SPACE:
            if (!ctrl) return 0;            // text (Alt+Space comes as WM_SYSCHAR)
            ctrl_code(&s, '\0', mods);
            return emit(&s, out, cap);
    }

    if (vk >= IVK_F1 && vk <= IVK_F24) {
        const u32 n = vk - IVK_F1;
        if (n < 4) cursor_key(&s, (char)('P' + n), mods, true);
        else tilde_key(&s, kFnTilde[n - 4], mods);
        return emit(&s, out, cap);
    }

    // Ctrl combinations that Windows doesn't turn into a control character by itself (or turns into one
    // inconsistently across layouts): letters, digits, [ \ ] / and _.
    if (ctrl) {
        if (vk >= IVK_A && vk <= IVK_Z) {
            ctrl_code(&s, (char)(vk - IVK_A + 1), mods);
            return emit(&s, out, cap);
        }
        if (vk >= IVK_0 && vk <= IVK_9) {
            // Ctrl+2 = NUL (Ctrl+@), 3..7 = ESC FS GS RS US, 8 = DEL; 0, 1, 9 produce nothing special.
            static const i8 kDigit[10] = { -1, -1, 0x00, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x7f, -1 };
            const i8 code = kDigit[vk - IVK_0];
            if (code < 0) return 0;
            ctrl_code(&s, (char)code, mods);
            return emit(&s, out, cap);
        }
        char code = 0;
        switch (vk) {
            case IVK_OEM_4: code = 0x1b; break;     // Ctrl+[
            case IVK_OEM_5: code = 0x1c; break;     // Ctrl+backslash
            case IVK_OEM_6: code = 0x1d; break;     // Ctrl+]
            case IVK_OEM_2: code = 0x1f; break;     // Ctrl+/
            case IVK_OEM_MINUS: code = 0x1f; break; // Ctrl+_ (Ctrl+Shift+-)
            default: break;
        }
        if (code) {
            ctrl_code(&s, code, mods);
            return emit(&s, out, cap);
        }
    }

    // Keypad in application mode (DECKPAM): SS3 p..y for digits, j k l m n o for * + , - . /
    if ((modes & MODE_APP_KEYPAD) && !mods) {
        char final = 0;
        if (vk >= IVK_NUMPAD0 && vk <= IVK_NUMPAD9) final = (char)('p' + (vk - IVK_NUMPAD0));
        else if (vk >= IVK_MULTIPLY && vk <= IVK_DIVIDE) final = (char)('j' + (vk - IVK_MULTIPLY));
        if (final) {
            put_str(&s, "\x1bO");
            put(&s, final);
            return emit(&s, out, cap);
        }
    }
    return 0;
}

u32 input_char(u32 cp, u8 mods, char* out, u32 cap) {
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return 0;
    Seq s = {};
    if ((mods & KMOD_ALT) && !(mods & KMOD_CTRL)) put(&s, '\x1b');
    if (cp < 0x80) {
        put(&s, (char)cp);
    } else if (cp < 0x800) {
        put(&s, (char)(0xC0 | (cp >> 6)));
        put(&s, (char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        put(&s, (char)(0xE0 | (cp >> 12)));
        put(&s, (char)(0x80 | ((cp >> 6) & 0x3F)));
        put(&s, (char)(0x80 | (cp & 0x3F)));
    } else {
        put(&s, (char)(0xF0 | (cp >> 18)));
        put(&s, (char)(0x80 | ((cp >> 12) & 0x3F)));
        put(&s, (char)(0x80 | ((cp >> 6) & 0x3F)));
        put(&s, (char)(0x80 | (cp & 0x3F)));
    }
    return emit(&s, out, cap);
}

namespace {

// snprintf-like sink: counts every byte, stores the ones that fit (leaving room for the NUL).
struct Sink {
    char* out;
    u32 cap;
    u32 n;
};

void sink_put(Sink* k, char c) {
    if (k->cap && k->n < k->cap - 1) k->out[k->n] = c;
    if (k->n != 0xFFFFFFFFu) ++k->n;
}

void sink_str(Sink* k, const char* s) {
    while (*s) sink_put(k, *s++);
}

// Length of the valid UTF-8 sequence at p[0..n) (n >= 1), 0 when it is malformed (overlong, surrogate, > U+10FFFF,
// truncated, stray continuation byte); *cp gets the code point.
u32 utf8_seq(const u8* p, u32 n, u32* cp) {
    const u8 b = p[0];
    if (b < 0x80) {
        *cp = b;
        return 1;
    }
    u32 need, v;
    u8 lo = 0x80, hi = 0xBF;        // allowed range of the first continuation byte
    if (b >= 0xC2 && b <= 0xDF) {
        need = 1;
        v = b & 0x1Fu;
    } else if (b >= 0xE0 && b <= 0xEF) {
        need = 2;
        v = b & 0x0Fu;
        if (b == 0xE0) lo = 0xA0;   // overlong
        if (b == 0xED) hi = 0x9F;   // surrogates
    } else if (b >= 0xF0 && b <= 0xF4) {
        need = 3;
        v = b & 0x07u;
        if (b == 0xF0) lo = 0x90;   // overlong
        if (b == 0xF4) hi = 0x8F;   // > U+10FFFF
    } else {
        return 0;
    }
    if (n <= need) return 0;
    for (u32 i = 1; i <= need; ++i) {
        if (p[i] < lo || p[i] > hi) return 0;
        v = (v << 6) | (p[i] & 0x3Fu);
        lo = 0x80;
        hi = 0xBF;
    }
    *cp = v;
    return need + 1;
}

const char kPasteEnd[] = "\x1b[201~";

// TermOptions::paste_legacy: the older filter. Bracketed: every byte is kept except a run of ESCs followed by
// "[201~" (all of the run is dropped, so no end marker survives or is re-formed; the "[201~" stays as text).
// Unbracketed: C0 controls except TAB, DEL and C1 (UTF-8 C2 80..C2 9F) are dropped; other bytes pass as they are.
u32 paste_legacy(bool bracketed, const u8* p, u32 len, char* out, u32 cap) {
    Sink k = { out, cap, 0 };
    if (bracketed) sink_str(&k, "\x1b[200~");
    for (u32 i = 0; p && i < len;) {
        const u8 c = p[i];
        if (c == '\r') {
            sink_put(&k, '\r');
            i += (i + 1 < len && p[i + 1] == '\n') ? 2 : 1;
            continue;
        }
        if (c == '\n') {
            sink_put(&k, '\r');
            ++i;
            continue;
        }
        if (bracketed) {
            if (c == 0x1b) {
                u32 j = i;
                while (j < len && p[j] == 0x1b) ++j;
                const bool marker = len - j >= 5 && memcmp(p + j, kPasteEnd + 1, 5) == 0;
                if (!marker)
                    for (u32 e = i; e < j; ++e) sink_put(&k, '\x1b');
                i = j;
                continue;
            }
            sink_put(&k, (char)c);
            ++i;
            continue;
        }
        if ((c < 0x20 && c != '\t') || c == 0x7f) {
            ++i;
            continue;
        }
        if (c == 0xC2 && i + 1 < len && p[i + 1] >= 0x80 && p[i + 1] <= 0x9F) {
            i += 2;
            continue;
        }
        sink_put(&k, (char)c);
        ++i;
    }
    if (bracketed) sink_str(&k, kPasteEnd);
    if (cap) out[k.n < cap ? k.n : cap - 1] = 0;
    return k.n;
}

}  // namespace

u32 input_paste(const Term* t, const char* utf8, u32 len, char* out, u32 cap) {
    const bool bracketed = (modes_of(t) & MODE_BRACKETED_PASTE) != 0;
    if (t && t->opts.paste_legacy) return paste_legacy(bracketed, (const u8*)utf8, len, out, cap);
    Sink k = { out, cap, 0 };
    if (bracketed) sink_str(&k, "\x1b[200~");
    const u8* p = (const u8*)utf8;
    for (u32 i = 0; p && i < len;) {
        const u8 c = p[i];
        if (c == '\r') {
            sink_put(&k, '\r');
            i += (i + 1 < len && p[i + 1] == '\n') ? 2 : 1;
            continue;
        }
        if (c == '\n') {
            sink_put(&k, '\r');
            ++i;
            continue;
        }
        u32 cp = 0;
        const u32 n = utf8_seq(p + i, len - i, &cp);
        if (n == 0) {           // malformed byte: dropped (it could be a raw C1)
            ++i;
            continue;
        }
        // Same filter in both modes: TAB stays; other C0, ESC, DEL and C1 are dropped, so pasted
        // text can't carry escape sequences, ^C / ^Z, or a bracketed-paste end marker.
        const bool control = (cp < 0x20 && cp != '\t') || (cp >= 0x7F && cp <= 0x9F);
        if (!control)
            for (u32 e = 0; e < n; ++e) sink_put(&k, (char)p[i + e]);
        i += n;
    }
    if (bracketed) sink_str(&k, kPasteEnd);
    if (cap) out[k.n < cap ? k.n : cap - 1] = 0;
    return k.n;
}

u32 input_mouse(const Term* t, u32 button, bool press, bool motion, u32 col, u32 row, u8 mods, char* out, u32 cap) {
    const u32 modes = modes_of(t);
    if (!(modes & MODE_MOUSE_ANY)) return 0;
    const bool wheel = button >= 64;
    if (wheel && (!press || motion || button > 65)) return 0;
    if (!wheel && button > 3) return 0;
    if (motion) {
        const bool with_button = button < 3;
        if (!(modes & MODE_MOUSE_MOTION) && !(with_button && (modes & MODE_MOUSE_DRAG))) return 0;
    }

    u32 cb = button;
    if (mods & KMOD_SHIFT) cb += 4;
    if (mods & KMOD_ALT) cb += 8;
    if (mods & KMOD_CTRL) cb += 16;
    if (motion) cb += 32;

    Seq s = {};
    if (modes & MODE_MOUSE_SGR) {
        put_str(&s, "\x1b[<");
        put_u32(&s, cb);
        put(&s, ';');
        put_u32(&s, col + 1);
        put(&s, ';');
        put_u32(&s, row + 1);
        put(&s, press || motion ? 'M' : 'm');
        return emit(&s, out, cap);
    }
    // X10 / normal encoding: release is button 3 (which button is lost). Each coordinate is one byte 33 + n; the
    // ConPTY input is UTF-8, so bytes >= 0x80 would merge into characters (and 0x7F reads as Backspace): positions
    // beyond column / row 94 (n > 93) aren't reported without SGR mode (TermOptions::mouse_x10_max, at most 222).
    if (!press && !motion) cb = (cb & ~3u) | 3u;
    const u32 lim = t ? t->opts.mouse_x10_max : TERM_MOUSE_X10_MAX;
    if (col > lim || row > lim) return 0;
    put_str(&s, "\x1b[M");
    put(&s, (char)(32 + cb));
    put(&s, (char)(32 + col + 1));
    put(&s, (char)(32 + row + 1));
    return emit(&s, out, cap);
}

u32 input_focus(const Term* t, bool focused, char* out, u32 cap) {
    if (!(modes_of(t) & MODE_FOCUS_EVENTS)) return 0;
    Seq s = {};
    put_str(&s, focused ? "\x1b[I" : "\x1b[O");
    return emit(&s, out, cap);
}
