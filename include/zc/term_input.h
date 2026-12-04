#pragma once
// Keyboard / paste / mouse → bytes for the pty (xterm conventions, what ConPTY understands). Pure: Win32 virtual-key
// codes are plain numbers here (the VK_ values are repeated as constants so this stays <windows.h>-free).
#include "zc/types.h"

struct Term;

enum KeyMods : u8 {
    KMOD_SHIFT = 1,
    KMOD_ALT = 2,
    KMOD_CTRL = 4,
};

// Bytes for a key press that is not text: arrows, Home / End, PgUp / PgDn, Insert / Delete, F1..F24, Enter,
// Backspace, Tab, Escape, Ctrl+Space / Ctrl+@ / Ctrl+digits etc., keypad in application mode. Uses the term's
// modes (DECCKM, keypad, LNM) when `t` is non-null. Returns 0 when the key produces text instead (the caller then
// waits for WM_CHAR). xterm modifier encoding: CSI 1;<1+mods> X. Backspace = DEL (0x7f), Ctrl+Backspace = 0x08,
// Alt+x = ESC prefix, Shift+Tab = CSI Z, Enter = CR (Alt+Enter = ESC CR).
u32 input_key(const Term* t, u32 vk, u8 mods, char* out, u32 cap);

// Text from WM_CHAR / WM_SYSCHAR (one Unicode scalar, surrogates already combined by the caller): UTF-8, with an
// ESC prefix when `mods` has KMOD_ALT but not KMOD_CTRL (AltGr = Ctrl+Alt produces plain text).
u32 input_char(u32 cp, u8 mods, char* out, u32 cap);

// Clipboard text → bytes: CRLF and LF become CR; wrapped in ESC[200~ … ESC[201~ in bracketed-paste mode. In both
// modes every control character except TAB / CR / LF is dropped (other C0, ESC, DEL, C1 U+0080..U+009F), and so
// are malformed UTF-8 bytes: no escape sequence, ^C / ^Z or end marker can come from the clipboard. Returns the full
// length needed (like snprintf); writes at most cap - 1 bytes + NUL. Output never exceeds len + 12.
// t->opts.paste_legacy selects the older filter (see TermOptions); `t` may be null (unbracketed, default filter).
u32 input_paste(const Term* t, const char* utf8, u32 len, char* out, u32 cap);

// Mouse report for the current mouse mode (0 when the mode doesn't report this event). button: 0 left, 1 middle,
// 2 right, 3 = release (X10 encoding), 64 / 65 = wheel up / down; `motion` = drag / move event. col / row 0-based.
// Without SGR (1006) only col / row <= t->opts.mouse_x10_max (default 93: one byte each, below 0x7F) are reported.
u32 input_mouse(const Term* t, u32 button, bool press, bool motion, u32 col, u32 row, u8 mods, char* out, u32 cap);

// Focus in / out report (ESC[I / ESC[O) when MODE_FOCUS_EVENTS is set; 0 otherwise.
u32 input_focus(const Term* t, bool focused, char* out, u32 cap);

// Virtual-key codes used by input_key (same values as winuser.h).
enum InputVk : u32 {
    IVK_BACK = 0x08, IVK_TAB = 0x09, IVK_RETURN = 0x0D, IVK_ESCAPE = 0x1B, IVK_SPACE = 0x20,
    IVK_PRIOR = 0x21, IVK_NEXT = 0x22, IVK_END = 0x23, IVK_HOME = 0x24,
    IVK_LEFT = 0x25, IVK_UP = 0x26, IVK_RIGHT = 0x27, IVK_DOWN = 0x28,
    IVK_INSERT = 0x2D, IVK_DELETE = 0x2E,
    IVK_0 = 0x30, IVK_9 = 0x39, IVK_A = 0x41, IVK_Z = 0x5A,
    IVK_NUMPAD0 = 0x60, IVK_NUMPAD9 = 0x69, IVK_MULTIPLY = 0x6A, IVK_ADD = 0x6B, IVK_SEPARATOR = 0x6C,
    IVK_SUBTRACT = 0x6D, IVK_DECIMAL = 0x6E, IVK_DIVIDE = 0x6F,
    IVK_F1 = 0x70, IVK_F24 = 0x87,
    IVK_OEM_1 = 0xBA, IVK_OEM_2 = 0xBF, IVK_OEM_3 = 0xC0, IVK_OEM_4 = 0xDB, IVK_OEM_5 = 0xDC, IVK_OEM_6 = 0xDD,
    IVK_OEM_MINUS = 0xBD,
};
