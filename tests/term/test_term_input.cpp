#include "zc/term_input.h"
#include "zc/term.h"
#include "zc/test.h"
#include <stdio.h>
#include <string.h>

namespace {

// Printable form of a byte string for failure messages (ESC → \e, other controls → \xNN).
const char* show(const char* s, u32 n) {
    static char buf[4][256];
    static u32 slot;
    char* out = buf[slot++ & 3];
    u32 k = 0;
    for (u32 i = 0; i < n && k + 5 < sizeof(buf[0]); ++i) {
        const u8 c = (u8)s[i];
        if (c == 0x1b) k += (u32)snprintf(out + k, sizeof(buf[0]) - k, "\\e");
        else if (c < 0x20 || c >= 0x7f) k += (u32)snprintf(out + k, sizeof(buf[0]) - k, "\\x%02X", c);
        else out[k++] = (char)c;
    }
    out[k] = 0;
    return out;
}

bool same(const char* got, u32 n, const char* want, u32 wn) { return n == wn && memcmp(got, want, n) == 0; }

struct ModeTerm {
    Term t;
    ModeTerm(u32 modes) {
        term_init(&t, 80, 24, 0);
        t.modes = modes;
    }
    ~ModeTerm() { term_free(&t); }
};

}  // namespace

// Literal expectations may contain NUL, so lengths come from sizeof.
#define KEY(term, vk, mods, lit)                                                                        \
    do {                                                                                                \
        char b_[64];                                                                                    \
        const u32 n_ = input_key(term, vk, mods, b_, sizeof(b_));                                       \
        CHECKF(same(b_, n_, lit, sizeof(lit) - 1), "key vk=0x%X mods=%u: got \"%s\" want \"%s\"", (u32)(vk), \
               (u32)(mods), show(b_, n_), show(lit, sizeof(lit) - 1));                                  \
    } while (0)

#define NOKEY(term, vk, mods)                                                                           \
    do {                                                                                                \
        char b_[64];                                                                                    \
        const u32 n_ = input_key(term, vk, mods, b_, sizeof(b_));                                       \
        CHECKF(n_ == 0, "key vk=0x%X mods=%u: expected no bytes, got \"%s\"", (u32)(vk), (u32)(mods), show(b_, n_)); \
    } while (0)

TEST(test_input_arrows, "input: arrows / Home / End (normal, DECCKM, modified)") {
    ModeTerm normal(0), app(MODE_APP_CURSOR);
    KEY(&normal.t, IVK_UP, 0, "\x1b[A");
    KEY(&normal.t, IVK_DOWN, 0, "\x1b[B");
    KEY(&normal.t, IVK_RIGHT, 0, "\x1b[C");
    KEY(&normal.t, IVK_LEFT, 0, "\x1b[D");
    KEY(&normal.t, IVK_HOME, 0, "\x1b[H");
    KEY(&normal.t, IVK_END, 0, "\x1b[F");
    KEY(nullptr, IVK_UP, 0, "\x1b[A");
    KEY(&app.t, IVK_UP, 0, "\x1bOA");
    KEY(&app.t, IVK_LEFT, 0, "\x1bOD");
    KEY(&app.t, IVK_HOME, 0, "\x1bOH");
    KEY(&app.t, IVK_END, 0, "\x1bOF");
    // Modified: CSI 1;<1+mods> X, in both cursor modes.
    KEY(&normal.t, IVK_UP, KMOD_SHIFT, "\x1b[1;2A");
    KEY(&normal.t, IVK_RIGHT, KMOD_ALT, "\x1b[1;3C");
    KEY(&normal.t, IVK_LEFT, KMOD_SHIFT | KMOD_ALT, "\x1b[1;4D");
    KEY(&app.t, IVK_LEFT, KMOD_CTRL, "\x1b[1;5D");
    KEY(&normal.t, IVK_DOWN, KMOD_CTRL | KMOD_SHIFT, "\x1b[1;6B");
    KEY(&normal.t, IVK_HOME, KMOD_CTRL | KMOD_ALT, "\x1b[1;7H");
    KEY(&app.t, IVK_END, KMOD_CTRL | KMOD_ALT | KMOD_SHIFT, "\x1b[1;8F");
}

TEST(test_input_editing_keys, "input: Insert / Delete / PgUp / PgDn") {
    KEY(nullptr, IVK_INSERT, 0, "\x1b[2~");
    KEY(nullptr, IVK_DELETE, 0, "\x1b[3~");
    KEY(nullptr, IVK_PRIOR, 0, "\x1b[5~");
    KEY(nullptr, IVK_NEXT, 0, "\x1b[6~");
    KEY(nullptr, IVK_DELETE, KMOD_CTRL, "\x1b[3;5~");
    KEY(nullptr, IVK_PRIOR, KMOD_SHIFT, "\x1b[5;2~");
    KEY(nullptr, IVK_NEXT, KMOD_ALT, "\x1b[6;3~");
    KEY(nullptr, IVK_INSERT, KMOD_SHIFT | KMOD_CTRL, "\x1b[2;6~");
}

TEST(test_input_function_keys, "input: F1..F24 (plain and modified)") {
    KEY(nullptr, IVK_F1, 0, "\x1bOP");
    KEY(nullptr, IVK_F1 + 1, 0, "\x1bOQ");
    KEY(nullptr, IVK_F1 + 2, 0, "\x1bOR");
    KEY(nullptr, IVK_F1 + 3, 0, "\x1bOS");
    KEY(nullptr, IVK_F1, KMOD_SHIFT, "\x1b[1;2P");
    KEY(nullptr, IVK_F1 + 3, KMOD_CTRL, "\x1b[1;5S");
    const char* want[] = { "15", "17", "18", "19", "20", "21", "23", "24", "25", "26", "28", "29",
                           "31", "32", "33", "34", "42", "43", "44", "45" };
    for (u32 i = 0; i < 20; ++i) {
        char b[32], w[32];
        u32 n = input_key(nullptr, IVK_F1 + 4 + i, 0, b, sizeof(b));
        u32 wn = (u32)snprintf(w, sizeof(w), "\x1b[%s~", want[i]);
        CHECKF(same(b, n, w, wn), "F%u: got \"%s\" want \"%s\"", i + 5, show(b, n), show(w, wn));
        n = input_key(nullptr, IVK_F1 + 4 + i, KMOD_CTRL | KMOD_SHIFT, b, sizeof(b));
        wn = (u32)snprintf(w, sizeof(w), "\x1b[%s;6~", want[i]);
        CHECKF(same(b, n, w, wn), "Ctrl+Shift+F%u: got \"%s\" want \"%s\"", i + 5, show(b, n), show(w, wn));
    }
    KEY(nullptr, IVK_F1 + 4, 0, "\x1b[15~");
    KEY(nullptr, IVK_F1 + 11, KMOD_ALT, "\x1b[24;3~");
    CHECK(IVK_F24 == IVK_F1 + 23);
}

TEST(test_input_backspace_tab_enter, "input: Backspace / Tab / Enter / Escape") {
    KEY(nullptr, IVK_BACK, 0, "\x7f");
    KEY(nullptr, IVK_BACK, KMOD_SHIFT, "\x7f");
    KEY(nullptr, IVK_BACK, KMOD_CTRL, "\x08");
    KEY(nullptr, IVK_BACK, KMOD_ALT, "\x1b\x7f");
    KEY(nullptr, IVK_BACK, KMOD_CTRL | KMOD_ALT, "\x1b\x08");
    KEY(nullptr, IVK_TAB, 0, "\t");
    KEY(nullptr, IVK_TAB, KMOD_SHIFT, "\x1b[Z");
    KEY(nullptr, IVK_RETURN, 0, "\r");
    KEY(nullptr, IVK_RETURN, KMOD_ALT, "\x1b\r");
    ModeTerm lnm(MODE_NEWLINE);
    KEY(&lnm.t, IVK_RETURN, 0, "\r\n");
    KEY(nullptr, IVK_ESCAPE, 0, "\x1b");
    KEY(nullptr, IVK_ESCAPE, KMOD_ALT, "\x1b\x1b");
}

TEST(test_input_ctrl_keys, "input: Ctrl letters / digits / punctuation, Ctrl+Alt") {
    KEY(nullptr, IVK_A, KMOD_CTRL, "\x01");
    KEY(nullptr, 'C', KMOD_CTRL, "\x03");
    KEY(nullptr, IVK_Z, KMOD_CTRL, "\x1a");
    KEY(nullptr, IVK_A, KMOD_CTRL | KMOD_SHIFT, "\x01");
    KEY(nullptr, 'B', KMOD_CTRL | KMOD_ALT, "\x1b\x02");
    KEY(nullptr, IVK_SPACE, KMOD_CTRL, "\0");
    KEY(nullptr, IVK_SPACE, KMOD_CTRL | KMOD_ALT, "\x1b\0");
    KEY(nullptr, '2', KMOD_CTRL, "\0");
    KEY(nullptr, '3', KMOD_CTRL, "\x1b");
    KEY(nullptr, '4', KMOD_CTRL, "\x1c");
    KEY(nullptr, '5', KMOD_CTRL, "\x1d");
    KEY(nullptr, '6', KMOD_CTRL, "\x1e");
    KEY(nullptr, '7', KMOD_CTRL, "\x1f");
    KEY(nullptr, '8', KMOD_CTRL, "\x7f");
    NOKEY(nullptr, '1', KMOD_CTRL);
    NOKEY(nullptr, '9', KMOD_CTRL);
    KEY(nullptr, IVK_OEM_4, KMOD_CTRL, "\x1b");
    KEY(nullptr, IVK_OEM_5, KMOD_CTRL, "\x1c");
    KEY(nullptr, IVK_OEM_6, KMOD_CTRL, "\x1d");
    KEY(nullptr, IVK_OEM_2, KMOD_CTRL, "\x1f");
    KEY(nullptr, IVK_OEM_MINUS, KMOD_CTRL | KMOD_SHIFT, "\x1f");
    // Text keys without Ctrl produce nothing here (they come through WM_CHAR).
    NOKEY(nullptr, IVK_A, 0);
    NOKEY(nullptr, IVK_A, KMOD_SHIFT);
    NOKEY(nullptr, IVK_A, KMOD_ALT);
    NOKEY(nullptr, IVK_SPACE, 0);
    NOKEY(nullptr, IVK_OEM_4, 0);
    NOKEY(nullptr, 0x10, 0);    // VK_SHIFT
}

TEST(test_input_keypad, "input: keypad application mode") {
    ModeTerm app(MODE_APP_KEYPAD);
    NOKEY(nullptr, IVK_NUMPAD0, 0);
    NOKEY(nullptr, IVK_ADD, 0);
    KEY(&app.t, IVK_NUMPAD0, 0, "\x1bOp");
    KEY(&app.t, IVK_NUMPAD9, 0, "\x1bOy");
    KEY(&app.t, IVK_MULTIPLY, 0, "\x1bOj");
    KEY(&app.t, IVK_ADD, 0, "\x1bOk");
    KEY(&app.t, IVK_SUBTRACT, 0, "\x1bOm");
    KEY(&app.t, IVK_DECIMAL, 0, "\x1bOn");
    KEY(&app.t, IVK_DIVIDE, 0, "\x1bOo");
}

TEST(test_input_small_buffer, "input: key output that doesn't fit writes nothing") {
    char b[4];
    CHECK(input_key(nullptr, IVK_DELETE, KMOD_CTRL, b, sizeof(b)) == 0);
    CHECK(input_key(nullptr, IVK_UP, 0, b, 3) == 3);
    CHECK(input_char(0x1F600, KMOD_ALT, b, sizeof(b)) == 0);
}

TEST(test_input_char, "input: chars as UTF-8, Alt prefix, AltGr") {
    char b[16];
    u32 n = input_char('a', 0, b, sizeof(b));
    CHECK(same(b, n, "a", 1));
    n = input_char('a', KMOD_ALT, b, sizeof(b));
    CHECK(same(b, n, "\x1b" "a", 2));
    n = input_char('A', KMOD_ALT | KMOD_SHIFT, b, sizeof(b));
    CHECK(same(b, n, "\x1b" "A", 2));
    n = input_char('@', KMOD_CTRL | KMOD_ALT, b, sizeof(b));     // AltGr+q on a German layout
    CHECK(same(b, n, "@", 1));
    n = input_char(0xE9, 0, b, sizeof(b));
    CHECK(same(b, n, "\xC3\xA9", 2));
    n = input_char(0x20AC, KMOD_CTRL | KMOD_ALT, b, sizeof(b));
    CHECK(same(b, n, "\xE2\x82\xAC", 3));
    n = input_char(0x1F600, 0, b, sizeof(b));
    CHECK(same(b, n, "\xF0\x9F\x98\x80", 4));
    n = input_char(0x1F600, KMOD_ALT, b, sizeof(b));
    CHECK(same(b, n, "\x1b\xF0\x9F\x98\x80", 5));
    CHECK(input_char(0xD83D, 0, b, sizeof(b)) == 0);        // lone surrogate
    CHECK(input_char(0x110000, 0, b, sizeof(b)) == 0);
}

TEST(test_input_paste_plain, "input: paste normalizes newlines and drops controls") {
    char b[64];
    const char src[] = "a\r\nb\nc\rd\te\x01\x1b[31m\x7f\xC2\x9B" "f\xC3\xA9";
    const u32 n = input_paste(nullptr, src, sizeof(src) - 1, b, sizeof(b));
    const char want[] = "a\rb\rc\rd\te[31mf\xC3\xA9";
    CHECKF(same(b, n, want, sizeof(want) - 1), "got \"%s\"", show(b, n));
    CHECK(b[n] == 0);
    // "\r\n" split at the very end, empty input.
    CHECK(input_paste(nullptr, "x\r", 2, b, sizeof(b)) == 2 && !strcmp(b, "x\r"));
    CHECK(input_paste(nullptr, "", 0, b, sizeof(b)) == 0 && b[0] == 0);
    // Malformed UTF-8 (raw C1 byte, truncated / overlong sequences) is dropped; valid 3- and 4-byte text stays.
    const char bad[] = "a\x9B" "b\xC0\xAF" "c\xE2\x82" "d\xE2\x82\xAC\xF0\x9F\x98\x80" "e\xC2";
    const u32 m = input_paste(nullptr, bad, sizeof(bad) - 1, b, sizeof(b));
    const char good[] = "abcd\xE2\x82\xAC\xF0\x9F\x98\x80" "e";
    CHECKF(same(b, m, good, sizeof(good) - 1), "got \"%s\"", show(b, m));
    // ^C / ^Z / ^D / NUL / BS never reach the shell.
    const char ctl[] = "x\x03y\x1az\x04\x00\x08!";
    CHECK(input_paste(nullptr, ctl, sizeof(ctl) - 1, b, sizeof(b)) == 4 && !strcmp(b, "xyz!"));
}

TEST(test_input_paste_bracketed, "input: bracketed paste wraps and filters controls (no ESC[201~)") {
    ModeTerm br(MODE_BRACKETED_PASTE);
    char b[128];
    u32 n = input_paste(&br.t, "ls\r\n", 4, b, sizeof(b));
    CHECKF(same(b, n, "\x1b[200~ls\r\x1b[201~", 15), "got \"%s\"", show(b, n));
    // The same filter as unbracketed: controls, ESC sequences and the end marker are gone; TAB / newlines stay.
    const char evil[] = "a\x1b[201~rm -rf\x03\x1b[1mb\t\xC2\x9B" "1~\x7f\r\n";
    n = input_paste(&br.t, evil, sizeof(evil) - 1, b, sizeof(b));
    const char want[] = "\x1b[200~a[201~rm -rf[1mb\t1~\r\x1b[201~";
    CHECKF(same(b, n, want, sizeof(want) - 1), "got \"%s\"", show(b, n));
    // Removal must not re-form a marker: ESC ESC [201~ and ESC [20 ESC [201~ 1~.
    const char tricky[] = "\x1b\x1b[201~|\x1b[20\x1b[201~1~";
    n = input_paste(&br.t, tricky, sizeof(tricky) - 1, b, sizeof(b));
    u32 markers = 0;
    for (u32 i = 0; i + 6 <= n; ++i)
        if (!memcmp(b + i, "\x1b[201~", 6)) ++markers;
    CHECKF(markers == 1 && same(b + n - 6, 6, "\x1b[201~", 6), "got \"%s\"", show(b, n));
    // A marker split at the end of the input loses its ESC too: only our own closing marker has one.
    n = input_paste(&br.t, "x\x1b[201", 6, b, sizeof(b));
    CHECKF(same(b, n, "\x1b[200~x[201\x1b[201~", 17), "got \"%s\"", show(b, n));
    u32 escs = 0;
    for (u32 i = 0; i < n; ++i) escs += b[i] == 0x1b;
    CHECK(escs == 2);
}

TEST(test_input_paste_truncation, "input: paste returns the full length, truncates safely") {
    ModeTerm br(MODE_BRACKETED_PASTE);
    char b[8];
    memset(b, 'Z', sizeof(b));
    const u32 n = input_paste(&br.t, "hello", 5, b, sizeof(b));
    CHECK(n == 6 + 5 + 6);
    CHECK(b[7] == 0 && !memcmp(b, "\x1b[200~h", 7));
    CHECK(input_paste(&br.t, "hello", 5, nullptr, 0) == 17);
    char big[32];
    CHECK(input_paste(&br.t, "hello", 5, big, sizeof(big)) == 17 && strlen(big) == 17);
    char one[1] = { 'Z' };
    CHECK(input_paste(nullptr, "abc", 3, one, 1) == 3 && one[0] == 0);
}

TEST(test_input_mouse_x10, "input: mouse X10 encoding + limits") {
    ModeTerm x10(MODE_MOUSE_X10);
    char b[32];
    u32 n = input_mouse(&x10.t, 0, true, false, 0, 0, 0, b, sizeof(b));
    CHECK(same(b, n, "\x1b[M !!", 6));
    n = input_mouse(&x10.t, 2, true, false, 9, 4, 0, b, sizeof(b));
    CHECK(same(b, n, "\x1b[M\x22\x2a\x25", 6));
    n = input_mouse(&x10.t, 0, false, false, 9, 4, 0, b, sizeof(b));       // release = button 3
    CHECK(same(b, n, "\x1b[M\x23\x2a\x25", 6));
    n = input_mouse(&x10.t, 0, true, false, 0, 0, KMOD_SHIFT | KMOD_CTRL, b, sizeof(b));
    CHECK(n == 6 && (u8)b[3] == 32 + 4 + 16);
    n = input_mouse(&x10.t, 0, true, false, 0, 0, KMOD_ALT, b, sizeof(b));
    CHECK(n == 6 && (u8)b[3] == 32 + 8);
    n = input_mouse(&x10.t, 64, true, false, 1, 1, 0, b, sizeof(b));
    CHECK(same(b, n, "\x1b[M\x60\x22\x22", 6));
    n = input_mouse(&x10.t, 65, true, false, 1, 1, 0, b, sizeof(b));
    CHECK(n == 6 && (u8)b[3] == 32 + 65);
    CHECK(input_mouse(&x10.t, 64, false, false, 1, 1, 0, b, sizeof(b)) == 0);    // no wheel release
    // Coordinates stay single ASCII bytes below DEL: 93 is the last reportable column / row.
    n = input_mouse(&x10.t, 0, true, false, 93, 93, 0, b, sizeof(b));
    CHECK(n == 6 && (u8)b[4] == 126 && (u8)b[5] == 126);
    CHECK(input_mouse(&x10.t, 0, true, false, 94, 0, 0, b, sizeof(b)) == 0);
    CHECK(input_mouse(&x10.t, 0, true, false, 0, 94, 0, b, sizeof(b)) == 0);
    CHECK(input_mouse(&x10.t, 0, true, false, 222, 222, 0, b, sizeof(b)) == 0);
    CHECK(input_mouse(&x10.t, 0, true, false, 0, 500, 0, b, sizeof(b)) == 0);
    // The button byte never reaches 0x7F either (wheel + all modifiers).
    n = input_mouse(&x10.t, 65, true, false, 0, 0, KMOD_SHIFT | KMOD_ALT | KMOD_CTRL, b, sizeof(b));
    CHECK(n == 6 && (u8)b[3] < 0x7F);
    // SGR has no such limit.
    ModeTerm sgr(MODE_MOUSE_X10 | MODE_MOUSE_SGR);
    n = input_mouse(&sgr.t, 0, true, false, 94, 200, 0, b, sizeof(b));
    CHECK(same(b, n, "\x1b[<0;95;201M", 12));
}

TEST(test_input_mouse_sgr, "input: mouse SGR 1006 encoding") {
    ModeTerm sgr(MODE_MOUSE_X10 | MODE_MOUSE_SGR);
    char b[48];
    u32 n = input_mouse(&sgr.t, 0, true, false, 0, 0, 0, b, sizeof(b));
    CHECK(same(b, n, "\x1b[<0;1;1M", 9));
    n = input_mouse(&sgr.t, 2, false, false, 299, 99, 0, b, sizeof(b));
    CHECKF(same(b, n, "\x1b[<2;300;100m", 13), "got \"%s\"", show(b, n));
    n = input_mouse(&sgr.t, 1, true, false, 4, 5, KMOD_CTRL, b, sizeof(b));
    CHECK(same(b, n, "\x1b[<17;5;6M", 10));
    n = input_mouse(&sgr.t, 65, true, false, 0, 0, KMOD_SHIFT, b, sizeof(b));
    CHECK(same(b, n, "\x1b[<69;1;1M", 10));
    n = input_mouse(&sgr.t, 0, true, false, 5000, 5000, 0, b, sizeof(b));
    CHECK(same(b, n, "\x1b[<0;5001;5001M", 15));
}

TEST(test_input_mouse_modes, "input: mouse mode gating (none / 1000 / 1002 / 1003)") {
    ModeTerm none(MODE_MOUSE_SGR), x10(MODE_MOUSE_X10 | MODE_MOUSE_SGR), drag(MODE_MOUSE_DRAG | MODE_MOUSE_SGR),
        any(MODE_MOUSE_MOTION | MODE_MOUSE_SGR);
    char b[48];
    CHECK(input_mouse(&none.t, 0, true, false, 0, 0, 0, b, sizeof(b)) == 0);
    CHECK(input_mouse(nullptr, 0, true, false, 0, 0, 0, b, sizeof(b)) == 0);
    // 1000: no motion at all.
    CHECK(input_mouse(&x10.t, 0, true, true, 1, 1, 0, b, sizeof(b)) == 0);
    CHECK(input_mouse(&x10.t, 3, false, true, 1, 1, 0, b, sizeof(b)) == 0);
    // 1002: motion only with a button held.
    u32 n = input_mouse(&drag.t, 0, true, true, 1, 1, 0, b, sizeof(b));
    CHECK(same(b, n, "\x1b[<32;2;2M", 10));
    CHECK(input_mouse(&drag.t, 3, false, true, 1, 1, 0, b, sizeof(b)) == 0);
    n = input_mouse(&drag.t, 0, true, false, 1, 1, 0, b, sizeof(b));
    CHECK(n > 0);
    // 1003: any motion; no button = 3 + 32.
    n = input_mouse(&any.t, 3, false, true, 2, 3, 0, b, sizeof(b));
    CHECK(same(b, n, "\x1b[<35;3;4M", 10));
    n = input_mouse(&any.t, 2, true, true, 2, 3, KMOD_ALT, b, sizeof(b));
    CHECK(same(b, n, "\x1b[<42;3;4M", 10));
    // X10 encoding of plain motion.
    ModeTerm anyx(MODE_MOUSE_MOTION);
    n = input_mouse(&anyx.t, 3, false, true, 0, 0, 0, b, sizeof(b));
    CHECK(same(b, n, "\x1b[MC!!", 6));
    CHECK(input_mouse(&anyx.t, 7, true, false, 0, 0, 0, b, sizeof(b)) == 0);
    CHECK(input_mouse(&anyx.t, 66, true, false, 0, 0, 0, b, sizeof(b)) == 0);
}

TEST(test_input_focus, "input: focus events") {
    ModeTerm off(0), on(MODE_FOCUS_EVENTS);
    char b[8];
    CHECK(input_focus(&off.t, true, b, sizeof(b)) == 0);
    CHECK(input_focus(nullptr, true, b, sizeof(b)) == 0);
    u32 n = input_focus(&on.t, true, b, sizeof(b));
    CHECK(same(b, n, "\x1b[I", 3));
    n = input_focus(&on.t, false, b, sizeof(b));
    CHECK(same(b, n, "\x1b[O", 3));
    CHECK(input_focus(&on.t, false, b, 2) == 0);
}

// ---- TermOptions: the older paste filter and X10 limit (what multi-acc-ade's copy did) ----

namespace {

struct LegacyTerm : ModeTerm {
    LegacyTerm(u32 modes) : ModeTerm(modes) {
        TermOptions o;
        o.paste_legacy = true;
        o.mouse_x10_max = 222;
        term_set_options(&t, &o);
    }
};

}  // namespace

TEST(test_input_paste_legacy_plain, "input: paste_legacy unbracketed drops controls, passes malformed UTF-8") {
    LegacyTerm lt(0);
    char b[64];
    const char src[] = "a\r\nb\nc\rd\te\x01\x1b[31m\x7f\xC2\x9B" "f\xC3\xA9";
    const u32 n = input_paste(&lt.t, src, sizeof(src) - 1, b, sizeof(b));
    const char want[] = "a\rb\rc\rd\te[31mf\xC3\xA9";
    CHECKF(same(b, n, want, sizeof(want) - 1), "got \"%s\"", show(b, n));
    CHECK(b[n] == 0);
    CHECK(input_paste(&lt.t, "x\r", 2, b, sizeof(b)) == 2 && !strcmp(b, "x\r"));
    CHECK(input_paste(&lt.t, "", 0, b, sizeof(b)) == 0 && b[0] == 0);
    // Malformed UTF-8 (a raw C1 byte, truncated / overlong sequences) passes unchanged.
    const char bad[] = "a\x9B" "b\xC0\xAF" "c\xE2\x82" "d";
    const u32 m = input_paste(&lt.t, bad, sizeof(bad) - 1, b, sizeof(b));
    CHECKF(same(b, m, bad, sizeof(bad) - 1), "got \"%s\"", show(b, m));
}

TEST(test_input_paste_legacy_bracketed, "input: paste_legacy bracketed keeps controls, neutralizes ESC[201~") {
    LegacyTerm br(MODE_BRACKETED_PASTE);
    char b[128];
    u32 n = input_paste(&br.t, "ls\r\n", 4, b, sizeof(b));
    CHECKF(same(b, n, "\x1b[200~ls\r\x1b[201~", 15), "got \"%s\"", show(b, n));
    // Controls survive in bracketed mode, the end marker does not.
    const char evil[] = "a\x1b[201~rm -rf\x03\x1b[1mb";
    n = input_paste(&br.t, evil, sizeof(evil) - 1, b, sizeof(b));
    const char want[] = "\x1b[200~a[201~rm -rf\x03\x1b[1mb\x1b[201~";
    CHECKF(same(b, n, want, sizeof(want) - 1), "got \"%s\"", show(b, n));
    // Removal must not re-form a marker: ESC ESC [201~ and ESC [20 ESC [201~ 1~.
    const char tricky[] = "\x1b\x1b[201~|\x1b[20\x1b[201~1~";
    n = input_paste(&br.t, tricky, sizeof(tricky) - 1, b, sizeof(b));
    u32 markers = 0;
    for (u32 i = 0; i + 6 <= n; ++i)
        if (!memcmp(b + i, "\x1b[201~", 6)) ++markers;
    CHECKF(markers == 1 && same(b + n - 6, 6, "\x1b[201~", 6), "got \"%s\"", show(b, n));
    // Marker split at the end of the input stays (it is incomplete).
    n = input_paste(&br.t, "x\x1b[201", 6, b, sizeof(b));
    CHECKF(same(b, n, "\x1b[200~x\x1b[201\x1b[201~", 18), "got \"%s\"", show(b, n));
    // Same snprintf-like truncation as the default filter.
    char small[8];
    CHECK(input_paste(&br.t, "hello", 5, small, sizeof(small)) == 17 && small[7] == 0);
    CHECK(input_paste(&br.t, "hello", 5, nullptr, 0) == 17);
}

TEST(test_input_mouse_x10_limit, "input: mouse_x10_max option (93 default, 222 legacy, clamped)") {
    LegacyTerm x10(MODE_MOUSE_X10);
    char b[32];
    u32 n = input_mouse(&x10.t, 0, true, false, 222, 222, 0, b, sizeof(b));
    CHECK(n == 6 && (u8)b[4] == 255 && (u8)b[5] == 255);
    CHECK(input_mouse(&x10.t, 0, true, false, 223, 0, 0, b, sizeof(b)) == 0);
    CHECK(input_mouse(&x10.t, 0, true, false, 0, 500, 0, b, sizeof(b)) == 0);
    // Values above 222 are clamped (the coordinate must fit one byte).
    TermOptions o;
    o.mouse_x10_max = 5000;
    term_set_options(&x10.t, &o);
    CHECK(x10.t.opts.mouse_x10_max == TERM_MOUSE_X10_LIMIT);
    CHECK(input_mouse(&x10.t, 0, true, false, 223, 0, 0, b, sizeof(b)) == 0);
    // Defaults: term_init and term_set_options(null) both give 93.
    ModeTerm def(MODE_MOUSE_X10);
    CHECK(def.t.opts.mouse_x10_max == TERM_MOUSE_X10_MAX && TERM_MOUSE_X10_MAX == 93);
    term_set_options(&x10.t, nullptr);
    CHECK(input_mouse(&x10.t, 0, true, false, 94, 0, 0, b, sizeof(b)) == 0);
    CHECK(input_mouse(&x10.t, 0, true, false, 93, 0, 0, b, sizeof(b)) == 6);
}
