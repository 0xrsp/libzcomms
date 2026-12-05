// More zc_ui tests: edge cases of the headless pieces (colours, chords, placement maths, wake-ups, win_style
// helpers, fonts, gfx bookkeeping), the clipboard (snapshot + restore of the user's clipboard), hidden-window
// helpers (placement, icons, WM_DPICHANGED pointers, capture) and the dialogs' option handling with the dialog
// window blocked by a CBT hook (nothing is ever shown).
#include "zc/test.h"
#include "zc/capture.h"
#include "zc/chord.h"
#include "zc/clipboard.h"
#include "zc/colors.h"
#include "zc/dialogs.h"
#include "zc/fonts.h"
#include "zc/gfx.h"
#include "zc/placement.h"
#include "zc/timer.h"
#include "zc/wake.h"
#include "zc/win_style.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <crtdbg.h>
#include <initializer_list>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool near_eq(f32 a, f32 b, f32 eps = 1e-5f) { return fabsf(a - b) <= eps; }

// ---- hidden windows ------------------------------------------------------------------------------------

static LRESULT WINAPI more_wnd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) { return DefWindowProcW(h, m, wp, lp); }

static const wchar_t* more_class() {
    static ATOM atom = 0;
    if (!atom) {
        WNDCLASSEXW wc = { sizeof(wc) };
        wc.lpfnWndProc = more_wnd_proc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = L"zc-ui-more-window";
        atom = RegisterClassExW(&wc);
    }
    return L"zc-ui-more-window";
}

// Never shown: a WS_POPUP tool window (screen = workspace coordinates) without WS_VISIBLE, off the screen.
static HWND hidden_window(i32 w = 64, i32 h = 48) {
    return CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, more_class(), L"zc test", WS_POPUP, -10000, -10000, w, h, nullptr,
                           nullptr, GetModuleHandleW(nullptr), nullptr);
}

static bool rect_is(HWND h, i32 l, i32 t, i32 r, i32 b) {
    RECT rc = {};
    return GetWindowRect(h, &rc) && rc.left == l && rc.top == t && rc.right == r && rc.bottom == b;
}

// ---- colours -------------------------------------------------------------------------------------------

TEST(test_colors_every_byte, "ui: colors rgb / rgb3 / to_colorref, every byte") {
    for (u32 k = 0; k < 256; ++k) {
        const f32 v = k / 255.0f;
        const ImVec4 r = rgb(k << 16), g = rgb(k << 8), b = rgb(k);
        CHECKF(r.x == v && r.y == 0.0f && r.z == 0.0f && r.w == 1.0f, "red %u", k);
        CHECKF(g.y == v && g.x == 0.0f && g.z == 0.0f, "green %u", k);
        CHECKF(b.z == v && b.x == 0.0f && b.y == 0.0f, "blue %u", k);
        f32 c3[3];
        rgb3(k * 0x010101u, c3);
        CHECK(c3[0] == v && c3[1] == v && c3[2] == v);
        // Every byte survives rgb → COLORREF exactly.
        CHECKF(to_colorref(c3) == RGB(k, k, k), "colorref %u -> %06x", k, to_colorref(c3));
        rgb3(k << 16, c3);
        CHECK(to_colorref(c3) == RGB(k, 0, 0));
    }
    // Bits above 0xFFFFFF are ignored; alpha passes through as given.
    const ImVec4 hi = rgb(0xFF123456u, 0.25f), lo = rgb(0x123456u, 0.25f);
    CHECK(hi.x == lo.x && hi.y == lo.y && hi.z == lo.z && hi.w == 0.25f);
    CHECK(rgb(0, 2.0f).w == 2.0f);
    // Channel order: COLORREF is 0x00BBGGRR.
    const f32 red[3] = { 1, 0, 0 }, blue[3] = { 0, 0, 1 };
    CHECK(to_colorref(red) == 0x0000FFu && to_colorref(blue) == 0xFF0000u);
    // Rounding near the ends; tiny / negative zero / denormal values are 0.
    const f32 near1[3] = { 0.9999999f, 0.998f, 1e-30f };
    CHECK(to_colorref(near1) == RGB(255, 254, 0));
    const f32 zeros[3] = { -0.0f, 1e-45f, -1e-45f };
    CHECK(to_colorref(zeros) == 0);
    const f32 nans[3] = { -NAN, NAN, -INFINITY };
    CHECK(to_colorref(nans) == 0);
}

TEST(test_colors_maths, "ui: colors mix / luminance / contrast properties") {
    const ImVec4 a(0.2f, 0.4f, 0.6f, 0.8f), b(1.0f, 0.0f, 0.5f, 0.0f);
    const ImVec4 q = mix(a, b, 0.25f);
    CHECK(near_eq(q.x, 0.4f) && near_eq(q.y, 0.3f) && near_eq(q.z, 0.575f) && near_eq(q.w, 0.6f));
    const ImVec4 e = mix(a, b, 2.0f);        // extrapolates (no clamp), like the apps' theme_mix
    CHECK(near_eq(e.x, 1.8f) && near_eq(e.y, -0.4f));
    constexpr ImVec4 cm = mix(ImVec4(0, 0, 0, 0), ImVec4(1, 1, 1, 1), 0.5f);
    static_assert(cm.x == 0.5f && cm.w == 0.5f, "constexpr mix");
    constexpr ImVec4 ca = alpha(ImVec4(0.1f, 0.2f, 0.3f, 1.0f), 0.0f);
    static_assert(ca.w == 0.0f && ca.z == 0.3f, "constexpr alpha");

    // Luminance: strictly increasing over the greys, 0 and 1 at the ends, continuous at the sRGB knee.
    f32 prev = -1.0f;
    for (u32 k = 0; k < 256; ++k) {
        const f32 l = luminance(rgb(k * 0x010101u));
        CHECKF(l > prev && l >= 0.0f && l <= 1.0f + 1e-6f, "grey %u: %f", k, (double)l);
        prev = l;
    }
    const f32 below = luminance(ImVec4(0.04045f, 0.04045f, 0.04045f, 1)), above = luminance(ImVec4(0.04046f, 0.04046f, 0.04046f, 1));
    CHECKF(above > below && above - below < 1e-5f, "knee %g %g", (double)below, (double)above);
    // Weights sum to 1: white is exactly the sum of the three primaries.
    const f32 sum = luminance(rgb(0xFF0000)) + luminance(rgb(0x00FF00)) + luminance(rgb(0x0000FF));
    CHECK(near_eq(sum, 1.0f));
    // Alpha is ignored.
    CHECK(luminance(rgb(0x336699, 0.0f)) == luminance(rgb(0x336699, 1.0f)));

    // Contrast: symmetric, 1..21, 1 for equal colours.
    static const u32 SAMPLES[] = { 0x000000, 0xFFFFFF, 0x777777, 0xFF0000, 0x00FF00, 0x0000FF, 0x0B57D0, 0xFFE000, 0x101010, 0xFEFEFE };
    for (u32 x : SAMPLES)
        for (u32 y : SAMPLES) {
            const f32 c1 = contrast(rgb(x), rgb(y)), c2 = contrast(rgb(y), rgb(x));
            CHECKF(c1 == c2 && c1 >= 1.0f && c1 <= 21.0f + 1e-3f, "%06x / %06x: %f", x, y, (double)c1);
            if (x == y) CHECK(near_eq(c1, 1.0f));
        }
    // contrast_pick: ties go to the first candidate; the better one wins regardless of order.
    const ImVec4 w1 = rgb(0xFFFFFF, 0.5f), w2 = rgb(0xFFFFFF, 1.0f);
    CHECK(contrast_pick(rgb(0x000000), w1, w2).w == 0.5f);
    CHECK(contrast_pick(rgb(0x000000), w2, w1).w == 1.0f);
    CHECK(contrast_pick(rgb(0x000000), rgb(0x000000), rgb(0xFFFFFF)).x == 1.0f);
    CHECK(contrast_pick(rgb(0xFFFFFF), rgb(0xFFFFFF), rgb(0x000000)).x == 0.0f);
}

// ---- chords --------------------------------------------------------------------------------------------

namespace {
struct FriendlyKey {
    int key;
    const char* name;       // key_name
    const char* imgui;      // ImGui's own name, also accepted by chord_parse
};
}  // namespace

static const FriendlyKey FRIENDLY[] = {
    { ImGuiKey_LeftArrow, "Left", "LeftArrow" },         { ImGuiKey_RightArrow, "Right", "RightArrow" },
    { ImGuiKey_UpArrow, "Up", "UpArrow" },               { ImGuiKey_DownArrow, "Down", "DownArrow" },
    { ImGuiKey_Escape, "Esc", "Escape" },                { ImGuiKey_Equal, "=", "Equal" },
    { ImGuiKey_Minus, "-", "Minus" },                    { ImGuiKey_Comma, ",", "Comma" },
    { ImGuiKey_Semicolon, ";", "Semicolon" },            { ImGuiKey_Slash, "/", "Slash" },
    { ImGuiKey_GraveAccent, "`", "GraveAccent" },        { ImGuiKey_KeypadAdd, "Num+", "KeypadAdd" },
    { ImGuiKey_KeypadSubtract, "Num-", "KeypadSubtract" }, { ImGuiKey_KeypadMultiply, "Num*", "KeypadMultiply" },
    { ImGuiKey_Keypad0, "Num0", "Keypad0" },             { ImGuiKey_KeypadEnter, "NumEnter", "KeypadEnter" },
    { ImGuiKey_PageUp, "PageUp", "PageUp" },             { ImGuiKey_PageDown, "PageDown", "PageDown" },
};

TEST(test_chord_key_names, "ui: chord key names (friendly table, ImGui names, out of range)") {
    for (const FriendlyKey& f : FRIENDLY) {
        CHECKF(!strcmp(key_name(f.key), f.name), "key %d: %s", f.key, key_name(f.key));
        CHECKF(chord_parse(f.name) == f.key, "%s", f.name);
        CHECKF(chord_parse(f.imgui) == f.key, "%s", f.imgui);
        char upper[32];
        strcpy_s(upper, f.imgui);
        _strupr_s(upper);
        CHECKF(chord_parse(upper) == f.key, "%s", upper);
    }
    // No friendly name: ImGui's.
    CHECK(!strcmp(key_name(ImGuiKey_Period), "Period") && !strcmp(key_name(ImGuiKey_Keypad1), "Keypad1"));
    CHECK(!strcmp(key_name(ImGuiKey_F24), "F24") && !strcmp(key_name(ImGuiKey_Apostrophe), "Apostrophe"));
    CHECK(!strcmp(key_name(ImGuiKey_Tab), "Tab") && !strcmp(key_name(ImGuiKey_0), "0"));
    // Not a named key: "" (never ImGui's "None" / "Unknown", never an out-of-bounds table read).
    static const int BAD[] = { ImGuiKey_None, -1, 1, ImGuiKey_NamedKey_BEGIN - 1, ImGuiKey_NamedKey_END, ImGuiKey_NamedKey_END + 1,
                               ImGuiMod_Ctrl, ImGuiMod_Ctrl | ImGuiKey_A, 0x7FFFFFFF, (int)0x80000000 };
    for (int k : BAD) CHECKF(key_name(k)[0] == 0, "key 0x%x: %s", k, key_name(k));

    // Every named key has a non-empty name, unique case-insensitively among both name sets (so parsing is exact).
    for (int a = ImGuiKey_NamedKey_BEGIN; a < ImGuiKey_NamedKey_END; ++a) {
        CHECKF(key_name(a)[0] != 0, "key %d has no name", a);
        for (int b = ImGuiKey_NamedKey_BEGIN; b < ImGuiKey_NamedKey_END; ++b) {
            if (a == b) continue;
            CHECKF(_stricmp(key_name(a), key_name(b)) != 0, "%d / %d: %s", a, b, key_name(a));
            CHECKF(_stricmp(key_name(a), ImGui::GetKeyName((ImGuiKey)b)) != 0, "%d / %d: %s", a, b, key_name(a));
        }
    }
}

TEST(test_chord_modifiers, "ui: chord modifiers, order, case, Super") {
    char buf[64];
    static const struct {
        int mods;
        const char* text;
    } NAMES[] = {
        { 0, "K" },
        { ImGuiMod_Ctrl, "Ctrl+K" },
        { ImGuiMod_Shift, "Shift+K" },
        { ImGuiMod_Alt, "Alt+K" },
        { ImGuiMod_Ctrl | ImGuiMod_Shift, "Ctrl+Shift+K" },
        { ImGuiMod_Ctrl | ImGuiMod_Alt, "Ctrl+Alt+K" },
        { ImGuiMod_Shift | ImGuiMod_Alt, "Shift+Alt+K" },
        { ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiMod_Alt, "Ctrl+Shift+Alt+K" },
    };
    for (const auto& n : NAMES) {
        CHECKF(!strcmp(chord_name(n.mods | ImGuiKey_K, buf, sizeof(buf)), n.text), "%s", buf);
        // Super is never shown (and so never parsed back).
        CHECKF(!strcmp(chord_name(n.mods | ImGuiMod_Super | ImGuiKey_K, buf, sizeof(buf)), n.text), "%s", buf);
        CHECK(chord_parse(n.text) == (n.mods | ImGuiKey_K));
    }
    // Any modifier order, any case; a repeated modifier is accepted once.
    static const char* const ORDERS[] = { "Ctrl+Shift+Alt+F12", "Ctrl+Alt+Shift+F12", "Shift+Ctrl+Alt+F12", "Shift+Alt+Ctrl+F12",
                                          "Alt+Ctrl+Shift+F12", "Alt+Shift+Ctrl+F12", "CTRL+SHIFT+ALT+f12", "cTrL+sHiFt+aLt+F12",
                                          "Ctrl+Ctrl+Shift+Alt+Alt+F12" };
    for (const char* s : ORDERS)
        CHECKF(chord_parse(s) == (ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiMod_Alt | ImGuiKey_F12), "%s", s);
    CHECK(chord_parse("ctrl+num+") == (ImGuiMod_Ctrl | ImGuiKey_KeypadAdd));
    CHECK(chord_parse("Alt+Num-") == (ImGuiMod_Alt | ImGuiKey_KeypadSubtract));
    CHECK(chord_parse("shift+numenter") == (ImGuiMod_Shift | ImGuiKey_KeypadEnter));
    CHECK(chord_parse("Ctrl+-") == (ImGuiMod_Ctrl | ImGuiKey_Minus));
    CHECK(chord_parse("Ctrl+=") == (ImGuiMod_Ctrl | ImGuiKey_Equal));
    CHECK(chord_parse("PAGEDOWN") == ImGuiKey_PageDown);
    CHECK(chord_parse("a") == ImGuiKey_A && chord_parse("0") == ImGuiKey_0);
    // Modifier keys themselves are keys too ("LeftCtrl"), the modifier flags are not.
    CHECK(chord_parse("Ctrl+LeftShift") == (ImGuiMod_Ctrl | ImGuiKey_LeftShift));

    // Modifiers only / nothing: the prefixes, no key.
    CHECK(!strcmp(chord_name(0, buf, sizeof(buf)), ""));
    CHECK(!strcmp(chord_name(ImGuiMod_Ctrl, buf, sizeof(buf)), "Ctrl+"));
    CHECK(!strcmp(chord_name(ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiMod_Alt | ImGuiMod_Super, buf, sizeof(buf)), "Ctrl+Shift+Alt+"));
    CHECK(!strcmp(chord_name(ImGuiMod_Alt | 0x7FF, buf, sizeof(buf)), "Alt+"));      // 0x7FF: not a named key
}

TEST(test_chord_invalid, "ui: chord parse rejects malformed text") {
    static const char* const BAD[] = {
        " A", "A ", "\tA", "A\n", "Ctrl +A", "Ctrl+ A", " Ctrl+A", "Ctrl+A ",          // no trimming
        "Ctrl-A", "Ctrl_A", "Ctrl A", "CtrlA", "Ctrl", "Shift", "Alt", "Super+A", "Win+A", "Cmd+A", "Meta+A",
        "A+Ctrl", "Ctrl+A+B", "A+B", "+", "++", "+A", "Ctrl++", "Ctrl+Shift+", "Ctrl+Shift+Alt+",
        "F0", "F25", "F1F", "None", "Unknown", "Num", "Keypad", "Ctrl+\xC3\xA9", "\xFF", "Ctrl+\x01",
        "Esc\x80", "Left Arrow", "PageUp+", "Ctrl+Ctrl", "ctrl+shift+alt+ctrl+",
    };
    for (const char* s : BAD) CHECKF(chord_parse(s) == 0, "\"%s\" -> 0x%x", s, chord_parse(s));
    // Embedded NUL: the C string ends there.
    CHECK(chord_parse("Ctrl+A\0junk") == (ImGuiMod_Ctrl | ImGuiKey_A));
    // Very long text: rejected, no overread past the NUL.
    const u32 n = 100000;
    char* big = (char*)malloc(n + 1);
    CHECK(big != nullptr);
    if (big) {
        memset(big, 'A', n);
        big[n] = 0;
        CHECK(chord_parse(big) == 0);
        for (u32 i = 0; i + 5 <= n; i += 5) memcpy(big + i, "Ctrl+", 5);     // 20000 x "Ctrl+": modifiers, no key
        CHECK(chord_parse(big) == 0);
        memcpy(big + n - 1, "A", 2);
        CHECK(chord_parse(big) == 0);       // "...Ctrl+CtrlA": not a key
        free(big);
    }
}

TEST(test_chord_name_caps, "ui: chord name output buffer caps") {
    char buf[32];
    memset(buf, 'Z', sizeof(buf));
    CHECK(chord_name(ImGuiMod_Ctrl | ImGuiKey_A, buf, 0) == buf);
    for (char c : buf) CHECK(c == 'Z');                              // cap 0: untouched
    CHECK(chord_name(ImGuiMod_Ctrl | ImGuiKey_A, buf, 1) == buf && buf[0] == 0 && buf[1] == 'Z');
    memset(buf, 'Z', sizeof(buf));
    chord_name(ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_C, buf, 6);
    CHECK(!strcmp(buf, "Ctrl+") && buf[6] == 'Z');
    memset(buf, 'Z', sizeof(buf));
    chord_name(ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_C, buf, 13);  // exactly fits "Ctrl+Shift+C"
    CHECK(!strcmp(buf, "Ctrl+Shift+C") && buf[13] == 'Z');
    memset(buf, 'Z', sizeof(buf));
    chord_name(ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_C, buf, 12);
    CHECK(!strcmp(buf, "Ctrl+Shift+") && buf[12] == 'Z');
}

// ---- placement -----------------------------------------------------------------------------------------

TEST(test_placement_options, "ui: placement work share, DPI scale, centring") {
    const WinRect work = { 0, 0, 1920, 1040 };
    WinRect r;
    bool max = true;
    PlacementOptions o;
    // max_work_percent: 50 %, out of range = 100 %.
    o.max_work_percent = 50;
    CHECK(!placement_compute(nullptr, false, &o, 1.0f, &work, &r, &max) && !max);
    CHECK(r.right - r.left == 960 && r.bottom - r.top == 520);
    o.max_work_percent = 1;
    placement_compute(nullptr, false, &o, 1.0f, &work, &r, &max);
    CHECK(r.right - r.left == 19 && r.bottom - r.top == 10);
    o.default_w = 5000;
    o.default_h = 5000;
    static const i32 FULL[] = { 0, -5, 101, 100, (i32)0x80000000, 0x7FFFFFFF };
    for (i32 p : FULL) {
        o.max_work_percent = p;
        placement_compute(nullptr, false, &o, 1.0f, &work, &r, &max);
        CHECKF(r.left == 0 && r.top == 0 && r.right == 1920 && r.bottom == 1040, "percent %d", p);
    }

    // DPI scale: (0, 16] used, anything else is 1.
    o = PlacementOptions();
    o.default_w = 100;
    o.default_h = 50;
    const struct {
        f32 scale;
        i32 w, h;
    } SCALES[] = { { 16.0f, 1600, 800 }, { 0.5f, 50, 25 }, { 1.25f, 125, 62 }, { 16.01f, 100, 50 }, { -1.0f, 100, 50 },
                   { 0.0f, 100, 50 },    { -0.0f, 100, 50 }, { INFINITY, 100, 50 }, { -INFINITY, 100, 50 }, { NAN, 100, 50 },
                   { 1e-40f, 0, 0 },     { 1e30f, 100, 50 } };
    for (const auto& s : SCALES) {
        placement_compute(nullptr, false, &o, s.scale, &work, &r, &max);
        CHECKF(r.right - r.left == s.w && r.bottom - r.top == s.h, "scale %g: %dx%d", (double)s.scale, r.right - r.left,
               r.bottom - r.top);
    }

    // Centring rounds towards the top-left; negative origins (monitors left of / above the primary).
    const WinRect odd = { 0, 0, 1001, 1001 };
    placement_compute(nullptr, false, &o, 1.0f, &odd, &r, &max);
    CHECK(r.left == 450 && r.right == 550 && r.top == 475 && r.bottom == 525);
    const WinRect neg = { -1001, -501, 0, 0 };
    placement_compute(nullptr, false, &o, 1.0f, &neg, &r, &max);
    CHECK(r.left == -551 && r.right == -451 && r.top == -276 && r.bottom == -226);
    // An empty work area: an empty rect at its corner, never a negative size.
    const WinRect empty = { 10, 20, 10, 20 };
    placement_compute(nullptr, false, &o, 1.0f, &empty, &r, &max);
    CHECK(r.left == 10 && r.top == 20 && r.right == 10 && r.bottom == 20);
    // A tiny work area: the default is clamped to 90 % of it.
    const WinRect tiny = { 0, 0, 10, 10 };
    placement_compute(nullptr, false, &o, 1.0f, &tiny, &r, &max);
    CHECK(r.right - r.left == 9 && r.bottom - r.top == 9 && r.left == 0 && r.top == 0);
}

TEST(test_placement_saved_bounds, "ui: placement saved rect bounds") {
    const WinRect work = { 0, 0, 1920, 1040 };
    WinRect r;
    bool max = false;
    PlacementOptions o;     // min saved 200 x 150
    const i32 M = (1 << 24) - 1;
    const struct {
        i32 x, y, w, h;
        bool used;
    } CASES[] = {
        { 0, 0, 200, 150, true },       { 0, 0, 199, 150, false },     { 0, 0, 200, 149, false },
        { 0, 0, 65535, 65535, true },   { 0, 0, 65536, 300, false },   { 0, 0, 300, 65536, false },
        { M, M, 300, 300, true },       { -M, -M, 300, 300, true },    { M + 1, 0, 300, 300, false },
        { 0, M + 1, 300, 300, false },  { -M - 1, 0, 300, 300, false }, { 0, -M - 1, 300, 300, false },
        { 0, 0, -300, 300, false },     { 0, 0, 300, -300, false },    { (i32)0x80000000, 0, 300, 300, false },
        { 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, 0x7FFFFFFF, false },
    };
    for (const auto& c : CASES) {
        for (int m = 0; m < 2; ++m) {
            const WinPlacement s = { true, c.x, c.y, c.w, c.h, m == 1 };
            const bool used = placement_compute(&s, true, &o, 1.0f, &work, &r, &max);
            CHECKF(used == c.used, "%d,%d %dx%d", c.x, c.y, c.w, c.h);
            if (used) {
                CHECK(r.left == c.x && r.top == c.y && r.right == c.x + c.w && r.bottom == c.y + c.h && max == (m == 1));
            } else {
                CHECK(!max && r.left >= 0 && r.right <= 1920 && r.top >= 0 && r.bottom <= 1040);
            }
        }
    }
    // Negative minimums behave like 0 (any non-empty size).
    o.min_saved_w = -100;
    o.min_saved_h = -100;
    const WinPlacement one = { true, 5, 5, 1, 1, false };
    CHECK(placement_compute(&one, true, &o, 1.0f, &work, &r, &max) && r.right == 6 && r.bottom == 6);
    // A huge minimum refuses everything.
    o.min_saved_w = 0x7FFFFFFF;
    const WinPlacement big = { true, 0, 0, 65535, 65535, false };
    CHECK(!placement_compute(&big, true, &o, 1.0f, &work, &r, &max));
}

TEST(test_placement_initial_rect, "ui: placement initial_rect against the real monitors") {
    RECT wa = {};
    CHECK(SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0));
    WinRect r;
    bool max = true;
    // Nothing saved: default size centred on the primary work area, at most 90 % of it.
    CHECK(!initial_rect(nullptr, nullptr, 1.0f, &r, &max) && !max);
    CHECK(r.left >= wa.left && r.top >= wa.top && r.right <= wa.right && r.bottom <= wa.bottom);
    CHECK(r.right - r.left == (1280 < (wa.right - wa.left) * 9 / 10 ? 1280 : (i32)((i64)(wa.right - wa.left) * 90 / 100)));
    // Saved on the primary monitor (it always contains the origin): used as is.
    const WinPlacement on = { true, 10, 10, 400, 300, true };
    CHECK(initial_rect(&on, nullptr, 1.0f, &r, &max) && max);
    CHECK(r.left == 10 && r.top == 10 && r.right == 410 && r.bottom == 310);
    // Far outside every monitor (but representable): default.
    const WinPlacement off = { true, -(1 << 24) + 1, -(1 << 24) + 1, 400, 300, true };
    CHECK(!initial_rect(&off, nullptr, 1.0f, &r, &max) && !max);
    CHECK(r.left >= wa.left && r.right <= wa.right);
    // Too small for the options: default even though it is on a monitor.
    PlacementOptions o;
    o.min_saved_w = 500;
    CHECK(!initial_rect(&on, &o, 1.0f, &r, &max));
}

TEST(test_placement_windows, "ui: placement save / maximized state on hidden windows") {
    HWND h = hidden_window(300, 200);
    CHECK(h != nullptr);
    if (!h) return;
    SetWindowPos(h, nullptr, -9000, -8000, 321, 123, SWP_NOZORDER | SWP_NOACTIVATE);
    WinPlacement p = {};
    CHECK(save_placement(h, &p));
    CHECK(p.valid && p.x == -9000 && p.y == -8000 && p.w == 321 && p.h == 123 && !p.maximized);
    // The WS_MAXIMIZE style alone (IsZoomed) counts as maximized; the window stays hidden.
    SetWindowLongPtrW(h, GWL_STYLE, GetWindowLongPtrW(h, GWL_STYLE) | WS_MAXIMIZE);
    CHECK(save_placement(h, &p) && p.maximized && p.w == 321);
    SetWindowLongPtrW(h, GWL_STYLE, GetWindowLongPtrW(h, GWL_STYLE) & ~WS_MAXIMIZE);

    // show_maximized_inactive: the monitor's work area grown by the frame, maximized, still not shown.
    HMONITOR mon = MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi = { sizeof(mi) };
    CHECK(GetMonitorInfoW(mon, &mi));
    // Place on the target monitor (still hidden) so GetDpiForWindow(h) matches that monitor's DPI.
    SetWindowPos(h, nullptr, mi.rcWork.left, mi.rcWork.top, 64, 48, SWP_NOZORDER | SWP_NOACTIVATE);
    mon = MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST);
    CHECK(GetMonitorInfoW(mon, &mi));
    const UINT dpi = GetDpiForWindow(h);
    const int f = GetSystemMetricsForDpi(SM_CXFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
    show_maximized_inactive(h);
    CHECK(IsZoomed(h) && !IsWindowVisible(h));
    const UINT dpi_after = GetDpiForWindow(h);
    const int f_after = GetSystemMetricsForDpi(SM_CXFRAME, dpi_after) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi_after);
    CHECK(rect_is(h, mi.rcWork.left - f, mi.rcWork.top - f, mi.rcWork.right + f, mi.rcWork.bottom + f) ||
          rect_is(h, mi.rcWork.left - f_after, mi.rcWork.top - f_after, mi.rcWork.right + f_after, mi.rcWork.bottom + f_after));

    // A destroyed window: false, out unchanged.
    DestroyWindow(h);
    WinPlacement keep = { false, 1, 2, 3, 4, true };
    CHECK(!save_placement(h, &keep));
    CHECK(!keep.valid && keep.x == 1 && keep.h == 4 && keep.maximized);
    CHECK(!save_placement(nullptr, &keep) && !keep.valid);
}

// ---- wake ----------------------------------------------------------------------------------------------

static u32 count_posted(HWND h, u32 msg) {
    u32 n = 0;
    MSG m;
    while (PeekMessageW(&m, h, msg, msg, PM_REMOVE)) ++n;
    return n;
}

static DWORD WINAPI wake_spam_thread(void*) {
    for (int i = 0; i < 200; ++i) app_wake();
    return 0;
}

TEST(test_wake_posting, "ui: wake posting is coalesced (message-only window)") {
    HWND h = CreateWindowExW(0, more_class(), L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, GetModuleHandleW(nullptr), nullptr);
    CHECK(h != nullptr);
    if (!h) return;
    const u32 msg = 0x8000 + 37;
    wake_init(h, msg);
    CHECK(wake_message() == msg);
    count_posted(h, msg);
    app_wake();
    app_wake();
    app_wake();
    CHECK(count_posted(h, msg) == 1);
    app_wake();                         // still marked as posted: nothing new until the reset
    CHECK(count_posted(h, msg) == 0);
    wake_reset_posted();
    app_wake();
    CHECK(count_posted(h, msg) == 1);
    // Many threads at once: still one message.
    wake_reset_posted();
    HANDLE t[4] = {};
    u32 started = 0;
    for (u32 i = 0; i < 4; ++i) {
        HANDLE x = CreateThread(nullptr, 0, wake_spam_thread, nullptr, 0, nullptr);
        CHECK(x != nullptr);
        if (x) t[started++] = x;
    }
    if (started) {
        CHECK(WaitForMultipleObjects(started, t, TRUE, INFINITE) == WAIT_OBJECT_0);
        for (u32 i = 0; i < started; ++i) CloseHandle(t[i]);
    }
    CHECK(count_posted(h, msg) == 1);
    // wake_init resets the coalescing; the default message is WM_APP_WAKE.
    wake_init(h);
    static_assert(WM_APP_WAKE == WM_APP + 1, "WM_APP_WAKE");
    CHECK(wake_message() == WM_APP_WAKE);
    app_wake();
    CHECK(count_posted(h, WM_APP_WAKE) == 1 && count_posted(h, msg) == 0);
    // Detached: nothing posted.
    wake_init(nullptr);
    app_wake();
    CHECK(count_posted(h, WM_APP_WAKE) == 0);
    DestroyWindow(h);
    wake_reset_posted();
}

TEST(test_wake_deadline_edges, "ui: wake deadline / timeout edge cases") {
    wake_clear_due(1e300);
    app_wake_in(-1.0);
    wake_clear_due(timer_now());
    CHECK(wake_deadline() == 0.0);
    app_wake_in(NAN);                   // NaN delay = now
    CHECK(wake_deadline() != 0.0 && wake_due(timer_now()));
    wake_clear_due(timer_now());
    app_wake_in(INFINITY);              // never due, but a later finite one replaces it
    CHECK(wake_deadline() == INFINITY && !wake_due(1e300));
    CHECK(wake_timeout_ms(wake_deadline(), timer_now()) == INFINITE - 1);
    app_wake_in(1000.0);
    CHECK(wake_deadline() < INFINITY);
    wake_clear_due(timer_now());        // not yet passed: kept
    CHECK(wake_deadline() != 0.0);
    app_wake_in(0.0);
    wake_clear_due(timer_now());
    CHECK(wake_deadline() == 0.0 && !wake_due(1e300));

    CHECK(wake_earliest(-1.0, 5.0) == -1.0 && wake_earliest(5.0, -1.0) == -1.0);
    CHECK(wake_earliest(2.0, 2.0) == 2.0);
    CHECK(wake_earliest(0.0, INFINITY) == INFINITY && wake_earliest(INFINITY, 3.0) == 3.0);

    CHECK(wake_timeout_ms(0.0, -5.0) == INFINITE);              // 0 is "none" whatever now is
    CHECK(wake_timeout_ms(0.5, 0.25) == 250);
    CHECK(wake_timeout_ms(1.0 + 1.0 / 1024, 1.0) == 1);         // 0.98 ms: rounded up
    CHECK(wake_timeout_ms(ldexp(1.0, -40), 0.0) == 1);          // never 0 before the deadline
    CHECK(wake_timeout_ms(4294967.0, 0.0) == 4294967000u);
    CHECK(wake_timeout_ms(4294967.294, 0.0) == INFINITE - 1);   // never INFINITE for a real deadline
    CHECK(wake_timeout_ms(1e300, -1e300) == INFINITE - 1);
    CHECK(wake_timeout_ms(INFINITY, 0.0) == INFINITE - 1);
    CHECK(wake_timeout_ms(5.0, -INFINITY) == INFINITE - 1);
    CHECK(wake_timeout_ms(5.0, INFINITY) == 0);
    CHECK(wake_timeout_ms(-INFINITY, 0.0) == 0);
    CHECK(wake_timeout_ms(-1.0, 0.0) == 0);
    // NaN never sleeps forever nor converts NaN to an integer: treated as passed.
    CHECK(wake_timeout_ms(NAN, 0.0) == 0);
    CHECK(wake_timeout_ms(5.0, NAN) == 0);
}

// ---- win_style -----------------------------------------------------------------------------------------

static bool user_input_ref(u32 m, bool window_changes) {
    if ((m >= 0x200 && m <= 0x20E) || (m >= 0x100 && m <= 0x109)) return true;     // mouse, keyboard
    if (m == WM_MOUSELEAVE || m == WM_NCMOUSEMOVE || m == WM_SETFOCUS || m == WM_KILLFOCUS || m == WM_INPUTLANGCHANGE) return true;
    return window_changes && (m == WM_NCMOUSELEAVE || m == WM_NCLBUTTONDOWN || m == WM_NCLBUTTONUP || m == WM_SIZE ||
                              m == WM_ACTIVATE || m == WM_DPICHANGED || m == WM_SETTINGCHANGE);
}

TEST(test_win_style_user_input, "ui: win_style is_user_input, every message") {
    u32 plain = 0, changes = 0;
    for (u32 m = 0; m < 0x10000; ++m) {
        CHECKF(is_user_input(m) == user_input_ref(m, false), "msg 0x%x", m);
        CHECKF(is_user_input(m, true) == user_input_ref(m, true), "msg 0x%x (window changes)", m);
        plain += is_user_input(m);
        changes += is_user_input(m, true);
    }
    CHECKF(plain == 30 && changes == 37, "%u / %u", plain, changes);
    CHECK(is_user_input(WM_CHAR) && is_user_input(WM_SYSKEYDOWN) && is_user_input(WM_MOUSEHWHEEL) && is_user_input(WM_XBUTTONUP));
    CHECK(!is_user_input(0xFFFFFFFFu, true) && !is_user_input(0x10200, true));      // high bits: not a mouse message
}

TEST(test_win_style_messages, "ui: win_style keymenu / wheel / min track / theme / quiet") {
    CHECK(win_suppress_keymenu(SC_KEYMENU | 0xF, 0));           // the low 4 bits are the system's
    CHECK(win_suppress_keymenu(SC_KEYMENU, 'a'));                // Alt+letter: suppressed
    CHECK(!win_suppress_keymenu(SC_KEYMENU | 0x3, L' '));
    CHECK(!win_suppress_keymenu(SC_KEYMENU + 0x10, 0));
    CHECK(!win_suppress_keymenu(SC_MOVE, 0) && !win_suppress_keymenu(0, 0));

    CHECK(win_ctrl_wheel_steps(WM_MOUSEWHEEL, MAKEWPARAM(MK_CONTROL | MK_SHIFT, 480)) == 1);     // one step per message
    CHECK(win_ctrl_wheel_steps(WM_MOUSEWHEEL, MAKEWPARAM(MK_CONTROL, 1)) == 1);                  // high-resolution wheels
    CHECK(win_ctrl_wheel_steps(WM_MOUSEWHEEL, MAKEWPARAM(MK_CONTROL, (WORD)-1)) == -1);
    CHECK(win_ctrl_wheel_steps(WM_MOUSEWHEEL, MAKEWPARAM(MK_SHIFT, 120)) == 0);
    CHECK(win_ctrl_wheel_steps(WM_KEYDOWN, MAKEWPARAM(MK_CONTROL, 120)) == 0);

    MINMAXINFO mmi = {};
    mmi.ptMinTrackSize = { 7, 9 };
    win_min_track_size((intptr_t)&mmi, 360, 200, 1.25f);
    CHECK(mmi.ptMinTrackSize.x == 450 && mmi.ptMinTrackSize.y == 250);
    win_min_track_size((intptr_t)&mmi, 760, 480, 2.0f);
    CHECK(mmi.ptMinTrackSize.x == 1520 && mmi.ptMinTrackSize.y == 960);
    mmi.ptMinTrackSize = { 7, 9 };
    win_min_track_size((intptr_t)&mmi, 0, -5, 3.0f);            // 0 / negative: that axis is left alone
    CHECK(mmi.ptMinTrackSize.x == 7 && mmi.ptMinTrackSize.y == 9);

    CHECK(!win_is_theme_change(WM_SIZE, (intptr_t)L"ImmersiveColorSet"));
    CHECK(!win_is_theme_change(WM_SETTINGCHANGE, (intptr_t)L"ImmersiveColorSetX"));
    CHECK(!win_is_theme_change(WM_SETTINGCHANGE, (intptr_t)L""));
    CHECK(!win_is_forged_post(WM_SETTINGCHANGE) && !win_is_forged_post(WM_APP_WAKE) && !win_is_forged_post(0));

    // quiet_errors: each flag only does its part; process state restored afterwards.
    const UINT old_mode = GetErrorMode();
    quiet_errors(0);
    CHECK(GetErrorMode() == old_mode);
    quiet_errors(QUIET_SYSTEM);
    CHECK((GetErrorMode() & (SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX)) == (SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX));
    SetErrorMode(old_mode);
    const int old_err = _set_error_mode(_REPORT_ERRMODE);
    const unsigned old_abort = _set_abort_behavior(0, 0);
    quiet_errors(QUIET_ABORT);
    CHECK(_set_error_mode(_REPORT_ERRMODE) == _OUT_TO_STDERR);
    CHECK((_set_abort_behavior(0, 0) & (_WRITE_ABORT_MSG | _CALL_REPORTFAULT)) == 0);
    _set_error_mode(old_err);
    _set_abort_behavior(old_abort, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#ifdef _DEBUG
    const int old_assert = _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_REPORT_MODE);
    const _HFILE old_assert_file = _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_REPORT_FILE);
    const int old_error = _CrtSetReportMode(_CRT_ERROR, _CRTDBG_REPORT_MODE);
    const _HFILE old_error_file = _CrtSetReportFile(_CRT_ERROR, _CRTDBG_REPORT_FILE);
    quiet_errors(QUIET_CRT_REPORT);
    CHECK(_CrtSetReportMode(_CRT_ASSERT, _CRTDBG_REPORT_MODE) == (_CRTDBG_MODE_DEBUG | _CRTDBG_MODE_FILE));
    const _HFILE err_file = _CrtSetReportFile(_CRT_ERROR, _CRTDBG_REPORT_FILE);       // the CRT may store stderr's handle
    CHECK(err_file == _CRTDBG_FILE_STDERR || err_file == GetStdHandle(STD_ERROR_HANDLE));
    _CrtSetReportMode(_CRT_ASSERT, old_assert);
    _CrtSetReportFile(_CRT_ASSERT, old_assert_file);
    _CrtSetReportMode(_CRT_ERROR, old_error);
    _CrtSetReportFile(_CRT_ERROR, old_error_file);
#endif
}

TEST(test_win_style_icons, "ui: win_style per-DPI icons on a hidden window") {
    CHECK(!load_app_icon(nullptr, MAKEINTRESOURCEW(0x7FF0), SM_CXICON));
    CHECK(!load_app_icon(nullptr, L"ZC_NO_SUCH_ICON", SM_CXSMICON, 144));
    // shell32's icon 1 (the generic document icon, present in every Windows) as a resource-only module.
    HMODULE shell = LoadLibraryExW(L"shell32.dll", nullptr, LOAD_LIBRARY_AS_IMAGE_RESOURCE | LOAD_LIBRARY_AS_DATAFILE);
    CHECK(shell != nullptr);
    if (!shell) return;
    for (u32 dpi : { 96u, 144u, 192u }) {
        HICON icon = (HICON)load_app_icon(shell, MAKEINTRESOURCEW(1), SM_CXICON, dpi);
        CHECKF(icon != nullptr, "dpi %u", dpi);
        ICONINFO ii = {};
        if (icon && GetIconInfo(icon, &ii)) {
            BITMAP bm = {};
            GetObjectW(ii.hbmColor ? ii.hbmColor : ii.hbmMask, sizeof(bm), &bm);
            CHECKF(bm.bmWidth == GetSystemMetricsForDpi(SM_CXICON, dpi), "dpi %u: %ld px", dpi, bm.bmWidth);
            if (ii.hbmColor) DeleteObject(ii.hbmColor);
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
        }
        if (icon) DestroyIcon(icon);
    }
    HWND h = hidden_window();
    CHECK(h != nullptr);
    if (h) {
        WindowIcons icons = {};
        update_window_icons(h, &icons, shell, L"ZC_NO_SUCH_ICON");      // missing: nothing set
        CHECK(!icons.big_icon && !icons.small_icon);
        update_window_icons(h, &icons, shell, MAKEINTRESOURCEW(1));
        CHECK(icons.big_icon && icons.small_icon);
        CHECK((void*)SendMessageW(h, WM_GETICON, ICON_BIG, 0) == icons.big_icon);
        CHECK((void*)SendMessageW(h, WM_GETICON, ICON_SMALL, 0) == icons.small_icon);
        const void* first_big = icons.big_icon;
        update_window_icons(h, &icons, shell, MAKEINTRESOURCEW(1));     // DPI change: replaced (old one destroyed)
        CHECK(icons.big_icon && icons.big_icon != first_big);
        CHECK((void*)SendMessageW(h, WM_GETICON, ICON_BIG, 0) == icons.big_icon);
        DestroyWindow(h);
        window_icons_free(&icons);
        CHECK(!icons.big_icon && !icons.small_icon);
        window_icons_free(&icons);      // twice: no-op
    }
    FreeLibrary(shell);
}

// Two committed pages: the first read/write, the second as given (no access / guard).
static u8* two_pages(DWORD second) {
    u8* p = (u8*)VirtualAlloc(nullptr, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old = 0;
    if (p && !VirtualProtect(p + 4096, 4096, second, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return nullptr;
    }
    return p;
}

TEST(test_win_style_dpi_changed, "ui: WM_DPICHANGED suggested rects and unreadable pointers") {
    HWND h = hidden_window(200, 150);
    u8* noacc = two_pages(PAGE_NOACCESS);
    u8* guard = two_pages(PAGE_READWRITE | PAGE_GUARD);
    CHECK(h && noacc && guard);
    if (!h || !noacc || !guard) {
        if (h) DestroyWindow(h);
        if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
        if (guard) VirtualFree(guard, 0, MEM_RELEASE);
        return;
    }
    auto reset = [&] { SetWindowPos(h, nullptr, -10000, -10000, 200, 150, SWP_NOZORDER | SWP_NOACTIVATE); };

    // A sane suggested rect on a monitor (the primary contains the origin): applied; the scale is the given DPI.
    reset();
    RECT sug = { 20, 30, 20 + 300, 30 + 200 };
    CHECK(near_eq(win_dpi_changed(h, MAKEWPARAM(144, 144), (intptr_t)&sug, 1.0f), 1.5f));
    CHECK(rect_is(h, 20, 30, 320, 230));
    // On no monitor / empty / inverted / huge: the current rect scaled by new / old instead.
    // (The last one: right - left wraps around to +20 in 32 bits.)
    const RECT bad_rects[] = { { -100000, -100000, -99700, -99800 }, { 20, 30, 20, 30 }, { 300, 300, 100, 100 }, { 0, 0, 70000, 300 },
                               { 0x7FFFFFF6, 0, (LONG)0x8000000A, 100 } };
    for (const RECT& b : bad_rects) {
        reset();
        RECT copy = b;
        CHECK(near_eq(win_dpi_changed(h, MAKEWPARAM(192, 192), (intptr_t)&copy, 1.0f), 2.0f));
        CHECKF(rect_is(h, -10000, -10000, -10000 + 400, -10000 + 300), "rect %ld,%ld,%ld,%ld", b.left, b.top, b.right, b.bottom);
    }
    // Pointers that aren't readable RECTs: never dereferenced (a crash would end the test run).
    const intptr_t lps[] = { 0, 0x10, 0x1000, (intptr_t)&sug + 1, (intptr_t)(noacc + 4096 - 8), (intptr_t)(noacc + 4096),
                             (intptr_t)(guard + 4096), (intptr_t)(guard + 4096 - 4), (intptr_t)0x7FFFFFFFFFF0ll, -16 };
    for (intptr_t lp : lps) {
        reset();
        CHECK(near_eq(win_dpi_changed(h, MAKEWPARAM(192, 192), lp, 1.0f), 2.0f));
        CHECKF(rect_is(h, -10000, -10000, -9600, -9700), "lp %llx", (unsigned long long)lp);       // scaled own rect
        reset();
        CHECK(near_eq(win_dpi_changed(h, MAKEWPARAM(192, 192), lp, 1.0f, DPI_TRUST_PARAMS), 2.0f));
        CHECKF(rect_is(h, -10000, -10000, -9800, -9850), "trust lp %llx", (unsigned long long)lp);  // not moved
    }
    MEMORY_BASIC_INFORMATION mbi = {};
    CHECK(VirtualQuery(guard + 4096, &mbi, sizeof(mbi)) && (mbi.Protect & PAGE_GUARD));             // never touched
    // DPI outside 48..960: the window's own DPI.
    for (u32 dpi : { 0u, 20u, 47u, 961u, 65535u }) {
        reset();
        const UINT cur_dpi = GetDpiForWindow(h);
        const f32 own = (cur_dpi ? cur_dpi : 96u) / 96.0f;
        CHECKF(near_eq(win_dpi_changed(h, MAKEWPARAM(dpi, dpi), 0, own), own), "dpi %u", dpi);
        CHECK(rect_is(h, -10000, -10000, -9800, -9850));    // scale unchanged (new == old): same size
    }
    // Trust mode: the scale is HIWORD(wp) / 96 as given.
    CHECK(near_eq(win_dpi_changed(h, MAKEWPARAM(0, 20), 0, 1.0f, DPI_TRUST_PARAMS), 20.0f / 96.0f));
    // No usable rect and no usable old scale, or maximized: not moved.
    reset();
    win_dpi_changed(h, MAKEWPARAM(192, 192), 0, 0.0f);
    win_dpi_changed(h, MAKEWPARAM(192, 192), 0, -1.0f);
    CHECK(rect_is(h, -10000, -10000, -9800, -9850));
    SetWindowLongPtrW(h, GWL_STYLE, GetWindowLongPtrW(h, GWL_STYLE) | WS_MAXIMIZE);
    win_dpi_changed(h, MAKEWPARAM(192, 192), 0, 1.0f);
    CHECK(rect_is(h, -10000, -10000, -9800, -9850));
    DestroyWindow(h);
    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(guard, 0, MEM_RELEASE);
}

TEST(test_win_style_imgui_input, "ui: win_style ImGui input fixes") {
    // No context: every helper is a no-op.
    CHECK(ImGui::GetCurrentContext() == nullptr);
    sync_modifier_keys();
    win_clear_imgui_input();
    win_wheel_mouse_pos(nullptr, WM_MOUSEWHEEL, 0);
    win_focus_mouse_pos(nullptr);

    HWND h = hidden_window();
    CHECK(h != nullptr);
    if (!h) return;
    ImGuiContext* ctx = ImGui::CreateContext();
    ImGuiContext& g = *ctx;
    // The wheel's screen position becomes a client-area mouse position (the popup's client origin is -10000,-10000).
    win_wheel_mouse_pos(h, WM_KEYDOWN, MAKELPARAM((WORD)(i16)-9990, (WORD)(i16)-9995));
    CHECK(g.InputEventsQueue.Size == 0);
    win_wheel_mouse_pos(h, WM_MOUSEWHEEL, MAKELPARAM((WORD)(i16)-9990, (WORD)(i16)-9995));
    CHECK(g.InputEventsQueue.Size == 1);
    if (g.InputEventsQueue.Size == 1) {
        const ImGuiInputEvent& e = g.InputEventsQueue[0];
        CHECK(e.Type == ImGuiInputEventType_MousePos && e.MousePos.PosX == 10.0f && e.MousePos.PosY == 5.0f);
    }
    win_wheel_mouse_pos(h, WM_MOUSEHWHEEL, MAKELPARAM((WORD)(i16)-9970, (WORD)(i16)-9960));
    CHECK(g.InputEventsQueue.Size == 2);
    // A hidden window is never under the cursor: no focus position.
    win_focus_mouse_pos(h);
    CHECK(g.InputEventsQueue.Size == 2);
    // Focus loss: queue, keys and buttons cleared.
    ImGui::GetIO().AddKeyEvent(ImGuiKey_A, true);
    win_clear_imgui_input();
    CHECK(g.InputEventsQueue.Size == 0);

    // A modifier ImGui still holds while Win32 reports it up is released.
    auto ctrl_down = [] {
        return ((GetAsyncKeyState(VK_LCONTROL) | GetAsyncKeyState(VK_RCONTROL) | GetAsyncKeyState(VK_CONTROL)) & 0x8000) != 0;
    };
    if (!ctrl_down()) {
        ImGui::GetKeyData(ImGuiKey_LeftCtrl)->Down = true;
        ImGui::GetKeyData(ImGuiMod_Ctrl)->Down = true;
        ImGui::GetIO().KeyCtrl = true;
        sync_modifier_keys();
        if (!ctrl_down()) {
            bool left_up = false, mod_up = false;
            for (const ImGuiInputEvent& e : g.InputEventsQueue) {
                if (e.Type != ImGuiInputEventType_Key || e.Key.Down) continue;
                left_up |= e.Key.Key == ImGuiKey_LeftCtrl;
                mod_up |= e.Key.Key == ImGuiMod_Ctrl;
            }
            CHECK(left_up && mod_up);
        }
    }
    ImGui::DestroyContext(ctx);
    CHECK(ImGui::GetCurrentContext() == nullptr);
    DestroyWindow(h);
}

// ---- WM_DROPFILES limits -------------------------------------------------------------------------------

namespace {
struct DropList {
    u32 calls, count;
    char paths[8][PATH_CAP];
};
}  // namespace

static void on_drop_list(void* user, const char* const* paths, u32 count) {
    DropList* d = (DropList*)user;
    ++d->calls;
    d->count = count;
    for (u32 i = 0; i < count && i < 8; ++i) strcpy_s(d->paths[i], paths[i]);
}

// A well-formed wide DROPFILES block (what the shell builds) for `names` ('\0'-separated, ending with "\0\0").
static HGLOBAL make_wide_drop(const wchar_t* names, size_t units) {
    const size_t bytes = sizeof(DROPFILES) + units * sizeof(wchar_t);
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes);
    if (!h) return nullptr;
    u8* p = (u8*)GlobalLock(h);
    DROPFILES df = {};
    df.pFiles = sizeof(DROPFILES);
    df.fWide = TRUE;
    memcpy(p, &df, sizeof(df));
    memcpy(p + sizeof(df), names, units * sizeof(wchar_t));
    GlobalUnlock(h);
    return h;
}

TEST(test_drop_files_limits, "ui: WM_DROPFILES max_files, long paths, no callback") {
    static const wchar_t FIVE[] = L"C:\\1\0C:\\2\0C:\\3\0C:\\4\0C:\\5\0";
    DropList* d = (DropList*)calloc(1, sizeof(DropList));
    CHECK(d != nullptr);
    if (!d) return;
    // max_files caps the delivery (the block is still freed).
    CHECK(win_drop_files((uintptr_t)make_wide_drop(FIVE, ARRAY_COUNT(FIVE)), on_drop_list, d, 3) == 3);
    CHECK(d->calls == 1 && d->count == 3 && !strcmp(d->paths[2], "C:\\3"));
    // max_files 0: nothing delivered, no callback.
    *d = {};
    CHECK(win_drop_files((uintptr_t)make_wide_drop(FIVE, ARRAY_COUNT(FIVE)), on_drop_list, d, 0) == 0 && d->calls == 0);
    // No callback: still counted and freed.
    CHECK(win_drop_files((uintptr_t)make_wide_drop(FIVE, ARRAY_COUNT(FIVE)), nullptr, nullptr) == 5);
    // An empty list (just the terminator): valid, nothing delivered.
    *d = {};
    CHECK(win_drop_files((uintptr_t)make_wide_drop(L"\0", 2), on_drop_list, d) == 0 && d->calls == 0);
    // A path of PATH_CAP - 1 UTF-16 units is delivered; PATH_CAP units or more is skipped (never truncated).
    const u32 total = 2 * (PATH_CAP + 8) + 8;
    wchar_t* list = (wchar_t*)calloc(total, sizeof(wchar_t));
    CHECK(list != nullptr);
    if (list) {
        u32 at = 0;
        for (u32 len : { PATH_CAP - 1, PATH_CAP }) {
            list[at++] = L'C';
            list[at++] = L':';
            for (u32 i = 2; i < len; ++i) list[at++] = L'a';
            list[at++] = 0;
        }
        list[at++] = L'x';
        list[at++] = 0;
        list[at++] = 0;
        *d = {};
        CHECK(win_drop_files((uintptr_t)make_wide_drop(list, at), on_drop_list, d) == 2);
        CHECK(d->count == 2 && strlen(d->paths[0]) == PATH_CAP - 1 && !strcmp(d->paths[1], "x"));
        // Non-ASCII: a path whose UTF-8 form needs more than PATH_CAP bytes is skipped as well.
        at = 0;
        for (u32 i = 0; i < 1500; ++i) list[at++] = 0x00E9;     // 1500 units, 3000 UTF-8 bytes
        list[at++] = 0;
        list[at++] = L'y';
        list[at++] = 0;
        list[at++] = 0;
        *d = {};
        CHECK(win_drop_files((uintptr_t)make_wide_drop(list, at), on_drop_list, d) == 1 && !strcmp(d->paths[0], "y"));
        free(list);
    }
    free(d);
}

// ---- clipboard -----------------------------------------------------------------------------------------
// The user's clipboard is snapshotted first (HGLOBAL formats only; anything else, or a busy clipboard, skips the
// test) and restored afterwards. Raw test data carries the formats that keep it out of clipboard history / cloud
// clipboard; clipboard_set can't, so its round trips only run while clipboard history is off.

namespace {
struct ClipSnap {
    u32 count;
    UINT fmt[64];
    HGLOBAL data[64];
};
}  // namespace

static bool clip_history_on() {
    DWORD v = 0, size = sizeof(v);
    if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Clipboard", L"EnableClipboardHistory", RRF_RT_REG_DWORD, nullptr, &v,
                     &size) == ERROR_SUCCESS && v)
        return true;
    v = 0;
    size = sizeof(v);
    return RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Clipboard", L"EnableCloudClipboard", RRF_RT_REG_DWORD, nullptr, &v,
                        &size) == ERROR_SUCCESS && v;
}

static void clip_snap_free(ClipSnap* s) {
    for (u32 i = 0; i < s->count; ++i) GlobalFree(s->data[i]);
    s->count = 0;
}

// Retries open_clipboard briefly to ride out desktop clipboard watchers reacting to WM_CLIPBOARDUPDATE.
static bool clip_open_retry(HWND owner) {
    for (u32 i = 0; i < 25; ++i) {
        if (open_clipboard(owner)) return true;
        Sleep(20);
    }
    return false;
}

static bool clip_set_retry(void* owner, const char* s, u32 len) {
    for (u32 i = 0; i < 25; ++i) {
        if (clipboard_set(owner, s, len)) return true;
        Sleep(20);
    }
    return false;
}

static bool clip_snapshot(ClipSnap* s) {
    *s = {};
    if (!clip_open_retry(nullptr)) return false;
    bool ok = true;
    size_t total = 0;
    for (UINT f = EnumClipboardFormats(0); f && ok; f = EnumClipboardFormats(f)) {
        const bool handle_format = f == CF_BITMAP || f == CF_METAFILEPICT || f == CF_PALETTE || f == CF_ENHMETAFILE ||
                                   f == CF_OWNERDISPLAY || f == CF_DSPBITMAP || f == CF_DSPMETAFILEPICT || f == CF_DSPENHMETAFILE ||
                                   (f >= CF_PRIVATEFIRST && f <= CF_PRIVATELAST) || (f >= CF_GDIOBJFIRST && f <= CF_GDIOBJLAST);
        HANDLE h = handle_format || s->count == ARRAY_COUNT(s->fmt) ? nullptr : GetClipboardData(f);
        const SIZE_T n = h ? GlobalSize(h) : 0;
        const void* src = n && total + n <= 64 * MiB ? GlobalLock(h) : nullptr;
        HGLOBAL copy = src ? GlobalAlloc(GMEM_MOVEABLE, n) : nullptr;
        void* dst = copy ? GlobalLock(copy) : nullptr;
        if (dst) {
            memcpy(dst, src, n);
            GlobalUnlock(copy);
            s->fmt[s->count] = f;
            s->data[s->count++] = copy;
            total += n;
        } else {
            if (copy) GlobalFree(copy);
            ok = false;
        }
        if (src) GlobalUnlock(h);
    }
    CloseClipboard();
    if (!ok) clip_snap_free(s);
    return ok;
}

// Marks the open clipboard's content as not for clipboard history / cloud clipboard / clipboard monitors.
static void clip_mark_private() {
    static const wchar_t* const NAMES[] = { L"ExcludeClipboardContentFromMonitorProcessing", L"CanIncludeInClipboardHistory",
                                            L"CanUploadToCloudClipboard" };
    for (const wchar_t* name : NAMES) {
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sizeof(DWORD));     // DWORD 0 = "no"
        if (h && !SetClipboardData(RegisterClipboardFormatW(name), h)) GlobalFree(h);
    }
}

static bool clip_restore(ClipSnap* s) {
    if (!clip_open_retry(nullptr)) {
        clip_snap_free(s);
        return false;
    }
    EmptyClipboard();
    bool ok = true;
    for (u32 i = 0; i < s->count; ++i) {
        if (!SetClipboardData(s->fmt[i], s->data[i])) {
            GlobalFree(s->data[i]);
            ok = false;
        }
    }
    if (clip_history_on()) clip_mark_private();     // the original is already in the history: no second entry
    s->count = 0;
    CloseClipboard();
    return ok;
}

// CF_UNICODETEXT of exactly `bytes` bytes (null data: an empty clipboard), kept out of the history.
static bool clip_put_raw(const void* data, size_t bytes) {
    if (!clip_open_retry(nullptr)) return false;
    EmptyClipboard();
    bool ok = true;
    if (data) {
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes ? bytes : 1);
        void* p = h ? GlobalLock(h) : nullptr;
        if (p) {
            memcpy(p, data, bytes);
            GlobalUnlock(h);
        }
        ok = p && SetClipboardData(CF_UNICODETEXT, h);
        if (!ok && h) GlobalFree(h);
    }
    clip_mark_private();
    CloseClipboard();
    return ok;
}

static bool clip_get_is(const char* want, u32 want_len, u32 max_len = 0) {
    for (u32 i = 0; i < 25; ++i) {
        u32 len = 12345;
        bool too_large = true;
        char* s = clipboard_get(nullptr, &len, max_len, &too_large);
        if (s || len != 0 || too_large) {
            const bool ok = s && len == want_len && !memcmp(s, want, want_len) && s[len] == 0 && !too_large;
            free(s);
            return ok;
        }
        Sleep(20);
    }
    return false;
}

static bool clip_get_too_large(u32 max_len) {
    for (u32 i = 0; i < 25; ++i) {
        u32 len = 12345;
        bool too_large = false;
        char* s = clipboard_get(nullptr, &len, max_len, &too_large);
        if (s || len != 0 || too_large) {
            free(s);
            return !s && len == 0 && too_large;
        }
        Sleep(20);
    }
    return false;
}

static bool clip_get_none() {
    u32 len = 12345;
    bool too_large = true;
    char* s = clipboard_get(nullptr, &len, 0, &too_large);
    free(s);
    return !s && len == 0 && !too_large;
}

// A large mixed text: ASCII, 2-, 3- and 4-byte UTF-8. Fills w (units, NUL-terminated) and its UTF-8 in u8.
static u32 make_mixed_text(wchar_t* w, u32 units, char* u8s) {
    u32 wi = 0, bi = 0;
    for (u32 i = 0; wi + 3 < units; ++i) {
        switch (i % 4) {
            case 0: w[wi++] = (wchar_t)(L'a' + i % 26); u8s[bi++] = (char)('a' + i % 26); break;
            case 1: w[wi++] = 0x00E9; memcpy(u8s + bi, "\xC3\xA9", 2); bi += 2; break;
            case 2: w[wi++] = 0x4E2D; memcpy(u8s + bi, "\xE4\xB8\xAD", 3); bi += 3; break;
            default: w[wi++] = 0xD83D; w[wi++] = 0xDE00; memcpy(u8s + bi, "\xF0\x9F\x98\x80", 4); bi += 4; break;
        }
    }
    w[wi] = 0;
    u8s[bi] = 0;
    return bi;
}

TEST(test_clipboard_get, "ui: clipboard get (raw clipboard data, user clipboard restored)") {
    ClipSnap snap;
    if (!clip_snapshot(&snap)) {
        if (g_verbose) printf("  (skipped: the clipboard holds data that can't be restored exactly, or is busy)\n");
        return;
    }
    CHECK(clip_put_raw(nullptr, 0));
    CHECK(clip_get_none());
    u32 len = 7;
    CHECK(!clipboard_get(nullptr, &len) && len == 0);       // too_large pointer optional

    CHECK(clip_put_raw(L"hello", 12));
    CHECK(clip_get_is("hello", 5));
    CHECK(clip_get_is("hello", 5, 5));
    CHECK(clip_get_too_large(4));
    // UTF-16 → UTF-8: max_len counts UTF-8 bytes, not units.
    CHECK(clip_put_raw(L"a\xD83D\xDE00\x00E9", 10));
    CHECK(clip_get_is("a\xF0\x9F\x98\x80\xC3\xA9", 7));
    CHECK(clip_get_is("a\xF0\x9F\x98\x80\xC3\xA9", 7, 7));
    CHECK(clip_get_too_large(6));
    CHECK(clip_get_too_large(3));       // 4 units > 3: refused before converting
    {
        u32 n = 1;
        char* s = clipboard_get(nullptr, &n, 1);            // too large without the flag pointer
        CHECK(!s && n == 0);
        free(s);
    }
    // An unpaired surrogate becomes U+FFFD (the result is always valid UTF-8).
    CHECK(clip_put_raw(L"\xD800x", 6));
    CHECK(clip_get_is("\xEF\xBF\xBDx", 4));
    // Text ends at the first NUL; a block without one ends at the block's end.
    CHECK(clip_put_raw(L"ab\0cd", 12));
    CHECK(clip_get_is("ab", 2));
    CHECK(clip_put_raw(L"abcd", 8));
    {
        // (Windows itself terminates unterminated text inside its block: "abc" today.) Never read past the block.
        u32 l = 0;
        char* x = nullptr;
        for (u32 i = 0; i < 25 && !x; ++i) {
            x = clipboard_get(nullptr, &l);
            if (!x) Sleep(20);
        }
        CHECK(x && l <= 4 && l >= 3 && !memcmp(x, "abcd", l) && x[l] == 0);
        free(x);
    }
    CHECK(clip_put_raw(L"", 2));
    CHECK(clip_get_none());
    // Large: 1 Mi units of mixed text, exactly at and just over the limit.
    const u32 units = 1u << 20;
    wchar_t* w = (wchar_t*)malloc(units * sizeof(wchar_t));
    char* u = (char*)malloc((size_t)units * 4);
    CHECK(w && u);
    if (w && u) {
        const u32 n = make_mixed_text(w, units, u);
        CHECK(clip_put_raw(w, (wcslen(w) + 1) * sizeof(wchar_t)));
        CHECK(clip_get_is(u, n));
        CHECK(clip_get_is(u, n, n));
        CHECK(clip_get_too_large(n - 1));
        CHECK(clip_get_is(u, n, 0xFFFFFFFFu));
    }
    free(w);
    free(u);
    CHECK(clip_restore(&snap));
}

namespace {
struct ClipHold {
    HANDLE opened, release;
    bool ok;
};
}  // namespace

static DWORD WINAPI clip_hold_thread(void* p) {
    ClipHold* h = (ClipHold*)p;
    // Opened for a window of this thread (a null owner would count as this whole process).
    HWND w = CreateWindowExW(0, more_class(), L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, GetModuleHandleW(nullptr), nullptr);
    h->ok = w && clip_open_retry(w);
    SetEvent(h->opened);
    WaitForSingleObject(h->release, 10000);
    if (h->ok) CloseClipboard();
    if (w) DestroyWindow(w);
    return 0;
}

TEST(test_clipboard_set, "ui: clipboard set / get round trips (user clipboard restored)") {
    CHECK(!clipboard_set(nullptr, nullptr, 5));
    CHECK(!clipboard_set(nullptr, "abc", 0));
    CHECK(!clipboard_set(nullptr, "abc", 0x80000000u));
    ClipSnap snap;
    if (!clip_snapshot(&snap)) {
        if (g_verbose) printf("  (skipped: the clipboard holds data that can't be restored exactly, or is busy)\n");
        return;
    }
    // Held open by another thread: clipboard_set / clipboard_get give up after their retries.
    CHECK(clip_put_raw(L"held", 10));
    ClipHold hold = { CreateEventW(nullptr, TRUE, FALSE, nullptr), CreateEventW(nullptr, TRUE, FALSE, nullptr), false };
    HANDLE t = hold.opened && hold.release ? CreateThread(nullptr, 0, clip_hold_thread, &hold, 0, nullptr) : nullptr;
    CHECK(t != nullptr);
    if (t) {
        const bool ready = WaitForSingleObject(hold.opened, 10000) == WAIT_OBJECT_0;
        CHECK(ready);
        if (ready && hold.ok) {
            const f64 t0 = timer_now();
            CHECK(!clipboard_set(nullptr, "x", 1));
            CHECK(clip_get_none());
            CHECK(timer_now() - t0 < 5.0);
        }
        SetEvent(hold.release);
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
    }
    if (hold.opened) CloseHandle(hold.opened);
    if (hold.release) CloseHandle(hold.release);
    CHECK(clip_get_is("held", 4));      // unchanged

    if (clip_history_on()) {
        if (g_verbose) printf("  (clipboard_set round trips skipped: clipboard history is on)\n");
    } else {
        CHECK(clip_set_retry(nullptr, "hello", 5) && clip_get_is("hello", 5));
        CHECK(clip_set_retry(nullptr, "abcdef", 3) && clip_get_is("abc", 3));          // len bytes, not the NUL
        static const char U[] = "a\xF0\x9F\x98\x80\xC3\xA9\xE4\xB8\xAD z";
        CHECK(clip_set_retry(nullptr, U, sizeof(U) - 1) && clip_get_is(U, sizeof(U) - 1));
        CHECK(clip_set_retry(nullptr, "a\0b", 3) && clip_get_is("a", 1));             // read back up to the NUL
        // Invalid UTF-8 is stored with U+FFFD replacements.
        CHECK(clip_set_retry(nullptr, "\xFFz", 2) && clip_get_is("\xEF\xBF\xBDz", 4));
        // A window owner: the owner is recorded.
        HWND h = hidden_window();
        if (h) {
            CHECK(clip_set_retry(h, "owned", 5) && GetClipboardOwner() == h && clip_get_is("owned", 5));
            DestroyWindow(h);
            CHECK(clip_get_is("owned", 5));         // plain data survives the owner
        }
        // Large: 4 Mi units of mixed text.
        const u32 units = 4u << 20;
        wchar_t* w = (wchar_t*)malloc(units * sizeof(wchar_t));
        char* u = (char*)malloc((size_t)units * 4);
        if (w && u) {
            const u32 n = make_mixed_text(w, units, u);
            CHECK(clip_set_retry(nullptr, u, n) && clip_get_is(u, n));
        }
        free(w);
        free(u);
    }
    CHECK(clip_restore(&snap));
}

// ---- fonts ---------------------------------------------------------------------------------------------

TEST(test_fonts_more, "ui: fonts names, sizes, no-context paths") {
    // snap_font_size: the product is whole pixels and the size moves by at most half a pixel.
    static const f32 SCALES[] = { 0.5f, 0.75f, 1.0f, 1.25f, 1.5f, 1.75f, 2.0f, 2.25f, 2.5f, 3.0f, 3.5f, 4.0f };
    for (f32 s : SCALES)
        for (f32 size = 6.0f; size <= 48.0f; size += 0.25f) {
            const f32 snapped = snap_font_size(size, s), px = snapped * s;
            CHECKF(fabsf(px - roundf(px)) < 1e-3f && fabsf(px - size * s) <= 0.5f + 1e-3f, "%g x %g", (double)size, (double)s);
        }
    CHECK(snap_font_size(15.4f, -2.0f) == 15.0f && snap_font_size(15.6f, 0.0f) == 16.0f);

    const ImWchar ranges[] = { 0x1F300, 0x1FAFF, 0 };
    CHECK(sharp_config(false, ranges).GlyphExcludeRanges == ranges);
    CHECK(sharp_config(true, ranges).GlyphExcludeRanges == nullptr);         // merged fonts: never
    CHECK(!sharp_config(false).MergeMode && sharp_config(false).GlyphExcludeRanges == nullptr);

    // Names: bare file names under 64 units only (checked before the cache, so nothing is used up).
    wchar_t name[80];
    for (u32 i = 0; i < 64; ++i) name[i] = L'a';
    name[64] = 0;
    CHECK(!map_font(name));             // 64 units
    static const wchar_t* const REFUSED[] = { L"..", L"a..b.ttf", L"..\\x.ttf", L"x:y.ttf", L"C:", L"a/b.ttf", L"a\\b.ttf",
                                              L"\\\\server\\share\\f.ttf", L"/", L"" };
    for (const wchar_t* r : REFUSED) CHECKF(!map_font(r), "%ls", r);
    name[63] = 0;
    CHECK(!map_font(name));             // 63 units: accepted name, missing file
    CHECK(!map_font(name));

    // Argument checks that run before ImGui is touched (no context needed).
    CHECK(ImGui::GetCurrentContext() == nullptr);
    static const u8 bytes[16] = {};
    CHECK(!add_memory_font(nullptr, 100, false));
    CHECK(!add_memory_font(bytes, 0, false));
    CHECK(!add_memory_font(bytes, 0x80000000u, false));
    CHECK(!add_first_file_font(nullptr, 3, false));
    CHECK(!add_first_file_font(REFUSED, ARRAY_COUNT(REFUSED), false));
    CHECK(add_fallback_fonts(nullptr, 5) == 0);
    CHECK(add_fallback_fonts(REFUSED, ARRAY_COUNT(REFUSED)) == 0);
    CHECK(!add_embedded_font(nullptr, L"ZC_NO_SUCH_FONT"));
    CHECK(!add_embedded_font(nullptr, MAKEINTRESOURCEW(0x7FF1)));
    CHECK(!add_file_font(L"zc-no-such-font-file.ttf", false));

    u32 n = 0;
    const wchar_t* const* fb = default_fallback_fonts(&n);
    CHECK(n == 5 && !wcscmp(fb[0], L"seguisym.ttf") && !wcscmp(fb[4], L"seguiemj.ttf"));
}

static DWORD WINAPI map_consola_thread(void* out) {
    *(MappedFont**)out = map_font(L"consola.ttf");
    return 0;
}

TEST(test_fonts_atlas, "ui: fonts added to an atlas (system fonts)") {
    // Same mapping from every thread.
    MappedFont* got[4] = {};
    HANDLE t[4] = {};
    u32 started = 0;
    for (u32 i = 0; i < 4; ++i) {
        HANDLE x = CreateThread(nullptr, 0, map_consola_thread, &got[started], 0, nullptr);
        CHECK(x != nullptr);
        if (x) t[started++] = x;
    }
    if (started) {
        CHECK(WaitForMultipleObjects(started, t, TRUE, INFINITE) == WAIT_OBJECT_0);
        for (u32 i = 0; i < started; ++i) CloseHandle(t[i]);
    }
    MappedFont* consola = map_font(L"consola.ttf");
    for (u32 i = 0; i < started; ++i) CHECK(got[i] == consola);
    if (!consola) return;       // no Consolas on this system

    ImGuiContext* ctx = ImGui::CreateContext();
    ImFontAtlas* atlas = ImGui::GetIO().Fonts;
    ImFont* mono = add_mono_font();
    CHECK(mono != nullptr);
    const int fonts = atlas->Fonts.Size;
    const int sources = atlas->Sources.Size;
    // Merged: no new font, one more source; the cfg's MergeMode is overridden by `merge`.
    ImFontConfig cfg = sharp_config(false);
    CHECK(add_file_font(L"consola.ttf", true, 0.0f, &cfg) == mono);
    CHECK(atlas->Fonts.Size == fonts && atlas->Sources.Size == sources + 1);
    u32 n = 0;
    const wchar_t* const* fb = default_fallback_fonts(&n);
    bool any_fallback = false;
    wchar_t windir[MAX_PATH];
    const UINT wlen = GetSystemWindowsDirectoryW(windir, MAX_PATH);
    for (u32 i = 0; i < n && wlen > 0 && wlen < MAX_PATH; ++i) {
        wchar_t path[MAX_PATH + 80];
        if (!wcscpy_s(path, windir) && !wcscat_s(path, L"\\Fonts\\") && !wcscat_s(path, fb[i]) &&
            GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
            any_fallback = true;
            break;
        }
    }
    const u32 added = add_fallback_fonts(fb, n);
    CHECK((!any_fallback || added >= 1) && added <= n);
    CHECK(atlas->Fonts.Size == fonts && atlas->Sources.Size == (int)(sources + 1 + added));
    // Not merged: a new font, never owning the (mapped, read-only) bytes.
    cfg.MergeMode = true;
    ImFont* second = add_memory_font(consola->data, consola->size, false, 13.0f, &cfg);
    CHECK(second && second != mono && atlas->Fonts.Size == fonts + 1);
    CHECK(!atlas->Sources.back().FontDataOwnedByAtlas);
    static const wchar_t* const FIRST[] = { L"zc-no-such-font-file.ttf", L"..", L"consola.ttf" };
    CHECK(add_first_file_font(FIRST, ARRAY_COUNT(FIRST), false) != nullptr && atlas->Fonts.Size == fonts + 2);
    ImGui::DestroyContext(ctx);
}

// ---- gfx -----------------------------------------------------------------------------------------------

TEST(test_gfx_empty, "ui: gfx bookkeeping without a device") {
    Gfx g = {};
    CHECK(gfx_present(&g, 1) == E_POINTER && !g.occluded);
    g.occluded = true;
    CHECK(!gfx_occluded(&g));               // no swapchain: never occluded
    g.occluded = false;
    gfx_on_size(&g, SIZE_MAXIMIZED, MAKELPARAM(0xFFFF, 1));
    CHECK(g.resize_w == 0xFFFF && g.resize_h == 1);
    gfx_on_size(&g, SIZE_MINIMIZED, MAKELPARAM(5, 5));
    CHECK(g.resize_w == 0xFFFF);
    gfx_on_size(&g, SIZE_RESTORED, (intptr_t)0x1234567800500040ll);       // only the low 32 bits are the size
    CHECK(g.resize_w == 0x40 && g.resize_h == 0x50);
    CHECK(!gfx_apply_resize(&g) && g.resize_w == 0x40);                    // pending until there is a swapchain
    gfx_on_size(&g, SIZE_RESTORED, MAKELPARAM(0, 100));
    CHECK(g.resize_w == 0 && g.resize_h == 100 && !gfx_apply_resize(&g));
    const f32 clear[4] = { 1, 0, 0, 1 };
    gfx_clear(&g, clear);
    CHECK(!create_rtv(&g) && !g.rtv);
    release_rtv(&g);
    destroy_device(&g);
    CHECK(!g.device && !g.swapchain && !g.resize_h);
    // No window: fails and leaves *g empty.
    Gfx bad;
    memset(&bad, 0x5A, sizeof(bad));
    CHECK(!create_device(&bad, nullptr, 0));
    CHECK(!bad.device && !bad.ctx && !bad.swapchain && !bad.rtv && !bad.resize_w && !bad.occluded);
}

// ---- capture -------------------------------------------------------------------------------------------

TEST(test_capture_edges, "ui: capture argument and size checks") {
    const HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    wchar_t png[MAX_PATH], missing[MAX_PATH];
    test_temp_path(L"capture-edge.png", png, MAX_PATH);
    test_temp_path(L"no-such-dir\\x.png", missing, MAX_PATH);
    CHECK(!capture_window_png(nullptr, png));
    CHECK(!capture_window_png((void*)(uintptr_t)0x12345678, png));        // not a window
    CHECK(GetFileAttributesW(png) == INVALID_FILE_ATTRIBUTES);
    HWND h = hidden_window(1, 1);
    HWND empty = hidden_window(0, 0);
    CHECK(h && empty);
    if (h && empty) {
        CHECK(!capture_window_png(h, nullptr));
        CHECK(!capture_window_png(empty, png));                            // empty client area
        CHECK(!capture_window_png(h, missing));                           // folder missing
        CHECK(GetFileAttributesW(png) == INVALID_FILE_ATTRIBUTES);
        // An existing file is overwritten with a 1x1 PNG.
        HANDLE f = CreateFileW(png, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        DWORD wr = 0;
        static const char JUNK[4096] = { 'j', 'u', 'n', 'k' };
        WriteFile(f, JUNK, sizeof(JUNK), &wr, nullptr);
        CloseHandle(f);
        CHECK(capture_window_png(h, png));
        char path8[MAX_PATH * 3];
        WideCharToMultiByte(CP_UTF8, 0, png, -1, path8, sizeof(path8), nullptr, nullptr);
        u32 len = 0;
        char* data = test_read_file(path8, &len);
        CHECK(data && len > 8 && len < sizeof(JUNK) && !memcmp(data, "\x89PNG\r\n\x1a\n", 8));
        free(data);
        // A client area over 16384 px a side is refused before anything is allocated (child windows aren't
        // clamped to the screen).
        HWND wide = CreateWindowExW(0, more_class(), L"", WS_CHILD, 0, 0, 17000, 4, h, nullptr, GetModuleHandleW(nullptr), nullptr);
        RECT rc = {};
        if (wide && GetClientRect(wide, &rc) && rc.right > 16384) CHECK(!capture_window_png(wide, png));
        if (wide) DestroyWindow(wide);
    }
    if (h) DestroyWindow(h);
    if (empty) DestroyWindow(empty);
    if (SUCCEEDED(co)) CoUninitialize();
}

// ---- dialogs (window creation blocked) -----------------------------------------------------------------
// pick_run builds the dialog (options, filters, title, file name, start folder) and calls Show; a CBT hook on the
// calling thread refuses every window, so Show fails at once and nothing is ever shown. Checks: no crash / overrun
// for any option size, false with an empty result, guard bytes after `cap` untouched, and Show was reached.

namespace {
struct HookedPick {
    PickOptions o;
    PickFilter* filters;
    char* title;
    char* initial_dir;
    char* file_name;
    char* default_ext;
    char** filter_strs;
    u32 filter_str_count;
    char* out;
    u32 cap;
    bool ok;
    u32 blocked;        // windows the hook refused (> 0: the dialog got as far as Show)
    volatile LONG refs;
};
}  // namespace

static char* dup_str(const char* s) { return s ? _strdup(s) : nullptr; }

static void hooked_pick_release(HookedPick* hp) {
    if (InterlockedDecrement(&hp->refs) == 0) {
        free(hp->title);
        free(hp->initial_dir);
        free(hp->file_name);
        free(hp->default_ext);
        for (u32 i = 0; i < hp->filter_str_count; ++i) free(hp->filter_strs[i]);
        free(hp->filter_strs);
        free(hp->filters);
        free(hp->out);
        free(hp);
    }
}

static thread_local u32 t_blocked;

static LRESULT CALLBACK refuse_windows(int code, WPARAM wp, LPARAM lp) {
    if (code == HCBT_CREATEWND) {
        ++t_blocked;
        return 1;
    }
    return CallNextHookEx(nullptr, code, wp, lp);
}

static DWORD WINAPI hooked_pick_thread(void* p) {
    HookedPick* h = (HookedPick*)p;
    const HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    HHOOK hook = SetWindowsHookExW(WH_CBT, refuse_windows, nullptr, GetCurrentThreadId());
    t_blocked = 0;
    h->ok = hook && pick_run(&h->o, h->out, h->cap);
    h->blocked = t_blocked;
    if (hook) UnhookWindowsHookEx(hook);
    if (SUCCEEDED(co)) CoUninitialize();
    hooked_pick_release(h);
    return 0;
}

static BOOL CALLBACK close_thread_window(HWND h, LPARAM) {
    PostMessageW(h, WM_CLOSE, 0, 0);
    return TRUE;
}

// Runs pick_run on a fresh STA thread with window creation refused. False when it didn't finish in time (a dialog
// got through: it is closed). State is heap-allocated and refcounted so a timed-out worker can never UAF.
static bool hooked_pick(const PickOptions* o, char* out, u32 out_size, u32 cap, bool* ok, u32* blocked) {
    HookedPick* hp = (HookedPick*)calloc(1, sizeof(HookedPick));
    if (!hp) return false;
    hp->o = *o;
    hp->o.title = hp->title = dup_str(o->title);
    hp->o.initial_dir = hp->initial_dir = dup_str(o->initial_dir);
    hp->o.file_name = hp->file_name = dup_str(o->file_name);
    hp->o.default_ext = hp->default_ext = dup_str(o->default_ext);
    if (o->filters && o->filter_count) {
        hp->filters = (PickFilter*)calloc(o->filter_count, sizeof(PickFilter));
        hp->filter_strs = (char**)calloc((size_t)o->filter_count * 2, sizeof(char*));
        if (!hp->filters || !hp->filter_strs) {
            hp->refs = 1;
            hooked_pick_release(hp);
            return false;
        }
        for (u32 i = 0; i < o->filter_count; ++i) {
            char* name = dup_str(o->filters[i].name);
            char* spec = dup_str(o->filters[i].spec);
            hp->filter_strs[hp->filter_str_count++] = name;
            hp->filter_strs[hp->filter_str_count++] = spec;
            hp->filters[i].name = name;
            hp->filters[i].spec = spec;
        }
        hp->o.filters = hp->filters;
    } else {
        hp->o.filters = nullptr;
    }
    hp->out = (char*)malloc(out_size);
    if (!hp->out) {
        hp->refs = 1;
        hooked_pick_release(hp);
        return false;
    }
    memcpy(hp->out, out, out_size);
    hp->cap = cap;
    hp->ok = true;
    hp->refs = 2;

    DWORD tid = 0;
    HANDLE t = CreateThread(nullptr, 0, hooked_pick_thread, hp, 0, &tid);
    if (!t) {
        hp->refs = 1;
        hooked_pick_release(hp);
        return false;
    }
    const bool finished = WaitForSingleObject(t, 20000) == WAIT_OBJECT_0;
    bool joined = finished;
    if (!finished) {
        EnumThreadWindows(tid, close_thread_window, 0);
        joined = WaitForSingleObject(t, 10000) == WAIT_OBJECT_0;
    }
    CloseHandle(t);
    if (joined) {
        memcpy(out, hp->out, out_size);
        *ok = hp->ok;
        *blocked = hp->blocked;
    }
    hooked_pick_release(hp);
    return finished;
}

// `n` units of text: ASCII, or 3-byte BMP / 4-byte (surrogate pair) characters when `wide` (n counts UTF-16 units).
static char* make_text(u32 units, u32 kind) {
    char* s = (char*)malloc((size_t)units * 4 + 1);
    if (!s) return nullptr;
    u32 at = 0;
    for (u32 u = 0; u < units;) {
        if (kind == 1 && units - u >= 2) {
            memcpy(s + at, "\xF0\x9F\x98\x80", 4);
            at += 4;
            u += 2;
        } else if (kind == 2) {
            memcpy(s + at, "\xE4\xB8\xAD", 3);
            at += 3;
            ++u;
        } else {
            s[at++] = (char)('a' + u % 26);
            ++u;
        }
    }
    s[at] = 0;
    return s;
}

static void check_pick_refused(const PickOptions* o, const char* what) {
    char out[96];
    for (u32 cap : { 1u, 7u, 64u }) {
        memset(out, 0x5A, sizeof(out));
        bool ok = true;
        u32 blocked = 0;
        const bool finished = hooked_pick(o, out, sizeof(out), cap, &ok, &blocked);
        CHECKF(finished, "%s: a dialog was shown", what);
        if (!finished) continue;
        CHECKF(!ok && out[0] == 0 && blocked > 0, "%s: ok %d, blocked %u", what, ok, blocked);
        for (u32 i = cap; i < sizeof(out); ++i) CHECKF((u8)out[i] == 0x5A, "%s: byte %u written (cap %u)", what, i, cap);
    }
}

TEST(test_dialogs_options, "ui: dialogs option sizes (dialog creation refused)") {
    char out[32];
    memset(out, 0x5A, sizeof(out));
    PickOptions o;
    CHECK(!pick_run(&o, out, 0) && (u8)out[0] == 0x5A);         // cap 0: nothing written
    CHECK(!pick_run(&o, nullptr, 0));
    CHECK(!pick_run(nullptr, out, sizeof(out)) && out[0] == 0);

    for (u8 kind : { (u8)PICK_FOLDER, (u8)PICK_EXE, (u8)PICK_FILES, (u8)PICK_FILE, (u8)PICK_SAVE, (u8)200 }) {
        o = PickOptions();
        o.kind = kind;
        o.title = "Pick something";
        o.initial_dir = "C:/Windows/System32/notepad.exe";      // '/' and an existing file
        o.file_name = "name.txt";
        o.default_ext = "txt";
        static const PickFilter F[] = { { "Text", "*.txt" }, { nullptr, "*.log;*.out" }, { "Empty", "" }, { "Null", nullptr } };
        o.filters = F;
        o.filter_count = ARRAY_COUNT(F);
        char what[32];
        snprintf(what, sizeof(what), "kind %u", kind);
        check_pick_refused(&o, what);
    }

    // Filter specs around the 2048-unit cap (with NUL): ASCII, surrogate pairs, 3-byte BMP; names around 96 units.
    PickFilter filters[24];
    char* texts[48] = {};
    u32 nt = 0;
    static const u32 SPEC_UNITS[] = { 2046, 2047, 2048, 2049, 4096, 0 };
    for (u32 i = 0; i < ARRAY_COUNT(filters); ++i) {
        const u32 units = SPEC_UNITS[i % ARRAY_COUNT(SPEC_UNITS)];
        texts[nt] = make_text(units ? units : 1, i % 3);
        filters[i].spec = texts[nt++];
        texts[nt] = make_text(94 + i % 5, (i + 1) % 3);
        filters[i].name = texts[nt++];
    }
    o = PickOptions();
    o.kind = PICK_FILE;
    o.filters = filters;
    o.filter_count = ARRAY_COUNT(filters);      // more than 16: the rest are ignored
    check_pick_refused(&o, "filters at the cap");
    o.all_files = false;
    o.kind = PICK_SAVE;
    o.filter_count = 16;
    check_pick_refused(&o, "16 filters, no all files");

    // Title / file name / extension / start folder around their buffers (256 / 512 / 32 / PATH_CAP units).
    char* title = make_text(300, 1);
    char* file = make_text(512, 2);
    char* file_ok = make_text(511, 0);
    char* ext = make_text(40, 0);
    char* dir = make_text(PATH_CAP + 10, 2);
    o = PickOptions();
    o.kind = PICK_SAVE;
    o.title = title;
    o.file_name = file;
    o.default_ext = ext;
    o.initial_dir = dir;
    check_pick_refused(&o, "long strings");
    o.file_name = file_ok;
    o.initial_dir = "";
    o.title = "";
    check_pick_refused(&o, "511-unit file name");
    o.kind = PICK_FOLDER;
    char missing_dir[PATH_CAP];
    test_temp_path8("zc-no-such-folder\\sub", missing_dir, sizeof(missing_dir));
    o.initial_dir = missing_dir;
    check_pick_refused(&o, "missing start folder");
    free(title);
    free(file);
    free(file_ok);
    free(ext);
    free(dir);
    for (u32 i = 0; i < nt; ++i) free(texts[i]);
    CHECK(!folder_pick_busy());
}
