// zc_ui tests: the pieces that need no visible window (colour maths, chords, placement maths, fonts, wake
// deadlines, box glyph coverage, dialog bookkeeping) plus a hidden-window D3D11 + PNG capture check.
#include "zc/test.h"
#include "zc/box_glyphs.h"
#include "zc/capture.h"
#include "zc/chord.h"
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
#include <wincodec.h>
#include <math.h>
#include <string.h>

static bool feq(f32 a, f32 b, f32 eps = 1e-4f) { return fabsf(a - b) <= eps; }

// ---- colours -------------------------------------------------------------------------------------------

TEST(test_colors_basic, "ui: colors rgb / mix / alpha") {
    const ImVec4 c = rgb(0xFF8000, 0.5f);
    CHECK(feq(c.x, 1.0f) && feq(c.y, 128.0f / 255.0f) && feq(c.z, 0.0f) && feq(c.w, 0.5f));
    f32 out[3];
    rgb3(0x336699, out);
    CHECK(feq(out[0], 0x33 / 255.0f) && feq(out[1], 0x66 / 255.0f) && feq(out[2], 0x99 / 255.0f));
    const ImVec4 m = mix(ImVec4(0, 0, 0, 0), ImVec4(1, 0.5f, 0.25f, 1), 0.5f);
    CHECK(feq(m.x, 0.5f) && feq(m.y, 0.25f) && feq(m.z, 0.125f) && feq(m.w, 0.5f));
    const ImVec4 m0 = mix(c, ImVec4(0, 0, 0, 1), 0.0f), m1 = mix(c, ImVec4(0, 0, 0, 1), 1.0f);
    CHECK(feq(m0.x, c.x) && feq(m0.w, c.w) && feq(m1.x, 0.0f) && feq(m1.w, 1.0f));
    const ImVec4 a = alpha(c, 0.25f);
    CHECK(feq(a.x, c.x) && feq(a.y, c.y) && feq(a.w, 0.25f));
    constexpr ImVec4 k = rgb(0x0000FF);     // usable in constant expressions (static palette tables)
    static_assert(k.z == 1.0f, "constexpr rgb");
    CHECK(to_colorref(out) == RGB(0x33, 0x66, 0x99));
    // Colours from settings files: out of range saturates, NaN is 0 (no wrap-around, no UB conversion).
    const f32 wild[3] = { 1.2f, -3.0f, NAN };
    CHECK(to_colorref(wild) == RGB(0xFF, 0, 0));
    const f32 huge[3] = { 1e30f, -1e30f, INFINITY };
    CHECK(to_colorref(huge) == RGB(0xFF, 0, 0xFF));
    const f32 ends[3] = { 0.0f, 1.0f, 0.5f };
    CHECK(to_colorref(ends) == RGB(0, 0xFF, 0x80));
}

TEST(test_colors_contrast, "ui: colors luminance / contrast") {
    const ImVec4 white = rgb(0xFFFFFF), black = rgb(0x000000), mid = rgb(0x777777);
    CHECK(feq(luminance(white), 1.0f));
    CHECK(feq(luminance(black), 0.0f));
    CHECK(feq(contrast(white, black), 21.0f, 1e-3f));
    CHECK(feq(contrast(black, white), 21.0f, 1e-3f));
    CHECK(feq(contrast(mid, mid), 1.0f));
    // #777777 on white is the classic 4.48:1 (just under AA).
    const f32 cw = contrast(mid, white);
    CHECKF(cw > 4.4f && cw < 4.55f, "got %f", (double)cw);
    // Pure green is far brighter than pure blue (WCAG weights).
    CHECK(luminance(rgb(0x00FF00)) > luminance(rgb(0x0000FF)) * 5.0f);
    // Text on a filled accent: dark blue fill → white wins; yellow fill → black wins.
    const ImVec4 p1 = contrast_pick(rgb(0x0B57D0), white, black), p2 = contrast_pick(rgb(0xFFE000), white, black);
    CHECK(feq(p1.x, 1.0f) && feq(p2.x, 0.0f));
}

// ---- chords --------------------------------------------------------------------------------------------

TEST(test_chord_names, "ui: chord name / parse") {
    char buf[64];
    CHECK(!strcmp(chord_name(ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_C, buf, sizeof(buf)), "Ctrl+Shift+C"));
    CHECK(!strcmp(chord_name(ImGuiMod_Alt | ImGuiKey_LeftArrow, buf, sizeof(buf)), "Alt+Left"));
    CHECK(!strcmp(chord_name(ImGuiKey_F1, buf, sizeof(buf)), "F1"));
    CHECK(!strcmp(chord_name(ImGuiMod_Ctrl | ImGuiKey_Equal, buf, sizeof(buf)), "Ctrl+="));
    CHECK(!strcmp(chord_name(ImGuiMod_Ctrl | ImGuiKey_Slash, buf, sizeof(buf)), "Ctrl+/"));
    CHECK(!strcmp(chord_name(ImGuiKey_KeypadMultiply, buf, sizeof(buf)), "Num*"));
    CHECK(!strcmp(chord_name(ImGuiMod_Shift | ImGuiKey_Semicolon, buf, sizeof(buf)), "Shift+;"));
    CHECK(!strcmp(chord_name(ImGuiMod_Ctrl | ImGuiKey_GraveAccent, buf, sizeof(buf)), "Ctrl+`"));
    char tiny[4];
    chord_name(ImGuiMod_Ctrl | ImGuiKey_A, tiny, sizeof(tiny));
    CHECK(strlen(tiny) == 3);       // truncated, NUL-terminated

    CHECK(chord_parse("ctrl+shift+c") == (ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_C));
    CHECK(chord_parse("Alt+Left") == (ImGuiMod_Alt | ImGuiKey_LeftArrow));
    CHECK(chord_parse("Shift+Alt+Ctrl+F5") == (ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiMod_Alt | ImGuiKey_F5));
    CHECK(chord_parse("Ctrl+Slash") == (ImGuiMod_Ctrl | ImGuiKey_Slash));         // ImGui's own name
    CHECK(chord_parse("KeypadAdd") == ImGuiKey_KeypadAdd);
    CHECK(chord_parse("Esc") == ImGuiKey_Escape);
    CHECK(chord_parse("Escape") == ImGuiKey_Escape);
    CHECK(chord_parse("") == 0);
    CHECK(chord_parse("Ctrl+") == 0);
    CHECK(chord_parse("Ctrl+Bogus") == 0);
    CHECK(chord_parse("Hyper+A") == 0);
    CHECK(chord_parse(nullptr) == 0);
}

TEST(test_chord_roundtrip, "ui: chord name / parse round trip, every key") {
    static const int MODS[] = { 0, ImGuiMod_Ctrl, ImGuiMod_Shift, ImGuiMod_Alt, ImGuiMod_Ctrl | ImGuiMod_Shift,
                                ImGuiMod_Ctrl | ImGuiMod_Alt, ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiMod_Alt };
    u32 keys = 0;
    for (int k = ImGuiKey_NamedKey_BEGIN; k < ImGuiKey_NamedKey_END; ++k) {
        if (!key_name(k)[0]) continue;
        ++keys;
        for (int m : MODS) {
            char buf[64];
            const int chord = m | k;
            const int back = chord_parse(chord_name(chord, buf, sizeof(buf)));
            CHECKF(back == chord, "%s -> 0x%x, want 0x%x", buf, back, chord);
        }
    }
    CHECKF(keys > 100, "only %u named keys", keys);
}

// ---- placement -----------------------------------------------------------------------------------------

TEST(test_placement_compute, "ui: placement initial rect") {
    const WinRect work = { 0, 0, 1920, 1040 };
    WinRect r;
    bool max = true;
    PlacementOptions o;
    o.default_w = 1100;
    o.default_h = 700;

    // Nothing saved: default size centred on the work area.
    CHECK(!placement_compute(nullptr, false, &o, 1.0f, &work, &r, &max));
    CHECK(!max);
    CHECK(r.right - r.left == 1100 && r.bottom - r.top == 700);
    CHECK(r.left == (1920 - 1100) / 2 && r.top == (1040 - 700) / 2);

    // DPI scale, clamped to 90 % of the work area.
    CHECK(!placement_compute(nullptr, false, &o, 2.0f, &work, &r, &max));
    CHECK(r.right - r.left == 1920 * 9 / 10 && r.bottom - r.top == 1040 * 9 / 10);
    CHECK(!placement_compute(nullptr, false, &o, 1.5f, &work, &r, &max));
    CHECK(r.right - r.left == 1650 && r.bottom - r.top == 936);

    // Work area not at the origin (second monitor / taskbar on the left).
    const WinRect work2 = { 1920, 100, 1920 + 1280, 100 + 1000 };
    CHECK(!placement_compute(nullptr, false, &o, 1.0f, &work2, &r, &max));
    CHECK(r.left == 1920 + (1280 - 1100) / 2 && r.top == 100 + (1000 - 700) / 2);

    // Saved and on a monitor: used as is, maximized state kept.
    WinPlacement saved = { true, -1500, 50, 1400, 900, true };
    CHECK(placement_compute(&saved, true, &o, 1.0f, &work, &r, &max));
    CHECK(max && r.left == -1500 && r.top == 50 && r.right == -100 && r.bottom == 950);
    // Saved but no longer on any monitor: default.
    CHECK(!placement_compute(&saved, false, &o, 1.0f, &work, &r, &max));
    CHECK(!max && r.right - r.left == 1100);
    // Not valid / too small (default min 200 x 150) / empty: default.
    WinPlacement bad = saved;
    bad.valid = false;
    CHECK(!placement_compute(&bad, true, &o, 1.0f, &work, &r, &max));
    bad = saved;
    bad.w = 150;
    CHECK(!placement_compute(&bad, true, &o, 1.0f, &work, &r, &max));
    bad.w = 0;
    o.min_saved_w = o.min_saved_h = 0;      // peregrine / lw-github-gui: any size, but never an empty rect
    CHECK(!placement_compute(&bad, true, &o, 1.0f, &work, &r, &max));
    bad.w = 150;
    CHECK(placement_compute(&bad, true, &o, 1.0f, &work, &r, &max));

    // Defaults (null options) and an absurd scale.
    CHECK(!placement_compute(nullptr, false, nullptr, NAN, &work, &r, &max));
    CHECK(r.right - r.left == 1280 && r.bottom - r.top == 800);
}

TEST(test_placement_corrupt, "ui: placement from corrupt settings") {
    const WinRect work = { 0, 0, 1920, 1040 };
    WinRect r;
    bool max = false;
    PlacementOptions o;
    // Coordinates where x + w / y + h would overflow i32: never used, even if "on a monitor".
    WinPlacement s = { true, 0x7FFFFFF0, 10, 1000, 700, false };
    CHECK(!placement_compute(&s, true, &o, 1.0f, &work, &r, &max));
    CHECK(r.right - r.left == 1280 && r.right > r.left);
    s = { true, 10, 0x7FFFFFF0, 1000, 700, false };
    CHECK(!placement_compute(&s, true, &o, 1.0f, &work, &r, &max));
    s = { true, (i32)0x80000001, -(1 << 25), 1000, 700, false };
    CHECK(!placement_compute(&s, true, &o, 1.0f, &work, &r, &max));
    CHECK(!initial_rect(&s, &o, 1.0f, &r, &max));
    s = { true, -(1 << 20), 1 << 20, 1000, 700, false };     // far but representable: up to the monitor check
    CHECK(placement_compute(&s, true, &o, 1.0f, &work, &r, &max));
    CHECK(r.left == -(1 << 20) && r.bottom == (1 << 20) + 700);
    // A huge default size × scale is clamped to the work area (no overflowing float → int conversion).
    o.default_w = 0x7FFFFFFF;
    o.default_h = 0x7FFFFFFF;
    CHECK(!placement_compute(nullptr, false, &o, 16.0f, &work, &r, &max));
    CHECK(r.right - r.left == 1920 * 9 / 10 && r.bottom - r.top == 1040 * 9 / 10);
    o.default_w = -5;
    CHECK(!placement_compute(nullptr, false, &o, 1.0f, &work, &r, &max));
    CHECK(r.right - r.left == 0);
}

// ---- fonts / wake --------------------------------------------------------------------------------------

TEST(test_fonts, "ui: fonts map_font / snap_font_size / sharp_config") {
    CHECK(feq(snap_font_size(15.0f, 1.0f), 15.0f));
    CHECK(feq(snap_font_size(15.0f, 1.25f) * 1.25f, 19.0f));       // 18.75 → 19 px
    CHECK(feq(snap_font_size(14.0f, 1.5f) * 1.5f, 21.0f));
    CHECK(feq(snap_font_size(13.0f, 0.0f), 13.0f));
    CHECK(feq(snap_font_size(13.0f, NAN), 13.0f));
    const f32 px = snap_font_size(15.0f, 1.75f) * 1.75f;
    CHECK(feq(px, roundf(px)));

    const ImFontConfig c = sharp_config(true);
    CHECK(c.MergeMode && !c.FontDataOwnedByAtlas && c.OversampleH == 1 && c.OversampleV == 1 && c.PixelSnapH);

    CHECK(!map_font(L"..\\win.ini"));
    CHECK(!map_font(L"C:\\Windows\\Fonts\\consola.ttf"));
    CHECK(!map_font(L"sub/consola.ttf"));
    CHECK(!map_font(L""));
    CHECK(!map_font(nullptr));
    CHECK(!map_font(L"zc-no-such-font-file.ttf"));
    CHECK(!map_font(L"zc-no-such-font-file.ttf"));      // cached miss
    if (MappedFont* m = map_font(L"consola.ttf")) {     // Consolas ships with every Windows since Vista
        CHECK(m->data && m->size > 1000);
        CHECK(map_font(L"CONSOLA.TTF") == m);            // one mapping per file
        CHECK(!memcmp(m->data, "\x00\x01\x00\x00", 4));   // TrueType
    }
    u32 n = 0;
    CHECK(default_fallback_fonts(&n) && n == 5);
}

TEST(test_wake, "ui: wake deadlines") {
    CHECK(wake_earliest(0.0, 0.0) == 0.0);
    CHECK(wake_earliest(5.0, 0.0) == 5.0);
    CHECK(wake_earliest(0.0, 3.0) == 3.0);
    CHECK(wake_earliest(5.0, 3.0) == 3.0);
    CHECK(wake_timeout_ms(0.0, 10.0) == INFINITE);
    CHECK(wake_timeout_ms(9.0, 10.0) == 0);
    CHECK(wake_timeout_ms(10.0, 10.0) == 0);
    CHECK(wake_timeout_ms(10.0012, 10.0) == 2);         // rounded up: never wakes early
    CHECK(wake_timeout_ms(1e12, 0.0) != INFINITE);

    wake_init(nullptr);
    app_wake();                                         // no window: nothing posted, no crash
    const f64 now = timer_now();
    CHECK(!wake_due(now) || wake_deadline() != 0.0);
    wake_clear_due(now + 1e9);
    CHECK(wake_deadline() == 0.0);
    app_wake_in(100.0);
    app_wake_in(200.0);                                 // keeps the earlier one
    const f64 d = wake_deadline();
    CHECK(d > now + 99.0 && d < now + 101.0);
    CHECK(!wake_due(timer_now()));
    app_wake_in(-5.0);                                  // negative = now
    CHECK(wake_due(timer_now()));
    wake_clear_due(timer_now());
    CHECK(wake_deadline() == 0.0);
}

// ---- box glyphs ----------------------------------------------------------------------------------------

TEST(test_box_glyphs, "ui: box glyph coverage") {
    ImDrawListSharedData shared;
    shared.SetCircleTessellationMaxError(0.3f);
    ImDrawList dl(&shared);
    dl._SetPixelDensity(1.0f);
    u32 drawn = 0;
    for (u32 cp = 0x2400; cp < 0x2700; ++cp) {
        dl._ResetForNewFrame();
        dl.PushClipRect(ImVec2(-1000, -1000), ImVec2(1000, 1000));
        const bool covered = (cp >= 0x2500 && cp <= 0x259F);
        const bool r = box_glyph_draw(&dl, cp, 10.0f, 20.0f, 9.0f, 18.0f, IM_COL32_WHITE);
        CHECKF(r == covered, "U+%04X: %d", cp, (int)r);
        if (r) {
            ++drawn;
            // Everything stays inside its cell (diagonals: half a line width over).
            bool inside = true;
            for (const ImDrawVert& v : dl.VtxBuffer)
                if (v.pos.x < 10.0f - 2.0f || v.pos.x > 19.0f + 2.0f || v.pos.y < 20.0f - 2.0f || v.pos.y > 38.0f + 2.0f) inside = false;
            CHECKF(dl.VtxBuffer.Size > 0, "U+%04X drew nothing", cp);
            CHECKF(inside, "U+%04X outside its cell", cp);
        }
    }
    CHECK(drawn == 0xA0);
    for (u32 cp = 0xE0B0; cp <= 0xE0B3; ++cp) {
        dl._ResetForNewFrame();
        dl.PushClipRect(ImVec2(-1000, -1000), ImVec2(1000, 1000));
        CHECK(box_glyph_draw(&dl, cp, 0, 0, 9, 18, IM_COL32_WHITE) && dl.VtxBuffer.Size > 0);
    }
    dl._ResetForNewFrame();
    CHECK(!box_glyph_draw(&dl, 0xE0B4, 0, 0, 9, 18, IM_COL32_WHITE));
    CHECK(!box_glyph_draw(&dl, 'A', 0, 0, 9, 18, IM_COL32_WHITE));
    CHECK(!box_glyph_draw(&dl, 0x2500, 0, 0, 1, 18, IM_COL32_WHITE));     // cell too small: the font draws it
    dl._ClearFreeMemory();
}

// ---- dialogs / win_style -------------------------------------------------------------------------------

TEST(test_dialog_bookkeeping, "ui: dialogs ticket bookkeeping") {
    char out[16] = "x";
    CHECK(!folder_pick_busy());
    CHECK(folder_pick_poll(0, out, sizeof(out)) == PICK_NONE && out[0] == 0);
    CHECK(folder_pick_poll(12345, out, sizeof(out)) == PICK_NONE);
    folder_pick_dispatch();                             // nothing pending: no-op
    CHECK(!pick_start(nullptr));
    CHECK(!pick_run(nullptr, out, sizeof(out)));
}

TEST(test_win_style_input, "ui: win_style message helpers") {
    CHECK(is_user_input(WM_KEYDOWN) && is_user_input(WM_LBUTTONDOWN) && is_user_input(WM_KILLFOCUS));
    CHECK(!is_user_input(WM_SIZE) && is_user_input(WM_SIZE, true));
    CHECK(!is_user_input(WM_TIMER, true) && !is_user_input(WM_PAINT));
    CHECK(win_ctrl_wheel_steps(WM_MOUSEWHEEL, MAKEWPARAM(MK_CONTROL, 120)) == 1);
    CHECK(win_ctrl_wheel_steps(WM_MOUSEWHEEL, MAKEWPARAM(MK_CONTROL, (WORD)-120)) == -1);
    CHECK(win_ctrl_wheel_steps(WM_MOUSEWHEEL, MAKEWPARAM(0, 120)) == 0);
    CHECK(win_ctrl_wheel_steps(WM_MOUSEHWHEEL, MAKEWPARAM(MK_CONTROL, 120)) == 0);
    CHECK(win_suppress_keymenu(SC_KEYMENU, 0));
    CHECK(!win_suppress_keymenu(SC_KEYMENU, L' '));
    CHECK(win_suppress_keymenu(SC_KEYMENU, L' ', false));
    CHECK(!win_suppress_keymenu(SC_CLOSE, 0));
    CHECK(win_is_theme_change(WM_SETTINGCHANGE, (intptr_t)L"ImmersiveColorSet"));
    CHECK(!win_is_theme_change(WM_SETTINGCHANGE, (intptr_t)L"Policy"));
    CHECK(!win_is_theme_change(WM_SETTINGCHANGE, 0));
    CHECK(win_is_forged_post(WM_DPICHANGED) && !win_is_forged_post(WM_SIZE));
    const bool dark = system_prefers_dark();         // reads HKCU only; either answer is fine
    CHECK(dark || !dark);
    MINMAXINFO mmi = {};
    win_min_track_size((intptr_t)&mmi, 360, 0, 1.5f);
    CHECK(mmi.ptMinTrackSize.x == 540 && mmi.ptMinTrackSize.y == 0);
}

// ---- WM_DROPFILES blocks -------------------------------------------------------------------------------

namespace {
struct DropSeen {
    u32 calls, count;
    char first[64], second[64];
};
}  // namespace

static void on_drop_seen(void* user, const char* const* paths, u32 count) {
    DropSeen* d = (DropSeen*)user;
    ++d->calls;
    d->count = count;
    if (count > 0) strncpy_s(d->first, paths[0], _TRUNCATE);
    if (count > 1) strncpy_s(d->second, paths[1], _TRUNCATE);
}

// A DROPFILES block of `size` bytes: header with pFiles / fWide, then `list` (bytes) at pFiles.
static HGLOBAL make_drop(u32 size, u32 files_at, bool wide, const void* list, u32 list_bytes) {
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, size);
    if (!h) return nullptr;
    u8* p = (u8*)GlobalLock(h);
    DROPFILES df = {};
    df.pFiles = files_at;
    df.fWide = wide;
    memcpy(p, &df, size < sizeof(df) ? size : sizeof(df));
    if (list && files_at < size) memcpy(p + files_at, list, list_bytes < size - files_at ? list_bytes : size - files_at);
    GlobalUnlock(h);
    return h;
}

TEST(test_drop_files_block, "ui: WM_DROPFILES block validation") {
    static const wchar_t LIST[] = L"C:\\a.txt\0D:\\b\u00e9.txt\0";     // + the array's NUL: the empty name
    DropSeen seen = {};
    // Well-formed (as the shell builds it): delivered and freed.
    HGLOBAL h = make_drop((u32)(sizeof(DROPFILES) + sizeof(LIST)), sizeof(DROPFILES), true, LIST, sizeof(LIST));
    CHECK(h != nullptr);
    CHECK(win_drop_files((uintptr_t)h, on_drop_seen, &seen) == 2);
    CHECK(seen.calls == 1 && seen.count == 2 && !strcmp(seen.first, "C:\\a.txt") && !strcmp(seen.second, "D:\\b\xc3\xa9.txt"));
    // ANSI list.
    static const char ALIST[] = "C:\\x\0";
    seen = {};
    h = make_drop((u32)(sizeof(DROPFILES) + sizeof(ALIST)), sizeof(DROPFILES), false, ALIST, sizeof(ALIST));
    CHECK(win_drop_files((uintptr_t)h, on_drop_seen, &seen) == 1 && !strcmp(seen.first, "C:\\x"));

    // Malformed blocks (forged posts): nothing read, nothing delivered, the handle is not freed.
    struct Bad {
        u32 size, files_at;
        bool wide;
        u32 list_bytes;
    };
    const u32 base = (u32)sizeof(DROPFILES);
    const Bad bad[] = {
        { base + 64, 0x7FFFFFF0, true, sizeof(LIST) },      // list offset outside the block
        { base + 64, 4, true, 0 },                          // list overlapping the header
        { base - 4, base, true, 0 },                        // no whole header
        { base + 8, base, true, 8 },                        // list cut: "C:\a" with no NUL inside the block
    };
    for (const Bad& b : bad) {
        seen = {};
        h = make_drop(b.size, b.files_at, b.wide, LIST, b.list_bytes);
        CHECK(h != nullptr);
        CHECKF(win_drop_files((uintptr_t)h, on_drop_seen, &seen) == 0 && seen.calls == 0, "size %u at %u", b.size, b.files_at);
        CHECK(GlobalSize(h) >= b.size);                     // still allocated
        GlobalFree(h);
    }
}

// ---- hidden window: D3D11 + capture --------------------------------------------------------------------

static LRESULT WINAPI test_wnd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) { return DefWindowProcW(h, m, wp, lp); }

// Decodes a PNG with WIC: size and the top-left pixel (BGRA).
static bool read_png(const wchar_t* path, u32* w, u32* h, u8 px[4]) {
    IWICImagingFactory* f = nullptr;
    IWICBitmapDecoder* dec = nullptr;
    IWICBitmapFrameDecode* fr = nullptr;
    IWICFormatConverter* conv = nullptr;
    bool ok = SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&f))) &&
              SUCCEEDED(f->CreateDecoderFromFilename(path, nullptr, GENERIC_READ, WICDecodeMetadataCacheOnDemand, &dec)) &&
              SUCCEEDED(dec->GetFrame(0, &fr)) && SUCCEEDED(fr->GetSize(w, h)) && SUCCEEDED(f->CreateFormatConverter(&conv)) &&
              SUCCEEDED(conv->Initialize(fr, GUID_WICPixelFormat32bppBGRA, WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom));
    if (ok) {
        const WICRect r = { 0, 0, 1, 1 };
        ok = SUCCEEDED(conv->CopyPixels(&r, 4, 4, px));
    }
    if (conv) conv->Release();
    if (fr) fr->Release();
    if (dec) dec->Release();
    if (f) f->Release();
    return ok;
}

TEST(test_hidden_window_gfx, "ui: hidden window D3D11 device + PNG capture") {
    const HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const HINSTANCE inst = GetModuleHandleW(nullptr);
    const f32 bg[3] = { 0x20 / 255.0f, 0x40 / 255.0f, 0x80 / 255.0f };
    WNDCLASSEXW wc = { sizeof(wc), 0, test_wnd_proc, 0, 0, inst, nullptr, nullptr, CreateSolidBrush(to_colorref(bg)), nullptr,
                       L"zc-ui-test-window", nullptr };
    CHECK(RegisterClassExW(&wc) != 0);
    // Never shown: WS_POPUP without WS_VISIBLE, off the screen.
    HWND hwnd = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, wc.lpszClassName, L"zc test", WS_POPUP, -10000, -10000, 64, 48,
                                nullptr, nullptr, inst, nullptr);
    CHECK(hwnd != nullptr);
    if (hwnd) {
        CHECK(!IsWindowVisible(hwnd));
        WinPlacement p = {};
        CHECK(save_placement(hwnd, &p) && p.valid && p.w == 64 && p.h == 48 && !p.maximized);
        CHECK(!save_placement(nullptr, &p));

        // PNG of the client area. A never-shown window has no DWM content (black), so only the size and the
        // forced-opaque alpha are checked; the example's --shot covers real content.
        wchar_t png[MAX_PATH];
        test_temp_path(L"capture.png", png, MAX_PATH);
        CHECK(capture_window_png(hwnd, png));
        u32 w = 0, h = 0;
        u8 px[4] = {};
        CHECK(read_png(png, &w, &h, px));
        CHECKF(w == 64 && h == 48, "%ux%u", w, h);
        CHECKF(px[3] == 0xFF, "alpha %02x", px[3]);
        CHECK(!capture_window_png(hwnd, L""));

        // WM_DPICHANGED with an lp that isn't readable memory (a forged post): never dereferenced.
        RECT before = {}, after = {};
        GetWindowRect(hwnd, &before);
        CHECK(feq(win_dpi_changed(hwnd, MAKEWPARAM(96, 96), (intptr_t)0x10, 1.0f), 1.0f));
        CHECK(feq(win_dpi_changed(hwnd, MAKEWPARAM(96, 96), (intptr_t)0x10, 1.0f, DPI_TRUST_PARAMS), 1.0f));
        GetWindowRect(hwnd, &after);
        CHECK(EqualRect(&before, &after));
        // DPI_TRUST_PARAMS still applies a readable rect as given.
        RECT moved = { -10000, -10000, -10000 + 70, -10000 + 50 };
        win_dpi_changed(hwnd, MAKEWPARAM(96, 96), (intptr_t)&moved, 1.0f, DPI_TRUST_PARAMS);
        GetWindowRect(hwnd, &after);
        CHECK(EqualRect(&moved, &after));
        SetWindowPos(hwnd, nullptr, before.left, before.top, before.right - before.left, before.bottom - before.top,
                     SWP_NOZORDER | SWP_NOACTIVATE);

        Gfx g = {};
        if (create_device(&g, hwnd, 0)) {
            CHECK(g.device && g.ctx && g.swapchain && g.rtv);
            const f32 clear[4] = { 0, 0, 0, 1 };
            gfx_clear(&g, clear);
            CHECK(SUCCEEDED(gfx_present(&g, 0)));
            gfx_on_size(&g, SIZE_RESTORED, MAKELPARAM(80, 60));
            CHECK(g.resize_w == 80 && g.resize_h == 60);
            gfx_on_size(&g, SIZE_MINIMIZED, 0);
            CHECK(g.resize_w == 80);
            CHECK(gfx_apply_resize(&g) && g.rtv && g.resize_w == 0);
            CHECK(!gfx_apply_resize(&g));
            destroy_device(&g);
            CHECK(!g.device && !g.rtv);
        } else {
            CHECKF(false, "no D3D11 device (hardware or WARP)");
        }
        gfx_clear(&g, nullptr);                         // empty Gfx: no-ops
        CHECK(!create_rtv(&g));
        DestroyWindow(hwnd);
    }
    UnregisterClassW(wc.lpszClassName, inst);
    DeleteObject(wc.hbrBackground);
    if (SUCCEEDED(co)) CoUninitialize();
}
