// Fuzz tests for zc_ui: chord text (mutated with a key-name dictionary, against a reference model), chord names into
// guarded buffers, placement maths on random / extreme data, COLORREF conversion and wake timeouts against reference
// models, WM_DROPFILES blocks (well-formed and mutated), WM_DPICHANGED with arbitrary pointers / rects, and dialog
// options around their buffer caps (dialog creation refused by a CBT hook: nothing is shown).
#include "fuzz.h"
#include "zc/chord.h"
#include "zc/dialogs.h"
#include "zc/placement.h"
#include "zc/wake.h"
#include "zc/win_style.h"
#include "imgui.h"
#include <objbase.h>
#include <shlobj.h>
#include <math.h>

namespace {

constexpr u8 GUARD_BYTE = 0xA5;

bool text_is_key(const char* t, int k) {
    return !_stricmp(t, key_name(k)) || !_stricmp(t, ImGui::GetKeyName((ImGuiKey)k));
}

// Reference chord parser, written from the header's contract: any number of "Ctrl+" / "Shift+" / "Alt+" prefixes
// (any case), then one key by its friendly or ImGui name (any case); anything else is 0.
int chord_parse_model(const char* t) {
    int mods = 0;
    for (;;) {
        if (!_strnicmp(t, "Ctrl+", 5)) { mods |= ImGuiMod_Ctrl; t += 5; }
        else if (!_strnicmp(t, "Shift+", 6)) { mods |= ImGuiMod_Shift; t += 6; }
        else if (!_strnicmp(t, "Alt+", 4)) { mods |= ImGuiMod_Alt; t += 4; }
        else break;
    }
    if (!*t) return 0;
    for (int k = ImGuiKey_NamedKey_BEGIN; k < ImGuiKey_NamedKey_END; ++k)
        if (text_is_key(t, k)) return mods | k;
    return 0;
}

int random_chord(FuzzRng* r) {
    static const int MODS[] = { ImGuiMod_Ctrl, ImGuiMod_Shift, ImGuiMod_Alt, ImGuiMod_Super };
    int c = (int)fuzz_range(r, ImGuiKey_NamedKey_BEGIN, ImGuiKey_NamedKey_END - 1);
    for (int m : MODS)
        if (fuzz_chance(r, 2)) c |= m;
    return c;
}

}  // namespace

TEST(test_fuzz_chord_parse, "fuzz: chord parse (mutated chord text vs a reference model)") {
    FuzzRng r = fuzz_rng("fuzz: chord parse");
    static const char* dict[2 * (ImGuiKey_NamedKey_END - ImGuiKey_NamedKey_BEGIN) + 16];
    u32 nd = 0;
    static const char* const PREFIXES[] = { "Ctrl+", "Shift+", "Alt+", "ctrl+", "SHIFT+", "aLt+", "Super+", "+", "Num", "Keypad" };
    for (const char* p : PREFIXES) dict[nd++] = p;
    for (int k = ImGuiKey_NamedKey_BEGIN; k < ImGuiKey_NamedKey_END; ++k) {
        dict[nd++] = key_name(k);
        if (strcmp(key_name(k), ImGui::GetKeyName((ImGuiKey)k))) dict[nd++] = ImGui::GetKeyName((ImGuiKey)k);
    }
    u8 buf[257];
    u32 len = 0, accepted = 0;
    for (u32 it = 0, n = fuzz_iters(3000); it < n; ++it) {
        if (it % 2 == 0 || !len) {      // a fresh valid chord every other iteration
            chord_name(random_chord(&r), (char*)buf, sizeof(buf));
            len = (u32)strlen((const char*)buf);
        }
        len = fuzz_mutate(&r, buf, len, sizeof(buf) - 1, dict, nd, 3);
        buf[len] = 0;
        const int c = chord_parse((const char*)buf);
        FUZZ_CHECK(c == chord_parse_model((const char*)buf), it, buf, len);
        if (!c) continue;
        ++accepted;
        const int key = c & ~ImGuiMod_Mask_;
        FUZZ_CHECK(!(c & ImGuiMod_Super) && key >= ImGuiKey_NamedKey_BEGIN && key < ImGuiKey_NamedKey_END, it, buf, len);
        // Accepted text round-trips: parse → name → parse is stable, and the name is canonical.
        char name[64], again[64];
        chord_name(c, name, sizeof(name));
        FUZZ_CHECK(chord_parse(name) == c, it, buf, len);
        FUZZ_CHECK(!strcmp(chord_name(chord_parse(name), again, sizeof(again)), name), it, buf, len);
    }
    CHECKF(accepted > fuzz_iters(3000) / 50, "only %u accepted", accepted);
}

TEST(test_fuzz_chord_name, "fuzz: chord name into guarded buffers") {
    FuzzRng r = fuzz_rng("fuzz: chord name");
    for (u32 it = 0, n = fuzz_iters(20000); it < n; ++it) {
        int c;
        switch (fuzz_below(&r, 4)) {
            case 0: c = (int)fuzz_next(&r); break;                                         // anything
            case 1: c = (int)(fuzz_next(&r) & (ImGuiMod_Mask_ | 0xFFF)); break;           // mods + any small key
            default: c = random_chord(&r); break;
        }
        char full[64];
        chord_name(c, full, sizeof(full));
        const u32 flen = (u32)strlen(full);
        FUZZ_CHECK(flen <= 40, it, &c, sizeof(c));       // "Ctrl+Shift+Alt+GamepadRStickRight" is the longest
        const int key = c & ~ImGuiMod_Mask_;
        const bool named = key >= ImGuiKey_NamedKey_BEGIN && key < ImGuiKey_NamedKey_END;
        FUZZ_CHECK(chord_parse(full) == (named ? (c & ~ImGuiMod_Super) : 0), it, &c, sizeof(c));
        // Any cap: NUL-terminated prefix of the full name, nothing written at or after cap.
        char buf[48];
        memset(buf, GUARD_BYTE, sizeof(buf));
        const u32 cap = fuzz_below(&r, 40);
        FUZZ_CHECK(chord_name(c, buf, cap) == buf, it, &c, sizeof(c));
        bool guard = true;
        for (u32 i = cap; i < sizeof(buf); ++i) guard &= (u8)buf[i] == GUARD_BYTE;
        FUZZ_CHECK(guard, it, &c, sizeof(c));
        if (cap) {
            const u32 want = flen < cap - 1 ? flen : cap - 1;
            FUZZ_CHECK(strlen(buf) == want && !memcmp(buf, full, want), it, &c, sizeof(c));
        }
    }
}

// ---- placement -----------------------------------------------------------------------------------------

namespace {

i32 interesting_i32(FuzzRng* r) {
    static const i32 K[] = { 0, 1, -1, 2, 149, 150, 199, 200, 640, 1280, 1920, 32767, 32768, 65535, 65536, -65536,
                             (1 << 24) - 1, 1 << 24, -(1 << 24) + 1, -(1 << 24), 1 << 30, -(1 << 30), 0x7FFFFFFF,
                             (i32)0x80000000, (i32)0x80000001, 0x7FFFFFFE };
    switch (fuzz_below(r, 4)) {
        case 0: return (i32)fuzz_next(r);
        case 1: return (i32)fuzz_range(r, 0, 8000) - 4000;
        case 2: return K[fuzz_below(r, ARRAY_COUNT(K))] + (i32)fuzz_range(r, 0, 4) - 2;
        default: return K[fuzz_below(r, ARRAY_COUNT(K))];
    }
}

f32 interesting_scale(FuzzRng* r) {
    static const f32 K[] = { NAN, -NAN, INFINITY, -INFINITY, 0.0f, -0.0f, 1e-45f, 1e-30f, 0.25f, 0.5f, 1.0f, 1.25f,
                             1.5f, 2.0f, 16.0f, 16.000002f, 17.0f, 1e30f, -1.0f, 3.4e38f };
    if (fuzz_chance(r, 2)) return K[fuzz_below(r, ARRAY_COUNT(K))];
    if (fuzz_chance(r, 4)) {
        const u32 bits = (u32)fuzz_next(r);
        f32 f;
        memcpy(&f, &bits, 4);
        return f;
    }
    return (f32)fuzz_below(r, 20000) / 1000.0f;
}

// A work area as a monitor could have it: origin within ±2^24, size 0 .. 2^24.
WinRect random_work(FuzzRng* r) {
    static const i32 SIZES[] = { 0, 1, 2, 9, 10, 99, 640, 1024, 1920, 2560, 3840, 7680, 65535, 65536, 1 << 20, 1 << 24 };
    const i32 x = fuzz_chance(r, 3) ? 0 : (i32)fuzz_range(r, 0, 1u << 25) - (1 << 24);
    const i32 y = fuzz_chance(r, 3) ? 0 : (i32)fuzz_range(r, 0, 1u << 25) - (1 << 24);
    const i32 w = fuzz_chance(r, 2) ? SIZES[fuzz_below(r, ARRAY_COUNT(SIZES))] : (i32)fuzz_below(r, 1u << 24);
    const i32 h = fuzz_chance(r, 2) ? SIZES[fuzz_below(r, ARRAY_COUNT(SIZES))] : (i32)fuzz_below(r, 1u << 24);
    return { x, y, x + w, y + h };
}

}  // namespace


TEST(test_fuzz_placement, "fuzz: placement compute (random / extreme saved rects, options, scales, work areas)") {
    FuzzRng r = fuzz_rng("fuzz: placement compute");
    u32 used = 0;
    for (u32 it = 0, n = fuzz_iters(30000); it < n; ++it) {
        struct {
            WinPlacement s;
            WinRect work;
            PlacementOptions o;
            f32 scale;
            bool on_monitor, with_saved, null_opts;
        } in = {};
        in.work = random_work(&r);
        in.s = { !fuzz_chance(&r, 8), interesting_i32(&r), interesting_i32(&r), interesting_i32(&r), interesting_i32(&r),
                 fuzz_chance(&r, 2) };
        if (fuzz_chance(&r, 2)) {       // plausible sizes more often
            in.s.w = (i32)fuzz_range(&r, 0, 70000);
            in.s.h = (i32)fuzz_range(&r, 0, 70000);
        }
        in.o = PlacementOptions();
        if (fuzz_chance(&r, 2)) {
            in.o.default_w = interesting_i32(&r);
            in.o.default_h = interesting_i32(&r);
        }
        if (fuzz_chance(&r, 3)) {
            in.o.min_saved_w = interesting_i32(&r);
            in.o.min_saved_h = interesting_i32(&r);
        }
        if (fuzz_chance(&r, 2)) in.o.max_work_percent = fuzz_chance(&r, 2) ? interesting_i32(&r) : (i32)fuzz_range(&r, 0, 101);
        in.scale = interesting_scale(&r);
        in.on_monitor = !fuzz_chance(&r, 4);
        in.with_saved = !fuzz_chance(&r, 8);
        in.null_opts = fuzz_chance(&r, 8);
        const PlacementOptions eo = in.null_opts ? PlacementOptions() : in.o;
        const WinPlacement& s = in.s;
        const WinRect& work = in.work;

        WinRect out = { 1, 2, 3, 4 };
        bool max = !s.maximized;
        const bool use = placement_compute(in.with_saved ? &s : nullptr, in.on_monitor, in.null_opts ? nullptr : &in.o, in.scale,
                                           &work, &out, &max);
        if (use) {
            ++used;
            // Only a valid, sane saved rect on a monitor; returned exactly, with its maximized state.
            FUZZ_CHECK(in.with_saved && in.on_monitor && s.valid && s.w > 0 && s.h > 0 && s.w < 65536 && s.h < 65536, it, &in,
                       sizeof(in));
            FUZZ_CHECK(s.w >= eo.min_saved_w && s.h >= eo.min_saved_h, it, &in, sizeof(in));
            FUZZ_CHECK(s.x > -(1 << 24) && s.x < (1 << 24) && s.y > -(1 << 24) && s.y < (1 << 24), it, &in, sizeof(in));
            FUZZ_CHECK(out.left == s.x && out.top == s.y && out.right == s.x + s.w && out.bottom == s.y + s.h && max == s.maximized, it,
                       &in, sizeof(in));
            continue;
        }
        // Default: inside the work area, non-negative, centred, never maximized.
        FUZZ_CHECK(!max, it, &in, sizeof(in));
        FUZZ_CHECK(out.left >= work.left && out.top >= work.top && out.right <= work.right && out.bottom <= work.bottom, it, &in,
                   sizeof(in));
        const i32 w = out.right - out.left, h = out.bottom - out.top;
        const i32 ww = work.right - work.left, wh = work.bottom - work.top;
        FUZZ_CHECK(w >= 0 && h >= 0, it, &in, sizeof(in));
        FUZZ_CHECK(out.left - work.left == (ww - w) / 2 && out.top - work.top == (wh - h) / 2, it, &in, sizeof(in));
        // Size against a reference in double: default × scale (scale outside (0, 16] = 1), clamped to 0 .. the work share
        // (percent outside 1..100 = 100). The library multiplies in float: a unit or two of slack on big values.
        const i64 pct = eo.max_work_percent > 0 && eo.max_work_percent <= 100 ? eo.max_work_percent : 100;
        const f64 sc = in.scale > 0.0f && in.scale <= 16.0f ? (f64)in.scale : 1.0;
        const i64 max_w = (i64)ww * pct / 100, max_h = (i64)wh * pct / 100;
        const f64 dw = eo.default_w * sc, dh = eo.default_h * sc;
        const f64 ew = dw <= 0.0 ? 0.0 : dw >= (f64)max_w ? (f64)max_w : floor(dw);
        const f64 eh = dh <= 0.0 ? 0.0 : dh >= (f64)max_h ? (f64)max_h : floor(dh);
        FUZZ_CHECK(w <= max_w && h <= max_h, it, &in, sizeof(in));
        FUZZ_CHECK(fabs(w - ew) <= 2.0 + ew * 1e-6 && fabs(h - eh) <= 2.0 + eh * 1e-6, it, &in, sizeof(in));
    }
    CHECKF(used > 100, "only %u saved rects used", used);
}

// ---- colours / wake ------------------------------------------------------------------------------------

namespace {

f32 random_channel(FuzzRng* r) {
    switch (fuzz_below(r, 4)) {
        case 0: {
            const u32 bits = (u32)fuzz_next(r);
            f32 f;
            memcpy(&f, &bits, 4);
            return f;
        }
        case 1: return (f32)fuzz_below(r, 256) / 255.0f;
        case 2: return ((f32)fuzz_below(r, 1u << 24) / (f32)(1u << 24)) * 1.2f - 0.1f;
        default: {
            static const f32 K[] = { 0.0f, -0.0f, 1.0f, 0.5f, 1.0f / 510, 0.99999994f, 1.0000001f, NAN, INFINITY, -INFINITY, 1e-45f,
                                     -1e-45f, 3.4e38f, -3.4e38f };
            return K[fuzz_below(r, ARRAY_COUNT(K))];
        }
    }
}

int channel_model(f32 v) {
    if (!(v > 0.0f)) return 0;
    if (v >= 1.0f) return 255;
    return (int)floor((f64)v * 255.0 + 0.5);
}

}  // namespace

TEST(test_fuzz_colorref, "fuzz: to_colorref against a reference model") {
    FuzzRng r = fuzz_rng("fuzz: colorref");
    for (u32 it = 0, n = fuzz_iters(50000); it < n; ++it) {
        f32 c[3] = { random_channel(&r), random_channel(&r), random_channel(&r) };
        const u32 ref = to_colorref(c);
        FUZZ_CHECK((ref >> 24) == 0, it, c, sizeof(c));
        for (u32 i = 0; i < 3; ++i) {
            const int got = (int)((ref >> (8 * i)) & 0xFF), want = channel_model(c[i]);
            FUZZ_CHECK(abs(got - want) <= 1, it, c, sizeof(c));
            // Exact for every k / 255, monotonic around any value.
            for (int k = 0; k < 256; k += 51)
                if (c[i] == (f32)k / 255.0f) FUZZ_CHECK(got == k, it, c, sizeof(c));
        }
        f32 up[3] = { nextafterf(c[0], 2.0f), c[1], c[2] };
        if (c[0] == c[0]) FUZZ_CHECK((to_colorref(up) & 0xFF) >= (ref & 0xFF), it, c, sizeof(c));
    }
}

namespace {

f64 random_time(FuzzRng* r) {
    static const f64 K[] = { 0.0, -0.0, 1e-300, -1e-300, 0.001, 0.0005, 1.0, 1e6, 4294967.294, 4294967.295, 1e12, 1e300, -1e300,
                             INFINITY, -INFINITY, NAN };
    switch (fuzz_below(r, 4)) {
        case 0: return K[fuzz_below(r, ARRAY_COUNT(K))];
        case 1: {
            const u64 bits = fuzz_next(r);
            f64 d;
            memcpy(&d, &bits, 8);
            return d;
        }
        default: return (f64)fuzz_below(r, 1u << 30) / 1024.0 + 1e5;      // timer_now()-like values
    }
}

}  // namespace

TEST(test_fuzz_wake, "fuzz: wake timeout / earliest against reference rules") {
    FuzzRng r = fuzz_rng("fuzz: wake");
    for (u32 it = 0, n = fuzz_iters(50000); it < n; ++it) {
        f64 t[2] = { random_time(&r), random_time(&r) };
        if (fuzz_chance(&r, 2)) t[0] = t[1] + random_time(&r) * 1e-3;          // deadlines near now
        const f64 deadline = t[0], now = t[1];
        const u32 ms = wake_timeout_ms(deadline, now);
        if (deadline == 0.0) {
            FUZZ_CHECK(ms == INFINITE, it, t, sizeof(t));
        } else if (!(deadline > now)) {
            FUZZ_CHECK(ms == 0, it, t, sizeof(t));      // passed, or NaN: never sleeps on a broken deadline
        } else {
            const f64 want = (deadline - now) * 1000.0;
            // Never INFINITE, never early (>= the exact time, < it + 1 ms), saturates just below INFINITE.
            FUZZ_CHECK(ms != INFINITE && ms >= 1, it, t, sizeof(t));
            if (want < 4294967293.0) FUZZ_CHECK(ms == (u32)ceil(want), it, t, sizeof(t));
            else FUZZ_CHECK(ms >= 4294967293u, it, t, sizeof(t));
        }
        const f64 e = wake_earliest(t[0], t[1]);
        if (t[0] == 0.0) FUZZ_CHECK(e == t[1] || (e != e && t[1] != t[1]), it, t, sizeof(t));
        else if (t[1] == 0.0) FUZZ_CHECK(e == t[0] || (e != e && t[0] != t[0]), it, t, sizeof(t));
        else if (t[0] == t[0] && t[1] == t[1]) FUZZ_CHECK(e == (t[0] < t[1] ? t[0] : t[1]), it, t, sizeof(t));
    }
}

// ---- WM_DROPFILES blocks -------------------------------------------------------------------------------

namespace {

struct DropSeen {
    u32 calls, count;
    bool paths_ok;              // every delivered path non-empty, NUL-terminated below PATH_CAP
    char first[PATH_CAP];
    char all[4096];             // delivered paths joined by '|' (well-formed blocks only)
};

void on_drop(void* user, const char* const* paths, u32 count) {
    DropSeen* d = (DropSeen*)user;
    ++d->calls;
    d->count = count;
    u32 at = 0;
    for (u32 i = 0; i < count; ++i) {
        const size_t n = strnlen(paths[i], PATH_CAP);
        d->paths_ok &= n > 0 && n < PATH_CAP;
        if (at + n + 2 < sizeof(d->all)) {
            if (at) d->all[at++] = '|';
            memcpy(d->all + at, paths[i], n);
            at += (u32)n;
            d->all[at] = 0;
        }
    }
}

// Walks a name list of `unit`-byte characters from `off`: names end with a zero, an empty name ends the list.
// True when the list ends inside the block; *names = names before the end.
bool walk_names(const u8* p, size_t off, size_t size, size_t unit, u32* names) {
    *names = 0;
    bool start = true;
    for (; off + unit <= size; off += unit) {
        u16 c = 0;
        memcpy(&c, p + off, unit);
        if (!c) {
            if (start) return true;
            ++*names;
            start = true;
        } else {
            start = false;
        }
    }
    return false;
}

// The block rules from the header: a whole DROPFILES header, pFiles inside the block, and the name list (UTF-16
// when fWide, else bytes) ended by an empty name inside the block. *names = the most names the system can find:
// shell32 walks a "wide" list as bytes unless pFiles is exactly sizeof(DROPFILES) (observed on Windows 11), so both
// walks count (*bytes_end: that byte walk also ends inside the block, i.e. it never reads past it either).
bool drop_model(const u8* p, size_t size, u32* names, bool* bytes_end) {
    *names = 0;
    *bytes_end = true;
    if (size < sizeof(DROPFILES)) return false;
    DROPFILES df;
    memcpy(&df, p, sizeof(df));
    if (df.pFiles < sizeof(DROPFILES) || df.pFiles >= size) return false;
    if (!walk_names(p, df.pFiles, size, df.fWide ? 2 : 1, names)) return false;
    if (df.fWide) {
        u32 byte_names = 0;
        *bytes_end = walk_names(p, df.pFiles, size, 1, &byte_names);
        if (byte_names > *names) *names = byte_names;
    }
    return true;
}

// A random name: ASCII, or (wide) BMP letters and surrogate pairs. Appends units to w / bytes to b (UTF-8).
void random_drop_name(FuzzRng* r, bool wide, wchar_t* w, u32* wn, char* b, u32* bn) {
    const u32 len = 1 + fuzz_below(r, fuzz_chance(r, 50) ? 2100 : 24);
    for (u32 i = 0; i < len; ++i) {
        const u32 kind = wide ? fuzz_below(r, 4) : 0;
        if (kind == 0) {
            const char c = "abcXYZ019 ._-\\:~"[fuzz_below(r, 16)];
            w[(*wn)++] = (wchar_t)c;
            b[(*bn)++] = c;
        } else if (kind == 1) {
            w[(*wn)++] = 0x00E9;
            memcpy(b + *bn, "\xC3\xA9", 2);
            *bn += 2;
        } else if (kind == 2) {
            w[(*wn)++] = 0x4E2D;
            memcpy(b + *bn, "\xE4\xB8\xAD", 3);
            *bn += 3;
        } else {
            w[(*wn)++] = 0xD83D;
            w[(*wn)++] = 0xDE00;
            memcpy(b + *bn, "\xF0\x9F\x98\x80", 4);
            *bn += 4;
        }
    }
}

}  // namespace

TEST(test_fuzz_drop_files, "fuzz: WM_DROPFILES blocks (well-formed and mutated)") {
    FuzzWatchdog wd(60);
    FuzzRng r = fuzz_rng("fuzz: dropfiles");
    static const char* const DICT[] = { "\x14", "\x01", "C:\\", "\\\\?\\", "\xFF\xFF\xFF\x7F", "\x80", "\xD8", "\xDC", "\xFE\xFF" };
    constexpr u32 CAP = 24 * 1024;
    u8* block = (u8*)malloc(CAP);
    wchar_t* w = (wchar_t*)malloc(16 * 1024 * sizeof(wchar_t));
    char* want = (char*)malloc(64 * 1024);
    DropSeen* seen = (DropSeen*)malloc(sizeof(DropSeen));
    CHECK(block && w && want && seen);
    if (!block || !w || !want || !seen) return;
    u32 delivered = 0, refused = 0;
    for (u32 it = 0, n = fuzz_iters(2000); it < n; ++it) {
        // A well-formed block the way the shell builds it.
        const bool wide = !fuzz_chance(&r, 4);
        const u32 names = fuzz_below(&r, 6), max_files = fuzz_below(&r, 7);
        u32 wn = 0, bn = 0, expect = 0, at8 = 0;
        want[0] = 0;
        for (u32 i = 0; i < names; ++i) {
            const u32 w0 = wn, b0 = bn;
            char name8[3 * 2200];
            u32 n8 = 0;
            random_drop_name(&r, wide, w, &wn, name8, &n8);
            w[wn++] = 0;
            (void)w0;
            (void)b0;
            bn += n8 + 1;
            // Delivered when it fits PATH_CAP (UTF-16 units and UTF-8 bytes, with the NUL) and max_files allows.
            if (wn - w0 - 1 < PATH_CAP && n8 < PATH_CAP && expect < max_files) {
                if (at8) want[at8++] = '|';
                memcpy(want + at8, name8, n8);
                at8 += n8;
                want[at8] = 0;
                ++expect;
            }
        }
        w[wn++] = 0;
        DROPFILES df = {};
        df.pFiles = sizeof(DROPFILES);
        df.fWide = wide;
        u32 len = (u32)sizeof(df);
        memcpy(block, &df, sizeof(df));
        for (u32 i = 0; i < wn && len + 2 <= CAP; ++i) {
            if (wide) {
                memcpy(block + len, &w[i], 2);
                len += 2;
            } else {
                block[len++] = (u8)w[i];
            }
        }
        const bool mutated = fuzz_chance(&r, 2);
        if (mutated) len = fuzz_mutate(&r, block, len, CAP, DICT, ARRAY_COUNT(DICT), 6);
        if (!len) len = 1;

        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, len);
        if (!h) continue;
        u8* p = (u8*)GlobalLock(h);
        memcpy(p, block, len);
        const size_t size = GlobalSize(h);      // may be rounded up (zero-filled): the block the library sees
        u32 model_names = 0;
        bool bytes_end = true;
        const bool valid = drop_model(p, size, &model_names, &bytes_end);
        FUZZ_CHECK(bytes_end, it, block, len);      // a list valid as UTF-16 also ends inside the block as bytes
        GlobalUnlock(h);

        memset(seen, 0, sizeof(*seen));
        seen->paths_ok = true;
        const u32 got = win_drop_files((uintptr_t)h, on_drop, seen, max_files);
        FUZZ_CHECK(got <= max_files && got <= model_names && seen->paths_ok, it, block, len);
        FUZZ_CHECK(seen->calls == (got ? 1u : 0u) && seen->count == got, it, block, len);
        if (!valid) {
            // Neither read nor freed.
            FUZZ_CHECK(got == 0 && GlobalSize(h) == size, it, block, len);
            GlobalFree(h);
            ++refused;
        } else if (!mutated) {
            FUZZ_CHECK(got == expect && (!got || !strcmp(seen->all, want)), it, block, len);
            delivered += got;
        }
    }
    CHECKF(delivered > 100 && refused > 50, "delivered %u, refused %u", delivered, refused);
    free(block);
    free(w);
    free(want);
    free(seen);
}

// ---- WM_DPICHANGED -------------------------------------------------------------------------------------

namespace {

LRESULT WINAPI fuzz_wnd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) { return DefWindowProcW(h, m, wp, lp); }

HWND fuzz_hidden_window() {
    static ATOM atom = 0;
    if (!atom) {
        WNDCLASSEXW wc = { sizeof(wc) };
        wc.lpfnWndProc = fuzz_wnd_proc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = L"zc-ui-fuzz-window";
        atom = RegisterClassExW(&wc);
    }
    return CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"zc-ui-fuzz-window", L"zc fuzz", WS_POPUP, -10000, -10000, 200, 150,
                           nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
}

}  // namespace

TEST(test_fuzz_dpi_changed, "fuzz: WM_DPICHANGED with arbitrary wp / lp (pointers, rect contents)") {
    FuzzWatchdog wd(60);
    FuzzRng r = fuzz_rng("fuzz: dpichanged");
    HWND h = fuzz_hidden_window();
    // Page 0: read/write rects; page 1: no access; page 2: guard page.
    u8* mem = (u8*)VirtualAlloc(nullptr, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old = 0;
    CHECK(h && mem && VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &old) &&
          VirtualProtect(mem + 8192, 4096, PAGE_READWRITE | PAGE_GUARD, &old));
    if (!h || !mem) {
        if (h) DestroyWindow(h);
        return;
    }
    static const u32 DPIS[] = { 0, 1, 20, 47, 48, 72, 96, 120, 144, 168, 192, 288, 384, 960, 961, 4096, 65535 };
    static const f32 OLD[] = { 0.0f, -1.0f, 0.5f, 0.75f, 1.0f, 1.25f, 1.5f, 2.0f, 3.0f, 10.0f };
    for (u32 it = 0, n = fuzz_iters(500); it < n; ++it) {
        SetWindowPos(h, nullptr, -10000, -10000, 200, 150, SWP_NOZORDER | SWP_NOACTIVATE);
        const UINT own_dpi = GetDpiForWindow(h);
        const f32 own = (own_dpi ? own_dpi : 96u) / 96.0f;
        SetWindowLongPtrW(h, GWL_STYLE, (GetWindowLongPtrW(h, GWL_STYLE) & ~WS_MAXIMIZE) | (fuzz_chance(&r, 8) ? WS_MAXIMIZE : 0));
        const u32 dpi = fuzz_chance(&r, 4) ? (u32)fuzz_below(&r, 65536) : DPIS[fuzz_below(&r, ARRAY_COUNT(DPIS))];
        const uintptr_t wp = MAKEWPARAM(dpi, dpi) | (fuzz_chance(&r, 8) ? (uintptr_t)fuzz_next(&r) << 32 : 0);
        const f32 old_scale = OLD[fuzz_below(&r, ARRAY_COUNT(OLD))];
        // The rect in readable memory: random, or sane / on the primary monitor, or wrapping / extreme coordinates.
        LONG* rc = (LONG*)(mem + 4 * fuzz_below(&r, (4096 - 16) / 4));
        for (u32 i = 0; i < 4; ++i) rc[i] = interesting_i32(&r);
        if (fuzz_chance(&r, 3)) {
            rc[0] = (LONG)fuzz_below(&r, 500);
            rc[1] = (LONG)fuzz_below(&r, 300);
            rc[2] = rc[0] + (LONG)fuzz_below(&r, 1000);
            rc[3] = rc[1] + (LONG)fuzz_below(&r, 800);
        } else if (fuzz_chance(&r, 3)) {        // right - left wraps around to a small positive width
            rc[0] = 0x7FFFFFF0 - (LONG)fuzz_below(&r, 100);
            rc[2] = (LONG)0x80000010 + (LONG)fuzz_below(&r, 100);
            rc[1] = (LONG)fuzz_below(&r, 300);
            rc[3] = rc[1] + 100;
        }
        intptr_t lp;
        switch (fuzz_below(&r, 8)) {
            case 0: lp = 0; break;
            case 1: lp = (intptr_t)fuzz_below(&r, 0x10000); break;
            case 2: lp = (intptr_t)fuzz_next(&r); break;
            case 3: lp = (intptr_t)(mem + 4096 - 4 * fuzz_range(&r, 1, 3)); break;        // RECT runs into the no-access page
            case 4: lp = (intptr_t)(mem + 4096 + 4 * fuzz_below(&r, 2048)); break;        // no-access / guard pages
            case 5: lp = (intptr_t)rc + (intptr_t)fuzz_range(&r, 1, 3); break;           // unaligned
            default: lp = (intptr_t)rc; break;
        }
        const u32 flags = fuzz_chance(&r, 4) ? DPI_TRUST_PARAMS : 0;
        struct {
            uintptr_t wp;
            intptr_t lp;
            LONG rect[4];
            f32 old_scale;
            u32 flags;
        } in = { wp, lp, { rc[0], rc[1], rc[2], rc[3] }, old_scale, flags };
        const f32 scale = win_dpi_changed(h, wp, lp, old_scale, flags);
        if (flags & DPI_TRUST_PARAMS) {
            FUZZ_CHECK(scale == HIWORD(wp) / 96.0f, it, &in, sizeof(in));
        } else {
            // Hardened: a DPI from 48..960 (wp's or the window's own); a sane rect afterwards.
            const bool in_range = HIWORD(wp) >= 48 && HIWORD(wp) <= 960;
            FUZZ_CHECK(scale == (in_range ? HIWORD(wp) / 96.0f : own), it, &in, sizeof(in));
            RECT now = {};
            GetWindowRect(h, &now);
            const i64 w = (i64)now.right - now.left, hh = (i64)now.bottom - now.top;
            FUZZ_CHECK(w > 0 && hh > 0 && w < 65536 && hh < 65536, it, &in, sizeof(in));
            FUZZ_CHECK(now.left > -(1 << 24) && now.left < (1 << 24) && now.top > -(1 << 24) && now.top < (1 << 24), it, &in, sizeof(in));
        }
    }
    MEMORY_BASIC_INFORMATION mbi = {};
    CHECK(VirtualQuery(mem + 8192, &mbi, sizeof(mbi)) && (mbi.Protect & PAGE_GUARD));      // never touched
    DestroyWindow(h);
    VirtualFree(mem, 0, MEM_RELEASE);
}

// ---- dialogs (window creation blocked) -----------------------------------------------------------------

namespace {

thread_local u32 t_refused;

LRESULT CALLBACK refuse_all_windows(int code, WPARAM wp, LPARAM lp) {
    if (code == HCBT_CREATEWND) {
        ++t_refused;
        return 1;
    }
    return CallNextHookEx(nullptr, code, wp, lp);
}

struct PickRun {
    PickOptions o;
    PickFilter filters[20];
    char* texts[64];
    u32 nt;
    char out[96];
    u32 cap;
    bool ok;
    u32 refused;
    volatile LONG refs;
};

void pick_run_release(PickRun* pr) {
    if (InterlockedDecrement(&pr->refs) == 0) {
        for (u32 i = 0; i < pr->nt; ++i) free(pr->texts[i]);
        free(pr);
    }
}

DWORD WINAPI pick_run_refused(void* p) {
    PickRun* pr = (PickRun*)p;
    const HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    HHOOK hook = SetWindowsHookExW(WH_CBT, refuse_all_windows, nullptr, GetCurrentThreadId());
    t_refused = 0;
    pr->ok = hook && pick_run(&pr->o, pr->out, pr->cap);
    pr->refused = t_refused;
    if (hook) UnhookWindowsHookEx(hook);
    if (SUCCEEDED(co)) CoUninitialize();
    pick_run_release(pr);
    return 0;
}

BOOL CALLBACK post_close(HWND h, LPARAM) {
    PostMessageW(h, WM_CLOSE, 0, 0);
    return TRUE;
}

// Random text of about `units` UTF-16 units: ASCII, 2-, 3-, 4-byte UTF-8, sometimes an invalid byte.
char* random_text(FuzzRng* r, u32 units) {
    char* s = (char*)malloc((size_t)units * 4 + 8);
    if (!s) return nullptr;
    u32 at = 0;
    const u32 mix = fuzz_below(r, 4);
    for (u32 u = 0; u < units; ++u) {
        switch (mix == 0 ? 0 : fuzz_below(r, 5)) {
            case 0: s[at++] = "abc*.;XYZ_-"[fuzz_below(r, 11)]; break;
            case 1: memcpy(s + at, "\xC3\xA9", 2); at += 2; break;
            case 2: memcpy(s + at, "\xE4\xB8\xAD", 3); at += 3; break;
            case 3: memcpy(s + at, "\xF0\x9F\x98\x80", 4); at += 4; ++u; break;
            default: s[at++] = fuzz_chance(r, 2) ? '\xFF' : '\x80'; break;
        }
    }
    s[at] = 0;
    return s;
}

// Lengths that matter for a buffer of `cap` units: just under, at and over it, or anything up to twice it.
u32 length_near(FuzzRng* r, u32 cap) {
    return fuzz_chance(r, 2) ? cap - 2 + fuzz_below(r, 4) : fuzz_below(r, 2 * cap);
}

}  // namespace

TEST(test_fuzz_dialog_options, "fuzz: dialog filters / names around their caps (dialog creation refused)") {
    FuzzRng r = fuzz_rng("fuzz: dialog options");
    for (u32 it = 0, n = fuzz_iters(24); it < n; ++it) {
        PickRun* pr = (PickRun*)calloc(1, sizeof(PickRun));
        CHECK(pr != nullptr);
        if (!pr) break;
        pr->o = PickOptions();
        const u32 nf = fuzz_below(&r, 21);
        for (u32 i = 0; i < nf; ++i) {
            pr->filters[i].spec = fuzz_chance(&r, 10) ? nullptr : (pr->texts[pr->nt++] = random_text(&r, length_near(&r, 2048)));
            pr->filters[i].name = fuzz_chance(&r, 10) ? nullptr : (pr->texts[pr->nt++] = random_text(&r, length_near(&r, 96)));
        }
        static const u8 KINDS[] = { PICK_FOLDER, PICK_EXE, PICK_FILES, PICK_FILE, PICK_SAVE, 7, 255 };
        const u8 kind = KINDS[fuzz_below(&r, ARRAY_COUNT(KINDS))];
        pr->o.kind = kind;
        pr->o.title = fuzz_chance(&r, 4) ? nullptr : (pr->texts[pr->nt++] = random_text(&r, length_near(&r, 256)));
        pr->o.file_name = fuzz_chance(&r, 4) ? nullptr : (pr->texts[pr->nt++] = random_text(&r, length_near(&r, 512)));
        pr->o.default_ext = fuzz_chance(&r, 4) ? nullptr : (pr->texts[pr->nt++] = random_text(&r, length_near(&r, 32)));
        pr->o.initial_dir = fuzz_chance(&r, 4) ? nullptr : (pr->texts[pr->nt++] = random_text(&r, length_near(&r, PATH_CAP)));
        pr->o.filters = nf ? pr->filters : (fuzz_chance(&r, 2) ? nullptr : pr->filters);
        pr->o.filter_count = nf;
        pr->o.all_files = fuzz_chance(&r, 2);

        memset(pr->out, GUARD_BYTE, sizeof(pr->out));
        const u32 cap = 1 + fuzz_below(&r, 64);
        pr->cap = cap;
        pr->ok = true;
        pr->refs = 2;
        DWORD tid = 0;
        HANDLE t = CreateThread(nullptr, 0, pick_run_refused, pr, 0, &tid);
        CHECK(t != nullptr);
        if (!t) {
            pr->refs = 1;
            pick_run_release(pr);
            continue;
        }
        const bool finished = WaitForSingleObject(t, 20000) == WAIT_OBJECT_0;
        bool joined = finished;
        if (!finished) {
            EnumThreadWindows(tid, post_close, 0);
            joined = WaitForSingleObject(t, 10000) == WAIT_OBJECT_0;
        }
        CloseHandle(t);
        FUZZ_CHECK(finished, it, &kind, 1);
        if (joined) {
            FUZZ_CHECK(!pr->ok && pr->out[0] == 0 && pr->refused > 0, it, &kind, 1);
            bool guard = true;
            for (u32 i = cap; i < sizeof(pr->out); ++i) guard &= (u8)pr->out[i] == GUARD_BYTE;
            FUZZ_CHECK(guard, it, &cap, sizeof(cap));
        }
        pick_run_release(pr);
    }
}
