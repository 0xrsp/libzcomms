#pragma once
// Colour maths on ImVec4 (RGBA 0..1) for theme palettes: 0xRRGGBB literals, linear mix, alpha override, WCAG
// relative luminance / contrast ratio, and "which text colour reads best on this fill". Header-only.
#include "zc/types.h"
#include "imgui.h"
#include <math.h>

// 0xRRGGBB → ImVec4 with alpha `a`.
constexpr ImVec4 rgb(u32 hex, f32 a = 1.0f) {
    return ImVec4(((hex >> 16) & 0xFF) / 255.0f, ((hex >> 8) & 0xFF) / 255.0f, (hex & 0xFF) / 255.0f, a);
}
// 0xRRGGBB → out[3] (clear colour, title bar, window brush).
inline void rgb3(u32 hex, f32 out[3]) {
    const ImVec4 c = rgb(hex);
    out[0] = c.x;
    out[1] = c.y;
    out[2] = c.z;
}
// a + (b - a) * t, alpha too (= the apps' theme_mix).
constexpr ImVec4 mix(ImVec4 a, ImVec4 b, f32 t) {
    return ImVec4(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, a.z + (b.z - a.z) * t, a.w + (b.w - a.w) * t);
}
constexpr ImVec4 alpha(ImVec4 c, f32 a) { return ImVec4(c.x, c.y, c.z, a); }

// WCAG 2 relative luminance of an sRGB colour (alpha ignored), 0 (black) .. 1 (white).
inline f32 luminance(ImVec4 c) {
    auto lin = [](f32 v) { return v <= 0.04045f ? v / 12.92f : powf((v + 0.055f) / 1.055f, 2.4f); };
    return 0.2126f * lin(c.x) + 0.7152f * lin(c.y) + 0.0722f * lin(c.z);
}
// WCAG contrast ratio, 1 .. 21, symmetric.
inline f32 contrast(ImVec4 a, ImVec4 b) {
    const f32 la = luminance(a), lb = luminance(b);
    return la > lb ? (la + 0.05f) / (lb + 0.05f) : (lb + 0.05f) / (la + 0.05f);
}
// Of the two candidates, the one with more contrast against `fill` (ties: a) — text on a filled accent.
inline ImVec4 contrast_pick(ImVec4 fill, ImVec4 a, ImVec4 b) { return contrast(a, fill) >= contrast(b, fill) ? a : b; }
