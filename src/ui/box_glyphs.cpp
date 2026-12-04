// Box drawing / block elements / Powerline separators as shapes (see box_glyphs.h).
#include "zc/box_glyphs.h"
#include <math.h>

namespace {

// U+2500..U+257F: arm weights left, up, right, down (0 none, 1 light, 2 heavy, 3 double). Dashes, rounded
// corners and diagonals are flagged separately below.
const char kArms[128][5] = {
    "1010", "2020", "0101", "0202", "1010", "2020", "0101", "0202",     // 2500
    "1010", "2020", "0101", "0202", "0011", "0021", "0012", "0022",     // 2508
    "1001", "2001", "1002", "2002", "0110", "0120", "0210", "0220",     // 2510
    "1100", "2100", "1200", "2200", "0111", "0121", "0211", "0112",     // 2518
    "0212", "0221", "0122", "0222", "1101", "2101", "1201", "1102",     // 2520
    "1202", "2201", "2102", "2202", "1011", "2011", "1021", "2021",     // 2528
    "1012", "2012", "1022", "2022", "1110", "2110", "1120", "2120",     // 2530
    "1210", "2210", "1220", "2220", "1111", "2111", "1121", "2121",     // 2538
    "1211", "1112", "1212", "2211", "1221", "2112", "1122", "2221",     // 2540
    "2122", "2212", "1222", "2222", "1010", "2020", "0101", "0202",     // 2548
    "3030", "0303", "0031", "0013", "0033", "3001", "1003", "3003",     // 2550
    "0130", "0310", "0330", "3100", "1300", "3300", "0131", "0313",     // 2558
    "0333", "3101", "1303", "3303", "3031", "1013", "3033", "3130",     // 2560
    "1310", "3330", "3131", "1313", "3333", "0011", "1001", "1100",     // 2568
    "0110", "0000", "0000", "0000", "1000", "0100", "0010", "0001",     // 2570
    "2000", "0200", "0020", "0002", "1020", "0102", "2010", "0201",     // 2578
};

enum Arm { ARM_L, ARM_U, ARM_R, ARM_D };

struct Box {
    ImDrawList* dl;
    ImU32 col;
    f32 x, y, w, h;
    f32 cx, cy;         // pixel where a centered line starts (minus half its thickness)
    f32 t, heavy, g;    // light / heavy thickness, double-line offset from the center
    u8 arm[4];
};

f32 line_start(f32 c, f32 tt) { return c - floorf(tt * 0.5f); }
f32 line_end(f32 c, f32 tt) { return line_start(c, tt) + tt; }

void rect(const Box& b, f32 x0, f32 y0, f32 x1, f32 y1) {
    if (x1 > x0 && y1 > y0) b.dl->AddRectFilled(ImVec2(x0, y0), ImVec2(x1, y1), b.col);
}

f32 thick(const Box& b, u8 weight) { return weight == 2 ? b.heavy : b.t; }

// Where a line of arm `a` meets the center: the end coordinate for left / up arms, the start for right / down.
// `side` is -1 / +1 for the two lines of a double arm (towards the first / second perpendicular arm), 0 otherwise.
f32 join(const Box& b, Arm a, i32 side) {
    const bool horiz = a == ARM_L || a == ARM_R, neg = a == ARM_L || a == ARM_U;
    const u8 p1 = b.arm[horiz ? ARM_U : ARM_L], p2 = b.arm[horiz ? ARM_D : ARM_R];
    const u8 opp = b.arm[(a + 2) & 3];
    const f32 c = horiz ? b.cx : b.cy;
    const f32 near_lo = c - b.g, near_hi = c + b.g;     // the perpendicular double lines
    auto at = [&](f32 pos, f32 tt) { return neg ? line_end(pos, tt) : line_start(pos, tt); };

    if (b.arm[a] == 3) {
        const u8 same = side < 0 ? p1 : p2, other = side < 0 ? p2 : p1;
        if (same == 3) return at(neg ? near_lo : near_hi, b.t);         // inner corner
        if (other == 3) return at(neg ? near_hi : near_lo, b.t);        // outer corner
        f32 ps = 0.0f;
        if (p1 == 1 || p1 == 2) ps = thick(b, p1);
        if ((p2 == 1 || p2 == 2) && thick(b, p2) > ps) ps = thick(b, p2);
        return ps > 0.0f ? at(c, ps) : c;
    }
    const f32 tt = thick(b, b.arm[a]);
    if (p1 == 3 || p2 == 3) {
        if (opp) return at(c, tt);                                      // passes through
        if (p1 == 3 && p2 == 3) return at(neg ? near_lo : near_hi, b.t);
        return at(neg ? near_hi : near_lo, b.t);
    }
    f32 big = tt;
    for (u32 i = 0; i < 4; ++i)
        if ((b.arm[i] == 1 || b.arm[i] == 2) && thick(b, b.arm[i]) > big) big = thick(b, b.arm[i]);
    return at(c, big);
}

void draw_arm(const Box& b, Arm a) {
    const u8 weight = b.arm[a];
    if (!weight) return;
    const bool horiz = a == ARM_L || a == ARM_R, neg = a == ARM_L || a == ARM_U;
    const f32 lo = horiz ? b.x : b.y, hi = horiz ? b.x + b.w : b.y + b.h;
    const f32 across = horiz ? b.cy : b.cx;
    const i32 sides[2] = { -1, 1 };
    const u32 lines = weight == 3 ? 2 : 1;
    for (u32 i = 0; i < lines; ++i) {
        const i32 side = weight == 3 ? sides[i] : 0;
        const f32 tt = weight == 3 ? b.t : thick(b, weight);
        const f32 pos = line_start(across + (f32)side * b.g, tt);
        const f32 j = join(b, a, side);
        const f32 s0 = neg ? lo : j, s1 = neg ? j : hi;
        if (horiz) rect(b, s0, pos, s1, pos + tt);
        else rect(b, pos, s0, pos + tt, s1);
    }
}

void draw_dashed(const Box& b, bool horiz, u32 n, u8 weight) {
    const f32 tt = thick(b, weight);
    const f32 len = horiz ? b.w : b.h, seg = len / (f32)n;
    const f32 gap = floorf(seg * 0.4f) < 1.0f ? 1.0f : floorf(seg * 0.4f);
    for (u32 i = 0; i < n; ++i) {
        const f32 s0 = floorf((f32)i * seg + gap * 0.5f), s1 = floorf((f32)(i + 1) * seg - gap * 0.5f);
        if (horiz) rect(b, b.x + s0, line_start(b.cy, tt), b.x + s1, line_end(b.cy, tt));
        else rect(b, line_start(b.cx, tt), b.y + s0, line_end(b.cx, tt), b.y + s1);
    }
}

void draw_rounded(const Box& b, u32 cp) {
    const f32 lx = line_start(b.cx, b.t) + b.t * 0.5f, ly = line_start(b.cy, b.t) + b.t * 0.5f;
    const f32 pi = 3.14159265f;
    const f32 right = b.x + b.w - lx, left = lx - b.x, down = b.y + b.h - ly, up = ly - b.y;
    ImDrawList* dl = b.dl;
    switch (cp) {
        case 0x256D: {  // ╭
            const f32 r = right < down ? right : down;
            dl->PathLineTo(ImVec2(lx, b.y + b.h));
            dl->PathArcTo(ImVec2(lx + r, ly + r), r, pi, 1.5f * pi);
            dl->PathLineTo(ImVec2(b.x + b.w, ly));
            break;
        }
        case 0x256E: {  // ╮
            const f32 r = left < down ? left : down;
            dl->PathLineTo(ImVec2(b.x, ly));
            dl->PathArcTo(ImVec2(lx - r, ly + r), r, 1.5f * pi, 2.0f * pi);
            dl->PathLineTo(ImVec2(lx, b.y + b.h));
            break;
        }
        case 0x256F: {  // ╯
            const f32 r = left < up ? left : up;
            dl->PathLineTo(ImVec2(lx, b.y));
            dl->PathArcTo(ImVec2(lx - r, ly - r), r, 0.0f, 0.5f * pi);
            dl->PathLineTo(ImVec2(b.x, ly));
            break;
        }
        default: {      // ╰
            const f32 r = right < up ? right : up;
            dl->PathLineTo(ImVec2(lx, b.y));
            dl->PathArcTo(ImVec2(lx + r, ly - r), r, pi, 0.5f * pi);
            dl->PathLineTo(ImVec2(b.x + b.w, ly));
            break;
        }
    }
    dl->PathStroke(b.col, b.t);
}

ImU32 with_alpha(ImU32 col, f32 k) {
    const u32 a = (u32)((f32)((col >> IM_COL32_A_SHIFT) & 0xFF) * k + 0.5f);
    return (col & ~IM_COL32_A_MASK) | (a << IM_COL32_A_SHIFT);
}

bool draw_block(ImDrawList* dl, u32 cp, f32 x, f32 y, f32 w, f32 h, ImU32 col) {
    const f32 mx = x + floorf(w * 0.5f + 0.5f), my = y + floorf(h * 0.5f + 0.5f);
    const ImVec2 p0(x, y), p1(x + w, y + h);
    if (cp == 0x2580) dl->AddRectFilled(p0, ImVec2(x + w, my), col);
    else if (cp >= 0x2581 && cp <= 0x2588) {
        const f32 n = (f32)(cp - 0x2580);
        dl->AddRectFilled(ImVec2(x, y + h - floorf(h * n / 8.0f + 0.5f)), p1, col);
    } else if (cp >= 0x2589 && cp <= 0x258F) {
        const f32 n = (f32)(0x2590 - cp);
        dl->AddRectFilled(p0, ImVec2(x + floorf(w * n / 8.0f + 0.5f), y + h), col);
    } else if (cp == 0x2590) dl->AddRectFilled(ImVec2(mx, y), p1, col);
    else if (cp >= 0x2591 && cp <= 0x2593) dl->AddRectFilled(p0, p1, with_alpha(col, 0.25f * (f32)(cp - 0x2590)));
    else if (cp == 0x2594) dl->AddRectFilled(p0, ImVec2(x + w, y + floorf(h / 8.0f + 0.5f)), col);
    else if (cp == 0x2595) dl->AddRectFilled(ImVec2(x + w - floorf(w / 8.0f + 0.5f), y), p1, col);
    else {
        // Quadrants U+2596..U+259F: bits upper-left 1, upper-right 2, lower-left 4, lower-right 8.
        static const u8 kQuad[10] = { 4, 8, 1, 13, 9, 7, 11, 2, 6, 14 };
        const u8 q = kQuad[cp - 0x2596];
        if (q & 1) dl->AddRectFilled(p0, ImVec2(mx, my), col);
        if (q & 2) dl->AddRectFilled(ImVec2(mx, y), ImVec2(x + w, my), col);
        if (q & 4) dl->AddRectFilled(ImVec2(x, my), ImVec2(mx, y + h), col);
        if (q & 8) dl->AddRectFilled(ImVec2(mx, my), p1, col);
    }
    return true;
}

bool draw_powerline(ImDrawList* dl, u32 cp, f32 x, f32 y, f32 w, f32 h, ImU32 col, f32 t) {
    const ImVec2 tl(x, y), tr(x + w, y), bl(x, y + h), br(x + w, y + h);
    switch (cp) {
        case 0xE0B0: dl->AddTriangleFilled(tl, ImVec2(x + w, y + h * 0.5f), bl, col); break;
        case 0xE0B2: dl->AddTriangleFilled(tr, br, ImVec2(x, y + h * 0.5f), col); break;
        case 0xE0B1:
            dl->PathLineTo(tl);
            dl->PathLineTo(ImVec2(x + w, y + h * 0.5f));
            dl->PathLineTo(bl);
            dl->PathStroke(col, t);
            break;
        default:
            dl->PathLineTo(tr);
            dl->PathLineTo(ImVec2(x, y + h * 0.5f));
            dl->PathLineTo(br);
            dl->PathStroke(col, t);
            break;
    }
    return true;
}

}  // namespace

bool box_glyph_draw(ImDrawList* dl, u32 cp, f32 x, f32 y, f32 w, f32 h, ImU32 col) {
    const bool lines = cp >= 0x2500 && cp <= 0x257F;
    const bool block = cp >= 0x2580 && cp <= 0x259F;
    const bool powerline = cp >= 0xE0B0 && cp <= 0xE0B3;
    if (!lines && !block && !powerline) return false;
    if (w < 2.0f || h < 2.0f) return false;
    if (block) return draw_block(dl, cp, x, y, w, h, col);

    Box b;
    b.dl = dl;
    b.col = col;
    b.x = x;
    b.y = y;
    b.w = w;
    b.h = h;
    b.cx = x + floorf(w * 0.5f);
    b.cy = y + floorf(h * 0.5f);
    b.t = floorf(w / 9.0f + 0.5f) < 1.0f ? 1.0f : floorf(w / 9.0f + 0.5f);
    b.heavy = 2.0f * b.t;
    if (powerline) return draw_powerline(dl, cp, x, y, w, h, col, b.t);

    f32 g = floorf(w / 5.0f + 0.5f);
    if (g < b.t + 1.0f) g = b.t + 1.0f;
    const f32 g_max = floorf(w * 0.5f) - b.t;
    b.g = g > g_max && g_max >= 1.0f ? g_max : g;
    const u32 i = cp - 0x2500;
    for (u32 k = 0; k < 4; ++k) b.arm[k] = (u8)(kArms[i][k] - '0');

    if (i >= 0x71 && i <= 0x73) {       // ╱ ╲ ╳
        if (i != 0x72) dl->AddLine(ImVec2(x, y + h), ImVec2(x + w, y), col, b.t);
        if (i != 0x71) dl->AddLine(ImVec2(x, y), ImVec2(x + w, y + h), col, b.t);
        return true;
    }
    if (i >= 0x6D && i <= 0x70) {
        draw_rounded(b, cp);
        return true;
    }
    u32 dashes = 0;
    if (i >= 0x04 && i <= 0x07) dashes = 3;
    else if (i >= 0x08 && i <= 0x0B) dashes = 4;
    else if (i >= 0x4C && i <= 0x4F) dashes = 2;
    if (dashes) {
        const bool horiz = b.arm[ARM_L] != 0;
        draw_dashed(b, horiz, dashes, horiz ? b.arm[ARM_L] : b.arm[ARM_U]);
        return true;
    }
    for (u32 a = 0; a < 4; ++a) draw_arm(b, (Arm)a);
    return true;
}
