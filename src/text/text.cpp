// UTF-8 decode / hidden-control filter (zc/text.h).
#include "zc/text.h"
#include <string.h>

u32 text_utf8_decode(const char* s, u32* cp) {
    const u8 b0 = (u8)s[0];
    *cp = 0xFFFD;
    if (b0 < 0x80) {
        *cp = b0;
        return 1;
    }
    u32 len, min, v;
    if (b0 >= 0xC2 && b0 <= 0xDF) { len = 2; min = 0x80; v = b0 & 0x1F; }
    else if (b0 >= 0xE0 && b0 <= 0xEF) { len = 3; min = 0x800; v = b0 & 0x0F; }
    else if (b0 >= 0xF0 && b0 <= 0xF4) { len = 4; min = 0x10000; v = b0 & 0x07; }
    else return 1;
    for (u32 i = 1; i < len; ++i) {
        const u8 b = (u8)s[i];      // a NUL terminator fails this test, so we never read past it
        if ((b & 0xC0) != 0x80) return 1;
        v = (v << 6) | (b & 0x3F);
    }
    if (v < min || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) return 1;
    *cp = v;
    return len;
}

bool text_is_hidden_control(u32 cp) {
    if (cp < 0x20 || (cp >= 0x7F && cp <= 0x9F)) return true;
    if (cp == 0x061C || cp == 0x180E || cp == 0xFEFF) return true;
    if (cp >= 0x200B && cp <= 0x200F) return true;     // zero-width space / joiners, LRM, RLM
    if (cp >= 0x2028 && cp <= 0x202E) return true;     // line / paragraph separator, bidi embeddings / overrides
    if (cp >= 0x2060 && cp <= 0x206F) return true;     // word joiner, invisible operators, bidi isolates, ...
    if (cp >= 0xFFF9 && cp <= 0xFFFB) return true;     // interlinear annotation
    if (cp >= 0x1D173 && cp <= 0x1D17A) return true;   // musical format controls
    if (cp >= 0xE0000 && cp <= 0xE007F) return true;   // tag characters
    return false;
}

u32 text_clean(char* out, u32 cap, const char* s) {
    if (!cap) return 0;
    u32 n = 0;
    while (s && *s) {
        u32 cp;
        const u32 len = text_utf8_decode(s, &cp);
        const bool invalid = cp == 0xFFFD && len == 1 && (u8)*s >= 0x80;
        if (!invalid && !text_is_hidden_control(cp)) {
            if (n + len + 1 > cap) break;       // whole sequences only
            memcpy(out + n, s, len);
            n += len;
        }
        s += len;
    }
    out[n] = 0;
    return n;
}
