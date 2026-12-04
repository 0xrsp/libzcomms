#pragma once
// Helpers shared by the tests/test_term*.cpp files.
#include "zc/str.h"
#include "zc/term.h"
#include "zc/test.h"
#include <stdio.h>
#include <string.h>

inline void feed(Term* t, const char* s) {
    term_feed(t, (const u8*)s, strlen(s));
}

// Logical line `i` of the active screen as UTF-8: empty cells as spaces, wide tails skipped, trailing blanks trimmed.
inline const char* line_str(const Term* t, u32 i) {
    static char buf[8][4096];
    static u32 next;
    char* out = buf[next++ % 8];
    const Cell* line = term_line(t, i, nullptr);
    u32 n = 0, keep = 0;
    for (u32 x = 0; x < t->cols && n + 4 < sizeof(buf[0]); ++x) {
        if (line[x].ch == CELL_WIDE_TAIL) continue;
        n += line[x].ch ? utf8_encode(line[x].ch, out + n) : (out[n] = ' ', 1u);
        if (line[x].ch && line[x].ch != ' ') keep = n;
    }
    out[keep] = 0;
    return out;
}

// Screen row y of the active screen.
inline const char* row_str(const Term* t, u32 y) {
    return line_str(t, term_line_count(t) - t->rows + y);
}

inline const Cell* row_cells(const Term* t, u32 y) {
    return term_line(t, term_line_count(t) - t->rows + y, nullptr);
}

inline u8 row_flags(const Term* t, u32 y) {
    u8 f = 0;
    term_line(t, term_line_count(t) - t->rows + y, &f);
    return f;
}

// Takes the whole pending reply as a string.
inline const char* reply_str(Term* t) {
    static char buf[256];
    const u32 n = term_take_reply(t, (u8*)buf, sizeof(buf) - 1);
    buf[n] = 0;
    return buf;
}

#define CHECK_ROW(t, y, expect)                                                                 \
    do {                                                                                        \
        const char* got_ = row_str(t, y);                                                       \
        CHECKF(!strcmp(got_, expect), "row %u: got \"%s\", want \"%s\"", (u32)(y), got_, expect); \
    } while (0)

#define CHECK_CURSOR(t, cx, cy)                                                                  \
    CHECKF((t)->cursor.x == (u32)(cx) && (t)->cursor.y == (u32)(cy), "cursor (%u,%u), want (%u,%u)", \
           (t)->cursor.x, (t)->cursor.y, (u32)(cx), (u32)(cy))
