// REP / insert-mode printing: the linear paths (scr_repeat, segment-wise scr_print_ascii) must leave exactly the
// state character-by-character printing leaves, and a hostile stream of them must stay cheap.
#include "zc/timer.h"
#include "test_term_util.h"

namespace {

u32 rng_next(u32* s) {      // xorshift32
    u32 x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return *s = x;
}

bool same_screen(const Term* a, const Term* b) {
    if (term_line_count(a) != term_line_count(b) || term_first_abs(a) != term_first_abs(b)) return false;
    for (u32 i = 0; i < term_line_count(a); ++i) {
        u8 fa, fb;
        const Cell* la = term_line(a, i, &fa);
        const Cell* lb = term_line(b, i, &fb);
        if (fa != fb || memcmp(la, lb, (size_t)a->cols * sizeof(Cell)) != 0) return false;
    }
    return a->cursor.x == b->cursor.x && a->cursor.y == b->cursor.y && a->cursor.pending_wrap == b->cursor.pending_wrap &&
           a->vt.last_printed == b->vt.last_printed;
}

void append(Vec<u8>* v, const char* s) { vec_append(v, (const u8*)s, (u32)strlen(s)); }

}  // namespace

TEST(test_term_rep_equivalence, "term: REP / insert-mode runs equal char-by-char printing") {
    const char* chars[] = { "x", "\xE4\xB8\xAD", "q" };        // ASCII, wide, DEC graphics (after ESC ( 0)
    const u32 counts[] = { 0, 1, 2, 3, 5, 9, 13, 40, 77, 200, 5000 };
    u32 seed = 0xC0FFEEu, failures = 0, cases = 0;
    for (u32 iter = 0; iter < 3000; ++iter) {
        const u32 cols = 1 + rng_next(&seed) % 12, rows = 1 + rng_next(&seed) % 6, sb = rng_next(&seed) % 2 ? 5 : 0;
        const u32 ci = rng_next(&seed) % 3, count = counts[rng_next(&seed) % ARRAY_COUNT(counts)];
        const u32 flags = rng_next(&seed);
        // Shared prefix: some content (ASCII + wide), modes, a scroll region, a cursor position.
        Vec<u8> prefix = {};
        char tmp[64];
        if (flags & 1) append(&prefix, "\x1b[?1049h");
        for (u32 k = 0, n = rng_next(&seed) % 40; k < n; ++k)
            append(&prefix, rng_next(&seed) % 4 ? "ab" : "\xE4\xB8\xAD");
        if (rows > 1 && (flags & 2)) {
            const u32 top = 1 + rng_next(&seed) % rows, bottom = top + rng_next(&seed) % (rows - top + 1);
            snprintf(tmp, sizeof(tmp), "\x1b[%u;%ur", top, bottom);
            append(&prefix, tmp);
        }
        snprintf(tmp, sizeof(tmp), "\x1b[%u;%uH", 1 + rng_next(&seed) % rows, 1 + rng_next(&seed) % cols);
        append(&prefix, tmp);
        if (flags & 4) append(&prefix, "\x1b[4h");          // IRM
        if (flags & 8) append(&prefix, "\x1b[?7l");         // no autowrap
        if (flags & 16) append(&prefix, "\x1b[41m");        // a background color (blank cells use it)
        if (ci == 2) append(&prefix, "\x1b(0");
        if ((flags & 32) && cols > 1) {                     // pending wrap at the start
            snprintf(tmp, sizeof(tmp), "\x1b[%uG", cols);
            append(&prefix, tmp);
            append(&prefix, "z");
        }

        Term a, b;
        term_init(&a, cols, rows, sb);
        term_init(&b, cols, rows, sb);
        term_feed(&a, prefix.data, prefix.count);
        term_feed(&b, prefix.data, prefix.count);
        // a: the character + REP; b: the same number of characters one at a time (NUL ends each run: no-op).
        feed(&a, chars[ci]);
        snprintf(tmp, sizeof(tmp), "\x1b[%ub", count);
        feed(&a, tmp);
        const u32 reps = count ? count : 1, cap = cols * rows, total = 1 + (reps < cap ? reps : cap);
        for (u32 k = 0; k < total; ++k) {
            feed(&b, chars[ci]);
            term_feed(&b, (const u8*)"", 1);
        }
        ++cases;
        if (!same_screen(&a, &b)) {
            if (failures++ < 5)
                CHECKF(false, "iter %u: %ux%u sb %u char %u count %u flags 0x%X differ", iter, cols, rows, sb, ci, count,
                       flags & 63);
        }
        // Plain text in insert mode (segment-wise insertion) against one character per run.
        feed(&a, "\x1b[4h");
        feed(&b, "\x1b[4h");
        const char* text = "hello insert mode, wrapping across lines";
        feed(&a, text);
        for (const char* p = text; *p; ++p) {
            term_feed(&b, (const u8*)p, 1);
            term_feed(&b, (const u8*)"", 1);
        }
        if (!same_screen(&a, &b) && failures++ < 5) CHECKF(false, "iter %u: insert-mode text differs", iter);
        term_free(&a);
        term_free(&b);
        vec_free(&prefix);
    }
    CHECKF(failures == 0, "%u of %u cases differ", failures, cases);
}

TEST(test_term_rep_perf, "term: hostile REP / insert-mode streams stay linear (1000x1000)") {
    // 1000 × 1000 with a scroll region, insert mode, and a REP of 65535 after every printed character: before the
    // fix each REP cost O(count × cols) shifts plus a region scroll per line (minutes for this input).
    Term t;
    CHECK(term_init(&t, 1000, 1000, 1000));
    Vec<u8> s = {};
    append(&s, "\x1b[2;999r\x1b[999;1H\x1b[4h");
    for (u32 i = 0; i < 200; ++i) append(&s, i % 2 ? "x\x1b[65535b" : "\xE4\xB8\xAD\x1b[65535b");
    f64 t0 = timer_now();
    term_feed(&t, s.data, s.count);
    const f64 dt_region = timer_now() - t0;
    // The same on the full screen (lines go to scrollback) and with autowrap off.
    s.count = 0;
    append(&s, "\x1b[r\x1b[4h");
    for (u32 i = 0; i < 200; ++i) append(&s, "y\x1b[65535b");
    append(&s, "\x1b[?7l");
    for (u32 i = 0; i < 200; ++i) append(&s, "z\x1b[65535b");
    t0 = timer_now();
    term_feed(&t, s.data, s.count);
    const f64 dt_full = timer_now() - t0;
    if (g_verbose) printf("    REP x200 in a region: %.0f ms; full screen + no autowrap x400: %.0f ms\n", dt_region * 1000.0, dt_full * 1000.0);
    // Generous bounds (debug builds, slow machines); the quadratic version took minutes.
    CHECKF(dt_region < 10.0 && dt_full < 10.0, "too slow: %.1f s / %.1f s", dt_region, dt_full);
    CHECK(t.cursor.x < t.cols && t.cursor.y < t.rows);
    term_free(&t);
    vec_free(&s);
}
