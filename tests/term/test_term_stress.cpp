// Robustness (pseudo-random input never crashes or hangs) and throughput.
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

bool invariants_ok(const Term* t) {
    return t->cursor.x < t->cols && t->cursor.y < t->rows && t->scroll_top < t->scroll_bottom + 1 &&
           t->scroll_bottom < t->rows && t->sb_count <= t->scrollback_max && t->sb_count + t->rows <= t->ring_cap &&
           t->ring_head < t->ring_cap && t->saved_main.x < t->cols && t->saved_main.y < t->rows &&
           t->saved_alt.x < t->cols && t->saved_alt.y < t->rows && t->vt.osc_len < VT_MAX_OSC &&
           t->vt.n_params <= VT_MAX_PARAMS && strlen(t->title) < TERM_TITLE_MAX && strlen(t->cwd) < TERM_CWD_MAX;
}

} // namespace

TEST(test_term_fuzz, "term: pseudo-random input (robustness)") {
    const u32 size = 4u << 20;
    u8* buf = (u8*)malloc(size);
    CHECK(buf != nullptr);
    if (!buf) return;
    u32 seed = 0x12345678u;
    for (u32 i = 0; i < size; ++i) {
        const u32 r = rng_next(&seed);
        u8 b;
        switch (r % 20) {
        case 0:
        case 1:
        case 2: b = 0x1B; break;
        case 3: b = '['; break;
        case 4: b = ']'; break;
        case 5:
        case 6:
        case 7: b = (u8)('0' + (r >> 8) % 10); break;
        case 8: b = ';'; break;
        case 9: b = (u8)((r >> 8) % 0x20); break;
        case 10: b = (u8)(0x80 + (r >> 8) % 0x80); break;
        case 11: b = "?>:= !#(P\\"[(r >> 8) % 10]; break;
        case 12:
        case 13: b = (u8)(0x40 + (r >> 8) % 0x3F); break;
        default: b = (u8)(r >> 8); break;
        }
        buf[i] = b;
    }
    Term t;
    CHECK(term_init(&t, 80, 24, 2000));
    u32 chunks = 0, bad = 0;
    char sel[256];
    u8 reply[512];
    for (u32 i = 0; i < size;) {
        const u32 n = 1 + rng_next(&seed) % 4096;
        const u32 k = size - i < n ? size - i : n;
        term_feed(&t, buf + i, k);
        i += k;
        if (!invariants_ok(&t)) ++bad;
        while (term_take_reply(&t, reply, sizeof(reply))) {
        }
        if (++chunks % 64 == 0) term_resize(&t, 1 + rng_next(&seed) % 300, 1 + rng_next(&seed) % 120);
        if (chunks % 16 == 0) {
            const u64 first = term_first_abs(&t);
            const TermPos a = { first + rng_next(&seed) % (term_line_count(&t) + 5), rng_next(&seed) % 400 };
            const TermPos b = { first + rng_next(&seed) % (term_line_count(&t) + 5), rng_next(&seed) % 400 };
            term_text(&t, a, b, (chunks / 16) % 2 != 0, sel, sizeof(sel));
            TermPos wa, wb;
            term_word_at(&t, a, "_-./", &wa, &wb);
            term_line_at(&t, b, &wa, &wb);
        }
    }
    CHECKF(bad == 0, "%u chunks broke invariants", bad);
    // The terminal still works afterwards.
    feed(&t, "\x18\x1b\\\x1b[0m\x1b[r\x1b[?1049l\x1b[?7h\x1b(B\x1b[4l\x1b[2J\x1b[Hok");
    CHECK_ROW(&t, 0, "ok");
    term_free(&t);
    free(buf);
}

TEST(test_term_perf, "term: throughput (mixed text + SGR + newlines)") {
    const u32 target = 8u << 20;
    Vec<u8> s = {};
    CHECK(vec_reserve(&s, target + 512));
    u32 i = 0;
    while (s.count < target) {
        char line[400];
        int n;
        if (i % 16 == 15)
            n = snprintf(line, sizeof(line), "\x1b[36m%05u\x1b[m \xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E caf\xC3\xA9 \xE2\x94\x82 \xE2\x9C\x94 done\r\n", i);
        else
            n = snprintf(line, sizeof(line),
                         "\x1b[32mINFO\x1b[0m 2026-12-04 12:%02u:%02u request id=%u path=/api/v1/items/%u status=200 "
                         "\x1b[1;38;5;208mtook\x1b[0m %u ms \x1b[38;2;120;130;140mtrace=%08x\x1b[m\r\n",
                         i % 60, (i / 60) % 60, i, i * 7, i % 997, i * 2654435761u);
        vec_append(&s, (const u8*)line, (u32)n);
        ++i;
    }
    Term t;
    CHECK(term_init(&t, 120, 40, 10000));
    const f64 t0 = timer_now();
    for (u32 off = 0; off < s.count; off += 65536) {
        const u32 k = s.count - off < 65536 ? s.count - off : 65536;
        term_feed(&t, s.data + off, k);
    }
    const f64 dt = timer_now() - t0;
    CHECK(t.sb_count == 10000 && t.dropped > 0);
    CHECK(invariants_ok(&t));
    const f64 mbs = (f64)s.count / (1024.0 * 1024.0) / (dt > 0 ? dt : 1e-9);
    if (g_verbose) printf("    term_feed: %.1f MB in %.1f ms = %.0f MB/s (%u lines)\n", (f64)s.count / (1024.0 * 1024.0), dt * 1000.0, mbs, i);
    // Plain ASCII without escapes (the fast path) for reference.
    Vec<u8> plain = {};
    vec_reserve(&plain, target + 128);
    const char* pl = "the quick brown fox jumps over the lazy dog 0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghij\r\n";
    while (plain.count < target) vec_append(&plain, (const u8*)pl, (u32)strlen(pl));
    const f64 t1 = timer_now();
    term_feed(&t, plain.data, plain.count);
    const f64 dt1 = timer_now() - t1;
    if (g_verbose) printf("    term_feed plain ASCII: %.0f MB/s\n", (f64)plain.count / (1024.0 * 1024.0) / (dt1 > 0 ? dt1 : 1e-9));
    vec_free(&plain);
    term_free(&t);
    vec_free(&s);
}
