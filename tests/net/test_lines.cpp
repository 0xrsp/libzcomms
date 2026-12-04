// Line framing options (zc/lines.h), read_lines / write_all on handles, the stderr log ring.
#include "zc/lines.h"
#include "zc/log_ring.h"
#include "zc/test.h"
#include <windows.h>
#include <string.h>

namespace {

struct Got {
    char line[8][64];
    u32 len[8];
    u32 n;
};

void collect(void* user, const char* line, u32 len) {
    Got* g = (Got*)user;
    if (g->n < 8) {
        const u32 k = len < 63 ? len : 63;
        memcpy(g->line[g->n], line, k);
        g->line[g->n][k] = 0;
        g->len[g->n] = len;
    }
    ++g->n;
}

}  // namespace

TEST(test_lines_default, "net: lines default (blank lines kept, overlong dropped, finish)") {
    LineSplitter l = {};
    l.max = 8;
    Got g = {};
    const char* s = "ab\r\n\n  \n0123456789\nok\ntail";
    for (u32 i = 0; s[i]; ++i) lines_feed(&l, s + i, 1, collect, &g);
    CHECKF(g.n == 4, "lines %u", g.n);
    CHECK(!strcmp(g.line[0], "ab") && g.len[1] == 0 && !strcmp(g.line[2], "  ") && !strcmp(g.line[3], "ok"));
    CHECK(l.dropped == 1);
    lines_finish(&l, collect, &g);
    CHECK(g.n == 5 && !strcmp(g.line[4], "tail"));
    lines_finish(&l, collect, &g);      // nothing left
    CHECK(g.n == 5);
    lines_free(&l);
}

TEST(test_lines_flags, "net: lines skip-blank and truncate-long") {
    LineSplitter l = {};
    l.flags = LINES_SKIP_BLANK;
    Got g = {};
    const char* s = "\n \t\n  x y \r\n";
    lines_feed(&l, s, (u32)strlen(s), collect, &g);
    CHECK(g.n == 1 && !strcmp(g.line[0], "x y "));
    lines_free(&l);

    l = {};
    l.flags = LINES_TRUNCATE_LONG;
    l.max = 4;
    g = {};
    const char* t = "abcdefgh\nxy\n0123";
    lines_feed(&l, t, 3, collect, &g);
    lines_feed(&l, t + 3, (u32)strlen(t) - 3, collect, &g);
    CHECK(g.n == 2 && !strcmp(g.line[0], "abcd") && !strcmp(g.line[1], "xy"));
    lines_finish(&l, collect, &g);
    CHECK(g.n == 3 && !strcmp(g.line[2], "0123"));
    lines_feed(&l, "0123456\n", 8, collect, &g);
    CHECK(g.n == 4 && !strcmp(g.line[3], "0123") && l.dropped == 2);
    lines_free(&l);
}

TEST(test_lines_handles, "net: read_lines / write_all on a pipe") {
    HANDLE r, w;
    CHECK(CreatePipe(&r, &w, nullptr, 0));
    const char* s = "one\r\ntwo\n\nlast";
    CHECK(write_all(w, s, (u32)strlen(s)));
    CloseHandle(w);
    Got g = {};
    read_lines(r, collect, &g);
    CHECK(g.n == 4 && !strcmp(g.line[0], "one") && !strcmp(g.line[1], "two") && g.len[2] == 0 && !strcmp(g.line[3], "last"));
    CloseHandle(r);
    CHECK(CreatePipe(&r, &w, nullptr, 0));
    CloseHandle(r);
    CHECK(!write_all(w, "x", 1));       // reader gone
    CloseHandle(w);
}

TEST(test_log_ring, "net: log ring keeps the tail") {
    LogRing l;
    CHECK(log_ring_init(&l));
    log_ring_add(&l, "first line\nsecond\n\n", 19);
    char last[64];
    log_ring_last_line(&l, last, sizeof(last));
    CHECK(!strcmp(last, "second"));
    char* big = (char*)malloc(LOG_RING_CAP + 100);
    memset(big, 'x', LOG_RING_CAP + 100);
    memcpy(big + LOG_RING_CAP + 90, "\nthe end\n", 9);
    log_ring_add(&l, big, LOG_RING_CAP + 99);
    Vec<char> all = {};
    log_ring_copy(&l, &all);
    CHECK(all.count == LOG_RING_CAP && all.data[all.count] == 0);
    log_ring_last_line(&l, last, sizeof(last));
    CHECK(!strcmp(last, "the end"));
    vec_free(&all);
    free(big);
    log_ring_free(&l);
}
