#include "zc/sse.h"
#include "zc/test.h"
#include <string.h>

namespace {
struct Got {
    char events[8][32];
    char data[8][256];
    u32 n;
};
}  // namespace

static void on_event(void* user, const SseEvent* ev) {
    Got* g = (Got*)user;
    if (g->n >= 8) return;
    strncpy_s(g->events[g->n], ev->event, _TRUNCATE);
    strncpy_s(g->data[g->n], ev->data, _TRUNCATE);
    ++g->n;
}

static void feed_all(const char* s, u32 chunk, Got* g) {
    SseParser p;
    sse_init(&p);
    const u32 n = (u32)strlen(s);
    for (u32 i = 0; i < n; i += chunk) sse_feed(&p, s + i, (n - i < chunk) ? n - i : chunk, on_event, g);
    sse_finish(&p, on_event, g);
    sse_free(&p);
}

TEST(test_sse_basic, "net: SSE events, multi-line data, comments, any chunking") {
    const char* s = "\xEF\xBB\xBF: keep-alive\r\nevent: message_start\r\ndata: {\"a\":1}\r\n\r\n"
                    "data: line1\ndata:line2\n\n"
                    "event: ping\n\n"                       // no data: not dispatched
                    "data\n\n"                              // empty data line: dispatched with ""
                    "event: last\rdata: x\r\r"
                    "data: unterminated";                   // no blank line: dropped at finish
    for (u32 chunk = 1; chunk <= 7; ++chunk) {
        Got g = {};
        feed_all(s, chunk, &g);
        CHECKF(g.n == 4, "chunk %u: %u events", chunk, g.n);
        CHECK(!strcmp(g.events[0], "message_start") && !strcmp(g.data[0], "{\"a\":1}"));
        CHECK(!strcmp(g.events[1], "") && !strcmp(g.data[1], "line1\nline2"));
        CHECK(!strcmp(g.data[2], ""));
        CHECK(!strcmp(g.events[3], "last") && !strcmp(g.data[3], "x"));
    }
}
