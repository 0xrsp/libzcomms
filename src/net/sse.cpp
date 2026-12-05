#include "zc/sse.h"
#include <string.h>
#include <stdlib.h>

void sse_init(SseParser* p) { *p = {}; }

void sse_free(SseParser* p) {
    vec_free(&p->line);
    vec_free(&p->data);
    *p = {};
}

static void reset_event(SseParser* p) {
    p->data.count = 0;
    p->event[0] = 0;
    p->have_data = false;
    p->oversized = false;
}

static void dispatch(SseParser* p, SseFn fn, void* user) {
    if (p->oversized) {
        ++p->dropped;
        reset_event(p);
        return;
    }
    if (!p->have_data) {        // spec: no data → no event (event: alone is reset)
        reset_event(p);
        return;
    }
    if (!vec_push(&p->data, (char)0)) {
        reset_event(p);
        return;
    }
    SseEvent ev;
    ev.event = p->event;
    ev.data = p->data.data;
    ev.data_len = p->data.count - 1;
    ev.id = p->id;
    fn(user, &ev);
    reset_event(p);
}

static void copy_field(char* out, u32 cap, const char* v, u32 n) {
    if (n >= cap) n = cap - 1;
    memcpy(out, v, n);
    out[n] = 0;
}

static void process_line(SseParser* p, const char* s, u32 n, SseFn fn, void* user) {
    if (n == 0) {
        dispatch(p, fn, user);
        return;
    }
    if (s[0] == ':') return;    // comment / keep-alive
    u32 colon = 0;
    while (colon < n && s[colon] != ':') ++colon;
    const char* name = s;
    const u32 name_len = colon;
    const char* v = colon < n ? s + colon + 1 : s + n;
    u32 vn = colon < n ? n - colon - 1 : 0;
    if (vn && v[0] == ' ') { ++v; --vn; }
    auto is = [&](const char* f) { return strlen(f) == name_len && !memcmp(name, f, name_len); };
    if (is("data")) {
        if (p->oversized) return;
        if ((u64)p->data.count + vn + 1 > SSE_MAX_EVENT) {
            p->oversized = true;
            p->data.count = 0;
            return;
        }
        if (p->have_data && !vec_push(&p->data, '\n')) { p->oversized = true; return; }
        if (vn && !vec_append(&p->data, v, vn)) { p->oversized = true; return; }
        p->have_data = true;
    } else if (is("event")) {
        copy_field(p->event, sizeof(p->event), v, vn);
    } else if (is("id")) {
        if (!memchr(v, 0, vn)) copy_field(p->id, sizeof(p->id), v, vn);
    } else if (is("retry")) {
        u32 ms = 0;
        bool ok = vn > 0;
        for (u32 i = 0; i < vn && ok; ++i) {
            if (v[i] < '0' || v[i] > '9' || ms > 100000000u) ok = false;
            else ms = ms * 10 + (u32)(v[i] - '0');
        }
        if (ok) p->retry_ms = ms;
    }
}

void sse_feed(SseParser* p, const char* b, u32 len, SseFn fn, void* user) {
    u32 i = 0;
    if (!p->started) {
        // A UTF-8 BOM at the very start is skipped however the chunks split it: its bytes so far wait in `line`.
        static const u8 BOM[3] = { 0xEF, 0xBB, 0xBF };
        while (i < len && p->line.count < 3 && (u8)b[i] == BOM[p->line.count] && vec_push(&p->line, b[i])) ++i;
        if (p->line.count == 3) {
            p->line.count = 0;
            p->started = true;
        } else if (i < len) {
            p->started = true;      // not a BOM: the bytes kept are the start of the first line
        } else {
            return;
        }
    }
    if (p->skip_lf && i < len) {
        if (b[i] == '\n') ++i;
        p->skip_lf = false;
    }
    while (i < len) {
        // Find the end of the line in this chunk.
        u32 j = i;
        while (j < len && b[j] != '\n' && b[j] != '\r') ++j;
        if (j == len) {         // partial line: keep it (bounded: an endless line is cut, its event dropped)
            const u32 n = j - i;
            if (p->skip_line) return;
            if ((u64)p->line.count + n > SSE_MAX_EVENT || !vec_append(&p->line, b + i, n)) {
                p->line.count = 0;
                p->oversized = true;
                p->skip_line = true;
            }
            return;
        }
        if (p->skip_line) {     // the tail of a cut line is not a line of its own
            p->skip_line = false;
            p->line.count = 0;
        } else if (p->line.count) {
            if (vec_append(&p->line, b + i, j - i)) process_line(p, p->line.data, p->line.count, fn, user);
            else p->oversized = true;       // out of memory: the line is lost, so is its event
            p->line.count = 0;
        } else {
            process_line(p, b + i, j - i, fn, user);
        }
        if (b[j] == '\r') {
            if (j + 1 < len) {
                if (b[j + 1] == '\n') ++j;
            } else {
                p->skip_lf = true;
            }
        }
        i = j + 1;
    }
}

void sse_finish(SseParser* p, SseFn fn, void* user) {
    if (p->line.count) {
        // A trailing line without newline is processed, but the event isn't dispatched without its blank line.
        process_line(p, p->line.data, p->line.count, fn, user);
        p->line.count = 0;
    }
    p->skip_line = false;
    reset_event(p);
}
