// Bounded line framing (see zc/lines.h). Merges peregrine's read_lines and multi-acc-ade's jrpc_lines_feed.
#include "zc/lines.h"
#include <windows.h>
#include <string.h>

static void emit(LineSplitter* l, LineFn fn, void* user) {
    const bool cut = l->overflow || l->lost;
    const bool lost = l->lost;
    l->overflow = l->lost = false;
    if (cut) {
        ++l->dropped;
        if (lost || !(l->flags & LINES_TRUNCATE_LONG)) {
            l->line.count = 0;
            return;
        }
    }
    u32 n = l->line.count;
    if (n && l->line.data[n - 1] == '\r') --n;
    u32 s = 0;
    if (l->flags & LINES_SKIP_BLANK) {
        while (s < n && (l->line.data[s] == ' ' || l->line.data[s] == '\t')) ++s;
        if (s == n) {
            l->line.count = 0;
            return;
        }
    }
    fn(user, l->line.data ? l->line.data + s : "", n - s);
    l->line.count = 0;
}

void lines_feed(LineSplitter* l, const char* bytes, u32 len, LineFn fn, void* user) {
    const u32 max = l->max ? l->max : LINES_MAX_DEFAULT;
    u32 i = 0;
    while (i < len) {
        const char* nl = (const char*)memchr(bytes + i, '\n', len - i);
        const u32 end = nl ? (u32)(nl - bytes) : len;
        u32 n = end - i;
        if (!l->lost && (!l->overflow || (l->flags & LINES_TRUNCATE_LONG))) {
            if (l->line.count + (u64)n > max) {
                l->overflow = true;
                if (l->flags & LINES_TRUNCATE_LONG) {
                    n = l->line.count < max ? max - l->line.count : 0;    // keep the head (max may shrink mid-line)
                } else {
                    n = 0;
                    l->line.count = 0;
                }
            }
            if (n && !vec_append(&l->line, bytes + i, n)) {
                l->lost = true;                 // out of memory: the line is dropped
                l->line.count = 0;
            }
        }
        if (!nl) break;
        emit(l, fn, user);
        i = end + 1;
    }
}

void lines_finish(LineSplitter* l, LineFn fn, void* user) {
    if (l->line.count || l->overflow || l->lost) emit(l, fn, user);
    l->line.count = 0;
    l->overflow = l->lost = false;
}

void lines_free(LineSplitter* l) {
    vec_free(&l->line);
    *l = {};
}

void jrpc_lines_feed(JrpcLines* l, const char* bytes, u32 len, JrpcLineFn fn, void* user, u32 max) {
    l->max = max;
    l->flags = LINES_SKIP_BLANK;
    lines_feed(l, bytes, len, fn, user);
}

void jrpc_lines_free(JrpcLines* l) { lines_free(l); }

void read_lines(void* handle, LineFn fn, void* user, u32 flags, u32 max) {
    LineSplitter l = {};
    l.flags = flags;
    l.max = max;
    char* buf = (char*)malloc(64 * 1024);
    for (;;) {
        DWORD n = 0;
        if (!buf || !ReadFile((HANDLE)handle, buf, 64 * 1024, &n, nullptr) || !n) break;
        lines_feed(&l, buf, n, fn, user);
    }
    lines_finish(&l, fn, user);
    free(buf);
    lines_free(&l);
}

bool write_all(void* handle, const char* data, u32 len) {
    while (len) {
        DWORD n = 0;
        if (!WriteFile((HANDLE)handle, data, len, &n, nullptr) || !n) return false;
        data += n;
        len -= n;
    }
    return true;
}
