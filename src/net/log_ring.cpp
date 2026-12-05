// Bounded stderr ring (see zc/log_ring.h). From multi-acc-ade's src/mcp/log_ring.cpp.
#include "zc/log_ring.h"
#include "zc/json.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

bool log_ring_init(LogRing* l) {
    *l = {};
    l->buf = (char*)malloc(LOG_RING_CAP);
    return l->buf != nullptr;
}

void log_ring_free(LogRing* l) {
    free(l->buf);
    *l = {};
}

void log_ring_add(LogRing* l, const char* s, u32 n) {
    if (!l->buf) return;
    AcquireSRWLockExclusive((SRWLOCK*)&l->lock);
    if (n >= LOG_RING_CAP) {
        memcpy(l->buf, s + n - LOG_RING_CAP, LOG_RING_CAP);
        l->pos = 0;
        l->len = LOG_RING_CAP;
    } else {
        for (u32 i = 0; i < n;) {
            const u32 at = (l->pos + l->len) % LOG_RING_CAP;
            const u32 room = LOG_RING_CAP - at;
            const u32 k = n - i < room ? n - i : room;
            memcpy(l->buf + at, s + i, k);
            i += k;
            const u32 grown = l->len + k;
            if (grown > LOG_RING_CAP) {
                l->pos = (l->pos + grown - LOG_RING_CAP) % LOG_RING_CAP;
                l->len = LOG_RING_CAP;
            } else {
                l->len = grown;
            }
        }
    }
    ReleaseSRWLockExclusive((SRWLOCK*)&l->lock);
}

void log_ring_copy(LogRing* l, Vec<char>* out) {
    buf_append(out, "", 0);
    if (!l->buf) return;
    AcquireSRWLockShared((SRWLOCK*)&l->lock);
    u32 skip = 0;   // don't start inside a UTF-8 sequence once the ring wrapped
    if (l->len == LOG_RING_CAP)
        while (skip < 3 && skip < l->len && ((u8)l->buf[(l->pos + skip) % LOG_RING_CAP] & 0xC0) == 0x80) ++skip;
    for (u32 i = skip; i < l->len;) {
        const u32 at = (l->pos + i) % LOG_RING_CAP;
        const u32 k = LOG_RING_CAP - at < l->len - i ? LOG_RING_CAP - at : l->len - i;
        buf_append(out, l->buf + at, k);
        i += k;
    }
    ReleaseSRWLockShared((SRWLOCK*)&l->lock);
}

void log_ring_last_line(LogRing* l, char* out, u32 cap) {
    if (!out || !cap) return;
    out[0] = 0;
    Vec<char> log = {};
    log_ring_copy(l, &log);
    u32 n = log.count;
    while (n && (log.data[n - 1] == '\n' || log.data[n - 1] == '\r' || log.data[n - 1] == ' ')) --n;
    u32 s = n;
    while (s && log.data[s - 1] != '\n') --s;
    if (n > s) snprintf(out, cap, "%.*s", (int)(n - s), log.data + s);
    vec_free(&log);
}
