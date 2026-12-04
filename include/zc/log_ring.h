#pragma once
// Bounded ring of a child's stderr (MCP stdio servers, agents): the last LOG_RING_CAP bytes. Thread-safe.
#include "zc/vec.h"

constexpr u32 LOG_RING_CAP = 64 * 1024;

struct LogRing {
    char* buf;              // null until log_ring_init
    u32 pos, len;
    void* lock;             // SRWLOCK storage (zero = initialized)
};

bool log_ring_init(LogRing* l);
void log_ring_free(LogRing* l);
void log_ring_add(LogRing* l, const char* s, u32 n);
// Appends the contents (oldest first, NUL-terminated) to `out`.
void log_ring_copy(LogRing* l, Vec<char>* out);
// The last non-empty line, bounded to cap (for error messages).
void log_ring_last_line(LogRing* l, char* out, u32 cap);
