#pragma once
// Server-sent events parser (WHATWG EventSource rules), pure: bytes in any chunking → events (LLM provider streams,
// MCP's legacy SSE transport). From multi-acc-ade's src/net/sse.h.
// Bounded: an event whose data exceeds SSE_MAX_EVENT is dropped and counted in `dropped`.
#include "zc/vec.h"

constexpr u32 SSE_MAX_EVENT = 32u * 1024 * 1024;

struct SseEvent {
    const char* event;      // "" when the stream sent no event: field
    const char* data;       // data lines joined with '\n', NUL-terminated
    u32 data_len;
    const char* id;         // last event id ("" if none)
};

typedef void (*SseFn)(void* user, const SseEvent* ev);

struct SseParser {
    Vec<char> line;         // current partial line
    Vec<char> data;         // data of the event being built
    char event[64];
    char id[128];
    bool have_data;         // at least one data: line (an empty data: line counts)
    bool skip_lf;           // previous chunk ended with CR: a leading LF belongs to it
    bool started;           // first byte seen (BOM check)
    bool oversized;         // current event over the limit: discard until its blank line
    bool skip_line;         // the current line was cut for size: its remaining bytes up to the line end are dropped
    u32 retry_ms;           // last retry: field (0 = none)
    u32 dropped;            // events dropped for size
};

void sse_init(SseParser* p);
void sse_free(SseParser* p);
// Feeds bytes; calls fn for each complete event (blank line). Never fails; malformed lines are ignored.
void sse_feed(SseParser* p, const char* bytes, u32 len, SseFn fn, void* user);
// End of stream: an unterminated last line is processed; an event without its blank line is NOT dispatched (spec).
void sse_finish(SseParser* p, SseFn fn, void* user);
