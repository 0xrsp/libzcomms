#pragma once
// Bounded '\n' line framing for newline-delimited streams (stdio / pipe JSON-RPC, MCP). Bytes in any chunking go in;
// complete lines come out (a trailing '\r' stripped). A line longer than `max` never grows the buffer past it.
//     LineSplitter ls = {};                       // zero = defaults (16 MiB lines, overlong dropped, blanks kept)
//     lines_feed(&ls, buf, n, on_line, user);  ...  lines_finish(&ls, on_line, user);  lines_free(&ls);
#include "zc/vec.h"

constexpr u32 LINES_MAX_DEFAULT = 16u * 1024 * 1024;

typedef void (*LineFn)(void* user, const char* line, u32 len);

enum LineSplitFlags : u32 {
    // Skip lines that are empty or only spaces / tabs and trim leading spaces / tabs (JSON-RPC framing; this is what
    // multi-acc-ade's jrpc_lines_feed did). Without it every line is delivered as is, empty ones too.
    LINES_SKIP_BLANK = 1,
    // An overlong line is delivered cut to its first `max` bytes instead of being dropped (peregrine's read_lines).
    // Default: dropped up to its newline and counted in `dropped`.
    LINES_TRUNCATE_LONG = 2,
};

struct LineSplitter {
    Vec<char> line;         // current partial line
    u32 max;                // longest line in bytes (0 = LINES_MAX_DEFAULT)
    u32 flags;              // LineSplitFlags
    bool overflow;          // current line exceeded max (dropped or cut up to its newline)
    bool lost;              // current line dropped: out of memory
    u32 dropped;            // lines dropped for size (or cut, with LINES_TRUNCATE_LONG)
};

// Calls fn for every complete line in `bytes`.
void lines_feed(LineSplitter* l, const char* bytes, u32 len, LineFn fn, void* user);
// End of input: delivers an unterminated last line (same rules as a terminated one), then resets.
void lines_finish(LineSplitter* l, LineFn fn, void* user);
void lines_free(LineSplitter* l);

// multi-acc-ade names (mcp/jsonrpc.h): LINES_SKIP_BLANK framing with a per-call limit (0 = LINES_MAX_DEFAULT).
typedef LineSplitter JrpcLines;
typedef LineFn JrpcLineFn;
void jrpc_lines_feed(JrpcLines* l, const char* bytes, u32 len, JrpcLineFn fn, void* user, u32 max = 0);
void jrpc_lines_free(JrpcLines* l);

// Reads '\n'-separated lines from a (synchronous) handle until EOF / error, calling fn for each; the unterminated
// last line is delivered too. peregrine's read_lines (src/mcp/mcp.cpp) = read_lines(h, fn, user, LINES_TRUNCATE_LONG).
void read_lines(void* handle, LineFn fn, void* user, u32 flags = 0, u32 max = 0);
// WriteFile loop on a synchronous handle. False when the handle can't take all the bytes.
bool write_all(void* handle, const char* data, u32 len);
