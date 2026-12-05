#pragma once
// MCP server core, transport-neutral: JSON-RPC handling of server/discover, initialize, ping, tools/list and
// tools/call over a static tool table. Dual-era: requests carrying _meta protocolVersion are served statelessly
// (2026-07-28); initialize selects legacy semantics per connection (MCP_SERVER_LEGACY_ONLY: legacy only). Serve it
// over stdio (mcp_serve_lines), a named pipe (mcp_pipe_host_*) or call it in-process (mcp_server_call).
// From multi-acc-ade's src/mcp/server.h (itself adapted from peregrine's src/mcp/mcp.cpp).
//
//     static void run_notify(void* user, const JsonDoc* a, u32 obj, McpToolResult* out) { ... }
//     static const McpToolDef s_tools[] = { { "notify", "Shows a notification", R"({"type":"object",...})", run_notify, 0 } };
//     static const McpServerCore s_core = { "myapp", "0.1.0", "Tools of my app.", s_tools, 1, nullptr };
#include "zc/mcp_result.h"
#include "zc/pipe.h"

struct McpToolDef;

// Tool function: arguments are a parsed JSON object (`obj`). Called on whatever thread serves the request (pipe
// client threads, in-process callers) — tool functions must be thread-safe.
typedef void (*McpToolFn)(void* user, const JsonDoc* args, u32 obj, McpToolResult* out);
// Same with the tool's own definition (table-driven adapters: one function for many tools, `tool->data` per tool).
typedef void (*McpToolCallFn)(void* user, const McpToolDef* tool, const JsonDoc* args, u32 obj, McpToolResult* out);

enum McpToolHints : u32 {
    MCP_TOOL_READONLY = 1,
    MCP_TOOL_DESTRUCTIVE = 2,
    MCP_TOOL_OPEN_WORLD = 4,
    MCP_TOOL_IDEMPOTENT = 8,            // idempotentHint (written only with MCP_SERVER_IDEMPOTENT_HINT)
    // Never sent: the app's own marker for an in-process tool that changes data the user keeps (multi-acc-ade's
    // permission class for its in-process servers' tools).
    MCP_TOOL_EDITS = 16,
};

struct McpToolDef {
    const char* name;
    const char* description;
    const char* input_schema_json;      // JSON Schema object (may be pretty-printed; null = {"type":"object"})
    McpToolFn fn;                       // null: `call` is used
    u32 hints;                          // McpToolHints → annotations
    McpToolCallFn call;
    const void* data;                   // for `call`
};

enum McpServerFlags : u32 {
    // Only the legacy handshake (2025-11-25 and older): no server/discover, _meta protocolVersion ignored. peregrine.
    MCP_SERVER_LEGACY_ONLY = 1,
    // tools/list annotations always include idempotentHint (from MCP_TOOL_IDEMPOTENT). peregrine.
    MCP_SERVER_IDEMPOTENT_HINT = 2,
};

struct McpServerCore {
    const char* name;                   // serverInfo.name
    const char* version;
    const char* instructions;           // may be null
    const McpToolDef* tools;
    u32 tool_count;
    void* user;                         // passed to every tool function
    const char* title;                  // serverInfo.title (null = omitted)
    u32 flags;                          // McpServerFlags
    // Notification {"method":<caller_method>,"params":{"token":"<hex>"}} naming the connection's caller (see
    // McpCallCtx); null = none. multi-acc-ade: "ade/caller".
    const char* caller_method;
    u32 result_text_max;                // McpToolResult.text_max for tool calls (0 = MCP_RESULT_TEXT_MAX)
};

constexpr u32 MCP_CALLER_CAP = 72;

// Per-connection state (the legacy handshake). Zero-initialize.
struct McpServerSession {
    char protocol[16];                  // negotiated legacy version ("" before initialize)
    char client[64];                    // clientInfo.name
    char caller[MCP_CALLER_CAP];        // from the connection's first caller notification ("" = unknown)
    bool initialized;                   // initialize answered
    bool ready;                         // notifications/initialized received
};

// Who is calling, per thread, for tools that act on the app's own sessions: `caller` is the calling session's token
// ("" = unknown), `cancel` its stop flag (may be null). Set by mcp_server_handle around a tools/call from the
// connection's caller notification (hex, <= 64 chars, the first one wins) and by in-process callers around their
// calls. Tool functions read it with mcp_call_ctx().
struct McpCallCtx {
    const char* caller;
    const volatile bool* cancel;
};
void mcp_call_ctx_set(const McpCallCtx* ctx);      // null clears
McpCallCtx mcp_call_ctx();                         // caller never null
bool mcp_caller_token_ok(const char* token);       // 1..64 lower-case hex digits

extern const char* const MCP_SERVER_VERSIONS[];     // every version the core speaks, newest first (2026-07-28 first)
extern const u32 MCP_SERVER_VERSION_COUNT;

// Handles one message (object or batch) and appends the reply line ("...\n") to `out` (nothing for notifications).
// Malformed input gets a JSON-RPC error reply; never fails otherwise.
void mcp_server_handle(const McpServerCore* core, McpServerSession* s, const char* msg, u32 len, Vec<char>* out);
const McpToolDef* mcp_server_find(const McpServerCore* core, const char* name);
// Runs a tool directly with JSON arguments (in-process callers). False when the tool is unknown or the arguments
// aren't a JSON object (error result filled).
bool mcp_server_call(const McpServerCore* core, const char* name, const char* args_json, u32 len, McpToolResult* out);
// The legacy tools/list result object ({"tools":[...]}) (peregrine's mcp_tools_json: tests, docs).
void mcp_server_tools_json(const McpServerCore* core, Vec<char>* out);

// Serves one connection over synchronous handles (stdio) until `in` ends: read_lines(in, ..., line_flags) →
// mcp_server_handle → write_all(out). The unterminated last line is handled too.
void mcp_serve_lines(const McpServerCore* core, void* in, void* out, u32 line_flags = LINES_SKIP_BLANK);

// ---- named-pipe host ----
// One McpServerSession per pipe client. `cfg` supplies the pipe settings (name / prefix, flags, limits, line framing,
// dispatch, on_thread_start); its user / on_connect / on_disconnect / on_line are the host's own and ignored.
// multi-acc-ade: prefix "multi-acc-ade-mcp-", line_flags LINES_SKIP_BLANK. The core must outlive the host.
struct McpPipeHost;
McpPipeHost* mcp_pipe_host_start(const McpServerCore* core, const PipeServerConfig* cfg, char* name_out, u32 cap,
                                 char* err = nullptr, u32 err_cap = 0);
void mcp_pipe_host_stop(McpPipeHost* h);           // safe on null
u32 mcp_pipe_host_clients(McpPipeHost* h);
bool mcp_pipe_host_stopping(const McpPipeHost* h);
PipeServer* mcp_pipe_host_server(McpPipeHost* h);
