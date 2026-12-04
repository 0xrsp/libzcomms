#pragma once
// JSON-RPC 2.0 connection, transport-neutral (from multi-acc-ade's src/mcp/jsonrpc.h, shared there by the MCP client
// over stdio / streamable HTTP and the ACP client).
// The transport hands received bytes in (jrpc_feed: newline-delimited stream; jrpc_receive: one whole message) and
// sends what the connection hands it (JrpcHandlers.send). Messages are bounded (JRPC_MAX_MESSAGE); malformed input is
// counted and ignored, never answered (a peer that echoes errors would loop).
//
// Threads:
// - jrpc_feed / jrpc_receive run on the transport's reader thread (one per connection); on_request and
//   on_notification are called there, and so are reply callbacks of answered requests.
// - Reply callbacks of timed-out requests run on a thread-pool timer thread; of cancelled / failed / closed ones on
//   the thread that called jrpc_cancel / jrpc_fail / jrpc_close / jrpc_request.
// - Every other function may be called from any thread. Sends are serialized.
// Callbacks run outside the connection's locks; they must not block the reader thread on a reply that the same
// reader thread has to deliver (no jrpc_call from on_request / on_notification / reply callbacks).
#include "zc/json.h"
#include "zc/lines.h"

constexpr u32 JRPC_MAX_MESSAGE = 16u * 1024 * 1024;    // one message (line / HTTP body / SSE event)
constexpr u32 JRPC_MAX_PENDING = 256;                   // outstanding requests per connection
constexpr u32 JRPC_MAX_BATCH = 128;

enum JrpcErrorCode : i32 {
    JRPC_PARSE_ERROR = -32700,
    JRPC_INVALID_REQUEST = -32600,
    JRPC_METHOD_NOT_FOUND = -32601,
    JRPC_INVALID_PARAMS = -32602,
    JRPC_INTERNAL_ERROR = -32603,
    JRPC_REQUEST_CANCELLED = -32800,
};

// A request id exactly as received: number text or string contents (bounded; longer ids are rejected).
struct JrpcId {
    char text[72];
    bool is_string;
    bool valid;
};
// Writes the id (number raw, string quoted) / reads it from a node. False for null / other kinds / too long.
void jrpc_write_id(JsonWriter* w, const JrpcId* id);
bool jrpc_id_from(const JsonDoc* d, u32 node, JrpcId* out);

// Newline framing: JrpcLines / jrpc_lines_feed / jrpc_lines_free are in zc/lines.h (LINES_SKIP_BLANK framing; lines
// longer than the limit are dropped and counted).

// Appends a parsed value as compact JSON (re-serialization: validates and strips newlines from foreign JSON).
void jrpc_write_value(JsonWriter* w, const JsonDoc* d, u32 node);
// Parses `json` and appends it compactly; false (nothing written) when it isn't valid JSON or not `want_kind`
// (JSON_NONE as u8 0xFF = any kind).
bool jrpc_write_json(JsonWriter* w, const char* json, u32 len, u8 want_kind = 0xFF);

// ---- connection ----
enum JrpcStatus : u8 {
    JRPC_OK,                // result received
    JRPC_ERROR,             // error response received (code / message / error_data)
    JRPC_TIMEOUT,
    JRPC_CANCELLED,
    JRPC_CLOSED,            // connection closed before the reply
    JRPC_FAILED,            // couldn't send, no free slot, or transport error (jrpc_fail)
};

struct JrpcReply {
    u8 status;              // JrpcStatus
    i64 code;               // JRPC_ERROR: the peer's error code
    char message[512];      // error / failure text ("" when OK)
    JsonDoc doc;            // the response message (OK / ERROR); empty otherwise
    u32 result;             // OK: node of "result"
    u32 error_data;         // ERROR: node of error.data (JSON_NONE when absent)
};
void jrpc_reply_free(JrpcReply* r);

// Reply callback, called exactly once per request. It may take ownership of reply->doc (copy the struct, then zero
// reply->doc); otherwise the connection frees it after the call.
typedef void (*JrpcReplyFn)(void* user, JrpcReply* reply);

struct JrpcOutMsg {
    const char* json;       // one complete message without raw newlines; json[len] == '\n' (stream transports send len + 1)
    u32 len;
    const char* method;     // requests / notifications; null for responses
    u64 id;                 // requests: our id; 0 otherwise
    bool is_request;
    const void* hint;       // the request's transport hint (jrpc_request), else null
};

struct JrpcConn;

struct JrpcHandlers {
    void* user;
    // Sends one message; calls are serialized by the connection. False when the transport is gone.
    bool (*send)(void* user, const JrpcOutMsg* m);
    // A request from the peer: answer with jrpc_respond / jrpc_respond_error, now or later from any thread. Null =
    // every request gets "method not found".
    void (*on_request)(void* user, JrpcConn* c, const JrpcId* id, const char* method, const JsonDoc* d, u32 params);
    void (*on_notification)(void* user, const char* method, const JsonDoc* d, u32 params);     // may be null
    // One of our requests was cancelled or timed out: tell the peer (MCP notifications/cancelled, HTTP abort, ...).
    // May be null. Runs on the cancelling / timer thread.
    void (*on_abandon)(void* user, u64 id, bool timed_out);
};

JrpcConn* jrpc_open(const JrpcHandlers* h);
// Stream transports: bytes as they arrive, newline framed.
void jrpc_feed(JrpcConn* c, const char* bytes, u32 len);
// One whole message (object or batch array).
void jrpc_receive(JrpcConn* c, const char* json, u32 len);
// The input ended: pending requests complete with JRPC_CLOSED (message = reason) and new ones fail at once.
void jrpc_close(JrpcConn* c, const char* reason);
bool jrpc_closed(const JrpcConn* c);
// Frees the connection. The transport's reader must have stopped (no more feed / receive); pending requests are
// closed first.
void jrpc_free(JrpcConn* c);

// Sends a request. `params` is a JSON object / array (null = no params). timeout_ms 0 = none. `fn` is always called
// exactly once (immediately, on this thread, when sending fails). Returns the id (0 when it failed immediately).
u64 jrpc_request(JrpcConn* c, const char* method, const char* params, u32 params_len, u32 timeout_ms, JrpcReplyFn fn,
                 void* user, const void* hint = nullptr);
// Blocking request; `cancel` (optional) is polled. True when status is JRPC_OK. `out` is always filled (free it).
bool jrpc_call(JrpcConn* c, const char* method, const char* params, u32 params_len, u32 timeout_ms,
               const volatile bool* cancel, JrpcReply* out, const void* hint = nullptr);
// Calls on_abandon, then completes the pending request with JRPC_CANCELLED (timeouts: same order). False when it
// isn't pending.
bool jrpc_cancel(JrpcConn* c, u64 id);
// Completes a pending request with JRPC_FAILED (transport error, e.g. an HTTP status). False when not pending.
bool jrpc_fail(JrpcConn* c, u64 id, const char* message);
bool jrpc_pending(JrpcConn* c, u64 id);
bool jrpc_notify(JrpcConn* c, const char* method, const char* params, u32 params_len);
bool jrpc_respond(JrpcConn* c, const JrpcId* id, const char* result, u32 result_len);
bool jrpc_respond_error(JrpcConn* c, const JrpcId* id, i32 code, const char* message, const char* data_json = nullptr);

struct JrpcStats {
    u32 malformed;          // unparsable / invalid messages ignored
    u32 oversized;          // messages dropped for size
    u32 unmatched;          // responses with no pending request (late replies after timeout / cancel)
};
JrpcStats jrpc_stats(JrpcConn* c);
