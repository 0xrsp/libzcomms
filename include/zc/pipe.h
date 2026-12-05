#pragma once
// Secure local named pipes: a per-instance line-oriented server (one thread per client) and the client side
// (connect with an owner check, overlapped I/O with timeout, a stdio <-> pipe relay with a flush handshake).
// Built from peregrine's src/mcp/host.cpp and multi-acc-ade's src/mcp/pipe_host.cpp + bridge.cpp.
//
// Security: the pipe's DACL grants GENERIC_ALL to the current user only ("D:P(A;;GA;;;<user SID>)", optionally plus
// Administrators) and its mandatory label is the server's own integrity level with no read / write up (lower-integrity
// processes of the user can't open it), PIPE_REJECT_REMOTE_CLIENTS, FILE_FLAG_FIRST_PIPE_INSTANCE (no squatting on an
// existing name; later instances are created while another one is open, so the name is never free); clients connect
// with SECURITY_ANONYMOUS impersonation and refuse a pipe whose owner isn't this user or whose integrity label is
// below their own (capped at medium: a low-integrity squatter).
#include "zc/lines.h"

constexpr u32 PIPE_WAIT_FOREVER = 0xFFFFFFFFu;
constexpr u32 PIPE_MAX_CLIENTS_DEFAULT = 16;
constexpr u32 PIPE_MAX_CLIENTS_LIMIT = 64;
constexpr u32 PIPE_BUF_DEFAULT = 64 * 1024;

// Security descriptor for a pipe of the current user ("D:P(A;;GA;;;<user SID>)", + "(A;;GA;;;BA)" with
// allow_admins, + "S:(ML;;NWNR;;;<own level>)" with integrity_label when the process is at medium or above).
// Free with LocalFree. Null on failure (GetLastError).
void* pipe_security_descriptor(bool allow_admins, bool integrity_label = true);
// True when the pipe's owner is this process's user, or (unless user_only) its token's default owner (an elevated
// process's objects are owned by Administrators), and its integrity label (none = medium) is not below this process's
// level capped at medium (refuses a pipe a low-integrity process of the user created under the name). The handle
// needs READ_CONTROL. peregrine's verify_pipe_owner(p) = pipe_owned_by_us(p, true).
bool pipe_owned_by_us(void* pipe, bool user_only = false);

// ---- server ----

enum PipeServerFlags : u32 {
    // Name "\\.\pipe\<prefix><pid>" (predictable: `--attach <pid>`). Default: "\\.\pipe\<prefix><pid>-<32 hex>" with
    // 128 random bits, so another process can't guess it.
    PIPE_SERVER_PID_NAME = 1,
    PIPE_SERVER_ALLOW_ADMINS = 2,       // DACL also grants Administrators (a client running as another admin account)
    // An unterminated last line (the client disconnected mid-line) is still handled. Default: discarded.
    PIPE_SERVER_RUN_LAST_LINE = 4,
    // No mandatory label: the pipe counts as medium integrity, so an elevated server also takes clients from the user's
    // non-elevated processes (peregrine before the library). Default: labelled at the server's own level.
    PIPE_SERVER_NO_INTEGRITY_LABEL = 8,
};

struct PipeServer;
typedef void (*PipeJobFn)(void* job);

struct PipeServerConfig {
    const char* name;           // full UTF-8 name "\\.\pipe\..." (wins over prefix), or null
    const char* prefix;         // name prefix when `name` is null, e.g. "myapp-mcp-" (required then)
    u32 flags;                  // PipeServerFlags
    u32 max_clients;            // concurrent clients (0 = 16, at most 64); more are disconnected at once
    u32 buf_size;               // pipe buffers and read size (0 = 64 KiB)
    u32 line_flags;             // LineSplitFlags of the request framing
    u32 max_line;               // longest request line (0 = LINES_MAX_DEFAULT)

    // Handlers run on the client's thread (requests of one client in order, clients in parallel).
    void* user;
    void* (*on_connect)(void* user);                        // per-client state (may be null; so may the result)
    void (*on_disconnect)(void* user, void* client);
    // One request line: append the reply (if any) to `reply` (cleared before each call); it's written to the client.
    // A failed write marks the client broken: its remaining lines are skipped and it's disconnected.
    void (*on_line)(void* user, void* client, const char* line, u32 len, Vec<char>* reply);

    // Optional: runs each on_line call elsewhere (e.g. on a UI thread between frames). Must call fn(job) once and
    // return when it's done, or return without calling it once pipe_server_stopping(server) (no reply is sent).
    // It must not wait for the thread that calls pipe_server_stop.
    void* dispatch_user;
    void (*dispatch)(void* dispatch_user, const PipeServer* server, PipeJobFn fn, void* job);
    // Optional: first thing on the listener / each client thread (crash reporter registration).
    void (*on_thread_start)(void* dispatch_user, bool listener);
};

// Creates the first pipe instance (the pipe exists when this returns) and starts the listener thread. `name_out`
// (optional) receives the UTF-8 pipe name. Null on failure (err says why).
PipeServer* pipe_server_start(const PipeServerConfig* cfg, char* name_out, u32 cap, char* err = nullptr, u32 err_cap = 0);
// Stops listening, disconnects every client (cancelling their blocking reads) and joins the threads. Safe on null.
void pipe_server_stop(PipeServer* s);
bool pipe_server_stopping(const PipeServer* s);
u32 pipe_server_clients(const PipeServer* s);       // currently connected
const char* pipe_server_name(const PipeServer* s);  // UTF-8

// ---- client ----

enum PipeConnectFlags : u32 {
    PIPE_CONNECT_SYNC = 1,              // synchronous handle (default: FILE_FLAG_OVERLAPPED, for pipe_io / the relay)
    PIPE_CONNECT_OWNER_USER_ONLY = 2,   // owner check with user_only (peregrine)
};

// Opens "\\.\pipe\..." (other paths are refused) for read / write, retrying while the server is between instances
// (busy: WaitNamedPipe 500 ms, not found: 10 x 50 ms), then checks the owner. Null on failure: err gets a message
// and win32_error the code (ERROR_INVALID_OWNER when the owner check failed).
void* pipe_connect(const char* name, u32 flags, char* err, u32 cap, u32* win32_error = nullptr);
// First "\\.\pipe\<prefix>*" owned by us (each candidate is opened briefly) into out. False when none.
bool pipe_find(const char* prefix, char* out, u32 cap, bool user_only = false);

// One ReadFile / WriteFile on an overlapped or synchronous handle (`event`: a manual-reset event, reset here). Waits
// at most timeout_ms (then the I/O is cancelled and false returned with ERROR_TIMEOUT). A read of 0 bytes is false.
bool pipe_io(void* h, void* buf, u32 len, bool write, void* event, u32* done, u32 timeout_ms = PIPE_WAIT_FOREVER);
bool pipe_write_all(void* h, const char* data, u32 len, void* event, u32 timeout_ms = PIPE_WAIT_FOREVER);

// ---- stdio <-> pipe relay ----

struct PipeBridgeOptions {
    const char* flush_method;   // method of the flush request (null = "bridge/flush"; any reply carrying its id counts)
    const char* flush_prefix;   // flush request id = prefix + 32 random hex (null = "bridge-flush-"; <= 40 chars)
    u32 flush_ms;               // wait for the flush answer after stdin ends (0 = 5000; PIPE_WAIT_FOREVER = no limit)
};

// Relays `in` -> pipe_wr and pipe_rd -> `out`, byte-exact. When `in` ends, a JSON-RPC flush request with a random id
// is sent and replies are still relayed until its answer arrives (bounded by flush_ms); the answer itself is not
// forwarded, so no reply in flight is lost. Ends when either side closes. pipe_rd / pipe_wr may be one duplex
// handle, overlapped or not. Returns 0 (1 when the relay threads couldn't start).
int pipe_bridge_relay(void* in, void* out, void* pipe_rd, void* pipe_wr, const PipeBridgeOptions* opt = nullptr);
// pipe_connect + optional first line (sent before anything from `in`; include its '\n') + pipe_bridge_relay.
// Returns 0, or 1 when connecting / the first write failed (err says why; win32_error as for pipe_connect).
int pipe_bridge(void* in, void* out, const char* pipe_name, u32 connect_flags, const char* first_line,
                const PipeBridgeOptions* opt, char* err, u32 cap, u32* win32_error = nullptr);
