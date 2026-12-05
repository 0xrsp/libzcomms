# Migrating to zc_net

Area `net` (`zc_net`, links `zc_core` + winhttp ws2_32 bcrypt crypt32 advapi32): secure named pipes, line framing,
JSON-RPC, the MCP server core, the WinHTTP client, SSE and URL helpers. Sources: peregrine-decomp (`src/mcp/host.*`,
`src/mcp/mcp.*`) and multi-acc-ade (ADE: `src/mcp/{pipe_host,bridge,server,result,jsonrpc,jsonrpc_util,log_ring}.*`,
`src/net/{http,http_sync,http_util,sse,url}.*`). ADE's copies are the newest (adapted from peregrine's) and are the
library default; every peregrine behaviour has an option, listed below.

| zc header | replaces | apps |
|---|---|---|
| `zc/lines.h` | peregrine `read_lines` / `write_all` / `LineFn` (`mcp/mcp.h`); ADE `JrpcLines`, `jrpc_lines_feed/free` (`mcp/jsonrpc.h`) | both |
| `zc/pipe.h` | peregrine `mcp/host.cpp` pipe + bridge internals; ADE `mcp/pipe_host.cpp` internals, `mcp/bridge.cpp` relay | both |
| `zc/jsonrpc.h` | ADE `mcp/jsonrpc.h` (+ `jsonrpc.cpp`, `jsonrpc_util.cpp`) | ADE |
| `zc/mcp_result.h` | ADE `mcp/result.h` | ADE (peregrine through the adapter) |
| `zc/mcp_server.h` | ADE `mcp/server.h` + `mcp/pipe_host.h`; peregrine's JSON-RPC / MCP envelope in `mcp/mcp.cpp` | both |
| `zc/log_ring.h` | ADE `mcp/log_ring.h` | ADE |
| `zc/http.h` | ADE `net/http.h` (+ `http.cpp`, `http_sync.cpp`, `http_util.cpp`) | ADE |
| `zc/sse.h` | ADE `net/sse.h` | ADE |
| `zc/url.h` | ADE `net/url.h` | ADE |

Not moved: ADE `net/oauth*` (provider-neutral but only ADE uses it; its PKCE / base64url / SHA-256 helpers would
duplicate `zc/base64.h` and the `os` crypto helpers — move it later on top of those), ADE's MCP *client* side
(`mcp/client*`, `mcp/hub*`), ADE `mcp/bridge.cpp`'s `mcp_bridge_main` / `mcp_bridge_caller_line` (argv parsing and
`ade/caller`: app-specific; they become a ~40-line adapter over `pipe_connect` + `pipe_write_all` +
`pipe_bridge_relay`), peregrine's `mcp_attach` target parsing and `mcp_serve_stdio`'s database save.

Tests that moved here (loopback / anonymous and named pipes only, `tests/net/*.cpp`): ADE `test_http.cpp`,
`test_http_server.cpp` (+ a `/ua` route), `test_sse.cpp`, `test_url.cpp`, `test_mcp_jsonrpc.cpp` (→ `test_jsonrpc.cpp`),
`test_mcp_server.cpp` (→ `test_mcp.cpp`; the `mcp_bridge_main` bad-argument check became a `pipe_bridge` one). New:
`test_lines.cpp`, `test_pipe.cpp`, `test_mcp_options.cpp` (peregrine's settings, including the pipe host + bridge flow of
peregrine's `test_api.cpp` `test_mcp_pipe` without the binary-analysis fixture).

## Public API

- **lines.h**: `LineSplitter {line, max, flags, overflow, lost, dropped}` (zero = 16 MiB lines, overlong dropped,
  blank lines delivered), `LineSplitFlags` (`LINES_SKIP_BLANK`, `LINES_TRUNCATE_LONG`), `lines_feed`, `lines_finish`,
  `lines_free`; `JrpcLines` (= `LineSplitter`), `JrpcLineFn`, `jrpc_lines_feed(l, bytes, len, fn, user, max = 0)`,
  `jrpc_lines_free`; `read_lines(handle, fn, user, flags = 0, max = 0)`, `write_all(handle, data, len)`.
- **pipe.h**: `pipe_security_descriptor(allow_admins, integrity_label = true)`, `pipe_owned_by_us(pipe, user_only = false)`;
  server `PipeServerConfig {name, prefix, flags, max_clients, buf_size, line_flags, max_line, user, on_connect,
  on_disconnect, on_line, dispatch_user, dispatch, on_thread_start}`, `PipeServerFlags` (`PIPE_SERVER_PID_NAME`,
  `PIPE_SERVER_ALLOW_ADMINS`, `PIPE_SERVER_RUN_LAST_LINE`, `PIPE_SERVER_NO_INTEGRITY_LABEL`),
  `pipe_server_start/stop/stopping/clients/name`;
  client `pipe_connect(name, flags, err, cap, win32_error)` (`PIPE_CONNECT_SYNC`, `PIPE_CONNECT_OWNER_USER_ONLY`;
  owner mismatch = `ERROR_INVALID_OWNER`), `pipe_find(prefix, out, cap, user_only)`, `pipe_io(..., timeout_ms)`,
  `pipe_write_all`; relay `PipeBridgeOptions {flush_method, flush_prefix, flush_ms}`, `pipe_bridge_relay`,
  `pipe_bridge` (connect + optional first line + relay).
- **mcp_server.h**: ADE's `McpToolDef`, `McpServerCore`, `McpServerSession`, `McpCallCtx`, `mcp_call_ctx(_set)`,
  `mcp_caller_token_ok`, `MCP_SERVER_VERSIONS`, `mcp_server_handle/find/call`; new: `McpToolDef.call` +
  `.data` (`McpToolCallFn`: one function for a table of tools), `MCP_TOOL_IDEMPOTENT`, `McpServerCore.title / flags /
  caller_method / result_text_max`, `McpServerFlags` (`MCP_SERVER_LEGACY_ONLY`, `MCP_SERVER_IDEMPOTENT_HINT`),
  `mcp_server_tools_json`, `mcp_serve_lines` (stdio), `mcp_pipe_host_start(core, cfg, name_out, cap, err, err_cap)`,
  `mcp_pipe_host_stop/clients/stopping/server`. New fields are at the end of the structs, so existing aggregate
  initializers (`{ "ade", "0.1.0", "...", s_tools, 1, nullptr }`, five-field tool rows) still compile.
- **mcp_result.h**: ADE's `McpToolResult` + `mcp_result_*`; new fields `structured` (raw JSON object →
  `structuredContent`) and `text_max` (0 = `MCP_RESULT_TEXT_MAX`, `MCP_RESULT_TEXT_UNLIMITED`).
- **http.h / sse.h / url.h / jsonrpc.h / log_ring.h**: ADE's API unchanged, including its security-review additions
  (`http_header_is_credential`, `http_redact_secrets`, `url_plain_http_remote`, `SseParser.skip_line`, credential
  headers dropped on cross-site redirects); new `http_set_user_agent(ua)`.

## multi-acc-ade

Delete `src/mcp/{pipe_host,server,result,jsonrpc,jsonrpc_util,log_ring}.*` and `src/net/{http,http_sync,http_util,sse,url}.*`;
keep `src/mcp/bridge.*` as a thin adapter (below) and `src/net/oauth*` (include `zc/http.h`, `zc/url.h`).

Header renames: `mcp/server.h` → `zc/mcp_server.h`; `mcp/result.h` → `zc/mcp_result.h`; `mcp/pipe_host.h` →
`zc/mcp_server.h`; `mcp/jsonrpc.h` → `zc/jsonrpc.h` (framing in `zc/lines.h`, included by it); `mcp/log_ring.h` →
`zc/log_ring.h`; `net/http.h` / `net/sse.h` / `net/url.h` → `zc/http.h` / `zc/sse.h` / `zc/url.h`.

Settings that keep today's behaviour:

| ADE today | library |
|---|---|
| `WinHttpOpen(L"multi-acc-ade/0.1", ...)` | `http_set_user_agent("multi-acc-ade/0.1")` once at start-up, before the first request (default UA `libzcomms`) |
| `ade/caller` notification | `McpServerCore.caller_method = "ade/caller"` (null = no caller notifications) |
| `MCP_TOOL_EDITS = 8` (its own hint, never sent) | `MCP_TOOL_EDITS` (16: 8 is peregrine's `MCP_TOOL_IDEMPOTENT`); ADE only compares it by name |
| `mcp_pipe_host_start(core, name, cap)` | `PipeServerConfig cfg = {}; cfg.prefix = "multi-acc-ade-mcp-"; cfg.line_flags = LINES_SKIP_BLANK;` `mcp_pipe_host_start(core, &cfg, name, cap)` — name `\\.\pipe\multi-acc-ade-mcp-<pid>-<32 hex>` as before |
| `mcp_bridge_relay(in, out, rd, wr, flush_ms)` | `PipeBridgeOptions o = { "ade/flush", "ade-flush-", flush_ms }; pipe_bridge_relay(in, out, rd, wr, &o)` |
| `pipe_owned_by_us` (static) + connect loop in `mcp_bridge_main` | `pipe_connect(name, 0, err, cap)` (same flags, retries, owner rule); then the `--mcp-caller` line with `pipe_write_all`, then `pipe_bridge_relay` — or all three with `pipe_bridge(in, out, name, 0, caller_line, &o, err, cap)`. Keep ADE's own error texts. |
| `jrpc_lines_feed(&l, buf, n, fn, user)` | unchanged (`JrpcLines` gained `max` / `flags` / `lost` fields; zero-init as before) |

Behaviour differences (no option; deliberate fixes):
- `mcp_result_text`: text that fills `MCP_RESULT_TEXT_MAX` exactly and then gets more now ends with the
  "... [output truncated at N bytes]" note (ADE silently dropped the rest in that one case).
- `mcp_server_handle` with a null session answers with a scratch session instead of crashing on initialize /
  notifications.
- ADE's `mcp_bridge_main` checked the pipe name prefix and a 256-char limit; `pipe_connect` checks the prefix and
  converts into a 300-char buffer (longer names fail). Keep the 256 check in the adapter if wanted.
- `url_plain_http_remote` looks for userinfo in the whole authority: `http://localhost:pw@evil.com` and
  `http://[::1]@evil.com` are remote (ADE's copy stopped at the first ':' / ']' and called them loopback); a '\'
  ends the authority like '/'.
- `http_start` fails with `ERROR_WINHTTP_INVALID_URL` for a URL containing a control character (CR / LF could split
  the request line) and for a method that isn't an HTTP token (empty, spaces, separators).

## Every app (library-wide hardening, no option)

- The pipe server creates its next instance before handing the connected one to its client thread, so the pipe never
  has zero instances while the server runs. Both apps' listeners closed / handed off the instance first: in the
  moment between a client leaving and the next instance, another user (or a low-integrity process) could create a
  pipe under the name with its own DACL, and the server's next `CreateNamedPipe` would join it.
- `pipe_owned_by_us` (so `pipe_connect` / `pipe_find` / `pipe_bridge`) also refuses a pipe whose integrity label is
  below the caller's level capped at medium (no label = medium): a low-integrity process of the same user can create
  a pipe under a server's name, owned by the user SID, and used to receive the bridge's requests. An elevated client
  still accepts a medium server.
- `mcp_server_handle` blanks raw CR / LF inside a reply before its final newline (they can only be insignificant
  whitespace in valid JSON, e.g. a pretty-printed `McpToolResult.structured`), so a reply is always one line; with
  nothing to answer it no longer writes a NUL past `out->count` when the caller's buffer is full.
- `jrpc_write_value` (and so batch elements, `jrpc_write_json`, `mcp_result_from_json`'s structuredContent) writes
  object keys by length: a key with `\u0000` is kept whole instead of being cut at the NUL.
- `lines_feed` with `LINES_TRUNCATE_LONG` and a `max` lowered below the bytes already buffered (mid-line) no longer
  under-flows the cut length; SSE marks an event dropped when a line can't be buffered (out of memory).
- The HTTP client fails a response whose body ends (the server closed) before its `Content-Length`
  (`ERROR_WINHTTP_CONNECTION_ERROR`, "the response ended after N of M body bytes"); WinHTTP reported such a cut body
  as complete. Not checked for HEAD, 1xx / 204 / 304, chunked or compressed bodies.
- A status line whose code isn't 100..999 ("000", "024") fails with `ERROR_WINHTTP_INVALID_SERVER_RESPONSE` before
  `on_response` (WinHTTP accepted it: a "successful" call with status 0).
- `max_response_bytes`: `HttpResult.bytes` counts only delivered bytes (it included the read that overflowed the cap).
- `sse_feed` skips the UTF-8 BOM at the start of a stream however the chunks split it; ADE's copy only recognized it
  when the first chunk held all three bytes (a stream arriving 1-2 bytes at a time lost its first line).

## peregrine-decomp

Delete `src/mcp/host.cpp`'s pipe / bridge code and `mcp.cpp`'s JSON-RPC envelope, `read_lines` and `write_all`.
`src/mcp/mcp.{h,cpp}` shrinks to an adapter that turns the command table into an `McpServerCore`; `host.{h,cpp}`
keeps its per-process API (`mcp_host_start/stop/stopping/clients`, `mcp_attach`, `mcp_bridge`) as wrappers.
Header renames: `read_lines` / `write_all` / `LineFn` → `zc/lines.h` (same names).

Settings that keep today's behaviour:

| peregrine today | library |
|---|---|
| `read_lines(h, fn, user)` (overlong lines cut to 16 MiB and delivered; blank lines delivered; last line delivered) | `read_lines(h, fn, user, LINES_TRUNCATE_LONG)` |
| pipe `\\.\pipe\peregrine-mcp-<pid>` | `cfg.prefix = "peregrine-mcp-"; cfg.flags = PIPE_SERVER_PID_NAME` |
| pipe without a mandatory label (medium: an elevated GUI took requests from non-elevated processes of the user; low-integrity ones could open it for reading) | `cfg.flags \|= PIPE_SERVER_NO_INTEGRITY_LABEL` (default: labelled at the server's own level, no read / write up, as ADE's pipe host does) |
| client thread framing = `read_lines` (truncate, run the unterminated last line) | `cfg.line_flags = LINES_TRUNCATE_LONG; cfg.flags \|= PIPE_SERVER_RUN_LAST_LINE` |
| `with_ctx` UI-thread hand-off, `mcp_host_stopping()` | `cfg.dispatch` adapter (below); `mcp_pipe_host_stopping(h)` / `pipe_server_stopping(server)` |
| `crash_thread_init(L"mcp-listener" / L"mcp-client")` | `cfg.on_thread_start = [](void*, bool listener) { crash_thread_init(listener ? L"mcp-listener" : L"mcp-client"); }` |
| `verify_pipe_owner` (owner == user SID only) | `pipe_connect(name, PIPE_CONNECT_OWNER_USER_ONLY, ...)`, `pipe_find("peregrine-mcp-", out, cap, true)`, `pipe_owned_by_us(p, true)` |
| bridge flush `peregrine/flush`, id `peregrine-flush-<32 hex>`, unbounded wait | `PipeBridgeOptions o = { "peregrine/flush", "peregrine-flush-", PIPE_WAIT_FOREVER }` |
| `MCP_PROTOCOL_VERSIONS` (2025-11-25 … 2024-11-05), no `server/discover` | `McpServerCore.flags = MCP_SERVER_LEGACY_ONLY` (initialize picks the same versions; `MCP_SERVER_VERSIONS[1..]` = peregrine's list) |
| `serverInfo.title` ("Peregrine binary analysis") | `McpServerCore.title` |
| `annotations.idempotentHint` = `!(flags & CMD_MUTATES)` | `MCP_SERVER_IDEMPOTENT_HINT` + `MCP_TOOL_IDEMPOTENT` per tool |
| `structuredContent` (raw JSON when `json=true`) | fill `McpToolResult.structured` |
| no library text cap (peregrine's own `cap_text` at `hard_cap` = 256 KiB, JSON uncapped) | `McpServerCore.result_text_max = MCP_RESULT_TEXT_UNLIMITED`; keep `cap_text` in the adapter |
| `mcp_tools_json(out)` | `mcp_server_tools_json(&core, out)` |
| `mcp_serve_stdio` loop | `mcp_serve_lines(&core, stdin, stdout, LINES_TRUNCATE_LONG)`, then the database save |

Adapter sketch (command table → tools; the command context reaches the tools through a thread-local set where the
request runs — on the UI thread inside `with_ctx`, or on the stdio thread):

```cpp
static thread_local CmdCtx* t_ctx;
static void run_cmd(void*, const McpToolDef* t, const JsonDoc* d, u32 args, McpToolResult* out) {
    const CmdDesc* c = (const CmdDesc*)t->data;   // cmd_parse_json + cmd_invoke on t_ctx as mcp.cpp tools_call did;
    ...                                           // text (cap_text, "error: ..."), structured, is_error = !ok
}
// Built once at start-up: name / help / schema JSON (arg_schema + "json" + required + additionalProperties) /
// hints (READONLY = !(MUTATES|WRITES), DESTRUCTIVE = WRITES, IDEMPOTENT = !MUTATES) / call = run_cmd / data = c,
// for every listed (not CMD_MCP_HIDDEN) command.
static McpServerCore s_core = { "peregrine", "0.3.0", INSTRUCTIONS, tools, n, nullptr, "Peregrine binary analysis",
                                MCP_SERVER_LEGACY_ONLY | MCP_SERVER_IDEMPOTENT_HINT, nullptr, MCP_RESULT_TEXT_UNLIMITED };

struct Hop { PipeJobFn fn; void* job; };
static void hop(CmdCtx* ctx, void* a) { t_ctx = ctx; ((Hop*)a)->fn(((Hop*)a)->job); t_ctx = nullptr; }
static void dispatch(void*, const PipeServer*, PipeJobFn fn, void* job) { Hop h = { fn, job }; s_cb.with_ctx(s_cb.user, hop, &h); }
bool mcp_host_start(const McpHostCallbacks* cb, char* pipe, u32 cap) {   // cfg as in the table above + dispatch
    s_cb = *cb; s_host = mcp_pipe_host_start(&s_core, &cfg, pipe, cap); return s_host != nullptr;
}
bool mcp_host_stopping() { return mcp_pipe_host_stopping(s_host); }       // true once stopping (and when not running)
int mcp_bridge(void* in, void* out, const wchar_t* path) { /* utf8 path → pipe_bridge(in, out, path8,
    PIPE_CONNECT_OWNER_USER_ONLY, nullptr, &o, err, cap, &code); print peregrine's messages from code */ }
```

`mcp_attach(target)`: null → `pipe_find("peregrine-mcp-", path, cap, true)`; digits → `\\.\pipe\peregrine-mcp-<pid>`;
else the path as given; then `mcp_bridge`.

Behaviour differences (no option; the library keeps ADE's hardened behaviour, invisible to a well-formed MCP client):
- Bridge relay is byte-exact (ADE) instead of re-framing lines: stdin CRLF is passed through (the host strips the CR
  anyway) and a reply line over 16 MiB is forwarded instead of dropped (the client used to wait forever for it).
- `pipe_connect` refuses names that don't start with `\\.\pipe\` (`mcp --attach C:\some\file` used to relay into a
  file the user owns).
- A request id that is an object / array / bool gets `-32600 Invalid Request: bad id` (peregrine answered with id
  `""`); `"id": null` is a notification (no reply; peregrine replied with id null); `tools/call` with non-object
  `arguments` is a `-32602` protocol error (peregrine returned an `isError` tool result); the unknown-tool and
  method-not-found messages quote at most 120 bytes of the name; messages over 16 MiB get a parse error.
- After a failed reply write the client is marked broken: its already-buffered requests are not executed (peregrine
  executed them with nowhere to send the replies).
- `pipe_find` waits for a busy pipe and looks again a few times when nothing matched (a server whose last client just
  left briefly has no instance and no name); peregrine's discovery could report "no GUI found" in that window.
- The pipe server's security descriptor is per instance and freed on stop (peregrine kept one per process forever).
