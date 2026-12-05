#pragma once
// Async streaming HTTP client over WinHTTP: one process-wide session (system / auto proxy, HTTP/2, gzip / deflate,
// Schannel TLS 1.2+), one HttpCall per request. Body bytes are delivered as they arrive (never buffered whole).
// Loopback hosts (localhost, 127.x, [::1]) never go through a proxy. From multi-acc-ade's src/net/http.h.
//
// Threading:
// - http_start / http_cancel / http_release may be called from any thread.
// - Handlers run on WinHTTP or thread pool threads, never inside http_start / http_cancel on the caller's thread.
//   Per call they are serialized and ordered: on_response at most once, then on_data zero or more times, then on_done
//   exactly once, last. A handler may call http_cancel (and on_done may call http_release) on its own call.
// - After on_done the call never touches the handlers again. The HttpCall memory is freed once both http_release
//   and on_done have happened, so the caller may release before or after on_done.
#include "zc/vec.h"

struct HttpRequest {
    const char* method;             // "GET", "POST", ... (null = GET)
    const char* url;                // http:// or https://, UTF-8 (control characters: invalid URL)
    // Extra headers, "Name: value\r\n" lines, UTF-8 (null = none). Sent as given: never put untrusted text in a
    // value without removing CR / LF. Credential headers (http_header_is_credential) don't follow cross-site redirects.
    const char* headers;
    const char* body;               // copied by http_start
    u32 body_len;
    u32 connect_timeout_ms;         // 0 = 30 s
    u32 idle_timeout_ms;            // no bytes received (or sendable) for this long → timed_out (0 = 300 s)
    u32 max_response_bytes;         // body bigger than this → error (0 = unlimited; sync helper: 64 MiB)
};

struct HttpResult {
    u32 status;                     // HTTP status, 0 when no response arrived
    u32 win32_error;                // 0 = the whole body was received
    bool cancelled;                 // http_cancel (or the sync helper's cancel flag)
    bool timed_out;                 // connect or idle timeout
    u64 bytes;                      // body bytes delivered
    char error[256];                // readable message when win32_error != 0
};

struct HttpHandlers {
    void* user;
    void (*on_response)(void* user, u32 status, const char* headers_utf8);     // raw headers incl. status line
    void (*on_data)(void* user, const char* bytes, u32 len);
    void (*on_done)(void* user, const HttpResult* r);
};

struct HttpCall;

// User-Agent of the process-wide session (default "libzcomms"; multi-acc-ade used "multi-acc-ade/0.1"). Must be called
// before the first request; false (nothing changed) once the session exists or when ua is empty / over 200 bytes.
// A request can still send its own "User-Agent:" header.
bool http_set_user_agent(const char* ua);

// Starts a request (the request and its strings are copied). Failures (bad URL, ...) arrive through on_done.
// Returns null only when out of memory (then no handler is ever called).
HttpCall* http_start(const HttpRequest* req, const HttpHandlers* h);
// Aborts the call at any stage; idempotent. on_done still arrives (cancelled = true) unless it already did.
void http_cancel(HttpCall* c);
// Drops the caller's reference. The call must not be used afterwards.
void http_release(HttpCall* c);

// Blocking helper. Body appended to body_out and NUL-terminated (count excludes the
// NUL); headers_out (optional) receives the raw response headers, NUL-terminated. `cancel` (optional) is polled.
// Returns true when the response was received completely, whatever its HTTP status (check out->status).
bool http_request_sync(const HttpRequest* req, Vec<char>* body_out, HttpResult* out, const volatile bool* cancel = nullptr,
                       Vec<char>* headers_out = nullptr);

// Value of the first header `name` (ASCII case-insensitive) in raw headers, whitespace-trimmed and truncated to cap.
bool http_header_get(const char* headers, const char* name, char* out, u32 cap);
// A request header whose value is a credential (Authorization, Cookie, x-api-key, x-goog-api-key, or a name with
// "key" / "token" / "secret" / "auth" / "session" / "password" in it). Such headers are removed when WinHTTP follows a
// redirect to another site (another host, or another scheme / port other than http → https), and the call then
// fails with a redirect error instead of reaching that site.
bool http_header_is_credential(const char* name, u32 len);
// Replaces every occurrence of a credential header's value (the token after "Bearer " / "Basic ") from the raw
// request `headers` in `text` with "***", in place. For error messages built from a server's answer (some servers
// echo the key back). Values shorter than 8 characters are left alone.
void http_redact_secrets(char* text, const char* headers);
// Readable text for a WinHTTP / Win32 error code ("could not connect to the server (12029)").
void http_error_text(u32 err, char* out, u32 cap);
