// WinHTTP async state machine: send → receive response → (query data available → read)* → close → on_done.
// Every WinHTTP notification is queued under the call's lock and handled by a single drain loop, so completions
// that WinHTTP reports inline (inside our own WinHttp* call) never recurse and handlers stay serialized.
// The request handle is only ever closed outside the lock; on_done runs from HANDLE_CLOSING (the last notification).
// A thread pool timer is the idle watchdog (WinHTTP's own receive timeout fires seconds late).
#include "zc/http.h"
#include "zc/str.h"
#include <windows.h>
#include <winhttp.h>
#include <atomic>
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 READ_BUF = 32 * 1024;
constexpr u32 MAX_HEADERS = 1024 * 1024;
constexpr u32 QUEUE_CAP = 16;
constexpr u32 DEFAULT_CONNECT_MS = 30000;
constexpr u32 DEFAULT_IDLE_MS = 300000;

struct Event {
    u32 code, value, error, api;
};

}  // namespace

struct HttpCall {
    CRITICAL_SECTION cs;
    std::atomic<u32> refs;          // caller + "on_done pending" + one per scheduled drain
    HttpHandlers h;
    HINTERNET connect, request;
    PTP_TIMER watchdog;             // idle timeout: re-armed on every bit of progress
    std::atomic<u64> deadline;      // GetTickCount64 when the watchdog is due
    char* body;
    u32 body_len, max_bytes, connect_ms, idle_ms;
    // Redirects: credential headers never follow the request to another site (http_header_is_credential).
    wchar_t* cred_names;            // "Name:" strings, each NUL-terminated, then an empty one (null = none)
    wchar_t origin_host[256];
    u16 origin_port;
    bool origin_https;
    bool head;                      // HEAD request: no body whatever Content-Length says
    std::atomic<bool> creds_dropped;    // a redirect to another site went out without them: the call fails
    HttpResult result;
    bool finished;                  // outcome decided; later notifications are ignored
    bool close_requested;
    bool close_taken;               // WinHttpCloseHandle(request) done or about to be
    bool closing_pending;           // HANDLE_CLOSING seen (or no handle ever existed): on_done is next
    bool done_sent;
    bool dispatching;               // a drain loop or http_start's setup runs on the lock-holding thread
    Event q[QUEUE_CAP];
    u32 q_head, q_count;
    char buf[READ_BUF];
};

static INIT_ONCE s_once = INIT_ONCE_STATIC_INIT;
static HINTERNET s_session;
static SRWLOCK s_ua_lock = SRWLOCK_INIT;
static wchar_t s_ua[256] = L"libzcomms";
static bool s_ua_frozen;            // the session exists (or is being created): the user agent can't change

bool http_set_user_agent(const char* ua) {
    if (!ua || !ua[0] || strlen(ua) > 200) return false;
    AcquireSRWLockExclusive(&s_ua_lock);
    wchar_t w[256];
    const bool ok = !s_ua_frozen && wide_from_utf8(w, ARRAY_COUNT(w), ua);
    if (ok) wcscpy_s(s_ua, w);
    ReleaseSRWLockExclusive(&s_ua_lock);
    return ok;
}

static BOOL CALLBACK session_init(PINIT_ONCE, void*, void**) {
    wchar_t ua[256];
    AcquireSRWLockExclusive(&s_ua_lock);
    s_ua_frozen = true;
    wcscpy_s(ua, s_ua);
    ReleaseSRWLockExclusive(&s_ua_lock);
    HINTERNET s = WinHttpOpen(ua, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS,
                              WINHTTP_FLAG_ASYNC);
    if (!s)
        s = WinHttpOpen(ua, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS,
                        WINHTTP_FLAG_ASYNC);
    if (s) {
        DWORD v = WINHTTP_DECOMPRESSION_FLAG_ALL;
        WinHttpSetOption(s, WINHTTP_OPTION_DECOMPRESSION, &v, sizeof(v));
        v = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        if (!WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &v, sizeof(v))) {
            v = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
            WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &v, sizeof(v));
        }
        v = WINHTTP_PROTOCOL_FLAG_HTTP2;
        WinHttpSetOption(s, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &v, sizeof(v));
    }
    s_session = s;
    return TRUE;
}

static HINTERNET session() {
    InitOnceExecuteOnce(&s_once, session_init, nullptr, nullptr);
    return s_session;
}

static void destroy(HttpCall* c) {
    if (c->watchdog) {
        SetThreadpoolTimer(c->watchdog, nullptr, 0, 0);
        WaitForThreadpoolTimerCallbacks(c->watchdog, TRUE);
        CloseThreadpoolTimer(c->watchdog);
    }
    if (c->connect) WinHttpCloseHandle(c->connect);
    if (c->body) {
        SecureZeroMemory(c->body, c->body_len);
        free(c->body);
    }
    free(c->cred_names);
    SecureZeroMemory(c->buf, sizeof(c->buf));
    DeleteCriticalSection(&c->cs);
    free(c);
}

static void unref(HttpCall* c, u32 n = 1) {
    if (n && c->refs.fetch_sub(n) == n) destroy(c);
}

static void arm_watchdog(HttpCall* c, u32 ms) {
    if (!c->watchdog) return;
    c->deadline = GetTickCount64() + ms;
    ULARGE_INTEGER due;
    due.QuadPart = (u64)(-(i64)ms * 10000);     // relative, 100 ns units
    FILETIME ft = { due.LowPart, due.HighPart };
    SetThreadpoolTimer(c->watchdog, &ft, 0, ms / 20);
}

// ---- outcome ----

// The request handle is closed later, outside the lock (take_close): WinHttpCloseHandle may wait for a callback that
// is itself waiting for the lock.
static void close_call(HttpCall* c) {
    if (c->close_requested) return;
    c->close_requested = true;
    if (c->watchdog) SetThreadpoolTimer(c->watchdog, nullptr, 0, 0);
    if (!c->request) c->closing_pending = true;
}

// Caller holds cs. Returns the handle to close after leaving it (HANDLE_CLOSING follows, possibly inline).
static HINTERNET take_close(HttpCall* c) {
    if (!c->close_requested || !c->request || c->close_taken || c->dispatching) return nullptr;
    c->close_taken = true;
    return c->request;
}

// Set while a caller thread (http_start / http_cancel) or the watchdog closes the handle: an inline HANDLE_CLOSING
// then defers the handlers to the thread pool instead of running them on that thread.
static thread_local HttpCall* t_defer;

static void close_deferred(HttpCall* c, HINTERNET h) {
    if (!h) return;
    t_defer = c;
    WinHttpCloseHandle(h);
    t_defer = nullptr;
}

static const char* api_name(u32 api) {
    switch (api) {
    case API_RECEIVE_RESPONSE: return "receive";
    case API_QUERY_DATA_AVAILABLE:
    case API_READ_DATA: return "read";
    case API_WRITE_DATA:
    case API_SEND_REQUEST: return "send";
    default: return "request";
    }
}

static void fail(HttpCall* c, u32 err, const char* what) {
    if (c->finished) return;
    c->finished = true;
    if (!err) err = ERROR_WINHTTP_INTERNAL_ERROR;
    c->result.win32_error = err;
    c->result.timed_out = err == ERROR_WINHTTP_TIMEOUT;
    char text[200];
    http_error_text(err, text, sizeof(text));
    snprintf(c->result.error, sizeof(c->result.error), "%s: %s", what, text);
    close_call(c);
}

// WinHTTP ends a body that the server's close cut short of its Content-Length as if it were complete. Not checked
// for compressed bodies (the length counts the encoded bytes) or responses that have no body.
static bool body_cut_short(HttpCall* c, u64* want) {
    const u32 st = c->result.status;
    if (c->head || st < 200 || st == 204 || st == 304) return false;
    wchar_t v[64];
    DWORD size = sizeof(v);
    if (WinHttpQueryHeaders(c->request, WINHTTP_QUERY_TRANSFER_ENCODING, WINHTTP_HEADER_NAME_BY_INDEX, v, &size,
                            WINHTTP_NO_HEADER_INDEX))
        return false;
    size = sizeof(v);
    if (WinHttpQueryHeaders(c->request, WINHTTP_QUERY_CONTENT_ENCODING, WINHTTP_HEADER_NAME_BY_INDEX, v, &size,
                            WINHTTP_NO_HEADER_INDEX) &&
        _wcsicmp(v, L"identity") != 0)
        return false;
    size = sizeof(v);
    if (!WinHttpQueryHeaders(c->request, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_HEADER_NAME_BY_INDEX, v, &size,
                             WINHTTP_NO_HEADER_INDEX))
        return false;
    wchar_t* end = nullptr;
    *want = _wcstoui64(v, &end, 10);
    return end != v && c->result.bytes < *want;
}

static void complete(HttpCall* c) {
    if (c->finished) return;
    u64 want = 0;
    if (body_cut_short(c, &want)) {
        fail(c, ERROR_WINHTTP_CONNECTION_ERROR, "read");
        snprintf(c->result.error, sizeof(c->result.error), "read: the response ended after %llu of %llu body bytes",
                 (unsigned long long)c->result.bytes, (unsigned long long)want);
        return;
    }
    c->finished = true;
    close_call(c);
}

// ---- steps ----

static void query_data(HttpCall* c) {
    if (!WinHttpQueryDataAvailable(c->request, nullptr)) fail(c, GetLastError(), "read");
}

static void on_headers(HttpCall* c) {
    if (c->creds_dropped) {
        fail(c, ERROR_WINHTTP_REDIRECT_FAILED, "redirect");
        str_copy(c->result.error, sizeof(c->result.error),
                 "redirected to another site: not followed with the request's credentials");
        return;
    }
    DWORD status = 0, size = sizeof(status);
    WinHttpQueryHeaders(c->request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                        &status, &size, WINHTTP_NO_HEADER_INDEX);
    if (status < 100 || status > 999) {     // WinHTTP takes any digits ("000", "024"): status 0 means no response
        fail(c, ERROR_WINHTTP_INVALID_SERVER_RESPONSE, "receive");
        return;
    }
    c->result.status = status;
    if (c->h.on_response) {
        DWORD bytes = 0;
        WinHttpQueryHeaders(c->request, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &bytes,
                            WINHTTP_NO_HEADER_INDEX);
        if (bytes > MAX_HEADERS) bytes = MAX_HEADERS;
        wchar_t* w = bytes ? (wchar_t*)malloc(bytes + sizeof(wchar_t)) : nullptr;
        const u32 cap8 = bytes / 2 * 3 + 1;
        char* h8 = w ? (char*)malloc(cap8) : nullptr;
        if (h8) {
            if (WinHttpQueryHeaders(c->request, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, w, &bytes,
                                    WINHTTP_NO_HEADER_INDEX)) {
                w[bytes / sizeof(wchar_t)] = 0;
                utf8_from_wide_trunc(h8, cap8, w);
            } else {
                h8[0] = 0;
            }
        }
        c->h.on_response(c->h.user, status, h8 ? h8 : "");
        free(h8);
        free(w);
    }
    if (!c->finished) query_data(c);
}

static void on_read(HttpCall* c, u32 n) {
    if (n == 0) {
        complete(c);
        return;
    }
    if (c->max_bytes && c->result.bytes + n > c->max_bytes) {      // result.bytes counts delivered bytes only
        fail(c, ERROR_BUFFER_OVERFLOW, "read");
        snprintf(c->result.error, sizeof(c->result.error), "response larger than %u bytes", c->max_bytes);
        return;
    }
    c->result.bytes += n;
    if (c->h.on_data) c->h.on_data(c->h.user, c->buf, n);
    if (!c->finished) query_data(c);
}

static void handle(HttpCall* c, const Event* e) {
    if (c->finished) return;
    if (e->code != WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) arm_watchdog(c, c->idle_ms);
    switch (e->code) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        if (!WinHttpReceiveResponse(c->request, nullptr)) fail(c, GetLastError(), "receive");
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE: on_headers(c); break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE:
        if (e->value == 0) complete(c);
        else if (!WinHttpReadData(c->request, c->buf, e->value < READ_BUF ? e->value : READ_BUF, nullptr))
            fail(c, GetLastError(), "read");
        break;
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE: on_read(c, e->value); break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR: fail(c, e->error, api_name(e->api)); break;
    default: break;
    }
}

// Runs queued notifications, then on_done once the handle is gone. Caller holds cs. Returns refs to drop.
static u32 drain_locked(HttpCall* c) {
    u32 drop = 0;
    c->dispatching = true;
    for (;;) {
        if (c->q_count) {
            const Event e = c->q[c->q_head];
            c->q_head = (c->q_head + 1) % QUEUE_CAP;
            --c->q_count;
            handle(c, &e);
        } else if (c->closing_pending && !c->done_sent) {
            c->done_sent = true;
            if (!c->finished) {     // the handle went away without an outcome (shouldn't happen)
                c->finished = true;
                c->result.win32_error = ERROR_WINHTTP_INTERNAL_ERROR;
                str_copy(c->result.error, sizeof(c->result.error), "connection closed unexpectedly");
            }
            if (c->h.on_done) c->h.on_done(c->h.user, &c->result);
            ++drop;
        } else {
            break;
        }
    }
    c->dispatching = false;
    return drop;
}

static void CALLBACK drain_work(PTP_CALLBACK_INSTANCE, void* ctx) {
    HttpCall* c = (HttpCall*)ctx;
    EnterCriticalSection(&c->cs);
    const u32 drop = drain_locked(c);
    HINTERNET h = take_close(c);
    LeaveCriticalSection(&c->cs);
    if (h) WinHttpCloseHandle(h);   // our scheduled reference keeps c alive through an inline HANDLE_CLOSING
    unref(c, drop + 1);
}

// Runs pending handlers on the thread pool (used where they must not run on the current thread). Caller holds cs.
static void schedule_locked(HttpCall* c) {
    if (!c->q_count && !(c->closing_pending && !c->done_sent)) return;
    c->refs.fetch_add(1);
    if (!TrySubmitThreadpoolCallback(drain_work, c, nullptr)) {
        c->refs.fetch_sub(1);
        // Out of memory: run here. A reference reaching zero now is leaked rather than freed under the lock.
        const u32 drop = drain_locked(c);
        c->refs.fetch_sub(drop);
    }
}

// Watchdog fired: no progress for idle_ms (connect + idle before the request is sent). Never drops a reference
// itself (destroy waits for this callback), so on_done always goes through a scheduled drain.
static void CALLBACK watchdog_cb(PTP_CALLBACK_INSTANCE, void* ctx, PTP_TIMER) {
    HttpCall* c = (HttpCall*)ctx;
    EnterCriticalSection(&c->cs);
    if (!c->finished && GetTickCount64() + 32 >= c->deadline) {     // else re-armed while this one was waiting
        fail(c, ERROR_WINHTTP_TIMEOUT, c->result.status ? "stream idle" : "waiting for the response");
        schedule_locked(c);
    } else if (!c->finished) {
        const u64 now = GetTickCount64(), due = c->deadline.load();
        arm_watchdog(c, due > now ? (u32)(due - now) : 1);
    }
    HINTERNET h = take_close(c);
    LeaveCriticalSection(&c->cs);
    close_deferred(c, h);
}

// The same site for credentials: the same host, and the same scheme + port or an upgrade from http to https.
static bool same_site(const HttpCall* c, const wchar_t* url) {
    URL_COMPONENTS uc = {};
    uc.dwStructSize = sizeof(uc);
    uc.dwHostNameLength = (DWORD)-1;
    if (!url || !WinHttpCrackUrl(url, 0, 0, &uc) || uc.dwHostNameLength != wcslen(c->origin_host) ||
        _wcsnicmp(uc.lpszHostName, c->origin_host, uc.dwHostNameLength) != 0)
        return false;
    const bool https = uc.nScheme == INTERNET_SCHEME_HTTPS;
    return (https == c->origin_https && uc.nPort == c->origin_port) || (https && !c->origin_https);
}

// WinHTTP is about to follow a redirect and would resend the caller's headers as they are. To another site the
// credential headers are removed first (an empty value with REPLACE deletes a header). Runs before the redirected
// request is sent; no lock (WinHTTP may hold its own here): on_headers turns the flag into the call's failure.
static void on_redirect(HttpCall* c, HINTERNET request, const wchar_t* url) {
    if (!c->cred_names || same_site(c, url)) return;
    for (const wchar_t* n = c->cred_names; *n; n += wcslen(n) + 1)
        WinHttpAddRequestHeaders(request, n, (DWORD)-1L, WINHTTP_ADDREQ_FLAG_REPLACE);
    c->creds_dropped = true;
}

static void CALLBACK status_cb(HINTERNET handle, DWORD_PTR ctx, DWORD code, void* info, DWORD info_len) {
    HttpCall* c = (HttpCall*)ctx;
    if (!c) return;
    Event e = { code, 0, 0, 0 };
    switch (code) {
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE:
        e.value = info ? *(const DWORD*)info : 0;
        break;
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE: e.value = info_len; break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        if (info) {
            e.api = (u32)((const WINHTTP_ASYNC_RESULT*)info)->dwResult;
            e.error = ((const WINHTTP_ASYNC_RESULT*)info)->dwError;
        }
        break;
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING: break;
    case WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER:
    case WINHTTP_CALLBACK_STATUS_REQUEST_SENT:
        // Progress only (SENDREQUEST_COMPLETE itself arrives together with the response headers): TLS + upload get
        // connect + idle, the wait for the response head gets idle. WinHTTP may hold internal locks while it reports
        // these, so no lock here: a stray re-arm after the call finished only makes the watchdog fire into a no-op.
        arm_watchdog(c, code == WINHTTP_CALLBACK_STATUS_REQUEST_SENT ? c->idle_ms : c->connect_ms + c->idle_ms);
        return;
    case WINHTTP_CALLBACK_STATUS_REDIRECT: on_redirect(c, handle, (const wchar_t*)info); return;
    default: return;
    }
    EnterCriticalSection(&c->cs);
    if (code == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) {
        c->closing_pending = true;
    } else if (c->q_count < QUEUE_CAP) {
        c->q[(c->q_head + c->q_count) % QUEUE_CAP] = e;
        ++c->q_count;
    } else {
        fail(c, ERROR_WINHTTP_INTERNAL_ERROR, "request");
    }
    // dispatching: this thread is inside the drain loop (inline completion), which picks the event up.
    // t_defer: inline HANDLE_CLOSING from close_deferred on a caller / watchdog thread.
    u32 drop = 0;
    if (!c->dispatching) {
        if (t_defer == c) schedule_locked(c);
        else drop = drain_locked(c);
    }
    HINTERNET h = take_close(c);
    LeaveCriticalSection(&c->cs);
    // drop > 0 means on_done ran, so the handle was already closed: h is null and c may be gone after unref.
    unref(c, drop);
    if (h) WinHttpCloseHandle(h);
}

// ---- setup ----

// localhost, ::1 or a 127.x.y.z address (not a name such as "127.example.com").
static bool is_loopback(const wchar_t* host) {
    if (!_wcsicmp(host, L"localhost") || !wcscmp(host, L"[::1]") || !wcscmp(host, L"::1")) return true;
    if (wcsncmp(host, L"127.", 4) != 0) return false;
    for (const wchar_t* p = host + 4; *p; ++p)
        if ((*p < L'0' || *p > L'9') && *p != L'.') return false;
    return true;
}

// The names (with their ':') of the credential headers in a "Name: value\r\n" block, as consecutive NUL-terminated
// wide strings ended by an empty one (malloc'ed); null when there are none.
static wchar_t* credential_names(const char* headers) {
    if (!headers) return nullptr;
    const u32 cap = (u32)strlen(headers) + 2;
    wchar_t* out = nullptr;
    u32 n = 0;
    for (const char* line = headers; *line;) {
        const char* end = line;
        while (*end && *end != '\r' && *end != '\n') ++end;
        const char* colon = line;
        while (colon < end && *colon != ':') ++colon;
        const u32 len = (u32)(colon - line);
        if (colon < end && len && http_header_is_credential(line, len)) {
            if (!out && !(out = (wchar_t*)calloc(cap, sizeof(wchar_t)))) return nullptr;
            for (u32 i = 0; i <= len; ++i) out[n++] = (wchar_t)(u8)line[i];
            out[n++] = 0;
        }
        line = end;
        while (*line == '\r' || *line == '\n') ++line;
    }
    return out;
}

// A URL with a control character (CR / LF could split the request line) or a method that isn't an HTTP token.
static bool request_line_ok(const char* url, const char* method) {
    for (const char* p = url; *p; ++p)
        if ((u8)*p < 0x20 || (u8)*p == 0x7F) return false;
    if (!*method) return false;
    for (const char* p = method; *p; ++p)
        if ((u8)*p <= 0x20 || (u8)*p >= 0x7F || strchr("()<>@,;:\\\"/[]?={}", *p)) return false;
    return true;
}

static void setup(HttpCall* c, const HttpRequest* r) {
    HINTERNET s = session();
    if (!s) return fail(c, GetLastError(), "session");
    if (!r->url || !request_line_ok(r->url, r->method ? r->method : "GET")) return fail(c, ERROR_WINHTTP_INVALID_URL, "url");
    wchar_t* url = wide_dup(r->url);
    wchar_t* method = wide_dup(r->method ? r->method : "GET");
    wchar_t* headers = r->headers && r->headers[0] ? wide_dup(r->headers) : nullptr;
    URL_COMPONENTS uc = {};
    uc.dwStructSize = sizeof(uc);
    uc.dwHostNameLength = (DWORD)-1;
    uc.dwUrlPathLength = (DWORD)-1;
    uc.dwExtraInfoLength = (DWORD)-1;
    uc.dwSchemeLength = (DWORD)-1;
    wchar_t host[256];
    if (!url || !method || (r->headers && r->headers[0] && !headers)) {
        fail(c, ERROR_NOT_ENOUGH_MEMORY, "request");
    } else if (!WinHttpCrackUrl(url, 0, 0, &uc) || !uc.dwHostNameLength || uc.dwHostNameLength >= ARRAY_COUNT(host) ||
               (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS)) {
        fail(c, ERROR_WINHTTP_INVALID_URL, "url");
    } else {
        memcpy(host, uc.lpszHostName, uc.dwHostNameLength * sizeof(wchar_t));
        host[uc.dwHostNameLength] = 0;
        memcpy(c->origin_host, host, sizeof(host));
        c->origin_port = uc.nPort;
        c->origin_https = uc.nScheme == INTERNET_SCHEME_HTTPS;
        c->head = !_wcsicmp(method, L"HEAD");
        c->cred_names = credential_names(r->headers);
        // Path + query run together in the source string; cut off any fragment.
        wchar_t* path = uc.dwUrlPathLength ? uc.lpszUrlPath : (uc.dwExtraInfoLength ? uc.lpszExtraInfo : nullptr);
        if (path) {
            wchar_t* hash = wcschr(path, L'#');
            if (hash) *hash = 0;
        }
        c->connect = WinHttpConnect(s, host, uc.nPort, 0);
        if (c->connect)
            c->request = WinHttpOpenRequest(c->connect, method, path && path[0] ? path : L"/", nullptr, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0);
        if (!c->request) {
            fail(c, GetLastError(), "connect");
        } else {
            DWORD_PTR ctx = (DWORD_PTR)c;
            WinHttpSetOption(c->request, WINHTTP_OPTION_CONTEXT_VALUE, &ctx, sizeof(ctx));
            if (WinHttpSetStatusCallback(c->request, status_cb,
                                         WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES |
                                             WINHTTP_CALLBACK_FLAG_CONNECT_TO_SERVER | WINHTTP_CALLBACK_FLAG_SEND_REQUEST |
                                             WINHTTP_CALLBACK_FLAG_REDIRECT,
                                         0) ==
                WINHTTP_INVALID_STATUS_CALLBACK) {
                fail(c, GetLastError(), "request");
            } else {
                const int cto = (int)(r->connect_timeout_ms ? r->connect_timeout_ms : DEFAULT_CONNECT_MS);
                const int ito = (int)(r->idle_timeout_ms ? r->idle_timeout_ms : DEFAULT_IDLE_MS);
                WinHttpSetTimeouts(c->request, cto, cto, ito, ito);
                DWORD v = WINHTTP_PROTOCOL_FLAG_HTTP2;
                WinHttpSetOption(c->request, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &v, sizeof(v));
                if (is_loopback(host)) {    // local servers never go through a proxy
                    WINHTTP_PROXY_INFO pi = { WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr };
                    WinHttpSetOption(c->request, WINHTTP_OPTION_PROXY, &pi, sizeof(pi));
                }
                if (!WinHttpSendRequest(c->request, headers ? headers : WINHTTP_NO_ADDITIONAL_HEADERS,
                                        headers ? (DWORD)-1L : 0, c->body_len ? c->body : WINHTTP_NO_REQUEST_DATA,
                                        c->body_len, c->body_len, ctx))
                    fail(c, GetLastError(), "send");
            }
        }
    }
    free(url);
    free(method);
    if (headers) {
        SecureZeroMemory(headers, wcslen(headers) * sizeof(wchar_t));   // may carry an API key
        free(headers);
    }
}

// ---- public ----

HttpCall* http_start(const HttpRequest* r, const HttpHandlers* h) {
    HttpCall* c = (HttpCall*)calloc(1, sizeof(HttpCall));
    if (!c) return nullptr;
    if (r->body_len) {
        c->body = (char*)malloc(r->body_len);
        if (!c->body) {
            free(c);
            return nullptr;
        }
        memcpy(c->body, r->body, r->body_len);
        c->body_len = r->body_len;
    }
    InitializeCriticalSection(&c->cs);
    c->refs.store(2);
    c->h = *h;
    c->max_bytes = r->max_response_bytes;
    c->connect_ms = r->connect_timeout_ms ? r->connect_timeout_ms : DEFAULT_CONNECT_MS;
    c->idle_ms = r->idle_timeout_ms ? r->idle_timeout_ms : DEFAULT_IDLE_MS;
    c->watchdog = CreateThreadpoolTimer(watchdog_cb, c, nullptr);
    EnterCriticalSection(&c->cs);
    c->dispatching = true;
    arm_watchdog(c, c->connect_ms + c->idle_ms);    // proxy discovery + DNS + connect; WinHTTP's connect timeout is tighter
    setup(c, r);
    c->dispatching = false;
    schedule_locked(c);
    HINTERNET close = take_close(c);
    LeaveCriticalSection(&c->cs);
    close_deferred(c, close);
    return c;
}

// From a handler (dispatching on this thread) the drain loop's owner closes the handle after the loop.
void http_cancel(HttpCall* c) {
    if (!c) return;
    EnterCriticalSection(&c->cs);
    HINTERNET close = nullptr;
    if (!c->finished) {
        c->result.cancelled = true;
        fail(c, ERROR_WINHTTP_OPERATION_CANCELLED, "request");
        str_copy(c->result.error, sizeof(c->result.error), "cancelled");
        if (!c->dispatching) {
            schedule_locked(c);
            close = take_close(c);
        }
    }
    LeaveCriticalSection(&c->cs);
    close_deferred(c, close);
}

void http_release(HttpCall* c) {
    if (c) unref(c);
}
