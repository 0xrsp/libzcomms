// HTTP client against the in-process 127.0.0.1 server (test_http_server.cpp). Handlers only record; all CHECKs run on
// the test thread.
#include "zc/http.h"
#include "zc/test.h"
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <atomic>
#include <stdio.h>
#include <string.h>

struct TestHttpServer;
TestHttpServer* ths_start();
u16 ths_port(const TestHttpServer* srv);
void ths_step(TestHttpServer* srv);
void ths_stop(TestHttpServer* srv);

#define START_SERVER(srv)                   \
    TestHttpServer* srv = ths_start();      \
    CHECK(srv);                             \
    if (!srv) return

namespace {

struct Rec {
    CRITICAL_SECTION cs;
    HANDLE data_ev, done_ev;
    Vec<char> data;
    char headers[4096];
    u32 status, responses, data_calls, dones;
    bool order_bad;             // a handler ran after on_done, or on_response after on_data
    HttpResult result;
};

void rec_init(Rec* r) {
    *r = {};
    InitializeCriticalSection(&r->cs);
    r->data_ev = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    r->done_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
}

void rec_free(Rec* r) {
    DeleteCriticalSection(&r->cs);
    CloseHandle(r->data_ev);
    CloseHandle(r->done_ev);
    vec_free(&r->data);
}

void on_response(void* user, u32 status, const char* headers) {
    Rec* r = (Rec*)user;
    EnterCriticalSection(&r->cs);
    if (r->dones || r->data_calls || r->responses) r->order_bad = true;
    ++r->responses;
    r->status = status;
    strncpy_s(r->headers, headers, _TRUNCATE);
    LeaveCriticalSection(&r->cs);
}

void on_data(void* user, const char* b, u32 n) {
    Rec* r = (Rec*)user;
    EnterCriticalSection(&r->cs);
    if (r->dones || !r->responses) r->order_bad = true;
    ++r->data_calls;
    vec_append(&r->data, b, n);
    LeaveCriticalSection(&r->cs);
    SetEvent(r->data_ev);
}

void on_done(void* user, const HttpResult* res) {
    Rec* r = (Rec*)user;
    EnterCriticalSection(&r->cs);
    if (r->dones) r->order_bad = true;
    ++r->dones;
    r->result = *res;
    LeaveCriticalSection(&r->cs);
    SetEvent(r->done_ev);
}

HttpHandlers handlers(Rec* r) { return { r, on_response, on_data, on_done }; }

// Body received so far contains s.
bool has(Rec* r, const char* s) {
    EnterCriticalSection(&r->cs);
    bool found = false;
    const u32 n = (u32)strlen(s);
    for (u32 i = 0; i + n <= r->data.count && !found; ++i) found = !memcmp(r->data.data + i, s, n);
    LeaveCriticalSection(&r->cs);
    return found;
}

bool wait_data(Rec* r, const char* s, u32 ms = 5000) {
    const ULONGLONG end = GetTickCount64() + ms;
    while (!has(r, s)) {
        if (GetTickCount64() >= end) return false;
        WaitForSingleObject(r->data_ev, 50);
    }
    return true;
}

u32 rec_dones(Rec* r) {
    EnterCriticalSection(&r->cs);
    const u32 n = r->dones;
    LeaveCriticalSection(&r->cs);
    return n;
}

bool wait_done(Rec* r, HttpCall* c, u32 ms = 5000) {
    if (WaitForSingleObject(r->done_ev, ms) == WAIT_OBJECT_0) return true;
    if (c) {
        http_cancel(c);
        WaitForSingleObject(r->done_ev, INFINITE);
    }
    return false;
}

bool body_is(Rec* r, const char* s) {
    return r->data.count == strlen(s) && !memcmp(r->data.data, s, r->data.count);
}

void make_url(char* out, u32 cap, TestHttpServer* srv, const char* path) {
    snprintf(out, cap, "http://127.0.0.1:%u%s", ths_port(srv), path);
}

HttpCall* get(Rec* r, TestHttpServer* srv, const char* path, u32 idle_ms = 0) {
    char url[256];
    make_url(url, sizeof(url), srv, path);
    HttpRequest req = {};
    req.url = url;
    req.idle_timeout_ms = idle_ms;
    const HttpHandlers h = handlers(r);
    return http_start(&req, &h);
}

}  // namespace

// The user agent must be set before the process-wide session exists: before any test runs.
static bool s_ua_set;
TEST_EARLY(set_user_agent) {
    s_ua_set = http_set_user_agent("zc-net-tests/1.0");
    return -1;
}

TEST(test_http_user_agent, "net: http user agent") {
    CHECK(s_ua_set);
    START_SERVER(srv);
    Rec r;
    rec_init(&r);
    HttpCall* c = get(&r, srv, "/ua");
    CHECK(wait_done(&r, c));
    CHECKF(body_is(&r, "zc-net-tests/1.0"), "got %.*s", (int)r.data.count, r.data.data ? r.data.data : "");
    CHECK(!http_set_user_agent("later"));      // the session exists now
    CHECK(!http_set_user_agent(""));
    http_release(c);
    rec_free(&r);
    ths_stop(srv);
}

TEST(test_http_get, "net: http GET status + headers") {
    START_SERVER(srv);
    Rec r;
    rec_init(&r);
    HttpCall* c = get(&r, srv, "/hello");
    CHECK(c);
    CHECK(wait_done(&r, c));
    CHECKF(r.result.win32_error == 0, "error %u %s", r.result.win32_error, r.result.error);
    CHECK(r.status == 200 && r.result.status == 200);
    CHECK(body_is(&r, "hello world"));
    CHECK(r.result.bytes == 11);
    CHECK(r.responses == 1 && r.dones == 1 && !r.order_bad);
    char v[32];
    CHECK(http_header_get(r.headers, "x-test", v, sizeof(v)) && !strcmp(v, "yes"));
    CHECK(http_header_get(r.headers, "RETRY-AFTER", v, sizeof(v)) && !strcmp(v, "7"));
    CHECK(!http_header_get(r.headers, "x-missing", v, sizeof(v)) && v[0] == 0);
    http_release(c);
    rec_free(&r);
    ths_stop(srv);
}

TEST(test_http_stream, "net: http chunked streaming is incremental") {
    START_SERVER(srv);
    Rec r;
    rec_init(&r);
    HttpCall* c = get(&r, srv, "/chunks?n=3");
    CHECK(wait_data(&r, "chunk0\n"));
    CHECK(!has(&r, "chunk1") && rec_dones(&r) == 0);     // the server is blocked until we step
    ths_step(srv);
    CHECK(wait_data(&r, "chunk1\n"));
    CHECK(!has(&r, "chunk2") && rec_dones(&r) == 0);
    ths_step(srv);
    CHECK(wait_done(&r, c));
    CHECKF(r.result.win32_error == 0, "error %s", r.result.error);
    CHECK(body_is(&r, "chunk0\nchunk1\nchunk2\n"));
    CHECK(r.data_calls >= 3 && !r.order_bad);
    char v[64];
    CHECK(http_header_get(r.headers, "content-type", v, sizeof(v)) && !strcmp(v, "text/event-stream"));
    http_release(c);
    rec_free(&r);
    ths_stop(srv);
}

TEST(test_http_cancel_stream, "net: http cancel mid-stream") {
    START_SERVER(srv);
    Rec r;
    rec_init(&r);
    HttpCall* c = get(&r, srv, "/chunks?n=3");
    CHECK(wait_data(&r, "chunk0\n"));
    http_cancel(c);
    http_cancel(c);
    CHECK(wait_done(&r, c));
    ths_step(srv);
    ths_step(srv);
    Sleep(100);
    http_cancel(c);     // after on_done: no effect
    CHECK(r.result.cancelled && !r.result.timed_out && r.result.win32_error == ERROR_WINHTTP_OPERATION_CANCELLED);
    CHECK(r.result.status == 200);
    CHECK(r.dones == 1 && !r.order_bad && !has(&r, "chunk1"));
    http_release(c);
    rec_free(&r);
    ths_stop(srv);
}

TEST(test_http_cancel_early, "net: http cancel before / while waiting for headers") {
    START_SERVER(srv);
    for (u32 delay = 0; delay < 3; ++delay) {
        Rec r;
        rec_init(&r);
        HttpCall* c = get(&r, srv, "/nohead");
        if (delay) Sleep(delay * 100);
        http_cancel(c);
        CHECK(wait_done(&r, c));
        CHECK(r.result.cancelled && r.result.status == 0 && r.responses == 0 && r.dones == 1);
        CHECK(!strcmp(r.result.error, "cancelled"));
        http_release(c);
        rec_free(&r);
    }
    ths_stop(srv);
}

TEST(test_http_release_first, "net: http release before done") {
    START_SERVER(srv);
    Rec r;
    rec_init(&r);
    HttpCall* c = get(&r, srv, "/chunks?n=2");
    http_release(c);
    CHECK(wait_data(&r, "chunk0\n"));
    ths_step(srv);
    const bool done = wait_done(&r, nullptr);
    CHECK(done);
    if (done) CHECK(r.result.win32_error == 0 && body_is(&r, "chunk0\nchunk1\n") && r.dones == 1);
    ths_stop(srv);
    if (!done) WaitForSingleObject(r.done_ev, INFINITE);
    rec_free(&r);
}

TEST(test_http_idle_timeout, "net: http idle timeout") {
    START_SERVER(srv);
    Rec r;
    rec_init(&r);
    const ULONGLONG t0 = GetTickCount64();
    HttpCall* c = get(&r, srv, "/stall", 400);
    CHECK(wait_done(&r, c, 10000));
    const ULONGLONG ms = GetTickCount64() - t0;
    CHECKF(r.result.timed_out && r.result.win32_error == ERROR_WINHTTP_TIMEOUT, "err %u %s", r.result.win32_error,
           r.result.error);
    CHECKF(ms >= 300 && ms < 5000, "took %llu ms", ms);
    CHECK(r.result.status == 200 && body_is(&r, "first\n"));
    http_release(c);
    rec_free(&r);

    rec_init(&r);       // no headers at all
    const ULONGLONG t1 = GetTickCount64();
    c = get(&r, srv, "/nohead", 300);
    CHECK(wait_done(&r, c, 10000));
    CHECKF(r.result.timed_out && r.result.status == 0, "err %u %s", r.result.win32_error, r.result.error);
    CHECKF(GetTickCount64() - t1 < 5000, "took %llu ms: %s", GetTickCount64() - t1, r.result.error);
    CHECK(strstr(r.result.error, "timed out"));
    http_release(c);
    rec_free(&r);

    rec_init(&r);       // a slow but steady stream outlives the idle timeout
    c = get(&r, srv, "/chunks?n=9", 700);
    CHECK(wait_data(&r, "chunk0\n"));
    for (u32 i = 1; i < 9; ++i) {
        Sleep(100);
        ths_step(srv);
    }
    CHECK(wait_done(&r, c, 10000));
    CHECKF(r.result.win32_error == 0 && has(&r, "chunk8\n"), "err %s", r.result.error);
    http_release(c);
    rec_free(&r);
    ths_stop(srv);
}

TEST(test_http_404, "net: http 404 with body") {
    START_SERVER(srv);
    Rec r;
    rec_init(&r);
    HttpCall* c = get(&r, srv, "/missing");
    CHECK(wait_done(&r, c));
    CHECK(r.result.win32_error == 0 && r.result.status == 404 && body_is(&r, "nope"));
    http_release(c);
    rec_free(&r);
    ths_stop(srv);
}

TEST(test_http_post, "net: http POST body echo") {
    START_SERVER(srv);
    Rec r;
    rec_init(&r);
    char url[128];
    make_url(url, sizeof(url), srv, "/echo");
    char body[300];
    for (u32 i = 0; i < sizeof(body); ++i) body[i] = (char)(i * 7);    // binary, includes NULs
    HttpRequest req = {};
    req.method = "POST";
    req.url = url;
    req.headers = "Content-Type: application/octet-stream\r\nX-Unicode: h\xC3\xA9llo\r\n";
    req.body = body;
    req.body_len = sizeof(body);
    const HttpHandlers h = handlers(&r);
    HttpCall* c = http_start(&req, &h);
    memset(body, 0, sizeof(body));      // the request was copied
    CHECK(wait_done(&r, c));
    CHECK(r.result.win32_error == 0 && r.result.status == 200 && r.data.count == sizeof(body));
    bool same = r.data.count == sizeof(body);
    for (u32 i = 0; same && i < sizeof(body); ++i) same = r.data.data[i] == (char)(i * 7);
    CHECK(same);
    char v[32];
    CHECK(http_header_get(r.headers, "X-Method", v, sizeof(v)) && !strcmp(v, "POST"));
    CHECK(http_header_get(r.headers, "x-len", v, sizeof(v)) && !strcmp(v, "300"));
    http_release(c);
    rec_free(&r);
    ths_stop(srv);
}

TEST(test_http_gzip, "net: http gzip decompression") {
    START_SERVER(srv);
    Rec r;
    rec_init(&r);
    HttpCall* c = get(&r, srv, "/gzip");
    CHECK(wait_done(&r, c));
    CHECKF(r.result.win32_error == 0, "%s", r.result.error);
    CHECK(body_is(&r, "hello gzip hello gzip hello gzip\n"));
    http_release(c);
    rec_free(&r);
    ths_stop(srv);
}

TEST(test_http_errors, "net: http connect / URL errors") {
    // A port nobody listens on: bind, read the port, close.
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int alen = sizeof(a);
    bind(s, (sockaddr*)&a, sizeof(a));
    getsockname(s, (sockaddr*)&a, &alen);
    closesocket(s);
    WSACleanup();
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/x", ntohs(a.sin_port));
    const char* urls[] = { url, "ftp://example.invalid/", "not a url", "" };
    const u32 want[] = { ERROR_WINHTTP_CANNOT_CONNECT, ERROR_WINHTTP_INVALID_URL, ERROR_WINHTTP_INVALID_URL,
                         ERROR_WINHTTP_INVALID_URL };
    for (u32 i = 0; i < ARRAY_COUNT(urls); ++i) {
        Rec r;
        rec_init(&r);
        HttpRequest req = {};
        req.url = urls[i];
        req.connect_timeout_ms = 10000;
        const HttpHandlers h = handlers(&r);
        HttpCall* c = http_start(&req, &h);
        CHECK(wait_done(&r, c, 20000));
        CHECKF(r.result.win32_error == want[i], "url %u: err %u %s", i, r.result.win32_error, r.result.error);
        CHECK(r.result.error[0] && r.result.status == 0 && r.responses == 0 && r.dones == 1);
        http_release(c);
        rec_free(&r);
    }
    char t[128];
    http_error_text(ERROR_WINHTTP_CANNOT_CONNECT, t, sizeof(t));
    CHECK(!strcmp(t, "could not connect to the server (12029)"));
    http_error_text(ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, t, sizeof(t));
    CHECK(strlen(t) > 10);
    http_error_text(ERROR_ACCESS_DENIED, t, 8);
    CHECK(strlen(t) == 7);
}

TEST(test_http_sync, "net: http sync helper") {
    START_SERVER(srv);
    char url[128];
    make_url(url, sizeof(url), srv, "/hello");
    HttpRequest req = {};
    req.url = url;
    Vec<char> body = {}, headers = {};
    HttpResult res;
    CHECK(http_request_sync(&req, &body, &res, nullptr, &headers));
    CHECK(res.status == 200 && body.count == 11 && !strcmp(body.data, "hello world"));
    char v[16];
    CHECK(http_header_get(headers.data, "x-test", v, sizeof(v)) && !strcmp(v, "yes"));
    vec_free(&body);
    vec_free(&headers);

    make_url(url, sizeof(url), srv, "/big?n=100000");     // over the size limit
    req.max_response_bytes = 1000;
    CHECK(!http_request_sync(&req, &body, &res));
    CHECK(res.win32_error == ERROR_BUFFER_OVERFLOW && strstr(res.error, "1000") && body.count <= 1000 + 32 * 1024);
    vec_free(&body);
    req.max_response_bytes = 0;
    CHECK(http_request_sync(&req, &body, &res) && body.count == 100000);
    vec_free(&body);

    make_url(url, sizeof(url), srv, "/nohead");             // cancel flag
    volatile bool cancel = true;
    const ULONGLONG t0 = GetTickCount64();
    CHECK(!http_request_sync(&req, &body, &res, &cancel));
    CHECK(res.cancelled && GetTickCount64() - t0 < 3000);
    CHECK(body.count == 0);
    vec_free(&body);
    ths_stop(srv);
}

TEST(test_http_concurrent, "net: http many concurrent requests") {
    START_SERVER(srv);
    constexpr u32 N = 40;
    static Rec recs[N];
    HttpCall* calls[N];
    for (u32 i = 0; i < N; ++i) {
        rec_init(&recs[i]);
        char path[32];
        snprintf(path, sizeof(path), "/id/req%u", i);
        calls[i] = get(&recs[i], srv, path);
    }
    for (u32 i = 0; i < N; ++i) {
        CHECK(wait_done(&recs[i], calls[i], 10000));
        char want[32];
        snprintf(want, sizeof(want), "req%u", i);
        CHECKF(recs[i].result.win32_error == 0 && body_is(&recs[i], want), "call %u: %s", i, recs[i].result.error);
        CHECK(recs[i].dones == 1 && !recs[i].order_bad);
        http_release(calls[i]);
        rec_free(&recs[i]);
    }
    ths_stop(srv);
}

// Cancel / completion races. By i % 4:
//   0  /chunks, cancelled by the test thread at a random moment, released right after
//   1  /hello,  same
//   2  /chunks, cancelled from inside on_data, released at the end
//   3  /hello,  runs to completion, released from inside on_done (fire-and-forget; the test never touches it again)
namespace {
struct Racer {
    Rec rec;
    std::atomic<HttpCall*> call;
    std::atomic<u32>* pending;
    HANDLE all_done;
    u32 kind;
};
void racer_response(void* u, u32 s, const char* hd) { on_response(&((Racer*)u)->rec, s, hd); }
void racer_data(void* u, const char* b, u32 n) {
    Racer* r = (Racer*)u;
    on_data(&r->rec, b, n);
    HttpCall* c = r->kind == 2 ? r->call.load() : nullptr;
    if (c) http_cancel(c);
}
void racer_done(void* u, const HttpResult* res) {
    Racer* r = (Racer*)u;
    on_done(&r->rec, res);
    if (r->kind == 3) {
        HttpCall* c = r->call.exchange(nullptr);
        if (c) http_release(c);
    }
    HANDLE ev = r->all_done;
    if (r->pending->fetch_sub(1, std::memory_order_acq_rel) == 1) SetEvent(ev);
}
}  // namespace

TEST(test_http_cancel_race, "net: http cancel / complete races") {
    START_SERVER(srv);
    constexpr u32 N = 160;
    static Racer rs[N];
    std::atomic<u32> pending(N);
    HANDLE all_done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    char url_hello[128], url_chunks[128];
    make_url(url_hello, sizeof(url_hello), srv, "/hello");
    make_url(url_chunks, sizeof(url_chunks), srv, "/chunks?n=2");
    const HttpHandlers h0 = { nullptr, racer_response, racer_data, racer_done };
    u32 seed = 12345;
    for (u32 i = 0; i < N; ++i) {
        Racer* r = &rs[i];
        rec_init(&r->rec);
        r->call = nullptr;
        r->pending = &pending;
        r->all_done = all_done;
        r->kind = i % 4;
        HttpRequest req = {};
        req.url = (i & 1) ? url_hello : url_chunks;
        HttpHandlers h = h0;
        h.user = r;
        HttpCall* c = http_start(&req, &h);
        if (!c) {
            if (pending.fetch_sub(1, std::memory_order_acq_rel) == 1) SetEvent(all_done);
            continue;
        }
        r->call = c;            // kind 3: may already be done; then the final loop releases it
        if (r->kind >= 2) continue;
        seed = seed * 1103515245u + 12345u;
        const u32 spin = (seed >> 16) % 4;
        if (spin) Sleep(spin - 1);
        http_cancel(c);
        r->call = nullptr;
        http_release(c);
    }
    for (u32 i = 0; i < N; ++i) ths_step(srv);
    for (u32 i = 0; i < N; ++i) {
        Racer* r = &rs[i];
        CHECKF(wait_done(&r->rec, nullptr, 10000), "call %u never finished", i);
        CHECKF(r->rec.dones == 1 && !r->rec.order_bad, "call %u: dones %u", i, r->rec.dones);
        const HttpResult& res = r->rec.result;
        CHECKF(res.cancelled ? res.win32_error == ERROR_WINHTTP_OPERATION_CANCELLED : res.win32_error == 0,
               "call %u: %u %s", i, res.win32_error, res.error);
        if (r->kind == 3) CHECKF(!res.cancelled && res.status == 200 && body_is(&r->rec, "hello world"), "call %u", i);
        // Cancelled from the first on_data: chunk0 arrived; chunk1 may have come in the same read under load.
        if (r->kind == 2) CHECKF(res.cancelled ? has(&r->rec, "chunk0") : has(&r->rec, "chunk1"), "call %u", i);
    }
    CHECK(WaitForSingleObject(all_done, 10000) == WAIT_OBJECT_0);
    for (u32 i = 0; i < N; ++i) {
        HttpCall* left = rs[i].call.exchange(nullptr);
        if (left) http_release(left);
        rec_free(&rs[i].rec);
    }
    CloseHandle(all_done);
    ths_stop(srv);
}

TEST(test_http_header_get, "net: http_header_get") {
    const char* h = "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nretry-after:\t12\r\n"
                    "X-Empty:\r\nanthropic-ratelimit-requests-remaining: 0\r\nX-Dup: a\r\nX-Dup: b\r\n\r\n";
    char v[64];
    CHECK(http_header_get(h, "Retry-After", v, sizeof(v)) && !strcmp(v, "12"));
    CHECK(http_header_get(h, "content-type", v, sizeof(v)) && !strcmp(v, "application/json"));
    CHECK(http_header_get(h, "x-empty", v, sizeof(v)) && v[0] == 0);
    CHECK(http_header_get(h, "x-dup", v, sizeof(v)) && !strcmp(v, "a"));
    CHECK(http_header_get(h, "Anthropic-RateLimit-Requests-Remaining", v, sizeof(v)) && !strcmp(v, "0"));
    CHECK(!http_header_get(h, "Content", v, sizeof(v)));
    CHECK(!http_header_get(h, "HTTP/1.1 429 Too Many Requests", v, sizeof(v)));
    CHECK(http_header_get(h, "content-type", v, 5) && !strcmp(v, "appl"));
    CHECK(!http_header_get(nullptr, "a", v, sizeof(v)) && !http_header_get(h, "", v, sizeof(v)));
    CHECK(http_header_get("A: 1\nB: 2\n", "b", v, sizeof(v)) && !strcmp(v, "2"));
}
