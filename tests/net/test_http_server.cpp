// Tiny scripted HTTP/1.1 server on 127.0.0.1 for the http tests (from multi-acc-ade's tests) (one thread per connection, Connection:
// close). Routes:
//   GET  /ua                 200, body = the request's User-Agent
//   GET  /hello              200 "hello world" + X-Test / Retry-After headers
//   GET  /id/<text>          200 "<text>"
//   GET  /chunks?n=N         chunked "chunk<i>\n"; waits for ths_step() between chunks
//   GET  /stall              chunked "first\n", then silence until stop
//   GET  /nohead             no response at all until stop
//   GET  /missing            404 "nope"
//   GET  /big?n=N            N bytes of 'x'
//   GET  /gzip               gzip-encoded body
//   POST /echo               200, body = request body, X-Method / X-Len headers
//   POST /token              OAuth token endpoint: code=good → tokens, else 400 invalid_grant
// Declared (without a header, test files only) as:
//   struct TestHttpServer; TestHttpServer* ths_start(); u16 ths_port(const TestHttpServer*);
//   void ths_step(TestHttpServer*); void ths_stop(TestHttpServer*);
#include "zc/types.h"
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

constexpr u32 THS_MAX_CONNS = 256;
constexpr u32 THS_MAX_REQ = 1024 * 1024;

struct TestHttpServer {
    SOCKET listen_sock;
    u16 port;
    HANDLE stop;            // manual-reset: server shutting down
    HANDLE gate;            // semaphore released by ths_step
    HANDLE accept_thread;
    CRITICAL_SECTION cs;
    HANDLE conns[THS_MAX_CONNS];
    SOCKET socks[THS_MAX_CONNS];
    u32 conn_count;
};

namespace {

struct Conn {
    TestHttpServer* srv;
    SOCKET s;
    u32 slot;
};

struct Request {
    char method[16];
    char target[512];
    char user_agent[256];
    char* body;
    u32 body_len;
};

const u8 GZIP_BODY[] = { 0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0xCB, 0x48, 0xCD, 0xC9, 0xC9,
                         0x57, 0x48, 0xAF, 0xCA, 0x2C, 0x50, 0xC8, 0xC0, 0xC6, 0xE4, 0x02, 0x00, 0xF4, 0x08, 0xA4,
                         0xD1, 0x21, 0x00, 0x00, 0x00 };

bool send_all(SOCKET s, const char* p, u32 n) {
    while (n) {
        const int k = send(s, p, (int)n, 0);
        if (k <= 0) return false;
        p += k;
        n -= (u32)k;
    }
    return true;
}

bool send_str(SOCKET s, const char* p) { return send_all(s, p, (u32)strlen(p)); }

void send_response(SOCKET s, const char* status, const char* extra_headers, const char* body, u32 len) {
    char head[1024];
    snprintf(head, sizeof(head), "HTTP/1.1 %s\r\nContent-Length: %u\r\nConnection: close\r\n%s\r\n", status, len,
             extra_headers ? extra_headers : "");
    if (send_str(s, head) && len) send_all(s, body, len);
}

bool send_chunk(SOCKET s, const char* data) {
    char h[32];
    snprintf(h, sizeof(h), "%x\r\n", (unsigned)strlen(data));
    return send_str(s, h) && send_str(s, data) && send_str(s, "\r\n");
}

// Waits until stop (true = stopping) or the gate opens (false).
bool wait_gate(TestHttpServer* srv) {
    HANDLE hs[2] = { srv->stop, srv->gate };
    return WaitForMultipleObjects(2, hs, FALSE, 10000) != WAIT_OBJECT_0 + 1;
}

bool read_request(SOCKET s, Request* r) {
    char* buf = (char*)malloc(THS_MAX_REQ + 1);
    if (!buf) return false;
    u32 n = 0;
    char* head_end = nullptr;
    while (!head_end) {
        if (n >= THS_MAX_REQ) break;
        const int k = recv(s, buf + n, (int)(THS_MAX_REQ - n), 0);
        if (k <= 0) break;
        n += (u32)k;
        buf[n] = 0;
        head_end = strstr(buf, "\r\n\r\n");
    }
    if (!head_end || sscanf(buf, "%15s %511s", r->method, r->target) != 2) {
        free(buf);
        return false;
    }
    u32 clen = 0;
    for (const char* p = buf; p < head_end; ++p) {
        if ((p == buf || p[-1] == '\n') && !_strnicmp(p, "Content-Length:", 15)) clen = (u32)strtoul(p + 15, nullptr, 10);
        if ((p == buf || p[-1] == '\n') && !_strnicmp(p, "User-Agent:", 11)) {
            const char* v = p + 11;
            while (*v == ' ') ++v;
            u32 k = 0;
            while (v + k < head_end && v[k] != '\r' && k + 1 < sizeof(r->user_agent)) ++k;
            memcpy(r->user_agent, v, k);
            r->user_agent[k] = 0;
        }
    }
    const u32 head_len = (u32)(head_end - buf) + 4;
    if (clen > THS_MAX_REQ - head_len) clen = THS_MAX_REQ - head_len;
    while (n < head_len + clen) {
        const int k = recv(s, buf + n, (int)(head_len + clen - n), 0);
        if (k <= 0) break;
        n += (u32)k;
    }
    r->body_len = n - head_len < clen ? n - head_len : clen;
    r->body = (char*)malloc(r->body_len + 1);
    if (r->body) {
        memcpy(r->body, buf + head_len, r->body_len);
        r->body[r->body_len] = 0;
    }
    free(buf);
    return r->body != nullptr;
}

void route(TestHttpServer* srv, SOCKET s, const Request* r) {
    const char* t = r->target;
    if (!strcmp(t, "/hello")) {
        send_response(s, "200 OK", "X-Test: yes\r\nRetry-After:  7 \r\nContent-Type: text/plain\r\n", "hello world", 11);
    } else if (!strcmp(t, "/ua")) {
        send_response(s, "200 OK", nullptr, r->user_agent, (u32)strlen(r->user_agent));
    } else if (!strncmp(t, "/id/", 4)) {
        send_response(s, "200 OK", nullptr, t + 4, (u32)strlen(t + 4));
    } else if (!strncmp(t, "/chunks?n=", 10)) {
        const u32 n = (u32)atoi(t + 10);
        if (!send_str(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\n"
                         "Connection: close\r\n\r\n"))
            return;
        for (u32 i = 0; i < n; ++i) {
            if (i && wait_gate(srv)) return;
            char c[32];
            snprintf(c, sizeof(c), "chunk%u\n", i);
            if (!send_chunk(s, c)) return;
        }
        send_str(s, "0\r\n\r\n");
    } else if (!strcmp(t, "/stall")) {
        if (send_str(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n") &&
            send_chunk(s, "first\n"))
            WaitForSingleObject(srv->stop, 15000);
    } else if (!strcmp(t, "/nohead")) {
        WaitForSingleObject(srv->stop, 15000);
    } else if (!strcmp(t, "/missing")) {
        send_response(s, "404 Not Found", nullptr, "nope", 4);
    } else if (!strncmp(t, "/big?n=", 7)) {
        const u32 n = (u32)atoi(t + 7);
        char* b = (char*)malloc(n ? n : 1);
        if (!b) return;
        memset(b, 'x', n);
        send_response(s, "200 OK", nullptr, b, n);
        free(b);
    } else if (!strcmp(t, "/gzip")) {
        send_response(s, "200 OK", "Content-Encoding: gzip\r\n", (const char*)GZIP_BODY, sizeof(GZIP_BODY));
    } else if (!strcmp(t, "/echo")) {
        char h[128];
        snprintf(h, sizeof(h), "X-Method: %s\r\nX-Len: %u\r\n", r->method, r->body_len);
        send_response(s, "200 OK", h, r->body, r->body_len);
    } else if (!strcmp(t, "/token") && !strcmp(r->method, "POST")) {
        if (strstr(r->body, "grant_type=authorization_code") && strstr(r->body, "code=good") &&
            strstr(r->body, "code_verifier=")) {
            const char* j = "{\"access_token\":\"at-123\",\"refresh_token\":\"rt-456\",\"id_token\":\"a.b.c\","
                            "\"token_type\":\"Bearer\",\"expires_in\":3600}";
            send_response(s, "200 OK", "Content-Type: application/json\r\n", j, (u32)strlen(j));
        } else {
            const char* j = "{\"error\":\"invalid_grant\",\"error_description\":\"bad code\"}";
            send_response(s, "400 Bad Request", "Content-Type: application/json\r\n", j, (u32)strlen(j));
        }
    } else {
        send_response(s, "404 Not Found", nullptr, "", 0);
    }
}

DWORD WINAPI conn_thread(void* p) {
    Conn c = *(Conn*)p;
    free(p);
    Request r = {};
    if (read_request(c.s, &r)) route(c.srv, c.s, &r);
    free(r.body);
    shutdown(c.s, SD_SEND);
    // Drain until the client closes (bounded) so the close never resets unread response bytes.
    DWORD to = 2000;
    setsockopt(c.s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof(to));
    char tmp[256];
    while (recv(c.s, tmp, sizeof(tmp), 0) > 0) {}
    EnterCriticalSection(&c.srv->cs);
    c.srv->socks[c.slot] = INVALID_SOCKET;
    LeaveCriticalSection(&c.srv->cs);
    closesocket(c.s);
    return 0;
}

DWORD WINAPI accept_thread(void* p) {
    TestHttpServer* srv = (TestHttpServer*)p;
    for (;;) {
        SOCKET s = accept(srv->listen_sock, nullptr, nullptr);
        if (s == INVALID_SOCKET) {
            if (WaitForSingleObject(srv->stop, 0) == WAIT_OBJECT_0) return 0;
            continue;
        }
        DWORD to = 15000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof(to));
        Conn* c = (Conn*)malloc(sizeof(Conn));
        HANDLE t = nullptr;
        EnterCriticalSection(&srv->cs);
        if (c && srv->conn_count < THS_MAX_CONNS) {
            const u32 slot = srv->conn_count;
            c->srv = srv;
            c->s = s;
            c->slot = slot;
            srv->socks[slot] = s;
            t = CreateThread(nullptr, 0, conn_thread, c, 0, nullptr);
            if (t) {
                srv->conns[slot] = t;
                ++srv->conn_count;
            } else {
                srv->socks[slot] = INVALID_SOCKET;
            }
        }
        LeaveCriticalSection(&srv->cs);
        if (!t) {
            free(c);
            closesocket(s);
        }
    }
}

}  // namespace

TestHttpServer* ths_start() {
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return nullptr;
    TestHttpServer* srv = (TestHttpServer*)calloc(1, sizeof(TestHttpServer));
    for (u32 i = 0; i < THS_MAX_CONNS; ++i) srv->socks[i] = INVALID_SOCKET;
    srv->listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int alen = sizeof(a);
    if (srv->listen_sock == INVALID_SOCKET || bind(srv->listen_sock, (sockaddr*)&a, sizeof(a)) != 0 ||
        listen(srv->listen_sock, SOMAXCONN) != 0 || getsockname(srv->listen_sock, (sockaddr*)&a, &alen) != 0) {
        if (srv->listen_sock != INVALID_SOCKET) closesocket(srv->listen_sock);
        free(srv);
        WSACleanup();
        return nullptr;
    }
    srv->port = ntohs(a.sin_port);
    srv->stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    srv->gate = CreateSemaphoreW(nullptr, 0, 1000, nullptr);
    InitializeCriticalSection(&srv->cs);
    srv->accept_thread = CreateThread(nullptr, 0, accept_thread, srv, 0, nullptr);
    return srv;
}

u16 ths_port(const TestHttpServer* srv) { return srv->port; }

void ths_step(TestHttpServer* srv) { ReleaseSemaphore(srv->gate, 1, nullptr); }

void ths_stop(TestHttpServer* srv) {
    if (!srv) return;
    SetEvent(srv->stop);
    closesocket(srv->listen_sock);
    WaitForSingleObject(srv->accept_thread, INFINITE);
    CloseHandle(srv->accept_thread);
    EnterCriticalSection(&srv->cs);
    for (u32 i = 0; i < srv->conn_count; ++i)
        if (srv->socks[i] != INVALID_SOCKET) shutdown(srv->socks[i], SD_BOTH);
    LeaveCriticalSection(&srv->cs);
    for (u32 i = 0; i < srv->conn_count; ++i) {
        WaitForSingleObject(srv->conns[i], INFINITE);
        CloseHandle(srv->conns[i]);
    }
    DeleteCriticalSection(&srv->cs);
    CloseHandle(srv->stop);
    CloseHandle(srv->gate);
    free(srv);
    WSACleanup();
}
