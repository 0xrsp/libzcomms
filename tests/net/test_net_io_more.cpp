// More coverage of the net area's live I/O: pipe server / client options and error paths (names, busy pipes, server
// gone, write timeouts, many clients, framing limits, blocked writers), the bridge relay's flush mode, the MCP core's
// request edge cases and pipe host, and the HTTP client against a scripted raw-socket server on 127.0.0.1 (status
// codes, chunking, close-delimited bodies, truncation, bad responses, redirects, header and body caps).
// The raw server (nio_raw_*) is also used by test_fuzz_net_io.cpp.
#include "zc/http.h"
#include "zc/json.h"
#include "zc/jsonrpc.h"
#include "zc/mcp_server.h"
#include "zc/pipe.h"
#include "zc/rand.h"
#include "zc/str.h"
#include "zc/test.h"
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- scripted raw HTTP server (shared with test_fuzz_net_io.cpp) ---------------------------------------------------

struct NioRawServer;
// Called on a connection thread with what was read up to the end of the request head (NUL-terminated; may include
// body bytes). Returns true for a graceful close (FIN after the response), false for an abortive one (RST).
typedef bool (*NioServeFn)(void* user, NioRawServer* srv, SOCKET s, const char* req, u32 len);
NioRawServer* nio_raw_start(NioServeFn fn, void* user);
u16 nio_raw_port(const NioRawServer* srv);
HANDLE nio_raw_stop_event(const NioRawServer* srv);
u32 nio_raw_accepted(const NioRawServer* srv);
void nio_raw_stop(NioRawServer* srv);
bool nio_send(SOCKET s, const void* p, u32 n);

constexpr u32 NIO_MAX_SOCKS = 512;
constexpr u32 NIO_REQ_MAX = 256 * 1024;

struct NioRawServer {
    SOCKET ls;
    u16 port;
    HANDLE stop;
    HANDLE accept_thread;
    NioServeFn fn;
    void* user;
    CRITICAL_SECTION cs;
    SOCKET socks[NIO_MAX_SOCKS];
    volatile LONG active;
    volatile LONG accepted;
};

namespace {

struct NioConn {
    NioRawServer* srv;
    SOCKET s;
    u32 slot;
};

DWORD WINAPI nio_conn_thread(void* p) {
    NioConn c = *(NioConn*)p;
    free(p);
    DWORD to = 5000;
    setsockopt(c.s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof(to));
    char* buf = (char*)malloc(NIO_REQ_MAX + 1);
    u32 n = 0;
    bool head = false;
    while (buf && n < NIO_REQ_MAX) {
        const int k = recv(c.s, buf + n, (int)(NIO_REQ_MAX - n), 0);
        if (k <= 0) break;
        n += (u32)k;
        buf[n] = 0;
        if (strstr(buf, "\r\n\r\n")) {
            head = true;
            break;
        }
    }
    bool graceful = true;
    if (head && WaitForSingleObject(c.srv->stop, 0) == WAIT_TIMEOUT) graceful = c.srv->fn(c.srv->user, c.srv, c.s, buf, n);
    free(buf);
    if (graceful) {
        shutdown(c.s, SD_SEND);
        to = 150;       // drain until the client closes, so unread request bytes never turn the close into a reset
        setsockopt(c.s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof(to));
        char tmp[512];
        while (recv(c.s, tmp, sizeof(tmp), 0) > 0) {}
    } else {
        linger l = { 1, 0 };
        setsockopt(c.s, SOL_SOCKET, SO_LINGER, (const char*)&l, sizeof(l));
    }
    EnterCriticalSection(&c.srv->cs);
    c.srv->socks[c.slot] = INVALID_SOCKET;
    LeaveCriticalSection(&c.srv->cs);
    closesocket(c.s);
    InterlockedDecrement(&c.srv->active);
    return 0;
}

DWORD WINAPI nio_accept_thread(void* p) {
    NioRawServer* srv = (NioRawServer*)p;
    for (;;) {
        SOCKET s = accept(srv->ls, nullptr, nullptr);
        if (s == INVALID_SOCKET) {
            if (WaitForSingleObject(srv->stop, 0) == WAIT_OBJECT_0) return 0;
            continue;
        }
        InterlockedIncrement(&srv->accepted);
        NioConn* c = (NioConn*)malloc(sizeof(NioConn));
        bool started = false;
        const u64 slot_end = GetTickCount64() + 5000;
        for (;;) {
            EnterCriticalSection(&srv->cs);
            u32 slot = NIO_MAX_SOCKS;
            for (u32 i = 0; i < NIO_MAX_SOCKS && slot == NIO_MAX_SOCKS; ++i)
                if (srv->socks[i] == INVALID_SOCKET) slot = i;
            if (c && slot < NIO_MAX_SOCKS) {
                *c = { srv, s, slot };
                srv->socks[slot] = s;
                InterlockedIncrement(&srv->active);
                HANDLE t = CreateThread(nullptr, 0, nio_conn_thread, c, 0, nullptr);
                if (t) {
                    CloseHandle(t);
                    started = true;
                } else {
                    srv->socks[slot] = INVALID_SOCKET;
                    InterlockedDecrement(&srv->active);
                }
                LeaveCriticalSection(&srv->cs);
                break;
            }
            LeaveCriticalSection(&srv->cs);
            if (!c || WaitForSingleObject(srv->stop, 2) == WAIT_OBJECT_0 || GetTickCount64() >= slot_end) break;
        }
        if (!started) {
            free(c);
            closesocket(s);
        }
    }
}

}  // namespace

bool nio_send(SOCKET s, const void* p, u32 n) {
    const char* b = (const char*)p;
    while (n) {
        const int k = send(s, b, (int)(n < 1u << 20 ? n : 1u << 20), 0);
        if (k <= 0) return false;
        b += k;
        n -= (u32)k;
    }
    return true;
}

NioRawServer* nio_raw_start(NioServeFn fn, void* user) {
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return nullptr;
    NioRawServer* srv = (NioRawServer*)calloc(1, sizeof(NioRawServer));
    if (!srv) {
        WSACleanup();
        return nullptr;
    }
    for (u32 i = 0; i < NIO_MAX_SOCKS; ++i) srv->socks[i] = INVALID_SOCKET;
    srv->fn = fn;
    srv->user = user;
    srv->ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int alen = sizeof(a);
    if (srv->ls == INVALID_SOCKET || bind(srv->ls, (sockaddr*)&a, sizeof(a)) != 0 || listen(srv->ls, SOMAXCONN) != 0 ||
        getsockname(srv->ls, (sockaddr*)&a, &alen) != 0) {
        if (srv->ls != INVALID_SOCKET) closesocket(srv->ls);
        free(srv);
        WSACleanup();
        return nullptr;
    }
    srv->port = ntohs(a.sin_port);
    srv->stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    InitializeCriticalSection(&srv->cs);
    srv->accept_thread = CreateThread(nullptr, 0, nio_accept_thread, srv, 0, nullptr);
    if (!srv->accept_thread) {
        closesocket(srv->ls);
        DeleteCriticalSection(&srv->cs);
        CloseHandle(srv->stop);
        free(srv);
        WSACleanup();
        return nullptr;
    }
    return srv;
}

u16 nio_raw_port(const NioRawServer* srv) { return srv->port; }
HANDLE nio_raw_stop_event(const NioRawServer* srv) { return srv->stop; }
u32 nio_raw_accepted(const NioRawServer* srv) { return (u32)srv->accepted; }

void nio_raw_stop(NioRawServer* srv) {
    if (!srv) return;
    SetEvent(srv->stop);
    closesocket(srv->ls);
    WaitForSingleObject(srv->accept_thread, INFINITE);
    CloseHandle(srv->accept_thread);
    const u64 end = GetTickCount64() + 20000;
    while (srv->active && GetTickCount64() < end) {
        EnterCriticalSection(&srv->cs);       // unblock connection threads in recv
        for (u32 i = 0; i < NIO_MAX_SOCKS; ++i)
            if (srv->socks[i] != INVALID_SOCKET) shutdown(srv->socks[i], SD_BOTH);
        LeaveCriticalSection(&srv->cs);
        Sleep(5);
    }
    if (srv->active) return;        // leaked rather than freed under a running thread (a CHECK in the test fails)
    DeleteCriticalSection(&srv->cs);
    CloseHandle(srv->stop);
    free(srv);
    WSACleanup();
}

// ---- helpers -------------------------------------------------------------------------------------------------------

namespace {

// Unique per-run pipe name: "\\.\pipe\zc-nio-<tag>-<pid>-<16 hex>".
void nio_pipe_name(char* out, u32 cap, const char* tag) {
    char hex[17];
    if (!rand_hex(hex, sizeof(hex), 8)) snprintf(hex, sizeof(hex), "%016llx", (unsigned long long)GetTickCount64());
    snprintf(out, cap, "\\\\.\\pipe\\zc-nio-%s-%lu-%s", tag, GetCurrentProcessId(), hex);
}

bool nio_wait(volatile LONG* v, LONG want, u32 ms = 5000) {
    const u64 end = GetTickCount64() + ms;
    while (*v < want && GetTickCount64() < end) Sleep(2);
    return *v >= want;
}

bool nio_wait_clients(const PipeServer* s, u32 want, u32 ms = 5000) {
    const u64 end = GetTickCount64() + ms;
    while (pipe_server_clients(s) != want && GetTickCount64() < end) Sleep(2);
    return pipe_server_clients(s) == want;
}

// Overlapped client (pipe_connect default) with retries while the server is between instances.
HANDLE nio_connect(const char* name, u32 flags = 0) {
    char err[256];
    for (u32 i = 0; i < 50; ++i) {
        HANDLE h = (HANDLE)pipe_connect(name, flags, err, sizeof(err));
        if (h) return h;
        Sleep(10);
    }
    return nullptr;
}

// Reads with pipe_io until `want` newlines are in `out` (or EOF / error / timeout). Returns the newline count.
u32 nio_read_lines(HANDLE h, HANDLE ev, Vec<char>* out, u32 want, u32 timeout_ms = 5000) {
    u32 n = 0;
    for (u32 i = 0; i < out->count; ++i) n += out->data[i] == '\n';
    const u64 end = GetTickCount64() + timeout_ms;
    char buf[8192];
    while (n < want) {
        const u64 now = GetTickCount64();
        if (now >= end) break;
        u32 got = 0;
        if (!pipe_io(h, buf, sizeof(buf), false, ev, &got, (u32)(end - now))) break;
        buf_append(out, buf, got);
        for (u32 i = 0; i < got; ++i) n += buf[i] == '\n';
    }
    return n;
}

// Echo server: reply "[<line>]\n"; "big" lines get a 64 KiB reply. Counts calls.
struct NioEcho {
    volatile LONG lines, connects, disconnects;
};

void* nio_echo_connect(void* user) {
    InterlockedIncrement(&((NioEcho*)user)->connects);
    return nullptr;
}
void nio_echo_disconnect(void* user, void*) { InterlockedIncrement(&((NioEcho*)user)->disconnects); }
void nio_echo_line(void* user, void*, const char* line, u32 len, Vec<char>* reply) {
    InterlockedIncrement(&((NioEcho*)user)->lines);
    if (len == 3 && !memcmp(line, "big", 3)) {
        for (u32 i = 0; i < 64; ++i) {
            char k[1024];
            memset(k, 'b', sizeof(k));
            buf_append(reply, k, sizeof(k));
        }
        buf_append(reply, "\n", 1);
        return;
    }
    buf_append(reply, "[", 1);
    buf_append(reply, line, len);
    buf_append(reply, "]\n", 2);
}

PipeServerConfig nio_echo_cfg(NioEcho* e) {
    PipeServerConfig cfg = {};
    cfg.prefix = "zc-nio-echo-";
    cfg.user = e;
    cfg.on_connect = nio_echo_connect;
    cfg.on_disconnect = nio_echo_disconnect;
    cfg.on_line = nio_echo_line;
    return cfg;
}

bool nio_write(HANDLE h, HANDLE ev, const char* s) { return pipe_write_all(h, s, (u32)strlen(s), ev, 5000); }

struct NioWriter {
    HANDLE h;
    const char* data;
    u32 len;
    bool ok;
};
DWORD WINAPI nio_writer(void* p) {
    NioWriter* w = (NioWriter*)p;
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    w->ok = ev && pipe_write_all(w->h, w->data, w->len, ev, 10000);
    if (ev) CloseHandle(ev);
    return 0;
}

}  // namespace

// ---- pipes ---------------------------------------------------------------------------------------------------------

TEST(test_nio_pipe_names, "net: pipe names (random per start, length limits, prefix rules, null server)") {
    NioEcho e = {};
    PipeServerConfig cfg = nio_echo_cfg(&e);
    char a[256], b[256], err[256];
    PipeServer* s1 = pipe_server_start(&cfg, a, sizeof(a), err, sizeof(err));
    PipeServer* s2 = pipe_server_start(&cfg, b, sizeof(b), err, sizeof(err));
    CHECKF(s1 && s2, "%s", err);
    CHECKF(strcmp(a, b) != 0, "same random name %s", a);
    char want[64];
    snprintf(want, sizeof(want), "\\\\.\\pipe\\zc-nio-echo-%lu-", GetCurrentProcessId());
    CHECKF(!strncmp(a, want, strlen(want)) && strlen(a) == strlen(want) + 32, "%s", a);
    // Both answer, each on its own pipe.
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const char* both[] = { a, b };
    for (const char* n : both) {
        HANDLE h = nio_connect(n);
        CHECK(h != nullptr);
        if (!h) continue;
        Vec<char> r = {};
        CHECK(nio_write(h, ev, "x\n") && nio_read_lines(h, ev, &r, 1) == 1);
        CHECK(r.count == 4 && !memcmp(r.data, "[x]\n", 4));
        vec_free(&r);
        CloseHandle(h);
    }
    pipe_server_stop(s1);
    pipe_server_stop(s2);
    // Name rules.
    char longname[700];
    memcpy(longname, "\\\\.\\pipe\\", 9);
    memset(longname + 9, 'n', 600);
    longname[609] = 0;
    cfg.name = longname;                                   // over the 512-byte copy
    CHECK(!pipe_server_start(&cfg, a, sizeof(a), err, sizeof(err)) && strstr(err, "too long") && !a[0]);
    longname[300] = 0;                                      // fits UTF-8, not the 256-unit wide name
    CHECK(!pipe_server_start(&cfg, a, sizeof(a), err, sizeof(err)) && strstr(err, "too long"));
    cfg.name = "\\\\.\\pipe\\";                             // nothing after the prefix
    CHECK(!pipe_server_start(&cfg, a, sizeof(a), err, sizeof(err)) && err[0]);
    cfg.name = nullptr;
    char longprefix[200];
    memset(longprefix, 'p', 161);
    longprefix[161] = 0;
    cfg.prefix = longprefix;
    CHECK(!pipe_server_start(&cfg, a, sizeof(a), err, sizeof(err)) && strstr(err, "prefix"));
    longprefix[160] = 0;                                    // 160 is allowed
    PipeServer* s3 = pipe_server_start(&cfg, a, sizeof(a), err, sizeof(err));
    CHECKF(s3 != nullptr, "%s", err);
    pipe_server_stop(s3);
    cfg.prefix = "a/b";
    CHECK(!pipe_server_start(&cfg, a, sizeof(a), err, sizeof(err)));
    cfg.prefix = "";
    CHECK(!pipe_server_start(&cfg, a, sizeof(a), err, sizeof(err)));
    CHECK(!pipe_server_start(nullptr, a, sizeof(a), err, sizeof(err)) && err[0]);
    // A name that doesn't fit name_out is cut, the server still runs under its full name.
    cfg.prefix = "zc-nio-echo-";
    char tiny[12];
    PipeServer* s4 = pipe_server_start(&cfg, tiny, sizeof(tiny), err, sizeof(err));
    CHECK(s4 && strlen(tiny) == sizeof(tiny) - 1 && strlen(pipe_server_name(s4)) > sizeof(tiny));
    pipe_server_stop(s4);
    // Null server accessors.
    pipe_server_stop(nullptr);
    CHECK(pipe_server_stopping(nullptr) && pipe_server_clients(nullptr) == 0 && !strcmp(pipe_server_name(nullptr), ""));
    CloseHandle(ev);
}

TEST(test_nio_pipe_connect_errors, "net: pipe_connect / pipe_find bad names, server gone") {
    char err[256];
    u32 code = 0;
    CHECK(!pipe_connect(nullptr, 0, err, sizeof(err), &code) && code == ERROR_INVALID_NAME && err[0]);
    CHECK(!pipe_connect("\\\\.\\pipe\\", 0, err, sizeof(err), &code) && code == ERROR_INVALID_NAME);
    char longname[400];
    memcpy(longname, "\\\\.\\pipe\\", 9);
    memset(longname + 9, 'q', 300);
    longname[309] = 0;
    CHECK(!pipe_connect(longname, 0, err, sizeof(err), &code) && code == ERROR_INVALID_NAME);
    CHECK(!pipe_connect("\\\\?\\pipe\\x", 0, err, sizeof(err), &code) && code == ERROR_INVALID_NAME);
    char found[256] = "junk";
    CHECK(!pipe_find(nullptr, found, sizeof(found)) && !found[0]);
    strcpy(found, "junk");
    CHECK(!pipe_find("", found, sizeof(found)) && !found[0]);
    char longprefix[300];
    memset(longprefix, 'z', 250);
    longprefix[250] = 0;
    CHECK(!pipe_find(longprefix, found, sizeof(found)));
    // A found name that doesn't fit `out`: not reported as found.
    NioEcho e = {};
    PipeServerConfig cfg = nio_echo_cfg(&e);
    char name[256];
    PipeServer* s = pipe_server_start(&cfg, name, sizeof(name));
    CHECK(s != nullptr);
    if (!s) return;
    char small[16];
    CHECK(!pipe_find(name + 9, small, sizeof(small)));
    CHECK(pipe_find(name + 9, found, sizeof(found)) && !strcmp(found, name));

    // Server gone: the connected client sees the pipe end (not a timeout), new connects find nothing.
    HANDLE h = nio_connect(name);
    CHECK(h != nullptr);
    CHECK(nio_wait_clients(s, 1));
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const u64 t0 = GetTickCount64();
    pipe_server_stop(s);
    CHECK(GetTickCount64() - t0 < 10000);
    char buf[16];
    u32 got = 0;
    CHECK(!pipe_io(h, buf, sizeof(buf), false, ev, &got, 3000) && got == 0);
    CHECKF(GetLastError() != ERROR_TIMEOUT, "err %lu", GetLastError());
    CHECK(!pipe_write_all(h, "x\n", 2, ev, 3000));
    CloseHandle(h);
    CHECK(!pipe_connect(name, 0, err, sizeof(err), &code) && code == ERROR_FILE_NOT_FOUND && strstr(err, name));
    CHECK(e.connects == e.disconnects);
    CloseHandle(ev);
}

namespace {
struct BusyArg {
    const char* name;
    HANDLE h;
    u32 code;
    char err[256];
};
DWORD WINAPI busy_connect(void* p) {
    BusyArg* a = (BusyArg*)p;
    a->h = (HANDLE)pipe_connect(a->name, 0, a->err, sizeof(a->err), &a->code);
    return 0;
}

// A single-instance pipe of our own (default security: owned by us, no label = medium).
HANDLE nio_raw_pipe(const char* name8, DWORD buf, DWORD instances = 1) {
    wchar_t w[300];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), name8)) return INVALID_HANDLE_VALUE;
    return CreateNamedPipeW(w, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                            instances, buf, buf, 0, nullptr);
}
}  // namespace

TEST(test_nio_pipe_busy, "net: pipe_connect waits while every instance is busy, then connects") {
    char name[256];
    nio_pipe_name(name, sizeof(name), "busy");
    HANDLE srv = nio_raw_pipe(name, 4096);
    CHECK(srv != INVALID_HANDLE_VALUE);
    if (srv == INVALID_HANDLE_VALUE) return;
    char err[256];
    HANDLE first = (HANDLE)pipe_connect(name, 0, err, sizeof(err));     // takes the only instance
    CHECKF(first != nullptr, "%s", err);
    BusyArg a = { name, nullptr, 0, "" };
    HANDLE t = CreateThread(nullptr, 0, busy_connect, &a, 0, nullptr);
    CHECK(t != nullptr);
    if (t) CHECK(WaitForSingleObject(t, 300) == WAIT_TIMEOUT);              // still waiting: the pipe is busy
    // Free the instance and listen again: the waiting client gets it.
    if (first) CloseHandle(first);
    DisconnectNamedPipe(srv);
    OVERLAPPED ov = {};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const BOOL c = ConnectNamedPipe(srv, &ov);
    const DWORD ce = c ? 0 : GetLastError();
    CHECKF(c || ce == ERROR_IO_PENDING || ce == ERROR_PIPE_CONNECTED, "connect %lu", ce);
    if (t) {
        const bool joined = WaitForSingleObject(t, 15000) == WAIT_OBJECT_0;
        CHECK(joined);
        if (!joined) {
            CancelIoEx(srv, &ov);
            CloseHandle(srv);
            srv = INVALID_HANDLE_VALUE;
            WaitForSingleObject(t, INFINITE);
        }
    }
    CHECKF(a.h != nullptr && a.code == 0, "%u %s", a.code, a.err);
    if (srv != INVALID_HANDLE_VALUE) CHECK(ce == ERROR_PIPE_CONNECTED || WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0);
    // Raw I/O over the connected pair, overlapped on both ends.
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (a.h) {
        if (srv != INVALID_HANDLE_VALUE) {
            CHECK(pipe_write_all(a.h, "hi\n", 3, ev, 2000));
            char buf[8];
            u32 got = 0;
            CHECK(pipe_io(srv, buf, sizeof(buf), false, nullptr, &got, 2000) && got == 3 && !memcmp(buf, "hi\n", 3));
        }
        CloseHandle(a.h);
    }
    CloseHandle(ev);
    CloseHandle(ov.hEvent);
    if (t) CloseHandle(t);
    if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
}

TEST(test_nio_pipe_write_timeout, "net: pipe_io / pipe_write_all time out against a peer that never reads") {
    char name[256];
    nio_pipe_name(name, sizeof(name), "wto");
    HANDLE srv = nio_raw_pipe(name, 4096);
    CHECK(srv != INVALID_HANDLE_VALUE);
    if (srv == INVALID_HANDLE_VALUE) return;
    char err[256];
    HANDLE h = (HANDLE)pipe_connect(name, 0, err, sizeof(err));
    CHECKF(h != nullptr, "%s", err);
    if (!h) {
        CloseHandle(srv);
        return;
    }
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const u32 big = 1u << 20;
    char* data = (char*)malloc(big);
    memset(data, 'w', big);
    u64 t0 = GetTickCount64();
    CHECK(!pipe_write_all(h, data, big, ev, 200));
    CHECKF(GetLastError() == ERROR_TIMEOUT, "err %lu", GetLastError());
    CHECKF(GetTickCount64() - t0 < 10000, "%llu ms", GetTickCount64() - t0);
    // One pipe_io write: false, done = 0 (nothing reported as written).
    u32 done = 77;
    t0 = GetTickCount64();
    CHECK(!pipe_io(h, data, big, true, ev, &done, 150) && done == 0 && GetLastError() == ERROR_TIMEOUT);
    // Zero-length writes succeed without I/O; a read with nothing there times out.
    CHECK(pipe_write_all(h, data, 0, ev, 100));
    char rb[16];
    CHECK(!pipe_io(h, rb, sizeof(rb), false, ev, &done, 100) && GetLastError() == ERROR_TIMEOUT);
    // The server end goes away: reads and writes fail at once (not by timeout).
    CloseHandle(srv);
    t0 = GetTickCount64();
    CHECK(!pipe_io(h, rb, sizeof(rb), false, ev, &done, 5000) && GetLastError() != ERROR_TIMEOUT);
    CHECK(!pipe_write_all(h, "x", 1, ev, 5000));
    CHECK(GetTickCount64() - t0 < 10000);
    free(data);
    CloseHandle(ev);
    CloseHandle(h);
}

namespace {
struct ManyArg {
    const char* name;
    HANDLE go;
    volatile LONG* attempted;
    volatile LONG* connected;
    u32 idx;
    bool ok;
    char why[128];
};

DWORD WINAPI many_client(void* p) {
    ManyArg* a = (ManyArg*)p;
    HANDLE h = nio_connect(a->name);
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!h || !ev) {
        snprintf(a->why, sizeof(a->why), "connect failed");
        if (h) CloseHandle(h);
        if (ev) CloseHandle(ev);
        InterlockedIncrement(a->attempted);
        return 0;
    }
    InterlockedIncrement(a->connected);
    InterlockedIncrement(a->attempted);
    WaitForSingleObject(a->go, INFINITE);
    Vec<char> want = {}, got = {};
    char line[64];
    // Twenty requests, written in odd-sized pieces (lines split across writes).
    Vec<char> all = {};
    for (u32 j = 0; j < 20; ++j) {
        const int n = snprintf(line, sizeof(line), "c%u-r%u", a->idx, j);
        buf_append(&all, line, (u32)n);
        buf_append(&all, "\n", 1);
        buf_printf(&want, "[%s]\n", line);
    }
    bool ok = true;
    for (u32 at = 0; ok && at < all.count;) {
        const u32 n = 1 + (a->idx * 7 + at) % 13;
        const u32 k = at + n > all.count ? all.count - at : n;
        ok = pipe_write_all(h, all.data + at, k, ev, 5000);
        at += k;
    }
    if (!ok) snprintf(a->why, sizeof(a->why), "write failed");
    if (ok && nio_read_lines(h, ev, &got, 20, 10000) != 20) {
        ok = false;
        snprintf(a->why, sizeof(a->why), "%u bytes of replies", got.count);
    }
    if (ok && (got.count != want.count || memcmp(got.data, want.data, want.count))) {
        ok = false;
        snprintf(a->why, sizeof(a->why), "wrong replies");
    }
    a->ok = ok;
    vec_free(&all);
    vec_free(&want);
    vec_free(&got);
    CloseHandle(ev);
    CloseHandle(h);
    return 0;
}
}  // namespace

TEST(test_nio_pipe_many_clients, "net: pipe server with 64 concurrent clients (max_clients clamped), the 65th refused") {
    NioEcho e = {};
    PipeServerConfig cfg = nio_echo_cfg(&e);
    cfg.max_clients = 1000;         // clamped to PIPE_MAX_CLIENTS_LIMIT
    char name[256], err[256];
    PipeServer* s = pipe_server_start(&cfg, name, sizeof(name), err, sizeof(err));
    CHECKF(s != nullptr, "%s", err);
    if (!s) return;
    constexpr u32 N = PIPE_MAX_CLIENTS_LIMIT;
    static ManyArg args[N];
    HANDLE threads[N];
    HANDLE go = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    volatile LONG attempted = 0, connected = 0;
    for (u32 i = 0; i < N; ++i) {
        args[i] = {};
        args[i].name = name;
        args[i].go = go;
        args[i].attempted = &attempted;
        args[i].connected = &connected;
        args[i].idx = i;
        threads[i] = CreateThread(nullptr, 0, many_client, &args[i], 0, nullptr);
        if (!threads[i]) {
            snprintf(args[i].why, sizeof(args[i].why), "CreateThread failed");
            InterlockedIncrement(&attempted);
        }
    }
    CHECK(nio_wait(&attempted, (LONG)N, 20000));
    CHECKF(connected == (LONG)N, "%ld of %u connected", connected, N);
    CHECKF(nio_wait_clients(s, N, 10000), "%u clients", pipe_server_clients(s));
    // Every slot is taken: one more client is disconnected at once.
    HANDLE extra = nio_connect(name);
    CHECK(extra != nullptr);
    if (extra) {
        HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        char b[8];
        u32 got = 0;
        CHECK(!pipe_io(extra, b, sizeof(b), false, ev, &got, 5000) && GetLastError() != ERROR_TIMEOUT);
        CloseHandle(ev);
        CloseHandle(extra);
    }
    SetEvent(go);
    for (u32 i = 0; i < N; ++i) {
        if (threads[i]) CHECK(WaitForSingleObject(threads[i], INFINITE) == WAIT_OBJECT_0);
    }
    for (u32 i = 0; i < N; ++i) {
        CHECKF(args[i].ok, "client %u: %s", i, args[i].why);
        if (threads[i]) CloseHandle(threads[i]);
    }
    CHECK(e.lines == (LONG)(N * 20));
    CHECK(nio_wait_clients(s, 0, 5000));
    // Slots are reused: a new client works after the crowd left.
    HANDLE h = nio_connect(name);
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Vec<char> r = {};
    CHECK(h && nio_write(h, ev, "again\n") && nio_read_lines(h, ev, &r, 1) == 1);
    CHECK(r.count == 8 && !memcmp(r.data, "[again]\n", 8));
    vec_free(&r);
    if (h) CloseHandle(h);
    CloseHandle(ev);
    CloseHandle(go);
    pipe_server_stop(s);
    CHECK(e.connects == e.disconnects);
}

TEST(test_nio_pipe_framing, "net: pipe server framing (tiny buffers, max_line drop / truncate, skip blank, CR)") {
    struct Case {
        u32 line_flags, server_flags;
        const char* in;
        const char* want;
    };
    const Case cases[] = {
        // max_line 16, default: overlong lines dropped up to their newline, CR stripped, blank lines kept.
        { 0, 0, "short\r\n0123456789abcdefTOO-LONG\nok\n\n0123456789abcdef\n", "[short]\n[ok]\n[]\n[0123456789abcdef]\n" },
        // Truncate: cut to 16 bytes and delivered.
        { LINES_TRUNCATE_LONG, 0, "0123456789abcdefTOO-LONG\nnext\n", "[0123456789abcdef]\n[next]\n" },
        // Skip blank: blank / whitespace-only lines skipped, leading blanks trimmed.
        { LINES_SKIP_BLANK, 0, "\n  \t\n\r\n  lead\n\tx \n", "[lead]\n[x ]\n" },
        // Unterminated last line: dropped by default, run with PIPE_SERVER_RUN_LAST_LINE.
        { 0, 0, "one\ntail", "[one]\n" },
        { 0, PIPE_SERVER_RUN_LAST_LINE, "one\ntail", "[one]\n[tail]\n" },
        // Overlong unterminated tail with truncation + run-last-line: cut and delivered.
        { LINES_TRUNCATE_LONG, PIPE_SERVER_RUN_LAST_LINE, "a\n0123456789abcdefXYZ", "[a]\n[0123456789abcdef]\n" },
    };
    for (u32 ci = 0; ci < ARRAY_COUNT(cases); ++ci) {
        const Case& c = cases[ci];
        NioEcho e = {};
        PipeServerConfig cfg = nio_echo_cfg(&e);
        cfg.buf_size = 7;           // every line spans several reads
        cfg.max_line = 16;
        cfg.line_flags = c.line_flags;
        cfg.flags = c.server_flags;
        char name[256];
        PipeServer* s = pipe_server_start(&cfg, name, sizeof(name));
        CHECK(s != nullptr);
        if (!s) return;
        HANDLE h = nio_connect(name);
        HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        // The 7-byte pipe buffers can't hold a reply: write on another thread while this one reads.
        NioWriter w = { h, c.in, (u32)strlen(c.in), false };
        HANDLE wt = h ? CreateThread(nullptr, 0, nio_writer, &w, 0, nullptr) : nullptr;
        CHECK(wt != nullptr);
        // Half-close isn't possible on a pipe: close our end, the server handles the rest and disconnects.
        u32 want_lines = 0;
        for (const char* p = c.want; *p; ++p) want_lines += *p == '\n';
        Vec<char> got = {};
        const bool tail = (c.server_flags & PIPE_SERVER_RUN_LAST_LINE) != 0;
        if (!tail) nio_read_lines(h, ev, &got, want_lines);
        else nio_read_lines(h, ev, &got, want_lines - 1);       // the tail runs only after we disconnect
        if (wt) {
            CHECK(WaitForSingleObject(wt, 15000) == WAIT_OBJECT_0 && w.ok);
            CloseHandle(wt);
        }
        if (h) CloseHandle(h);
        CHECK(nio_wait(&e.disconnects, 1));
        if (!tail) {
            CHECKF(got.count == strlen(c.want) && !memcmp(got.data, c.want, got.count), "case %u: %.*s", ci, (int)got.count,
                   got.data ? got.data : "");
        }
        CHECKF(e.lines == (LONG)want_lines, "case %u: %ld lines, want %u", ci, e.lines, want_lines);
        vec_free(&got);
        CloseHandle(ev);
        pipe_server_stop(s);
    }
}

TEST(test_nio_pipe_blocked_writer, "net: pipe server: a client that never reads (stop unblocks, failed write ends the client)") {
    // 1. The client sends requests with 64 KiB replies and never reads: the server blocks in its write; stop still
    //    returns and the client is disconnected.
    NioEcho e = {};
    PipeServerConfig cfg = nio_echo_cfg(&e);
    cfg.buf_size = 4096;
    char name[256];
    PipeServer* s = pipe_server_start(&cfg, name, sizeof(name));
    CHECK(s != nullptr);
    if (!s) return;
    HANDLE h = nio_connect(name);
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    CHECK(h && nio_write(h, ev, "big\nbig\nbig\n"));
    CHECK(nio_wait(&e.lines, 1));
    const u64 t0 = GetTickCount64();
    pipe_server_stop(s);
    CHECKF(GetTickCount64() - t0 < 5000, "stop took %llu ms", GetTickCount64() - t0);
    CHECK(e.disconnects == 1 && e.lines >= 1);
    if (h) CloseHandle(h);

    // 2. The client leaves while the server is blocked writing its reply: the write fails, the client is marked
    //    broken and its remaining (already received) lines are skipped.
    NioEcho e2 = {};
    cfg = nio_echo_cfg(&e2);
    cfg.buf_size = 4096;
    s = pipe_server_start(&cfg, name, sizeof(name));
    CHECK(s != nullptr);
    if (!s) {
        CloseHandle(ev);
        return;
    }
    h = nio_connect(name);
    CHECK(h && nio_write(h, ev, "big\nsmall\nsmall\nsmall\n"));
    CHECK(nio_wait(&e2.lines, 1));
    if (h) CloseHandle(h);
    CHECK(nio_wait(&e2.disconnects, 1));
    CHECKF(e2.lines == 1, "%ld lines handled after the write failed", e2.lines);
    // The server keeps serving.
    h = nio_connect(name);
    Vec<char> r = {};
    CHECK(h && nio_write(h, ev, "ok\n") && nio_read_lines(h, ev, &r, 1) == 1 && r.count == 5);
    vec_free(&r);
    if (h) CloseHandle(h);
    pipe_server_stop(s);
    CloseHandle(ev);
}

// ---- bridge relay: flush mode --------------------------------------------------------------------------------------

namespace {
struct NioRelay {
    HANDLE in, out, prd, pwr;
    PipeBridgeOptions opt;
    int rc;
};
DWORD WINAPI nio_relay_thread(void* p) {
    NioRelay* a = (NioRelay*)p;
    a->rc = pipe_bridge_relay(a->in, a->out, a->prd, a->pwr, &a->opt);
    return 0;
}

struct Collector {
    HANDLE h;
    CRITICAL_SECTION cs;
    Vec<char> data;
};
DWORD WINAPI collector_thread(void* p) {
    Collector* c = (Collector*)p;
    char* buf = (char*)malloc(65536);
    DWORD n = 0;
    while (buf && ReadFile(c->h, buf, 65536, &n, nullptr) && n) {
        EnterCriticalSection(&c->cs);
        buf_append(&c->data, buf, n);
        LeaveCriticalSection(&c->cs);
    }
    free(buf);
    return 0;
}
u32 collected(Collector* c) {
    EnterCriticalSection(&c->cs);
    const u32 n = c->data.count;
    LeaveCriticalSection(&c->cs);
    return n;
}

// Reads a synchronous pipe until `out` holds a '\n' after `from` (or EOF).
bool read_until_nl(HANDLE h, Vec<char>* out, u32 from) {
    for (;;) {
        if (out->count > from && memchr(out->data + from, '\n', out->count - from)) return true;
        char b[4096];
        DWORD n = 0;
        if (!ReadFile(h, b, sizeof(b), &n, nullptr) || !n) return false;
        buf_append(out, b, n);
    }
}

bool put(HANDLE h, const char* p, u32 n) { return write_all(h, p, n); }
bool put_s(HANDLE h, const char* s) { return write_all(h, s, (u32)strlen(s)); }
}  // namespace

TEST(test_nio_bridge_flush_mode, "net: bridge relay in flush mode is byte-exact (split / long / overlong lines, the answer dropped)") {
    HANDLE in_r = nullptr, in_w = nullptr, out_r = nullptr, out_w = nullptr, up_r = nullptr, up_w = nullptr, down_r = nullptr, down_w = nullptr;
    CHECK(CreatePipe(&in_r, &in_w, nullptr, 0) && CreatePipe(&out_r, &out_w, nullptr, 0) && CreatePipe(&up_r, &up_w, nullptr, 0) &&
          CreatePipe(&down_r, &down_w, nullptr, 0));
    Collector col = {};
    col.h = out_r;
    InitializeCriticalSection(&col.cs);
    HANDLE ct = CreateThread(nullptr, 0, collector_thread, &col, 0, nullptr);
    NioRelay a = { in_r, out_w, down_r, up_w, { "nio/flush", "nio-flush-", 30000 }, -1 };
    HANDLE t = CreateThread(nullptr, 0, nio_relay_thread, &a, 0, nullptr);
    // stdin → pipe.
    Vec<char> up = {};
    CHECK(put_s(in_w, "req1\n") && read_until_nl(up_r, &up, 0));
    CHECK(up.count == 5 && !memcmp(up.data, "req1\n", 5));
    // A partial line before the flush starts.
    CHECK(put_s(down_w, "pre-partial"));
    const u64 end = GetTickCount64() + 5000;
    while (collected(&col) < 11 && GetTickCount64() < end) Sleep(2);
    CHECK(collected(&col) == 11);
    // stdin ends: the relay sends the flush request.
    CloseHandle(in_w);
    const u32 mark = up.count;
    CHECK(read_until_nl(up_r, &up, mark));
    buf_append(&up, "", 1);
    const char* flush = up.data + mark;
    CHECKF(strstr(flush, "\"method\":\"nio/flush\"") && strstr(flush, "\"id\":\"nio-flush-"), "%s", flush);
    char id[128] = "";
    const char* idp = strstr(flush, "\"id\":\"");
    if (idp) {
        idp += 6;
        const char* q = strchr(idp, '"');
        if (q && q - idp < (int)sizeof(id)) str_copy_n(id, sizeof(id), idp, (u32)(q - idp));
    }
    CHECKF(strlen(id) == 10 + 32, "id %s", id);
    // Replies in flush mode: the rest of the partial line, split lines, a 300 KB line, a line over the relay's 16 MiB
    // line buffer, then the flush answer (dropped) and something after it (never forwarded).
    Vec<char> want = {};
    buf_append(&want, "pre-partial", 11);
    const char* pieces[] = { "-rest\n", "line A\n", "split li", "ne B\n" };
    for (const char* p : pieces) {
        CHECK(put_s(down_w, p));
        buf_append(&want, p, (u32)strlen(p));
    }
    const u32 mid = 300 * 1000;
    char* big = (char*)malloc(mid);
    for (u32 i = 0; i < mid; ++i) big[i] = (char)('a' + i % 26);
    CHECK(put(down_w, big, 1000) && put(down_w, big + 1000, mid - 1000) && put_s(down_w, "\n"));
    buf_append(&want, big, mid);
    buf_append(&want, "\n", 1);
    free(big);
    const u32 huge = 16u * 1024 * 1024 + 4096;
    char* hb = (char*)malloc(huge);
    for (u32 i = 0; i < huge; ++i) hb[i] = (char)('A' + i % 23);
    CHECK(put(down_w, hb, huge) && put_s(down_w, "\n"));
    buf_append(&want, hb, huge);
    buf_append(&want, "\n", 1);
    free(hb);
    char other[256];
    snprintf(other, sizeof(other), "{\"jsonrpc\":\"2.0\",\"id\":\"nio-flush-other\",\"result\":{}}\n");
    CHECK(put_s(down_w, other));
    buf_append(&want, other, (u32)strlen(other));
    char answer[256];
    snprintf(answer, sizeof(answer), "{\"jsonrpc\":\"2.0\",\"id\":\"%s\",\"result\":{}}\nafter the answer\n", id);
    CHECK(put_s(down_w, answer));
    CHECK(WaitForSingleObject(t, 30000) == WAIT_OBJECT_0);
    CHECK(a.rc == 0);
    CloseHandle(out_w);
    CHECK(WaitForSingleObject(ct, 30000) == WAIT_OBJECT_0);
    CHECKF(col.data.count == want.count, "got %u bytes, want %u", col.data.count, want.count);
    u32 diff = 0;
    while (diff < col.data.count && diff < want.count && col.data.data[diff] == want.data[diff]) ++diff;
    CHECKF(diff == want.count, "first difference at %u", diff);
    CloseHandle(t);
    CloseHandle(ct);
    DeleteCriticalSection(&col.cs);
    vec_free(&col.data);
    vec_free(&want);
    vec_free(&up);
    const HANDLE rest[] = { in_r, out_r, up_r, up_w, down_r, down_w };
    for (HANDLE x : rest) CloseHandle(x);
}

TEST(test_nio_bridge_flush_timeout, "net: bridge relay: an unanswered flush ends after flush_ms; replies before it still arrive") {
    HANDLE in_r = nullptr, in_w = nullptr, out_r = nullptr, out_w = nullptr, up_r = nullptr, up_w = nullptr, down_r = nullptr, down_w = nullptr;
    CHECK(CreatePipe(&in_r, &in_w, nullptr, 0) && CreatePipe(&out_r, &out_w, nullptr, 0) && CreatePipe(&up_r, &up_w, nullptr, 0) &&
          CreatePipe(&down_r, &down_w, nullptr, 0));
    Collector col = {};
    col.h = out_r;
    InitializeCriticalSection(&col.cs);
    HANDLE ct = CreateThread(nullptr, 0, collector_thread, &col, 0, nullptr);
    NioRelay a = { in_r, out_w, down_r, up_w, { nullptr, nullptr, 1000 }, -1 };     // defaults: bridge/flush, bridge-flush-
    HANDLE t = CreateThread(nullptr, 0, nio_relay_thread, &a, 0, nullptr);
    CHECK(put_s(in_w, "no newline at the end"));
    CloseHandle(in_w);
    Vec<char> up = {};
    CHECK(read_until_nl(up_r, &up, 0) && read_until_nl(up_r, &up, (u32)strlen("no newline at the end\n")));
    buf_append(&up, "", 1);
    // The unterminated last stdin line got its own newline before the flush request.
    CHECKF(!strncmp(up.data, "no newline at the end\n{", 23) && strstr(up.data, "\"method\":\"bridge/flush\"") &&
               strstr(up.data, "\"id\":\"bridge-flush-"),
           "%s", up.data);
    CHECK(put_s(down_w, "late reply\n"));
    const u64 t0 = GetTickCount64();
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CHECKF(GetTickCount64() - t0 < 10000, "%llu ms", GetTickCount64() - t0);
    CloseHandle(out_w);
    WaitForSingleObject(ct, 5000);
    CHECKF(col.data.count == 11 && !memcmp(col.data.data, "late reply\n", 11), "%.*s", (int)col.data.count,
           col.data.data ? col.data.data : "");
    CloseHandle(t);
    CloseHandle(ct);
    DeleteCriticalSection(&col.cs);
    vec_free(&col.data);
    vec_free(&up);
    const HANDLE rest[] = { in_r, out_r, up_r, up_w, down_r, down_w };
    for (HANDLE x : rest) CloseHandle(x);
}

// ---- MCP core ------------------------------------------------------------------------------------------------------

namespace {

void nio_tool_echo(void*, const JsonDoc* a, u32 obj, McpToolResult* out) {
    const u32 t = json_get(a, obj, "text");
    const JsonNode* n = json_node(a, t);
    if (n && n->kind == JSON_STRING) mcp_result_text(out, a->strs.data + n->str, n->len);
    else mcp_result_text(out, "none", 4);
}
void nio_tool_fail(void*, const JsonDoc*, u32, McpToolResult* out) { mcp_result_error(out, "it failed: %s", "\x01\"\n"); }
void nio_tool_who(void*, const JsonDoc*, u32, McpToolResult* out) { mcp_result_printf(out, "caller=%s", mcp_call_ctx().caller); }
void nio_tool_long(void*, const JsonDoc*, u32, McpToolResult* out) {
    for (u32 i = 0; i < 100; ++i) mcp_result_text(out, "0123456789", 10);
}

const McpToolDef NIO_TOOLS[] = {
    { "echo", "Echoes text", "{\"type\":\"object\",\"properties\":{\"text\":{\"type\":\"string\"}}}", nio_tool_echo, MCP_TOOL_READONLY },
    { "fail", "Fails", "not json at all", nio_tool_fail, MCP_TOOL_DESTRUCTIVE | MCP_TOOL_OPEN_WORLD },
    { "who", "Caller", "[1,2]", nio_tool_who, 0 },
    { "nofn", "No function", nullptr, nullptr, 0 },
    { "long", "1000 chars", nullptr, nio_tool_long, MCP_TOOL_EDITS },
};
const McpServerCore NIO_CORE = { "nio", "9.9", nullptr, NIO_TOOLS, ARRAY_COUNT(NIO_TOOLS), nullptr, nullptr, 0, "nio/caller", 0 };
const McpServerCore NIO_CAPPED = { "nio", "9.9", nullptr, NIO_TOOLS, ARRAY_COUNT(NIO_TOOLS), nullptr, nullptr, 0, nullptr, 100 };
const McpServerCore NIO_LEGACY = { "nio", "9.9", "inst", NIO_TOOLS, ARRAY_COUNT(NIO_TOOLS), nullptr, "T", MCP_SERVER_LEGACY_ONLY, nullptr, 0 };

// One message; `d` gets the parsed reply. Returns the raw reply length (0 = no reply). Every reply must be exactly
// one line of valid JSON.
u32 nio_ask(const McpServerCore* core, McpServerSession* s, const char* msg, u32 len, JsonDoc* d) {
    Vec<char> out = {};
    mcp_server_handle(core, s, msg, len, &out);
    json_free(d);
    *d = {};
    const u32 n = out.count;
    if (n) {
        CHECKF(out.data[n - 1] == '\n' && !memchr(out.data, '\n', n - 1) && !memchr(out.data, '\r', n), "%.*s", (int)n, out.data);
        CHECKF(json_parse(d, out.data, n), "%.*s", (int)n, out.data);
    }
    vec_free(&out);
    return n;
}
u32 nio_ask(const McpServerCore* core, McpServerSession* s, const char* msg, JsonDoc* d) {
    return nio_ask(core, s, msg, (u32)strlen(msg), d);
}

i64 err_code(const JsonDoc* d, u32 obj = 0) {
    const u32 c = json_get(d, json_get(d, obj, "error"), "code");
    return json_kind(d, c) == JSON_NUMBER ? (i64)json_node(d, c)->num : 0;
}
const char* err_msg(const JsonDoc* d) { return json_str(d, json_get(d, json_get(d, 0, "error"), "message")); }
const char* res_str(const JsonDoc* d, const char* k1, const char* k2 = nullptr) {
    u32 n = json_get(d, json_get(d, 0, "result"), k1);
    if (k2) n = json_get(d, n, k2);
    return json_str(d, n);
}
// Text of the first content item of a tools/call result.
const char* call_text(const JsonDoc* d) {
    const u32 c = json_get(d, json_get(d, 0, "result"), "content");
    return json_kind(d, c) == JSON_ARRAY ? json_str(d, json_get(d, json_node(d, c)->first, "text")) : "";
}
bool call_is_error(const JsonDoc* d) {
    bool b = false;
    return json_bool(d, json_get(d, json_get(d, 0, "result"), "isError"), &b) && b;
}

}  // namespace

TEST(test_nio_mcp_initialize, "net: mcp initialize variants (versions, clientInfo, modern _meta, legacy-only)") {
    JsonDoc d = {};
    for (u32 i = 1; i < MCP_SERVER_VERSION_COUNT; ++i) {
        McpServerSession s = {};
        char msg[256];
        snprintf(msg, sizeof(msg), "{\"jsonrpc\":\"2.0\",\"id\":%u,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"%s\"}}", i,
                 MCP_SERVER_VERSIONS[i]);
        CHECK(nio_ask(&NIO_CORE, &s, msg, &d));
        CHECKF(!strcmp(res_str(&d, "protocolVersion"), MCP_SERVER_VERSIONS[i]) && !strcmp(s.protocol, MCP_SERVER_VERSIONS[i]), "%s",
               s.protocol);
        CHECK(s.initialized && !s.ready && !s.client[0]);
    }
    // The modern version via initialize, a number, no params at all: the newest legacy version.
    const char* odd[] = {
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2026-07-28\"}}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":20251125}}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":[1,2]}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"clientInfo\":\"str\"}}",
    };
    for (const char* m : odd) {
        McpServerSession s = {};
        CHECK(nio_ask(&NIO_CORE, &s, m, &d));
        CHECKF(!strcmp(res_str(&d, "protocolVersion"), "2025-11-25"), "%s", m);
        CHECK(!strcmp(res_str(&d, "serverInfo", "name"), "nio") && json_get(&d, json_get(&d, 0, "result"), "instructions") == JSON_NONE);
        CHECK(json_get(&d, json_get(&d, json_get(&d, 0, "result"), "serverInfo"), "title") == JSON_NONE);
    }
    // clientInfo.name longer than the session field: cut, NUL-terminated.
    McpServerSession s = {};
    char msg[512], name[200];
    memset(name, 'n', 150);
    name[150] = 0;
    snprintf(msg, sizeof(msg), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"clientInfo\":{\"name\":\"%s\"}}}", name);
    CHECK(nio_ask(&NIO_CORE, &s, msg, &d) && strlen(s.client) == sizeof(s.client) - 1);
    // initialize with the modern _meta: answered with the modern envelope (resultType + serverInfo meta).
    CHECK(nio_ask(&NIO_CORE, &s,
                  "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"initialize\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/"
                  "protocolVersion\":\"2026-07-28\"},\"protocolVersion\":\"2025-06-18\"}}",
                  &d));
    CHECK(!strcmp(res_str(&d, "resultType"), "complete") && !strcmp(res_str(&d, "protocolVersion"), "2025-06-18"));
    // A _meta version that isn't a string: unsupported (requested "").
    CHECK(nio_ask(&NIO_CORE, &s,
                  "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":5}}}",
                  &d));
    CHECK(err_code(&d) == -32022);
    // Legacy only: server/discover is unknown, a bad _meta version is ignored, title + instructions are sent.
    McpServerSession ls = {};
    CHECK(nio_ask(&NIO_LEGACY, &ls,
                  "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/"
                  "protocolVersion\":\"2026-07-28\"}}}",
                  &d));
    CHECK(err_code(&d) == JRPC_METHOD_NOT_FOUND);
    CHECK(nio_ask(&NIO_LEGACY, &ls,
                  "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"1\"}}}",
                  &d));
    CHECK(json_kind(&d, json_get(&d, 0, "result")) == JSON_OBJECT && json_get(&d, json_get(&d, 0, "result"), "resultType") == JSON_NONE);
    CHECK(nio_ask(&NIO_LEGACY, &ls, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"initialize\",\"params\":{}}", &d));
    CHECK(!strcmp(res_str(&d, "serverInfo", "title"), "T") && !strcmp(res_str(&d, "instructions"), "inst"));
    json_free(&d);
}

TEST(test_nio_mcp_ids_and_envelopes, "net: mcp ids, notifications, responses, malformed JSON-RPC") {
    McpServerSession s = {};
    JsonDoc d = {};
    // Ids come back exactly as sent.
    CHECK(nio_ask(&NIO_CORE, &s, "{\"jsonrpc\":\"2.0\",\"id\":\"a\\\"b\",\"method\":\"ping\"}", &d) && !strcmp(json_str(&d, json_get(&d, 0, "id")), "a\"b"));
    CHECK(nio_ask(&NIO_CORE, &s, "{\"jsonrpc\":\"2.0\",\"id\":-42,\"method\":\"ping\"}", &d) && !strcmp(json_str(&d, json_get(&d, 0, "id")), "-42"));
    CHECK(nio_ask(&NIO_CORE, &s, "{\"id\":18446744073709551615,\"method\":\"ping\"}", &d));      // no "jsonrpc": still served
    CHECK(json_kind(&d, json_get(&d, 0, "result")) == JSON_OBJECT);
    // id null / absent: a notification, never answered (whatever the method).
    CHECK(!nio_ask(&NIO_CORE, &s, "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}", &d));
    CHECK(!nio_ask(&NIO_CORE, &s, "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"nofn\"}}", &d));
    CHECK(!nio_ask(&NIO_CORE, &s, "{\"jsonrpc\":\"2.0\",\"method\":\"no/such/notification\"}", &d));
    // Ids that can't be echoed: Invalid Request with a null id.
    const char* bad_ids[] = { "true", "{}", "[1]", "\"0123456789012345678901234567890123456789012345678901234567890123456789012345\"" };
    for (const char* id : bad_ids) {
        char msg[256];
        snprintf(msg, sizeof(msg), "{\"jsonrpc\":\"2.0\",\"id\":%s,\"method\":\"ping\"}", id);
        CHECKF(nio_ask(&NIO_CORE, &s, msg, &d) && err_code(&d) == JRPC_INVALID_REQUEST, "%s", msg);
        CHECK(json_kind(&d, json_get(&d, 0, "id")) == JSON_NULL);
    }
    // Responses (result / error, no method) are ignored; no method otherwise is Invalid Request with the id.
    CHECK(!nio_ask(&NIO_CORE, &s, "{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{}}", &d));
    CHECK(!nio_ask(&NIO_CORE, &s, "{\"jsonrpc\":\"2.0\",\"id\":5,\"error\":{\"code\":1,\"message\":\"x\"}}", &d));
    CHECK(nio_ask(&NIO_CORE, &s, "{\"jsonrpc\":\"2.0\",\"id\":6}", &d) && err_code(&d) == JRPC_INVALID_REQUEST);
    CHECK(!strcmp(json_str(&d, json_get(&d, 0, "id")), "6"));
    CHECK(nio_ask(&NIO_CORE, &s, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":42}", &d) && err_code(&d) == JRPC_INVALID_REQUEST);
    // Not an object at the top: Invalid Request.
    const char* not_obj[] = { "42", "\"ping\"", "null", "true" };
    for (const char* m : not_obj) CHECKF(nio_ask(&NIO_CORE, &s, m, &d) && err_code(&d) == JRPC_INVALID_REQUEST, "%s", m);
    // Parse errors: malformed JSON, trailing garbage, too deep.
    const char* bad_json[] = { "{", "{\"id\":1,}", "{\"id\":1} x", "[1,2", "\xFF\xFE", "{\"a\":\"\\u12\"}", "nul" };
    for (const char* m : bad_json) {
        CHECKF(nio_ask(&NIO_CORE, &s, m, &d) && err_code(&d) == JRPC_PARSE_ERROR, "%s", m);
        CHECK(!strncmp(err_msg(&d), "Parse error: ", 13));
    }
    char deep[200];
    u32 k = 0;
    for (u32 i = 0; i < JSON_MAX_DEPTH + 1; ++i) deep[k++] = '[';
    for (u32 i = 0; i < JSON_MAX_DEPTH + 1; ++i) deep[k++] = ']';
    CHECK(nio_ask(&NIO_CORE, &s, deep, k, &d) && err_code(&d) == JRPC_PARSE_ERROR);
    // Whitespace: trailing CR / LF / blanks trimmed; nothing left = no reply.
    CHECK(!nio_ask(&NIO_CORE, &s, " \t\r\n \r\n", &d));
    CHECK(!nio_ask(&NIO_CORE, &s, "", 0, &d));
    CHECK(nio_ask(&NIO_CORE, &s, "  {\"id\":1,\"method\":\"ping\"} \t\r\n", &d) && json_get(&d, 0, "result") != JSON_NONE);
    // Unknown method: -32601 with the name cut to 120 bytes.
    char longm[400], msg[600];
    memset(longm, 'm', 300);
    longm[300] = 0;
    snprintf(msg, sizeof(msg), "{\"id\":1,\"method\":\"%s\"}", longm);
    CHECK(nio_ask(&NIO_CORE, &s, msg, &d) && err_code(&d) == JRPC_METHOD_NOT_FOUND);
    CHECKF(strlen(err_msg(&d)) == strlen("Method not found: ") + 120, "%s", err_msg(&d));
    // A reply appended to a buffer that already holds data keeps the data and adds one line.
    Vec<char> out = {};
    buf_append(&out, "prefix\n", 7);
    const char* ping = "{\"id\":1,\"method\":\"ping\"}";
    mcp_server_handle(&NIO_CORE, &s, ping, (u32)strlen(ping), &out);
    CHECK(out.count > 8 && !memcmp(out.data, "prefix\n{", 8) && out.data[out.count - 1] == '\n');
    const u32 before = out.count;
    mcp_server_handle(&NIO_CORE, &s, "{\"method\":\"x\"}", 14, &out);    // notification: nothing added
    CHECK(out.count == before);
    vec_free(&out);
    json_free(&d);
}

TEST(test_nio_mcp_batch_and_size, "net: mcp batches (limits, notifications only, mixed) and oversized messages") {
    McpServerSession s = {};
    JsonDoc d = {};
    Vec<char> b = {};
    const u32 sizes[] = { JRPC_MAX_BATCH, JRPC_MAX_BATCH + 1 };
    for (u32 n : sizes) {
        b.count = 0;
        buf_append(&b, "[", 1);
        for (u32 i = 0; i < n; ++i) buf_printf(&b, "%s{\"jsonrpc\":\"2.0\",\"id\":%u,\"method\":\"ping\"}", i ? "," : "", i);
        buf_append(&b, "]", 1);
        CHECK(nio_ask(&NIO_CORE, &s, b.data, b.count, &d));
        if (n == JRPC_MAX_BATCH) {
            CHECK(json_kind(&d, 0) == JSON_ARRAY && json_node(&d, 0)->count == n);
            u32 last = json_node(&d, 0)->first;
            while (json_node(&d, last)->next != JSON_NONE) last = json_node(&d, last)->next;
            CHECK(!strcmp(json_str(&d, json_get(&d, last, "id")), "127"));
        } else {
            CHECK(err_code(&d) == JRPC_INVALID_REQUEST && strstr(err_msg(&d), "too large"));
        }
    }
    // Only notifications / responses: no reply at all.
    CHECK(!nio_ask(&NIO_CORE, &s, "[{\"method\":\"a\"},{\"id\":1,\"result\":0},{\"method\":\"notifications/initialized\"}]", &d));
    CHECK(s.ready);
    // Mixed: non-objects and bad ids get their own errors, in order.
    CHECK(nio_ask(&NIO_CORE, &s, "[1,{\"id\":\"x\",\"method\":\"ping\"},[],{\"id\":true,\"method\":\"ping\"},{\"method\":\"n\"}]", &d));
    CHECK(json_kind(&d, 0) == JSON_ARRAY && json_node(&d, 0)->count == 4);
    u32 c = json_node(&d, 0)->first;
    const i64 want[] = { JRPC_INVALID_REQUEST, 0, JRPC_INVALID_REQUEST, JRPC_INVALID_REQUEST };
    for (u32 i = 0; i < 4 && c != JSON_NONE; ++i, c = json_node(&d, c)->next) CHECKF(err_code(&d, c) == want[i], "element %u", i);
    // Oversized message: refused before parsing.
    const u32 big = JRPC_MAX_MESSAGE + 1;
    char* m = (char*)malloc(big);
    memset(m, '1', big);
    CHECK(nio_ask(&NIO_CORE, &s, m, big, &d) && err_code(&d) == JRPC_PARSE_ERROR && strstr(err_msg(&d), "too large"));
    // Exactly the limit (with trailing whitespace beyond it) is parsed: a huge string id is rejected as a bad id.
    memset(m, ' ', big);
    const char* head = "{\"id\":\"";
    memcpy(m, head, strlen(head));
    memset(m + strlen(head), 'i', JRPC_MAX_MESSAGE - strlen(head) - 2);
    memcpy(m + JRPC_MAX_MESSAGE - 2, "\"}", 2);
    CHECK(nio_ask(&NIO_CORE, &s, m, big, &d) && err_code(&d) == JRPC_INVALID_REQUEST);
    free(m);
    vec_free(&b);
    json_free(&d);
}

TEST(test_nio_mcp_tools, "net: mcp tools/list and tools/call edge cases (bad args, no function, caps, escapes)") {
    McpServerSession s = {};
    JsonDoc d = {};
    // tools/list: invalid / non-object schemas replaced by {"type":"object"}; hints; MCP_TOOL_EDITS never sent.
    CHECK(nio_ask(&NIO_CORE, &s, "{\"id\":1,\"method\":\"tools/list\",\"params\":{\"cursor\":\"x\"}}", &d));
    const u32 tools = json_get(&d, json_get(&d, 0, "result"), "tools");
    CHECK(json_kind(&d, tools) == JSON_ARRAY && json_node(&d, tools)->count == ARRAY_COUNT(NIO_TOOLS));
    for (u32 t = json_node(&d, tools)->first; t != JSON_NONE; t = json_node(&d, t)->next) {
        const u32 schema = json_get(&d, t, "inputSchema");
        CHECK(json_kind(&d, schema) == JSON_OBJECT && !strcmp(json_str(&d, json_get(&d, schema, "type")), "object"));
        const u32 ann = json_get(&d, t, "annotations");
        bool ro = false, de = false, ow = false;
        CHECK(json_bool(&d, json_get(&d, ann, "readOnlyHint"), &ro) && json_bool(&d, json_get(&d, ann, "destructiveHint"), &de) &&
              json_bool(&d, json_get(&d, ann, "openWorldHint"), &ow));
        CHECK(json_get(&d, ann, "idempotentHint") == JSON_NONE && json_node(&d, ann)->count == 3);
        const char* name = json_str(&d, json_get(&d, t, "name"));
        if (!strcmp(name, "fail")) CHECK(de && ow && !ro);
        if (!strcmp(name, "echo")) CHECK(ro && !de && !ow);
    }
    Vec<char> tj = {};
    mcp_server_tools_json(&NIO_CORE, &tj);
    JsonDoc td = {};
    CHECK(json_parse(&td, tj.data, tj.count) && json_node(&td, json_get(&td, 0, "tools"))->count == ARRAY_COUNT(NIO_TOOLS));
    json_free(&td);
    vec_free(&tj);
    // tools/call params errors.
    const char* bad[] = {
        "{\"id\":1,\"method\":\"tools/call\"}",
        "{\"id\":1,\"method\":\"tools/call\",\"params\":[\"echo\"]}",
        "{\"id\":1,\"method\":\"tools/call\",\"params\":\"echo\"}",
        "{\"id\":1,\"method\":\"tools/call\",\"params\":{}}",
        "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":7}}",
        "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":\"text\"}}",
        "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":[]}}",
        "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":3}}",
        "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"ECHO\"}}",
        "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"\"}}",
    };
    for (const char* m : bad) CHECKF(nio_ask(&NIO_CORE, &s, m, &d) && err_code(&d) == JRPC_INVALID_PARAMS, "%s", m);
    char longn[300], msg[512];
    memset(longn, 't', 250);
    longn[250] = 0;
    snprintf(msg, sizeof(msg), "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"%s\"}}", longn);
    CHECK(nio_ask(&NIO_CORE, &s, msg, &d) && strlen(err_msg(&d)) == strlen("Unknown tool: ") + 120);
    // arguments null / missing: the tool sees an empty object.
    CHECK(nio_ask(&NIO_CORE, &s, "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":null}}", &d));
    CHECK(!strcmp(call_text(&d), "none") && !call_is_error(&d));
    // A tool row without a function: an error result, not a JSON-RPC error.
    CHECK(nio_ask(&NIO_CORE, &s, "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"nofn\"}}", &d));
    CHECKF(call_is_error(&d) && strstr(call_text(&d), "has no function"), "%s", call_text(&d));
    // Error results with control characters stay one escaped line.
    CHECK(nio_ask(&NIO_CORE, &s, "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"fail\"}}", &d));
    CHECK(call_is_error(&d) && !strcmp(call_text(&d), "it failed: \x01\"\n"));
    // Text with NUL / invalid UTF-8 / newlines / U+2028 round-trips as valid JSON (bad bytes become U+FFFD).
    CHECK(nio_ask(&NIO_CORE, &s,
                  "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"text\":\"a\\u0000b\\n\\r\\u2028\\ud800z\"}}}",
                  &d));
    const u32 content = json_get(&d, json_get(&d, 0, "result"), "content");
    const JsonNode* tn = json_kind(&d, content) == JSON_ARRAY ? json_node(&d, json_get(&d, json_node(&d, content)->first, "text")) : nullptr;
    CHECK(tn && tn->kind == JSON_STRING && tn->len >= 6);
    if (tn && tn->len >= 6) {
        const char* t = d.strs.data + tn->str;
        CHECK(!memcmp(t, "a\0b\n\r", 5) && t[tn->len - 1] == 'z');
    }
    // result_text_max: the core's cap cuts long text with a note.
    CHECK(nio_ask(&NIO_CAPPED, &s, "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"long\"}}", &d));
    CHECKF(!strncmp(call_text(&d), "0123456789", 10) && strstr(call_text(&d), "truncated at 100 bytes"), "%s", call_text(&d));
    CHECK(nio_ask(&NIO_CORE, &s, "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"long\"}}", &d));
    CHECK(strlen(call_text(&d)) == 1000);
    // In-process calls: empty / whitespace / non-object arguments.
    McpToolResult r = {};
    CHECK(mcp_server_call(&NIO_CORE, "echo", "{\"text\":\"x\"}", 0, &r) && !strcmp(r.text.data, "none"));     // len 0 = none
    mcp_result_free(&r);
    r = {};
    CHECK(!mcp_server_call(&NIO_CORE, "echo", "null", 4, &r) && r.is_error);
    mcp_result_free(&r);
    r = {};
    CHECK(!mcp_server_call(&NIO_CORE, "echo", "{\"text\":", 8, &r) && r.is_error);
    mcp_result_free(&r);
    r = {};
    CHECK(mcp_server_call(&NIO_CORE, "nofn", nullptr, 0, &r) && r.is_error);
    mcp_result_free(&r);
    r = {};
    CHECK(mcp_server_call(&NIO_CAPPED, "long", nullptr, 0, &r) && strstr(r.text.data, "truncated at 100 bytes"));
    mcp_result_free(&r);
    CHECK(mcp_server_find(&NIO_CORE, "who") == &NIO_TOOLS[2] && !mcp_server_find(&NIO_CORE, "wh"));
    json_free(&d);
}

TEST(test_nio_mcp_pipe_host, "net: mcp pipe host: per-connection sessions / callers, oversized lines dropped, start errors") {
    PipeServerConfig cfg = {};
    cfg.prefix = "zc-nio-mcp-";
    cfg.max_line = 4096;
    cfg.line_flags = LINES_SKIP_BLANK;
    char name[256], err[256];
    CHECK(!mcp_pipe_host_start(nullptr, &cfg, name, sizeof(name), err, sizeof(err)) && err[0]);
    CHECK(!mcp_pipe_host_start(&NIO_CORE, nullptr, name, sizeof(name), err, sizeof(err)) && err[0]);
    PipeServerConfig bad = cfg;
    bad.prefix = "x\\y";
    CHECK(!mcp_pipe_host_start(&NIO_CORE, &bad, name, sizeof(name), err, sizeof(err)) && strstr(err, "prefix"));
    mcp_pipe_host_stop(nullptr);
    CHECK(mcp_pipe_host_clients(nullptr) == 0 && mcp_pipe_host_stopping(nullptr) && !mcp_pipe_host_server(nullptr));
    // The host's own handlers win over the config's.
    NioEcho e = {};
    cfg.user = &e;
    cfg.on_line = nio_echo_line;
    cfg.on_connect = nio_echo_connect;
    McpPipeHost* h = mcp_pipe_host_start(&NIO_CORE, &cfg, name, sizeof(name), err, sizeof(err));
    CHECKF(h != nullptr, "%s", err);
    if (!h) return;
    CHECK(!mcp_pipe_host_stopping(h) && !strcmp(pipe_server_name(mcp_pipe_host_server(h)), name));
    HANDLE a = nio_connect(name), b = nio_connect(name);
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    CHECK(a && b);
    if (!a || !b) {
        mcp_pipe_host_stop(h);
        return;
    }
    // Each connection names its own caller; the tool sees its connection's.
    CHECK(nio_write(a, ev, "{\"method\":\"nio/caller\",\"params\":{\"token\":\"aa\"}}\n"));
    CHECK(nio_write(b, ev, "{\"method\":\"nio/caller\",\"params\":{\"token\":\"bb\"}}\n"));
    CHECK(nio_write(a, ev, "{\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"who\"}}\n"));
    CHECK(nio_write(b, ev, "{\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"who\"}}\n"));
    Vec<char> ra = {}, rb = {};
    CHECK(nio_read_lines(a, ev, &ra, 1) == 1 && nio_read_lines(b, ev, &rb, 1) == 1);
    CHECKF(strstr(ra.data, "caller=aa") && strstr(rb.data, "caller=bb"), "%.*s / %.*s", (int)ra.count, ra.data, (int)rb.count, rb.data);
    CHECK(e.lines == 0 && e.connects == 0);
    // A line over max_line is dropped without a reply; the connection keeps working.
    Vec<char> big = {};
    buf_append(&big, "{\"id\":3,\"method\":\"ping\",\"params\":{\"pad\":\"", 41);
    for (u32 i = 0; i < 5000; ++i) buf_append(&big, "p", 1);
    buf_append(&big, "\"}}\n", 4);
    CHECK(pipe_write_all(a, big.data, big.count, ev, 5000));
    CHECK(nio_write(a, ev, "\n   \n{\"id\":4,\"method\":\"ping\"}\n"));
    ra.count = 0;
    CHECK(nio_read_lines(a, ev, &ra, 1) == 1);
    CHECKF(ra.count && !strncmp(ra.data, "{\"jsonrpc\":\"2.0\",\"id\":4,", 24), "%.*s", (int)ra.count, ra.data);
    // Garbage gets an error line, then the connection keeps working.
    rb.count = 0;
    CHECK(nio_write(b, ev, "\x01\x02 garbage\n{\"id\":5,\"method\":\"ping\"}\n"));
    CHECK(nio_read_lines(b, ev, &rb, 2) == 2);
    buf_append(&rb, "", 1);
    CHECKF(strstr(rb.data, "-32700") && strstr(rb.data, "\"id\":5"), "%s", rb.data);
    CHECK(nio_wait_clients(mcp_pipe_host_server(h), 2) && mcp_pipe_host_clients(h) == 2);
    CloseHandle(b);
    CHECK(nio_wait_clients(mcp_pipe_host_server(h), 1));
    mcp_pipe_host_stop(h);      // `a` still connected
    CloseHandle(a);
    CloseHandle(ev);
    vec_free(&ra);
    vec_free(&rb);
    vec_free(&big);
}

// ---- HTTP client against the raw server ----------------------------------------------------------------------------

namespace {

struct HttpScript {
    CRITICAL_SECTION cs;
    char last_method[32];
    char last_target[512];
    u32 requests;
};

bool send_resp(SOCKET s, const char* status, const char* headers, const void* body, u32 len, bool with_len = true) {
    char head[1024];
    if (with_len)
        snprintf(head, sizeof(head), "HTTP/1.1 %s\r\nContent-Length: %u\r\nConnection: close\r\n%s\r\n", status, len, headers ? headers : "");
    else snprintf(head, sizeof(head), "HTTP/1.1 %s\r\nConnection: close\r\n%s\r\n", status, headers ? headers : "");
    return nio_send(s, head, (u32)strlen(head)) && (!len || nio_send(s, body, len));
}
bool send_s(SOCKET s, const char* str) { return nio_send(s, str, (u32)strlen(str)); }

u8 pattern_byte(u32 i) { return (u8)(i * 31 + 7 + (i >> 9)); }

bool http_route(void* user, NioRawServer* srv, SOCKET s, const char* req, u32 len) {
    HttpScript* sc = (HttpScript*)user;
    char method[32] = "", target[512] = "";
    sscanf_s(req, "%31s %511s", method, (unsigned)sizeof(method), target, (unsigned)sizeof(target));
    EnterCriticalSection(&sc->cs);
    str_copy(sc->last_method, sizeof(sc->last_method), method);
    str_copy(sc->last_target, sizeof(sc->last_target), target);
    ++sc->requests;
    LeaveCriticalSection(&sc->cs);
    const char* t = target;
    if (!strncmp(t, "/status/", 8)) {
        const u32 code = (u32)atoi(t + 8);
        char st[32], body[16];
        snprintf(st, sizeof(st), "%u Whatever", code);
        const int n = snprintf(body, sizeof(body), "s%u", code);
        if (code == 204 || code == 304) return send_resp(s, st, nullptr, nullptr, 0, false), true;
        send_resp(s, st, nullptr, body, (u32)n);
    } else if (!strcmp(t, "/head")) {
        send_s(s, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n");
        if (strcmp(method, "HEAD")) send_s(s, "hello");
    } else if (!strcmp(t, "/method")) {
        send_resp(s, "200 OK", nullptr, method, (u32)strlen(method));
    } else if (!strncmp(t, "/target", 7)) {
        send_resp(s, "200 OK", nullptr, target, (u32)strlen(target));
    } else if (!strcmp(t, "/chunked-ext")) {
        send_s(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                  "5;name=value\r\nhello\r\n0001\r\n \r\nA\r\n0123456789\r\n6;x\r\n world\r\n0\r\nX-Trailer: t\r\n\r\n");
    } else if (!strcmp(t, "/close-delim")) {
        send_s(s, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil the connection closes");
    } else if (!strcmp(t, "/short-cl")) {
        send_s(s, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nonly ten b");
    } else if (!strcmp(t, "/bad-chunk")) {
        send_s(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\nzz\r\nmore\r\n0\r\n\r\n");
    } else if (!strcmp(t, "/short-chunk")) {
        send_s(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n100\r\nnot 256 bytes");
    } else if (!strcmp(t, "/status-000") || !strcmp(t, "/status-024") || !strcmp(t, "/status-1000")) {
        char line[96];
        snprintf(line, sizeof(line), "HTTP/1.1 %s Odd\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok", t + 8);
        send_s(s, line);
    } else if (!strcmp(t, "/bad-status")) {
        send_s(s, "HTTP/1.1 abc OK\r\nContent-Length: 2\r\n\r\nok");
    } else if (!strcmp(t, "/garbage")) {
        send_s(s, "this is not http at all\r\n\r\n");
    } else if (!strcmp(t, "/partial-head")) {
        send_s(s, "HTTP/1.1 200 OK\r\nContent-Le");
    } else if (!strcmp(t, "/fin")) {
        return true;
    } else if (!strcmp(t, "/rst")) {
        return false;
    } else if (!strcmp(t, "/bad-gzip")) {
        send_resp(s, "200 OK", "Content-Encoding: gzip\r\n", "\x1F\x8B\x08\x00garbage-garbage", 19);
    } else if (!strncmp(t, "/redir/", 7)) {
        const u32 n = (u32)atoi(t + 7);
        if (!n) return send_resp(s, "200 OK", nullptr, "landed", 6), true;
        static const char* const codes[] = { "301 Moved", "302 Found", "307 Temporary", "308 Permanent" };
        char h[128];
        snprintf(h, sizeof(h), "Location: /redir/%u\r\n", n - 1);
        send_resp(s, codes[n % 4], h, "moved", 5);
    } else if (!strcmp(t, "/loop")) {
        send_resp(s, "302 Found", "Location: /loop\r\n", nullptr, 0);
    } else if (!strncmp(t, "/bighead/", 9)) {
        const u32 kb = (u32)atoi(t + 9);
        char* h = (char*)malloc(kb * 1024 + 64);
        if (!h) return false;
        u32 k = (u32)snprintf(h, 64, "X-Big: ");
        memset(h + k, 'h', kb * 1024);
        k += kb * 1024;
        memcpy(h + k, "\r\n", 3);
        send_s(s, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n");
        nio_send(s, h, k + 2);
        send_s(s, "\r\nok");
        free(h);
    } else if (!strncmp(t, "/sized/", 7) || !strncmp(t, "/chunked/", 9)) {
        const bool chunked = t[1] == 'c';
        const u32 n = (u32)strtoul(t + (chunked ? 9 : 7), nullptr, 10);
        u8* b = (u8*)malloc(n ? n : 1);
        if (!b) return false;
        for (u32 i = 0; i < n; ++i) b[i] = pattern_byte(i);
        if (!chunked) {
            send_resp(s, "200 OK", nullptr, b, n);
        } else {
            send_s(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
            for (u32 at = 0; at < n;) {
                const u32 k = n - at < 7919 ? n - at : 7919;
                char sz[16];
                snprintf(sz, sizeof(sz), "%x\r\n", k);
                if (!send_s(s, sz) || !nio_send(s, b + at, k) || !send_s(s, "\r\n")) break;
                at += k;
            }
            send_s(s, "0\r\n\r\n");
        }
        free(b);
    } else if (!strcmp(t, "/upload")) {
        const char* he = strstr(req, "\r\n\r\n");
        const u32 head_len = (u32)(he - req) + 4;
        u32 clen = 0;
        for (const char* p = req; p < he; ++p)
            if ((p == req || p[-1] == '\n') && !_strnicmp(p, "Content-Length:", 15)) clen = (u32)strtoul(p + 15, nullptr, 10);
        u64 h = 0xCBF29CE484222325ull;
        u32 got = 0;
        for (u32 i = head_len; i < len && got < clen; ++i, ++got) h = (h ^ (u8)req[i]) * 0x100000001B3ull;
        char buf[16384];
        while (got < clen) {
            const int k = recv(s, buf, (int)(clen - got < sizeof(buf) ? clen - got : sizeof(buf)), 0);
            if (k <= 0) break;
            for (int i = 0; i < k; ++i) h = (h ^ (u8)buf[i]) * 0x100000001B3ull;
            got += (u32)k;
        }
        char body[96];
        const int n = snprintf(body, sizeof(body), "len=%u fnv=%016llx", got, (unsigned long long)h);
        send_resp(s, "200 OK", nullptr, body, (u32)n);
    } else if (!strcmp(t, "/continue")) {
        send_s(s, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfinal");
    } else if (!strcmp(t, "/stall-body")) {
        send_s(s, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabc");
        WaitForSingleObject(nio_raw_stop_event(srv), 15000);
    } else {
        send_resp(s, "404 Not Found", nullptr, nullptr, 0);
    }
    return true;
}

struct NRec {
    CRITICAL_SECTION cs;
    HANDLE done_ev;
    Vec<char> data, headers;
    u32 status, responses, data_calls, dones;
    bool order_bad;
    HttpResult result;
    HttpCall* cancel_in_response;       // http_cancel from on_response
};

void nrec_init(NRec* r) {
    *r = {};
    InitializeCriticalSection(&r->cs);
    r->done_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
}
void nrec_free(NRec* r) {
    DeleteCriticalSection(&r->cs);
    CloseHandle(r->done_ev);
    vec_free(&r->data);
    vec_free(&r->headers);
}
void nrec_response(void* u, u32 status, const char* headers) {
    NRec* r = (NRec*)u;
    EnterCriticalSection(&r->cs);
    if (r->responses || r->data_calls || r->dones) r->order_bad = true;
    ++r->responses;
    r->status = status;
    buf_append(&r->headers, headers, (u32)strlen(headers) + 1);
    HttpCall* c = r->cancel_in_response;
    LeaveCriticalSection(&r->cs);
    if (c) http_cancel(c);
}
void nrec_data(void* u, const char* b, u32 n) {
    NRec* r = (NRec*)u;
    EnterCriticalSection(&r->cs);
    if (!r->responses || r->dones) r->order_bad = true;
    ++r->data_calls;
    buf_append(&r->data, b, n);
    LeaveCriticalSection(&r->cs);
}
void nrec_done(void* u, const HttpResult* res) {
    NRec* r = (NRec*)u;
    EnterCriticalSection(&r->cs);
    if (r->dones) r->order_bad = true;
    ++r->dones;
    r->result = *res;
    LeaveCriticalSection(&r->cs);
    SetEvent(r->done_ev);
}

struct HttpEnv {
    HttpScript sc;
    NioRawServer* srv;
};

// Runs one request to completion; false when on_done didn't arrive in time.
bool nrun(NRec* r, HttpEnv* env, const char* path, const char* method = nullptr, u32 max = 0, u32 idle = 10000,
          const char* body = nullptr, u32 body_len = 0, bool cancel_in_response = false) {
    char url[700];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u%s", nio_raw_port(env->srv), path);
    HttpRequest req = {};
    req.url = url;
    req.method = method;
    req.max_response_bytes = max;
    req.idle_timeout_ms = idle;
    req.connect_timeout_ms = 5000;
    req.body = body;
    req.body_len = body_len;
    const HttpHandlers h = { r, nrec_response, nrec_data, nrec_done };
    EnterCriticalSection(&r->cs);       // on_response can't run before the call pointer is known
    HttpCall* c = http_start(&req, &h);
    if (cancel_in_response) r->cancel_in_response = c;
    LeaveCriticalSection(&r->cs);
    if (!c) return false;
    const bool ok = WaitForSingleObject(r->done_ev, 20000) == WAIT_OBJECT_0;
    if (!ok) {
        http_cancel(c);
        WaitForSingleObject(r->done_ev, INFINITE);
    }
    http_release(c);
    return ok;
}

bool env_start(HttpEnv* env) {
    env->sc = {};
    InitializeCriticalSection(&env->sc.cs);
    env->srv = nio_raw_start(http_route, &env->sc);
    return env->srv != nullptr;
}
void env_stop(HttpEnv* env) {
    nio_raw_stop(env->srv);
    DeleteCriticalSection(&env->sc.cs);
}

// The invariants of every finished call.
void check_outcome(NRec* r, const char* what) {
    const HttpResult& x = r->result;
    CHECKF(r->dones == 1 && !r->order_bad, "%s: dones %u order_bad %d", what, r->dones, r->order_bad);
    CHECKF(x.bytes == r->data.count, "%s: result.bytes %llu, delivered %u", what, (unsigned long long)x.bytes, r->data.count);
    CHECKF((x.win32_error != 0) == (x.error[0] != 0), "%s: error %u '%s'", what, x.win32_error, x.error);
    CHECKF(x.win32_error != 0 || (x.status >= 100 && x.status <= 999), "%s: success with status %u", what, x.status);
    CHECKF(x.status == r->status, "%s: status %u / %u", what, x.status, r->status);
}

}  // namespace

TEST(test_nio_http_status, "net: http status codes, HEAD, methods, interim 100, query / fragment") {
    HttpEnv env;
    CHECK(env_start(&env));
    if (!env.srv) return;
    const u32 codes[] = { 200, 201, 202, 204, 206, 304, 400, 403, 404, 418, 429, 500, 503, 599 };
    for (u32 code : codes) {
        NRec r;
        nrec_init(&r);
        char path[32];
        snprintf(path, sizeof(path), "/status/%u", code);
        CHECK(nrun(&r, &env, path));
        check_outcome(&r, path);
        CHECKF(r.result.win32_error == 0 && r.result.status == code, "%u: %u %s", code, r.result.status, r.result.error);
        char want[16];
        snprintf(want, sizeof(want), "s%u", code);
        if (code == 204 || code == 304) CHECKF(r.data.count == 0, "%u: %u bytes", code, r.data.count);
        else CHECKF(r.data.count == strlen(want) && !memcmp(r.data.data, want, r.data.count), "%u", code);
        nrec_free(&r);
    }
    NRec r;
    nrec_init(&r);
    CHECK(nrun(&r, &env, "/head", "HEAD"));
    check_outcome(&r, "HEAD");
    CHECK(r.result.win32_error == 0 && r.result.status == 200 && r.data.count == 0);
    nrec_free(&r);
    const char* methods[] = { "PUT", "DELETE", "PATCH", "OPTIONS", "PROPFIND" };
    for (const char* m : methods) {
        nrec_init(&r);
        CHECK(nrun(&r, &env, "/method", m, 0, 10000, "x", 1));
        check_outcome(&r, m);
        CHECKF(r.data.count == strlen(m) && !memcmp(r.data.data, m, r.data.count), "%s", m);
        nrec_free(&r);
    }
    nrec_init(&r);
    CHECK(nrun(&r, &env, "/continue"));
    check_outcome(&r, "continue");
    CHECK(r.result.status == 200 && r.data.count == 5 && !memcmp(r.data.data, "final", 5));
    nrec_free(&r);
    nrec_init(&r);
    CHECK(nrun(&r, &env, "/target?a=1&b=%20x#fragment-not-sent"));
    check_outcome(&r, "target");
    CHECKF(r.data.count == strlen("/target?a=1&b=%20x") && !memcmp(r.data.data, "/target?a=1&b=%20x", r.data.count), "%.*s",
           (int)r.data.count, r.data.data);
    nrec_free(&r);
    env_stop(&env);
}

TEST(test_nio_http_bodies, "net: http body framings (chunk extensions + trailers, close-delimited, large, upload)") {
    HttpEnv env;
    CHECK(env_start(&env));
    if (!env.srv) return;
    NRec r;
    nrec_init(&r);
    CHECK(nrun(&r, &env, "/chunked-ext"));
    check_outcome(&r, "chunked-ext");
    CHECKF(r.result.win32_error == 0 && r.data.count == 22 && !memcmp(r.data.data, "hello 0123456789 world", 22), "%u %s: %.*s",
           r.result.win32_error, r.result.error, (int)r.data.count, r.data.data ? r.data.data : "");
    nrec_free(&r);
    nrec_init(&r);
    CHECK(nrun(&r, &env, "/close-delim"));
    check_outcome(&r, "close-delim");
    CHECK(r.result.win32_error == 0 && r.data.count == 27 && !memcmp(r.data.data, "until the connection closes", 27));
    nrec_free(&r);
    const char* sized[] = { "/sized/8388608", "/chunked/4194999", "/sized/0", "/chunked/0", "/chunked/1" };
    for (const char* path : sized) {
        nrec_init(&r);
        CHECK(nrun(&r, &env, path));
        check_outcome(&r, path);
        const u32 n = (u32)strtoul(strrchr(path, '/') + 1, nullptr, 10);
        bool same = r.data.count == n;
        for (u32 i = 0; same && i < n; ++i) same = (u8)r.data.data[i] == pattern_byte(i);
        CHECKF(r.result.win32_error == 0 && same, "%s: %u %s, %u bytes", path, r.result.win32_error, r.result.error, r.data.count);
        nrec_free(&r);
    }
    // 3 MB upload: the server sees every byte.
    const u32 up = 3u * 1000 * 1000;
    char* body = (char*)malloc(up);
    u64 h = 0xCBF29CE484222325ull;
    for (u32 i = 0; i < up; ++i) {
        body[i] = (char)pattern_byte(i * 3);
        h = (h ^ (u8)body[i]) * 0x100000001B3ull;
    }
    nrec_init(&r);
    CHECK(nrun(&r, &env, "/upload", "POST", 0, 10000, body, up));
    check_outcome(&r, "upload");
    char want[96];
    snprintf(want, sizeof(want), "len=%u fnv=%016llx", up, (unsigned long long)h);
    CHECKF(r.data.count == strlen(want) && !memcmp(r.data.data, want, r.data.count), "%.*s", (int)r.data.count, r.data.data);
    nrec_free(&r);
    free(body);
    // The sync helper: body and headers NUL-terminated, empty body too.
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/status/204", nio_raw_port(env.srv));
    HttpRequest req = {};
    req.url = url;
    Vec<char> b = {}, hd = {};
    HttpResult res;
    CHECK(http_request_sync(&req, &b, &res, nullptr, &hd) && res.status == 204 && b.count == 0 && b.data && b.data[0] == 0);
    CHECK(hd.count && hd.data[hd.count] == 0 && !strncmp(hd.data, "HTTP/1.1 204", 12));
    vec_free(&b);
    vec_free(&hd);
    env_stop(&env);
}

TEST(test_nio_http_bad_responses, "net: http malformed / truncated responses fail cleanly") {
    HttpEnv env;
    CHECK(env_start(&env));
    if (!env.srv) return;
    const char* paths[] = { "/short-cl", "/bad-chunk", "/short-chunk", "/bad-status", "/garbage", "/partial-head", "/fin", "/rst",
                            "/bad-gzip", "/status-000", "/status-024", "/status-1000" };
    for (const char* p : paths) {
        NRec r;
        nrec_init(&r);
        const u64 t0 = GetTickCount64();
        CHECKF(nrun(&r, &env, p), "%s: no on_done", p);
        check_outcome(&r, p);
        CHECKF(r.result.win32_error != 0 && !r.result.cancelled && !r.result.timed_out, "%s: err %u status %u bytes %u '%s'", p,
               r.result.win32_error, r.result.status, r.data.count, r.result.error);
        CHECKF(GetTickCount64() - t0 < 8000, "%s: %llu ms", p, GetTickCount64() - t0);
        if (g_verbose) printf("    %s -> %u %s (status %u, %u bytes)\n", p, r.result.win32_error, r.result.error, r.result.status, r.data.count);
        nrec_free(&r);
    }
    // The server keeps answering well-formed requests.
    NRec r;
    nrec_init(&r);
    CHECK(nrun(&r, &env, "/status/200"));
    CHECK(r.result.win32_error == 0 && r.data.count == 4);
    nrec_free(&r);
    env_stop(&env);
}

TEST(test_nio_http_redirects, "net: http redirects (301/302/307/308 chain followed, loops end)") {
    HttpEnv env;
    CHECK(env_start(&env));
    if (!env.srv) return;
    NRec r;
    nrec_init(&r);
    CHECK(nrun(&r, &env, "/redir/4"));
    check_outcome(&r, "redir");
    CHECKF(r.result.win32_error == 0 && r.result.status == 200 && r.data.count == 6 && !memcmp(r.data.data, "landed", 6), "%u %s",
           r.result.win32_error, r.result.error);
    EnterCriticalSection(&env.sc.cs);
    CHECK(env.sc.requests == 5 && !strcmp(env.sc.last_target, "/redir/0"));
    LeaveCriticalSection(&env.sc.cs);
    nrec_free(&r);
    // POST + 307 keeps the method and body.
    nrec_init(&r);
    EnterCriticalSection(&env.sc.cs);
    env.sc.requests = 0;
    LeaveCriticalSection(&env.sc.cs);
    CHECK(nrun(&r, &env, "/redir/1", "POST", 0, 10000, "body", 4));     // 1 % 4 → 302: may become GET
    check_outcome(&r, "post-redir");
    CHECK(r.result.win32_error == 0 && r.result.status == 200);
    nrec_free(&r);
    // A redirect loop ends (WinHTTP's redirect limit) with an error or the last 3xx, never hangs.
    nrec_init(&r);
    EnterCriticalSection(&env.sc.cs);
    env.sc.requests = 0;
    LeaveCriticalSection(&env.sc.cs);
    CHECK(nrun(&r, &env, "/loop"));
    check_outcome(&r, "loop");
    CHECKF(r.result.win32_error != 0 || (r.result.status >= 300 && r.result.status < 400), "%u %u %s", r.result.status,
           r.result.win32_error, r.result.error);
    EnterCriticalSection(&env.sc.cs);
    const u32 loop_reqs = env.sc.requests;
    LeaveCriticalSection(&env.sc.cs);
    CHECKF(loop_reqs >= 2 && loop_reqs < 50, "%u requests", loop_reqs);
    nrec_free(&r);
    env_stop(&env);
}

TEST(test_nio_http_caps, "net: http header size cap, response size cap boundary, cancel from on_response") {
    HttpEnv env;
    CHECK(env_start(&env));
    if (!env.srv) return;
    // 32 KiB of headers: delivered whole; http_header_get cuts to its cap.
    NRec r;
    nrec_init(&r);
    CHECK(nrun(&r, &env, "/bighead/32"));
    check_outcome(&r, "bighead 32");
    CHECKF(r.result.win32_error == 0 && r.data.count == 2, "%u %s", r.result.win32_error, r.result.error);
    char v[17];
    CHECK(r.headers.count > 32 * 1024 && http_header_get(r.headers.data, "x-big", v, sizeof(v)) && strlen(v) == 16);
    nrec_free(&r);
    // 1 MiB of headers: over WinHTTP's limit, a clean error.
    nrec_init(&r);
    CHECK(nrun(&r, &env, "/bighead/1024"));
    check_outcome(&r, "bighead 1024");
    CHECKF(r.result.win32_error != 0 && r.responses == 0, "%u %s", r.result.win32_error, r.result.error);
    nrec_free(&r);
    // max_response_bytes: exactly the size passes, one more byte fails with only allowed bytes delivered.
    const char* kinds[] = { "sized", "chunked" };
    const u32 lens[] = { 1000, 1001, 100000 };
    for (const char* kind : kinds) {
        for (u32 n : lens) {
            nrec_init(&r);
            char path[64];
            snprintf(path, sizeof(path), "/%s/%u", kind, n);
            CHECK(nrun(&r, &env, path, nullptr, 1000));
            check_outcome(&r, path);
            if (n == 1000) {
                CHECKF(r.result.win32_error == 0 && r.data.count == 1000, "%s: %u %s", path, r.result.win32_error, r.result.error);
            } else {
                CHECKF(r.result.win32_error == ERROR_BUFFER_OVERFLOW && strstr(r.result.error, "larger than 1000"), "%s: %u %s", path,
                       r.result.win32_error, r.result.error);
                CHECKF(r.data.count <= 1000, "%s: %u bytes delivered over the cap", path, r.data.count);
            }
            nrec_free(&r);
        }
    }
    // Cancelled from on_response: no data handler afterwards, on_done once.
    nrec_init(&r);
    CHECK(nrun(&r, &env, "/sized/200000", nullptr, 0, 10000, nullptr, 0, true));
    check_outcome(&r, "cancel in on_response");
    CHECK(r.result.cancelled && r.data_calls == 0 && r.result.status == 200);
    nrec_free(&r);
    // Idle timeout in the middle of a Content-Length body.
    nrec_init(&r);
    const u64 t0 = GetTickCount64();
    CHECK(nrun(&r, &env, "/stall-body", nullptr, 0, 600));
    check_outcome(&r, "stall-body");
    CHECKF(r.result.timed_out && r.result.status == 200 && r.data.count == 3, "%u %s", r.result.win32_error, r.result.error);
    CHECK(GetTickCount64() - t0 < 5000);
    nrec_free(&r);
    env_stop(&env);
}
