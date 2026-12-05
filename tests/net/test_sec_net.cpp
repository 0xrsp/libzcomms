// Security regressions for the net area: credential headers across redirects, secret redaction, plain-http URLs,
// request-line injection, hostile JSON-RPC ids / codes / keys, SSE and line framing limits, one-line MCP replies,
// pipe integrity labels, low-integrity squatters and the pipe name staying taken between clients.
// The redirect test runs two tiny 127.0.0.1 servers on different ports (= different sites).
#include "zc/http.h"
#include "zc/jsonrpc.h"
#include "zc/lines.h"
#include "zc/mcp_server.h"
#include "zc/pipe.h"
#include "zc/sse.h"
#include "zc/str.h"
#include "zc/test.h"
#include "zc/url.h"
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>

TEST(test_sec_net_cred_headers, "net sec: credential header names") {
    const char* yes[] = { "Authorization", "authorization", "Proxy-Authorization", "Cookie", "x-api-key", "x-goog-api-key",
                          "api-key", "X-Auth-Token", "Mcp-Session-Id", "X-Client-Secret", "X-Password" };
    for (const char* n : yes) CHECKF(http_header_is_credential(n, (u32)strlen(n)), "%s", n);
    const char* no[] = { "Accept", "Content-Type", "anthropic-version", "MCP-Protocol-Version", "Mcp-Method", "User-Agent" };
    for (const char* n : no) CHECKF(!http_header_is_credential(n, (u32)strlen(n)), "%s", n);
    CHECK(!http_header_is_credential("Cookies-Not", 3));        // length bounds the name ("Coo")
}

TEST(test_sec_net_redact, "net sec: secrets redacted from error text") {
    const char* hdr = "Authorization: Bearer sk-proj-ABCDEFGH12345\r\nx-api-key:  sk-ant-api03-XYZ \r\nX-Short: abc\r\n"
                      "Content-Type: application/json\r\n";
    char t[256];
    str_copy(t, sizeof(t), "Invalid key sk-proj-ABCDEFGH12345 (sk-proj-ABCDEFGH12345); also sk-ant-api03-XYZ.");
    http_redact_secrets(t, hdr);
    CHECKF(!strcmp(t, "Invalid key *** (***); also ***."), "%s", t);
    str_copy(t, sizeof(t), "application/json abc");     // non-credential and short values stay
    http_redact_secrets(t, hdr);
    CHECK(!strcmp(t, "application/json abc"));
    http_redact_secrets(t, nullptr);
    http_redact_secrets(nullptr, hdr);
    str_copy(t, sizeof(t), "x-goog: AIzaSyQQQQQQQQ");
    http_redact_secrets(t, "x-goog-api-key: AIzaSyQQQQQQQQ");     // last line without CRLF
    CHECKF(!strcmp(t, "x-goog: ***"), "%s", t);
}

TEST(test_sec_net_plain_http, "net sec: plain http to remote hosts") {
    CHECK(url_plain_http_remote("http://example.com"));
    CHECK(url_plain_http_remote("HTTP://192.168.1.5:8000/v1"));
    CHECK(url_plain_http_remote("http://127.example.com"));
    CHECK(url_plain_http_remote("http://localhost@evil.com"));
    CHECK(url_plain_http_remote("http://127.0.0.1@evil.com/"));
    CHECK(url_plain_http_remote("http://localhost:pw@evil.com/"));      // userinfo with a password
    CHECK(url_plain_http_remote("http://[::1]@evil.com/"));
    CHECK(url_plain_http_remote("http://127.0.0.1:1@evil.com"));
    CHECK(url_plain_http_remote("http://[fe80::1]:80"));
    CHECK(!url_plain_http_remote("https://example.com"));
    CHECK(!url_plain_http_remote("http://localhost:11434"));
    CHECK(!url_plain_http_remote("http://LOCALHOST"));
    CHECK(!url_plain_http_remote("http://127.0.0.1:1234/v1"));
    CHECK(!url_plain_http_remote("http://127.0.0.1/a@b"));             // '@' in the path is not userinfo
    CHECK(!url_plain_http_remote("http://[::1]:8080"));
    CHECK(!url_plain_http_remote(""));
    CHECK(!url_plain_http_remote(nullptr));
}

TEST(test_sec_net_request_line, "net sec: control characters in the URL / a bad method never reach the request line") {
    const char* urls[] = { "http://127.0.0.1:9/a\r\nX-Injected: 1", "http://127.0.0.1:9/a\nb", "http://127.0.0.1:9/\x7F" };
    for (const char* u : urls) {
        HttpRequest req = {};
        req.url = u;
        Vec<char> body = {};
        HttpResult res = {};
        CHECK(!http_request_sync(&req, &body, &res));
        CHECKF(res.win32_error == ERROR_WINHTTP_INVALID_URL, "error %u: %s", res.win32_error, res.error);
        vec_free(&body);
    }
    const char* methods[] = { "GET /x HTTP/1.1\r\nX: y", "GE T", "" };
    for (const char* m : methods) {
        HttpRequest req = {};
        req.url = "http://127.0.0.1:9/";
        req.method = m;
        Vec<char> body = {};
        HttpResult res = {};
        CHECK(!http_request_sync(&req, &body, &res));
        CHECKF(res.win32_error == ERROR_WINHTTP_INVALID_URL, "method '%s': error %u", m, res.win32_error);
        vec_free(&body);
    }
}

// ---- redirects ----

namespace {

struct RdServer {
    SOCKET ls;
    u16 port;
    u16 other_port;             // where /go-cross points
    HANDLE thread;
    CRITICAL_SECTION cs;
    char land_head[4096];       // request head of the last /land
    u32 lands;
};

bool rd_send(SOCKET s, const char* p) {
    for (u32 n = (u32)strlen(p); n;) {
        const int k = send(s, p, (int)n, 0);
        if (k <= 0) return false;
        p += k;
        n -= (u32)k;
    }
    return true;
}

void rd_serve(RdServer* srv, SOCKET s) {
    char head[4096];
    u32 n = 0;
    while (n + 1 < sizeof(head)) {
        const int k = recv(s, head + n, (int)(sizeof(head) - 1 - n), 0);
        if (k <= 0) return;
        n += (u32)k;
        head[n] = 0;
        if (strstr(head, "\r\n\r\n")) break;
    }
    char target[256] = "";
    sscanf_s(head, "%*15s %255s", target, (unsigned)sizeof(target));
    char resp[512];
    if (!strcmp(target, "/go-cross") || !strcmp(target, "/go-same")) {
        const u16 to = !strcmp(target, "/go-cross") ? srv->other_port : srv->port;
        snprintf(resp, sizeof(resp),
                 "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:%u/land\r\nContent-Length: 0\r\n"
                 "Connection: close\r\n\r\n", (unsigned)to);
    } else if (!strcmp(target, "/land")) {
        EnterCriticalSection(&srv->cs);
        str_copy(srv->land_head, sizeof(srv->land_head), head);
        ++srv->lands;
        LeaveCriticalSection(&srv->cs);
        str_copy(resp, sizeof(resp), "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nlanded");
    } else {
        str_copy(resp, sizeof(resp), "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    rd_send(s, resp);
}

DWORD WINAPI rd_thread(void* p) {
    RdServer* srv = (RdServer*)p;
    for (;;) {
        SOCKET s = accept(srv->ls, nullptr, nullptr);
        if (s == INVALID_SOCKET) return 0;      // listening socket closed: stop
        DWORD to = 3000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof(to));
        rd_serve(srv, s);
        shutdown(s, SD_SEND);
        char tmp[256];
        while (recv(s, tmp, sizeof(tmp), 0) > 0) {}
        closesocket(s);
    }
}

bool rd_start(RdServer* srv) {
    *srv = {};
    InitializeCriticalSection(&srv->cs);
    srv->ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int alen = sizeof(a);
    if (srv->ls == INVALID_SOCKET || bind(srv->ls, (sockaddr*)&a, sizeof(a)) != 0 || listen(srv->ls, 16) != 0 ||
        getsockname(srv->ls, (sockaddr*)&a, &alen) != 0)
        return false;
    srv->port = ntohs(a.sin_port);
    srv->thread = CreateThread(nullptr, 0, rd_thread, srv, 0, nullptr);
    return srv->thread != nullptr;
}

void rd_stop(RdServer* srv) {
    if (srv->ls != INVALID_SOCKET && srv->ls) closesocket(srv->ls);
    if (srv->thread) {
        WaitForSingleObject(srv->thread, 10000);
        CloseHandle(srv->thread);
    }
    DeleteCriticalSection(&srv->cs);
}

bool rd_get(const RdServer* srv, const char* path, const char* headers, Vec<char>* body, HttpResult* res) {
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u%s", (unsigned)srv->port, path);
    HttpRequest req = {};
    req.url = url;
    req.headers = headers;
    req.connect_timeout_ms = 5000;
    req.idle_timeout_ms = 5000;
    body->count = 0;
    return http_request_sync(&req, body, res);
}

}  // namespace

TEST(test_sec_net_redirect, "net sec: credentials never follow a redirect to another site") {
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    RdServer a, b;
    const bool up_a = rd_start(&a), up_b = rd_start(&b);
    const bool up = up_a && up_b;
    CHECK(up);
    if (up) {
        a.other_port = b.port;
        Vec<char> body = {};
        HttpResult res = {};
        const char* creds = "Accept: application/json\r\nx-api-key: sk-test-SECRET-123456\r\nAuthorization: Bearer tok-SECRET-abcdef\r\n";

        // Another site: the credential headers are dropped and the call fails.
        rd_get(&a, "/go-cross", creds, &body, &res);
        CHECKF(res.win32_error == ERROR_WINHTTP_REDIRECT_FAILED, "error %u: %s", res.win32_error, res.error);
        CHECK(res.status == 0 && strstr(res.error, "another site"));
        EnterCriticalSection(&b.cs);
        CHECKF(!strstr(b.land_head, "SECRET"), "leaked: %s", b.land_head);
        LeaveCriticalSection(&b.cs);

        // The same site: followed with the headers.
        CHECK(rd_get(&a, "/go-same", creds, &body, &res));
        CHECKF(res.status == 200 && body.count == 6 && !memcmp(body.data, "landed", 6), "status %u", res.status);
        EnterCriticalSection(&a.cs);
        CHECK(a.lands == 1 && strstr(a.land_head, "sk-test-SECRET-123456") && strstr(a.land_head, "tok-SECRET-abcdef"));
        LeaveCriticalSection(&a.cs);

        // Another site without credentials (web fetch): followed as before.
        EnterCriticalSection(&b.cs);
        const u32 b_lands = b.lands;
        LeaveCriticalSection(&b.cs);
        CHECK(rd_get(&a, "/go-cross", "Accept: text/html\r\n", &body, &res));
        CHECKF(res.status == 200 && body.count == 6, "status %u error %s", res.status, res.error);
        EnterCriticalSection(&b.cs);
        const u32 b_lands_after = b.lands;
        LeaveCriticalSection(&b.cs);
        CHECK(b_lands_after == b_lands + 1);
        vec_free(&body);
    }
    rd_stop(&a);
    rd_stop(&b);
    WSACleanup();
}

// ---- JSON-RPC ----

namespace {
struct SnRpcGot {
    u32 calls;
    u8 status;
    i64 code;
};

void sn_rpc_got(void* user, JrpcReply* r) {
    SnRpcGot* g = (SnRpcGot*)user;
    ++g->calls;
    g->status = r->status;
    g->code = r->code;
}

bool sn_rpc_send(void*, const JrpcOutMsg*) { return true; }

void sn_rpc_reply(JrpcConn* c, u64 id, const char* code) {
    char msg[200];
    snprintf(msg, sizeof(msg), "{\"jsonrpc\":\"2.0\",\"id\":%llu,\"error\":{\"code\":%s,\"message\":\"x\"}}",
             (unsigned long long)id, code);
    jrpc_receive(c, msg, (u32)strlen(msg));
}
}  // namespace

TEST(test_sec_net_jrpc_ids_codes, "net sec: JSON-RPC out-of-range error codes, ids that would wrap") {
    JrpcHandlers h = {};
    h.send = sn_rpc_send;
    JrpcConn* c = jrpc_open(&h);
    CHECK(c != nullptr);
    if (!c) return;
    SnRpcGot g = {};
    static const char* const CODES[] = { "1e999", "-1e999", "-1e300", "9.3e18" };
    for (const char* code : CODES) {
        const u64 id = jrpc_request(c, "m", nullptr, 0, 0, sn_rpc_got, &g);
        const u32 before = g.calls;
        sn_rpc_reply(c, id, code);
        CHECKF(g.calls == before + 1 && g.status == JRPC_ERROR && g.code == 0, "code %s -> %lld", code, (long long)g.code);
    }
    const u64 id = jrpc_request(c, "m", nullptr, 0, 0, sn_rpc_got, &g);
    sn_rpc_reply(c, id, "-32000.5");
    CHECK(g.status == JRPC_ERROR && g.code == -32000);
    // 2^64 + id: 20 digits that wrap to a pending id must not answer it.
    const u64 id2 = jrpc_request(c, "m", nullptr, 0, 0, sn_rpc_got, &g);
    const u32 calls = g.calls;
    char msg[200];
    snprintf(msg, sizeof(msg), "{\"jsonrpc\":\"2.0\",\"id\":18446744073709551%03llu,\"result\":{}}", 616ull + id2);
    jrpc_receive(c, msg, (u32)strlen(msg));
    CHECK(g.calls == calls && jrpc_pending(c, id2));
    jrpc_free(c);       // completes id2 with JRPC_CLOSED
    CHECK(g.calls == calls + 1 && g.status == JRPC_CLOSED);
}

TEST(test_sec_net_jrpc_nul_keys, "net sec: re-serialized JSON keeps keys with \\u0000 whole") {
    const char* src = "{\"a\\u0000b\":1,\"c\":{\"\\u0000\":[true]}}";
    JsonDoc d = {};
    CHECK(json_parse(&d, src, (u32)strlen(src)));
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    jrpc_write_value(&w, &d, 0);
    CHECKF(out.data && !strcmp(out.data, "{\"a\\u0000b\":1,\"c\":{\"\\u0000\":[true]}}"), "%s", out.data ? out.data : "");
    vec_free(&out);
    json_free(&d);
}

// ---- framing ----

namespace {
struct SnSseGot {
    u32 n;
    char data[64];
    char id[128];
};

void sn_sse_got(void* user, const SseEvent* ev) {
    SnSseGot* g = (SnSseGot*)user;
    ++g->n;
    strncpy_s(g->data, ev->data, _TRUNCATE);
    strncpy_s(g->id, ev->id, _TRUNCATE);
}

struct SnLines {
    u32 n;
    u32 last_len;
};

void sn_line(void* user, const char*, u32 len) {
    SnLines* l = (SnLines*)user;
    ++l->n;
    l->last_len = len;
}
}  // namespace

TEST(test_sec_net_sse_cut_line, "net sec: SSE: the rest of an oversized line is not parsed as a field") {
    SseParser p;
    sse_init(&p);
    SnSseGot g = {};
    const u32 CHUNK = 1u << 20;
    char* x = (char*)malloc(CHUNK);
    CHECK(x != nullptr);
    if (!x) return;
    memset(x, 'x', CHUNK);
    sse_feed(&p, "data: ", 6, sn_sse_got, &g);
    for (u32 sent = 0; sent <= SSE_MAX_EVENT; sent += CHUNK) sse_feed(&p, x, CHUNK, sn_sse_got, &g);
    // The line is cut at a chunk boundary: what follows up to its newline belongs to it, not to a new "id:" line.
    const char* tail = "id: injected\n\ndata: ok\n\n";
    sse_feed(&p, tail, (u32)strlen(tail), sn_sse_got, &g);
    CHECKF(g.n == 1 && !strcmp(g.data, "ok") && !g.id[0], "events %u, data '%s', id '%s'", g.n, g.data, g.id);
    CHECK(p.dropped == 1);
    // The parser goes on normally afterwards (here with a CR LF split across chunks).
    sse_feed(&p, "data: y\r", 8, sn_sse_got, &g);
    sse_feed(&p, "\n\n", 2, sn_sse_got, &g);
    CHECK(g.n == 2 && !strcmp(g.data, "y"));
    sse_free(&p);
    free(x);
}

TEST(test_sec_net_lines_shrinking_max, "net sec: line framing: a limit lowered mid-line never under-flows the cut") {
    LineSplitter l = {};
    l.flags = LINES_TRUNCATE_LONG;
    l.max = 100;
    SnLines got = {};
    char head[50];
    memset(head, 'a', sizeof(head));
    lines_feed(&l, head, sizeof(head), sn_line, &got);
    l.max = 10;                                         // jrpc_lines_feed sets max on every call
    lines_feed(&l, "xyz\n", 4, sn_line, &got);
    CHECKF(got.n == 1 && got.last_len == 50 && l.dropped == 1, "lines %u len %u dropped %u", got.n, got.last_len, l.dropped);
    lines_free(&l);
}

// ---- MCP: one reply = one line ----

namespace {
void sn_pretty_tool(void*, const JsonDoc*, u32, McpToolResult* out) {
    mcp_result_text(out, "ok", 2);
    const char* pretty = "{\n  \"a\": 1,\r\n  \"b\": [1, 2]\n}";
    buf_append(&out->structured, pretty, (u32)strlen(pretty));
}

const McpToolDef SN_TOOLS[] = { { "pretty", "pretty-printed structured content", nullptr, sn_pretty_tool, MCP_TOOL_READONLY } };
const McpServerCore SN_CORE = { "sec", "1", nullptr, SN_TOOLS, 1, nullptr };

u32 sn_count(const Vec<char>* v, char c) {
    u32 n = 0;
    for (u32 i = 0; i < v->count; ++i) n += v->data[i] == c;
    return n;
}
}  // namespace

TEST(test_sec_net_mcp_one_line, "net sec: MCP replies stay one line with pretty-printed structuredContent") {
    McpServerSession s = {};
    Vec<char> out = {};
    const char* call = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"pretty\",\"arguments\":{}}}";
    mcp_server_handle(&SN_CORE, &s, call, (u32)strlen(call), &out);
    CHECKF(out.count && sn_count(&out, '\n') == 1 && out.data[out.count - 1] == '\n' && !sn_count(&out, '\r') &&
               strstr(out.data, "\"structuredContent\":{"),
           "%s", out.data ? out.data : "");
    JsonDoc d = {};
    CHECK(out.count && json_parse(&d, out.data, out.count - 1));
    json_free(&d);
    out.count = 0;
    const char* batch = "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"pretty\"}},"
                        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"},"
                        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"pretty\"}}]";
    mcp_server_handle(&SN_CORE, &s, batch, (u32)strlen(batch), &out);
    CHECKF(out.count && sn_count(&out, '\n') == 1 && out.data[0] == '[' && out.data[out.count - 1] == '\n', "%s",
           out.data ? out.data : "");
    // Nothing to answer: the buffer is left as it was.
    out.count = 0;
    const char* note = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
    mcp_server_handle(&SN_CORE, &s, note, (u32)strlen(note), &out);
    CHECK(out.count == 0);
    vec_free(&out);
}

// ---- pipes ----

namespace {
DWORD sn_own_level() {
    HANDLE tok = nullptr;
    DWORD rid = SECURITY_MANDATORY_MEDIUM_RID;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return rid;
    alignas(8) u8 buf[128];
    DWORD n = 0;
    if (GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &n)) {
        PSID sid = ((TOKEN_MANDATORY_LABEL*)buf)->Label.Sid;
        rid = *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1u);
    }
    CloseHandle(tok);
    return rid;
}

void sn_line_echo(void*, void*, const char* line, u32 len, Vec<char>* reply) {
    buf_append(reply, line, len);
    buf_append(reply, "\n", 1);
}

// A pipe as a low-integrity process of this user could create it: owned by our user, labelled low, open to everyone.
HANDLE sn_squat(const wchar_t* name, bool low, bool first) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(low ? L"D:P(A;;GA;;;WD)S:(ML;;NW;;;LW)" : L"D:P(A;;GA;;;WD)",
                                                              SDDL_REVISION_1, &sd, nullptr))
        return INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), sd, FALSE };
    HANDLE p = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
                                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 8, 4096, 4096, 0, &sa);
    LocalFree(sd);
    return p;
}
}  // namespace

TEST(test_sec_net_pipe_label, "net sec: pipes carry a mandatory label at the server's integrity level") {
    const DWORD own = sn_own_level();
    void* sd = pipe_security_descriptor(false);
    CHECK(sd != nullptr);
    wchar_t* sddl = nullptr;
    if (sd && ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, &sddl, nullptr)) {
        if (own >= SECURITY_MANDATORY_MEDIUM_RID) CHECKF(wcsstr(sddl, L"(ML;;NWNR;;;") != nullptr, "%ls", sddl);
        LocalFree(sddl);
    }
    LocalFree(sd);
    sd = pipe_security_descriptor(false, false);
    sddl = nullptr;
    if (sd && ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, LABEL_SECURITY_INFORMATION, &sddl, nullptr)) {
        CHECKF(!wcsstr(sddl, L"ML;"), "%ls", sddl);
        LocalFree(sddl);
    }
    LocalFree(sd);

    // The server's pipe itself: labelled (default), or not (PIPE_SERVER_NO_INTEGRITY_LABEL).
    for (u32 pass = 0; pass < 2; ++pass) {
        PipeServerConfig cfg = {};
        cfg.prefix = "zc-test-label-";
        cfg.flags = pass ? PIPE_SERVER_NO_INTEGRITY_LABEL : 0;
        cfg.on_line = sn_line_echo;
        char name[256], err[256];
        PipeServer* srv = pipe_server_start(&cfg, name, sizeof(name), err, sizeof(err));
        CHECKF(srv != nullptr, "%s", err);
        if (!srv) continue;
        HANDLE h = (HANDLE)pipe_connect(name, PIPE_CONNECT_SYNC, err, sizeof(err));
        CHECKF(h != nullptr, "%s", err);
        if (h) {
            PACL sacl = nullptr;
            PSECURITY_DESCRIPTOR psd = nullptr;
            CHECK(GetSecurityInfo(h, SE_KERNEL_OBJECT, LABEL_SECURITY_INFORMATION, nullptr, nullptr, nullptr, &sacl, &psd) ==
                  ERROR_SUCCESS);
            const bool labelled = sacl && sacl->AceCount > 0;
            if (own >= SECURITY_MANDATORY_MEDIUM_RID) CHECKF(labelled == (pass == 0), "pass %u labelled %d", pass, (int)labelled);
            if (psd) LocalFree(psd);
            // Still usable.
            CHECK(write_all(h, "hi\n", 3));
            char buf[8] = {};
            DWORD got = 0;
            CHECK(ReadFile(h, buf, sizeof(buf), &got, nullptr) && got == 3 && !memcmp(buf, "hi\n", 3));
            CloseHandle(h);
        }
        pipe_server_stop(srv);
    }
}

TEST(test_sec_net_pipe_low_squatter, "net sec: clients refuse a pipe a low-integrity process created under the name") {
    if (sn_own_level() < SECURITY_MANDATORY_MEDIUM_RID) return;     // nothing below us to refuse
    char low8[128], mid8[128], prefix[96];
    snprintf(prefix, sizeof(prefix), "zc-test-lowsquat-%lu-", GetCurrentProcessId());
    snprintf(low8, sizeof(low8), "\\\\.\\pipe\\%sx", prefix);
    snprintf(mid8, sizeof(mid8), "\\\\.\\pipe\\zc-test-midsquat-%lu", GetCurrentProcessId());
    wchar_t low[128], mid[128];
    CHECK(wide_from_utf8(low, ARRAY_COUNT(low), low8) && wide_from_utf8(mid, ARRAY_COUNT(mid), mid8));
    // Every probe / connect takes one listening instance (nobody disconnects them): one for pipe_connect, the rest
    // for pipe_find's passes.
    HANDLE pipes[7];
    bool made = true;
    for (u32 i = 0; i < 6; ++i) made = (pipes[i] = sn_squat(low, true, i == 0)) != INVALID_HANDLE_VALUE && made;
    pipes[6] = sn_squat(mid, false, true);
    CHECK(made && pipes[6] != INVALID_HANDLE_VALUE);
    char out[256], err[256];
    u32 code = 0;
    HANDLE h = (HANDLE)pipe_connect(low8, PIPE_CONNECT_SYNC, err, sizeof(err), &code);
    CHECKF(!h && code == ERROR_INVALID_OWNER, "code %u: %s", code, err);
    if (h) CloseHandle(h);
    CHECK(!pipe_find(prefix, out, sizeof(out)));
    // The same pipe without the low label (medium, like a normal server of ours) is accepted.
    h = (HANDLE)pipe_connect(mid8, PIPE_CONNECT_SYNC, err, sizeof(err), &code);
    CHECKF(h != nullptr, "code %u: %s", code, err);
    if (h) CloseHandle(h);
    for (HANDLE p : pipes)
        if (p != INVALID_HANDLE_VALUE) CloseHandle(p);
}

TEST(test_sec_net_pipe_name_kept, "net sec: the server's pipe name never disappears between clients") {
    PipeServerConfig cfg = {};
    cfg.prefix = "zc-test-gap-";
    cfg.on_line = sn_line_echo;
    char name[256], err[256];
    PipeServer* srv = pipe_server_start(&cfg, name, sizeof(name), err, sizeof(err));
    CHECKF(srv != nullptr, "%s", err);
    if (!srv) return;
    wchar_t wname[256];
    CHECK(wide_from_utf8(wname, ARRAY_COUNT(wname), name));
    // Connect and leave at once, over and over: a free name (no instance) would show as ERROR_FILE_NOT_FOUND, and
    // anyone could create a pipe under it that our next instance would join.
    u32 opened = 0, gone = 0;
    for (u32 i = 0; i < 300; ++i) {
        HANDLE h = CreateFileW(wname, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                               nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            ++opened;
            CloseHandle(h);
        } else if (GetLastError() == ERROR_FILE_NOT_FOUND) {
            ++gone;
        } else {
            WaitNamedPipeW(wname, 1000);
        }
    }
    CHECKF(gone == 0 && opened > 0, "opened %u, name gone %u times", opened, gone);
    pipe_server_stop(srv);
}

TEST(test_sec_net_json_depth, "net sec: the deepest JSON document the reader accepts writes back unchanged") {
    Vec<char> s = {};
    for (u32 i = 0; i + 1 < JSON_MAX_DEPTH; ++i) buf_append(&s, "[", 1);
    buf_append(&s, "[1,2]", 5);
    for (u32 i = 0; i + 1 < JSON_MAX_DEPTH; ++i) buf_append(&s, "]", 1);
    JsonDoc d = {};
    CHECK(json_parse(&d, s.data, s.count));
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    jrpc_write_value(&w, &d, 0);
    CHECKF(out.count == s.count && !memcmp(out.data, s.data, s.count), "rewritten: %.*s", (int)out.count, out.data);
    // One level more fails cleanly; so does a megabyte of '[' (no recursion past the limit).
    Vec<char> deeper = {};
    buf_append(&deeper, "[", 1);
    buf_append(&deeper, s.data, s.count);
    buf_append(&deeper, "]", 1);
    CHECK(!json_parse(&d, deeper.data, deeper.count));
    deeper.count = 0;
    for (u32 i = 0; i < 1000000; ++i) buf_append(&deeper, "[", 1);
    CHECK(!json_parse(&d, deeper.data, deeper.count));
    json_free(&d);
    vec_free(&s);
    vec_free(&out);
    vec_free(&deeper);
}
