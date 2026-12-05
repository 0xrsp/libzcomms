// MCP server core (dual-era handling), named-pipe host and the bridge relay (driven with anonymous pipes). Ported from
// multi-acc-ade's tests/test_mcp_server.cpp.
#include "zc/jsonrpc.h"
#include "zc/mcp_server.h"
#include "zc/pipe.h"
#include "zc/test.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

void tool_hello(void*, const JsonDoc* a, u32 obj, McpToolResult* out) {
    const char* who = json_str(a, json_get(a, obj, "name"));
    mcp_result_printf(out, "hello %s", *who ? who : "world");
}

void tool_pic(void*, const JsonDoc*, u32, McpToolResult* out) {
    mcp_result_text(out, "pic", 3);
    mcp_result_image(out, "AAAA", 4, "image/png");
}

const McpToolDef TOOLS[] = {
    { "hello", "Greets", "{\n \"type\": \"object\",\n \"properties\": {\"name\": {\"type\": \"string\"}}\n}", tool_hello, MCP_TOOL_READONLY },
    { "pic", "An image", nullptr, tool_pic, 0 },
};
const McpServerCore CORE = { "test-core", "1.2.3", "Use hello.", TOOLS, 2, nullptr };

// One request through the core; the reply line parsed into `d` (true when there was one).
bool ask(McpServerSession* s, const char* msg, JsonDoc* d, Vec<char>* raw = nullptr) {
    Vec<char> out = {};
    mcp_server_handle(&CORE, s, msg, (u32)strlen(msg), &out);
    bool ok = out.count > 0;
    if (ok) {
        ok = out.data[out.count - 1] == '\n' && !memchr(out.data, '\n', out.count - 1);
        json_free(d);
        *d = {};
        ok = ok && json_parse(d, out.data, out.count);
    }
    if (raw) {
        raw->count = 0;
        if (out.count) buf_append(raw, out.data, out.count);
    }
    vec_free(&out);
    return ok;
}

const char* path_str(const JsonDoc* d, const char* a, const char* b = nullptr, const char* c = nullptr) {
    u32 n = json_get(d, 0, a);
    if (b) n = json_get(d, n, b);
    if (c) n = json_get(d, n, c);
    return json_str(d, n);
}

}  // namespace

TEST(test_mcp_server_core, "net: mcp server core (discover, initialize, list, call, errors, batch)") {
    McpServerSession s = {};
    JsonDoc d = {};
    const char* meta = "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}";
    char msg[1024];
    snprintf(msg, sizeof(msg), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{%s}}", meta);
    CHECK(ask(&s, msg, &d));
    const u32 res = json_get(&d, 0, "result");
    CHECK(!strcmp(json_str(&d, json_get(&d, res, "resultType")), "complete"));
    CHECK(json_kind(&d, json_get(&d, res, "supportedVersions")) == JSON_ARRAY && json_get(&d, res, "ttlMs") != JSON_NONE);
    CHECK(!strcmp(path_str(&d, "result", "_meta", "io.modelcontextprotocol/serverInfo"), ""));   // object, not string
    CHECK(!strcmp(json_str(&d, json_get(&d, json_get(&d, json_get(&d, res, "_meta"), "io.modelcontextprotocol/serverInfo"), "name")), "test-core"));
    // Without _meta, discover is an invalid-params error; a wrong version gets -32022 with the supported list.
    CHECK(ask(&s, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"server/discover\"}", &d) && !strcmp(path_str(&d, "error", "code"), "-32602"));
    CHECK(ask(&s, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"1999-01-01\"}}}", &d));
    CHECK(!strcmp(path_str(&d, "error", "code"), "-32022"));
    CHECK(json_kind(&d, json_get(&d, json_get(&d, json_get(&d, 0, "error"), "data"), "supported")) == JSON_ARRAY);
    // Legacy initialize: requested version kept when known, newest legacy otherwise.
    CHECK(ask(&s, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\",\"clientInfo\":{\"name\":\"t\"}}}", &d));
    CHECK(!strcmp(path_str(&d, "result", "protocolVersion"), "2025-03-26") && s.initialized && !strcmp(s.client, "t"));
    CHECK(!strcmp(path_str(&d, "result", "serverInfo", "version"), "1.2.3") && !strcmp(path_str(&d, "result", "instructions"), "Use hello."));
    CHECK(ask(&s, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"3000-01-01\"}}", &d));
    CHECK(!strcmp(path_str(&d, "result", "protocolVersion"), "2025-11-25"));
    Vec<char> raw = {};
    CHECK(!ask(&s, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", &d, &raw) && raw.count == 0 && s.ready);
    // tools/list: pretty schemas re-serialized, missing schema defaulted, annotations.
    CHECK(ask(&s, "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/list\"}", &d));
    const u32 tools = json_get(&d, json_get(&d, 0, "result"), "tools");
    CHECK(json_kind(&d, tools) == JSON_ARRAY && d.nodes.data[tools].count == 2);
    const u32 t0 = d.nodes.data[tools].first;
    CHECK(!strcmp(json_str(&d, json_get(&d, json_get(&d, t0, "inputSchema"), "type")), "object"));
    CHECK(json_get(&d, json_get(&d, 0, "result"), "resultType") == JSON_NONE);     // legacy request: no modern fields
    // tools/call (modern): resultType + content.
    snprintf(msg, sizeof(msg), "{\"jsonrpc\":\"2.0\",\"id\":\"c1\",\"method\":\"tools/call\",\"params\":{\"name\":\"hello\",\"arguments\":{\"name\":\"ada\"},%s}}", meta);
    CHECK(ask(&s, msg, &d));
    CHECK(!strcmp(path_str(&d, "id"), "c1") && !strcmp(path_str(&d, "result", "resultType"), "complete"));
    const u32 content = json_get(&d, json_get(&d, 0, "result"), "content");
    CHECK(!strcmp(json_str(&d, json_get(&d, d.nodes.data[content].first, "text")), "hello ada"));
    CHECK(ask(&s, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"pic\"}}", &d));
    McpToolResult r = {};
    mcp_result_from_json(&d, json_get(&d, 0, "result"), &r);
    CHECK(r.image_count == 1 && !strcmp(r.text.data, "pic") && !r.is_error);
    mcp_result_free(&r);
    // Errors.
    CHECK(ask(&s, "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":\"nope\"}}", &d) && !strcmp(path_str(&d, "error", "code"), "-32602"));
    CHECK(ask(&s, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"resources/list\"}", &d) && !strcmp(path_str(&d, "error", "code"), "-32601"));
    CHECK(ask(&s, "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"hello\",\"arguments\":[1]}}", &d) && !strcmp(path_str(&d, "error", "code"), "-32602"));
    CHECK(ask(&s, "{not json", &d) && !strcmp(path_str(&d, "error", "code"), "-32700"));
    CHECK(ask(&s, "{\"jsonrpc\":\"2.0\",\"id\":{\"x\":1},\"method\":\"ping\"}", &d) && !strcmp(path_str(&d, "error", "code"), "-32600"));
    // Batch: two requests + a notification → array of two replies.
    CHECK(ask(&s, "[{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"method\":\"x\"},{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"ping\"}]", &d));
    CHECK(json_kind(&d, 0) == JSON_ARRAY && d.nodes.data[0].count == 2);
    CHECK(ask(&s, "[]", &d) && !strcmp(path_str(&d, "error", "code"), "-32600"));
    json_free(&d);
    vec_free(&raw);
    // Direct calls (the hub's in-process path).
    CHECK(mcp_server_call(&CORE, "hello", "{\"name\":\"x\"}", 12, &r) && !strcmp(r.text.data, "hello x"));
    mcp_result_free(&r);
    CHECK(mcp_server_call(&CORE, "hello", nullptr, 0, &r) && !strcmp(r.text.data, "hello world"));
    mcp_result_free(&r);
    CHECK(!mcp_server_call(&CORE, "hello", "[]", 2, &r) && r.is_error);
    mcp_result_free(&r);
    CHECK(!mcp_server_call(&CORE, "missing", "{}", 2, &r) && r.is_error);
    mcp_result_free(&r);
}

namespace {

HANDLE open_pipe(const char* name8, bool overlapped) {
    wchar_t name[256];
    MultiByteToWideChar(CP_UTF8, 0, name8, -1, name, 256);
    for (u32 i = 0; i < 50; ++i) {
        HANDLE h = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                               (overlapped ? FILE_FLAG_OVERLAPPED : 0) | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr);
        if (h != INVALID_HANDLE_VALUE) return h;
        if (GetLastError() == ERROR_PIPE_BUSY) WaitNamedPipeW(name, 200);
        else Sleep(20);
    }
    return INVALID_HANDLE_VALUE;
}

bool write_str(HANDLE h, const char* s) {
    DWORD put = 0;
    return WriteFile(h, s, (DWORD)strlen(s), &put, nullptr) && put == strlen(s);
}

// Reads until `lines` newlines arrived (or timeout / EOF).
u32 read_lines(HANDLE h, Vec<char>* out, u32 lines, u32 timeout_ms = 5000) {
    const u64 end = GetTickCount64() + timeout_ms;
    u32 n = 0;
    for (u32 i = 0; i < out->count; ++i) n += out->data[i] == '\n';
    while (n < lines && GetTickCount64() < end) {
        DWORD avail = 0;
        if (!PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr)) break;
        if (!avail) {
            Sleep(5);
            continue;
        }
        char buf[4096];
        DWORD got = 0;
        if (!ReadFile(h, buf, avail < sizeof(buf) ? avail : sizeof(buf), &got, nullptr) || !got) break;
        buf_append(out, buf, got);
        for (DWORD i = 0; i < got; ++i) n += buf[i] == '\n';
    }
    return n;
}

}  // namespace

TEST(test_mcp_pipe_host, "net: mcp named-pipe host (name, concurrent clients, stop with clients connected)") {
    char name[256];
    PipeServerConfig cfg = {};
    cfg.prefix = "zc-test-mcp-";
    cfg.line_flags = LINES_SKIP_BLANK;
    McpPipeHost* h = mcp_pipe_host_start(&CORE, &cfg, name, sizeof(name));
    CHECK(h != nullptr);
    if (!h) return;
    char prefix[64];
    snprintf(prefix, sizeof(prefix), "\\\\.\\pipe\\zc-test-mcp-%lu-", GetCurrentProcessId());
    CHECKF(!strncmp(name, prefix, strlen(prefix)) && strlen(name) == strlen(prefix) + 32, "name %s", name);
    HANDLE a = open_pipe(name, false), b = open_pipe(name, false);
    CHECK(a != INVALID_HANDLE_VALUE && b != INVALID_HANDLE_VALUE);
    // Requests split across writes, two in one write, on two clients at once.
    CHECK(write_str(a, "{\"jsonrpc\":\"2.0\",\"id\":1,\"meth") && write_str(b, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n"));
    CHECK(write_str(a, "od\":\"tools/call\",\"params\":{\"name\":\"hello\",\"arguments\":{\"name\":\"pipe\"}}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n"));
    Vec<char> ra = {}, rb = {};
    CHECK(read_lines(a, &ra, 2) == 2 && read_lines(b, &rb, 1) == 1);
    CHECKF(strstr(ra.data, "hello pipe") && strstr(ra.data, "\"id\":2"), "%s", ra.data);
    CHECK(strstr(rb.data, "\"id\":7") != nullptr);
    Sleep(50);
    CHECK(mcp_pipe_host_clients(h) == 2);
    CloseHandle(b);
    // Stop while `a` is still connected: must not hang.
    const u64 t0 = GetTickCount64();
    mcp_pipe_host_stop(h);
    CHECK(GetTickCount64() - t0 < 10000);
    CloseHandle(a);
    vec_free(&ra);
    vec_free(&rb);
}

namespace {
struct RelayArg {
    HANDLE in, out, prd, pwr;
    int rc;
};
DWORD WINAPI relay_thread(void* p) {
    RelayArg* a = (RelayArg*)p;
    PipeBridgeOptions o = {};
    o.flush_method = "test/flush";
    o.flush_prefix = "test-flush-";
    o.flush_ms = 3000;
    a->rc = pipe_bridge_relay(a->in, a->out, a->prd, a->pwr, &o);
    return 0;
}
}  // namespace

TEST(test_mcp_bridge_host, "net: bridge relay to the mcp pipe host (flush on stdin end)") {
    char name[256];
    PipeServerConfig cfg = {};
    cfg.prefix = "zc-test-mcp-";
    McpPipeHost* h = mcp_pipe_host_start(&CORE, &cfg, name, sizeof(name));
    if (!h) {
        CHECK(h != nullptr);
        return;
    }
    HANDLE pipe = open_pipe(name, true);
    HANDLE in_r, in_w, out_r, out_w;
    CreatePipe(&in_r, &in_w, nullptr, 0);
    CreatePipe(&out_r, &out_w, nullptr, 0);
    RelayArg a = { in_r, out_w, pipe, pipe, -1 };
    HANDLE t = CreateThread(nullptr, 0, relay_thread, &a, 0, nullptr);
    // The second request has no trailing newline: the bridge separates it from its flush request.
    CHECK(write_str(in_w, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"hello\"}}\n"));
    CHECK(write_str(in_w, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}"));
    CloseHandle(in_w);      // stdin ends: replies still arrive, then the relay ends
    const bool joined = t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0;
    CHECK(joined);
    if (!joined) {
        mcp_pipe_host_stop(h);
        h = nullptr;
        CloseHandle(out_r);
        out_r = nullptr;
        if (t) WaitForSingleObject(t, INFINITE);
    }
    if (t) CloseHandle(t);
    CloseHandle(out_w);
    Vec<char> out = {};
    if (out_r) read_lines(out_r, &out, 10, 500);
    CHECKF(out.count && strstr(out.data, "hello world") && strstr(out.data, "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n"), "%s",
           out.data ? out.data : "");
    CHECK(out.count && !strstr(out.data, "flush"));
    CHECK(a.rc == 0);
    vec_free(&out);
    CloseHandle(in_r);
    if (out_r) CloseHandle(out_r);
    CloseHandle(pipe);
    if (h) mcp_pipe_host_stop(h);
}

TEST(test_mcp_bridge_bytes, "net: bridge relay is byte-exact and ends when the pipe side closes") {
    HANDLE in_r, in_w, out_r, out_w, up_r, up_w, down_r, down_w;    // up: relay → "server", down: "server" → relay
    CreatePipe(&in_r, &in_w, nullptr, 0);
    CreatePipe(&out_r, &out_w, nullptr, 0);
    CreatePipe(&up_r, &up_w, nullptr, 0);
    CreatePipe(&down_r, &down_w, nullptr, 0);
    RelayArg a = { in_r, out_w, down_r, up_w, -1 };
    HANDLE t = CreateThread(nullptr, 0, relay_thread, &a, 0, nullptr);
    const char up_data[] = "partial line without newline \xC3\xA9 \x01\x02";
    const char down_data[] = "{\"jsonrpc\":\"2.0\",\"method\":\"x\"}\nno newline at the end \xFF";
    CHECK(write_str(in_w, up_data));
    DWORD put = 0;
    WriteFile(down_w, down_data, sizeof(down_data) - 1, &put, nullptr);
    char buf[256];
    DWORD got = 0, total = 0;
    while (total < sizeof(up_data) - 1 && ReadFile(up_r, buf + total, sizeof(buf) - total, &got, nullptr) && got) total += got;
    CHECK(total == sizeof(up_data) - 1 && !memcmp(buf, up_data, total));
    total = 0;
    while (total < sizeof(down_data) - 1 && ReadFile(out_r, buf + total, sizeof(buf) - total, &got, nullptr) && got) total += got;
    CHECK(total == sizeof(down_data) - 1 && !memcmp(buf, down_data, total));
    // The server side goes away while stdin stays open: the relay must still end.
    CloseHandle(down_w);
    const bool joined = t && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0;
    CHECK(joined);
    if (!joined) {
        CloseHandle(in_w);
        in_w = nullptr;
        CloseHandle(out_r);
        out_r = nullptr;
        CloseHandle(up_r);
        up_r = nullptr;
        if (t) WaitForSingleObject(t, INFINITE);
    }
    if (t) CloseHandle(t);
    CHECK(a.rc == 0);
    const HANDLE rest[] = { in_r, in_w, out_r, out_w, up_r, up_w, down_r };
    for (HANDLE x : rest)
        if (x) CloseHandle(x);
    // Not a pipe name.
    char err[200];
    u32 code = 0;
    CHECK(pipe_bridge(nullptr, nullptr, "not-a-pipe", 0, nullptr, nullptr, err, sizeof(err), &code) == 1);
    CHECK(code == ERROR_INVALID_NAME && err[0]);
}
