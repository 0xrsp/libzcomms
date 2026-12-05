// MCP server core options that keep peregrine's behaviour (legacy only, title, idempotentHint, table-driven tools with
// structuredContent, no text cap), the caller notification, mcp_serve_lines, and a peregrine-style pipe host + bridge.
#include "zc/mcp_server.h"
#include "zc/test.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

struct Cmd {
    const char* name;
    bool json_out;
};

// One function for every tool: `tool->data` says which command (peregrine's command table through an adapter).
void run_cmd(void*, const McpToolDef* tool, const JsonDoc* a, u32 obj, McpToolResult* out) {
    const Cmd* c = (const Cmd*)tool->data;
    if (c->json_out) {
        buf_printf(&out->structured, "{\"cmd\":\"%s\",\"n\":%u}", c->name, json_get(a, obj, "n") != JSON_NONE ? 1u : 0u);
        buf_append(&out->text, out->structured.data, out->structured.count);
    } else if (!strcmp(c->name, "big")) {
        for (u32 i = 0; i < 1500; ++i) {
            char line[1024];
            memset(line, 'a' + (char)(i % 26), sizeof(line) - 1);
            line[sizeof(line) - 1] = '\n';
            mcp_result_text(out, line, sizeof(line));
        }
    } else {
        mcp_result_printf(out, "ran %s caller=%s", c->name, mcp_call_ctx().caller);
    }
}

const Cmd CMDS[] = { { "info", false }, { "info_json", true }, { "big", false } };
const McpToolDef TOOLS[] = {
    { "info", "Info", "{\"type\":\"object\",\"properties\":{\"n\":{\"type\":\"integer\",\"minimum\":0}},\"additionalProperties\":false}",
      nullptr, MCP_TOOL_READONLY | MCP_TOOL_IDEMPOTENT, run_cmd, &CMDS[0] },
    { "info_json", "Info as JSON", nullptr, nullptr, MCP_TOOL_READONLY | MCP_TOOL_IDEMPOTENT, run_cmd, &CMDS[1] },
    { "big", "Lots of text", nullptr, nullptr, MCP_TOOL_DESTRUCTIVE, run_cmd, &CMDS[2] },
};
const McpServerCore LEGACY = { "legacy", "0.3.0", "Call info.", TOOLS, 3, nullptr, "Legacy server", MCP_SERVER_LEGACY_ONLY | MCP_SERVER_IDEMPOTENT_HINT,
                               "test/caller", MCP_RESULT_TEXT_UNLIMITED };
const McpServerCore CAPPED = { "capped", "1", nullptr, TOOLS, 3, nullptr };

bool ask(const McpServerCore* core, McpServerSession* s, const char* msg, JsonDoc* d, Vec<char>* raw = nullptr) {
    Vec<char> out = {};
    mcp_server_handle(core, s, msg, (u32)strlen(msg), &out);
    json_free(d);
    *d = {};
    const bool ok = out.count && json_parse(d, out.data, out.count);
    if (raw) {
        raw->count = 0;
        if (out.count) buf_append(raw, out.data, out.count);
    }
    vec_free(&out);
    return ok;
}

const char* at(const JsonDoc* d, const char* a, const char* b = nullptr, const char* c = nullptr) {
    u32 n = json_get(d, 0, a);
    if (b) n = json_get(d, n, b);
    if (c) n = json_get(d, n, c);
    return json_str(d, n);
}

}  // namespace

TEST(test_mcp_legacy_core, "net: mcp core legacy-only options (title, idempotentHint, structuredContent, no cap)") {
    McpServerSession s = {};
    JsonDoc d = {};
    Vec<char> raw = {};
    CHECK(ask(&LEGACY, &s, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2026-07-28\",\"clientInfo\":{\"name\":\"c\"}}}", &d, &raw));
    CHECKF(!strcmp(at(&d, "result", "protocolVersion"), "2025-11-25"), "%s", raw.data);
    CHECK(strstr(raw.data, "\"serverInfo\":{\"name\":\"legacy\",\"title\":\"Legacy server\",\"version\":\"0.3.0\"}") != nullptr);
    // server/discover doesn't exist; _meta protocolVersion is ignored (no -32022, no modern fields).
    CHECK(ask(&LEGACY, &s, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}", &d));
    CHECK(!strcmp(at(&d, "error", "code"), "-32601"));
    CHECK(ask(&LEGACY, &s, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"1999-01-01\"}}}", &d, &raw));
    CHECKF(!strcmp(raw.data, "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{}}\n"), "%s", raw.data);
    // tools/list: idempotentHint between destructiveHint and openWorldHint; same object as mcp_server_tools_json.
    CHECK(ask(&LEGACY, &s, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\"}", &d, &raw));
    CHECK(strstr(raw.data, "\"annotations\":{\"readOnlyHint\":true,\"destructiveHint\":false,\"idempotentHint\":true,\"openWorldHint\":false}"));
    CHECK(strstr(raw.data, "\"name\":\"big\"") && strstr(raw.data, "\"destructiveHint\":true,\"idempotentHint\":false"));
    Vec<char> tools = {};
    mcp_server_tools_json(&LEGACY, &tools);
    CHECK(tools.count && strstr(raw.data, tools.data));
    vec_free(&tools);
    // structuredContent between content and isError.
    CHECK(ask(&LEGACY, &s, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"info_json\",\"arguments\":{\"n\":1}}}", &d, &raw));
    CHECKF(strstr(raw.data, "\"structuredContent\":{\"cmd\":\"info_json\",\"n\":1},\"isError\":false}"), "%s", raw.data);
    // No text cap (peregrine caps its own text); the default core cuts at MCP_RESULT_TEXT_MAX.
    McpToolResult r = {};
    r.text_max = MCP_RESULT_TEXT_UNLIMITED;      // the client side reads it all
    CHECK(ask(&LEGACY, &s, "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"big\"}}", &d));
    mcp_result_from_json(&d, json_get(&d, 0, "result"), &r);
    CHECKF(r.text.count == 1500 * 1024 - 0 && !strstr(r.text.data, "truncated"), "%u", r.text.count);
    mcp_result_free(&r);
    McpServerSession s2 = {};
    CHECK(ask(&CAPPED, &s2, "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"big\"}}", &d));
    r = {};
    r.text_max = MCP_RESULT_TEXT_UNLIMITED;      // the client side reads it all
    mcp_result_from_json(&d, json_get(&d, 0, "result"), &r);
    CHECKF(r.text.count < 1100 * 1024 && strstr(r.text.data, "truncated at 1048576 bytes"), "%u", r.text.count);
    mcp_result_free(&r);
    json_free(&d);
    vec_free(&raw);
}

TEST(test_mcp_caller, "net: mcp caller notification and call context") {
    McpServerSession s = {};
    JsonDoc d = {};
    // Malformed tokens are ignored; the first valid one wins.
    CHECK(!ask(&LEGACY, &s, "{\"jsonrpc\":\"2.0\",\"method\":\"test/caller\",\"params\":{\"token\":\"XYZ\"}}", &d));
    CHECK(!s.caller[0]);
    CHECK(!ask(&LEGACY, &s, "{\"jsonrpc\":\"2.0\",\"method\":\"test/caller\",\"params\":{\"token\":\"00ff\"}}", &d));
    CHECK(!ask(&LEGACY, &s, "{\"jsonrpc\":\"2.0\",\"method\":\"test/caller\",\"params\":{\"token\":\"abcd\"}}", &d));
    CHECK(!strcmp(s.caller, "00ff"));
    CHECK(ask(&LEGACY, &s, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"info\"}}", &d));
    McpToolResult r = {};
    mcp_result_from_json(&d, json_get(&d, 0, "result"), &r);
    CHECKF(!strcmp(r.text.data, "ran info caller=00ff"), "%s", r.text.data);
    mcp_result_free(&r);
    CHECK(!strcmp(mcp_call_ctx().caller, ""));        // restored after the call
    // A core without caller_method ignores the notification.
    McpServerSession s2 = {};
    CHECK(!ask(&CAPPED, &s2, "{\"jsonrpc\":\"2.0\",\"method\":\"test/caller\",\"params\":{\"token\":\"00ff\"}}", &d));
    CHECK(!s2.caller[0]);
    // In-process caller context.
    McpCallCtx ctx = { "beef", nullptr };
    mcp_call_ctx_set(&ctx);
    CHECK(mcp_server_call(&CAPPED, "info", "{}", 2, &r) && !strcmp(r.text.data, "ran info caller=beef"));
    mcp_result_free(&r);
    mcp_call_ctx_set(nullptr);
    CHECK(mcp_caller_token_ok("0123456789abcdef") && !mcp_caller_token_ok("") && !mcp_caller_token_ok("ABC"));
    // No session: still answered.
    CHECK(ask(&CAPPED, nullptr, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"initialize\",\"params\":{}}", &d));
    CHECK(!strcmp(at(&d, "result", "serverInfo", "name"), "capped"));
    json_free(&d);
}

TEST(test_mcp_serve_lines, "net: mcp_serve_lines over stdio-like handles") {
    HANDLE in_r, in_w, out_r, out_w;
    CreatePipe(&in_r, &in_w, nullptr, 0);
    CreatePipe(&out_r, &out_w, nullptr, 0);
    const char* script = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n\n   \n"
                         "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
                         "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}";       // last line unterminated
    write_all(in_w, script, (u32)strlen(script));
    CloseHandle(in_w);
    mcp_serve_lines(&CAPPED, in_r, out_w);
    CloseHandle(out_w);
    char buf[512];
    DWORD n = 0, total = 0;
    while (total < sizeof(buf) - 1 && ReadFile(out_r, buf + total, sizeof(buf) - 1 - total, &n, nullptr) && n) total += n;
    buf[total] = 0;
    CHECKF(!strcmp(buf, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n"), "%s", buf);
    CloseHandle(in_r);
    CloseHandle(out_r);
}

// peregrine's setup: pid-named pipe, requests run through a dispatch hook, read_lines-style framing, and the bridge
// with an unbounded flush wait and a strict owner check.
namespace {
volatile LONG s_dispatched;
void count_dispatch(void*, const PipeServer*, PipeJobFn fn, void* job) {
    InterlockedIncrement(&s_dispatched);
    fn(job);
}
}  // namespace

TEST(test_mcp_pipe_peregrine, "net: mcp pipe host + bridge, peregrine settings") {
    InterlockedExchange(&s_dispatched, 0);
    PipeServerConfig cfg = {};
    cfg.prefix = "zc-test-pg-mcp-";
    cfg.flags = PIPE_SERVER_PID_NAME | PIPE_SERVER_RUN_LAST_LINE;
    cfg.line_flags = LINES_TRUNCATE_LONG;
    cfg.dispatch = count_dispatch;
    char name[256], err[256];
    McpPipeHost* h = mcp_pipe_host_start(&LEGACY, &cfg, name, sizeof(name), err, sizeof(err));
    CHECKF(h != nullptr, "%s", err);
    if (!h) return;
    char found[256];
    char mine[64];
    snprintf(mine, sizeof(mine), "zc-test-pg-mcp-%lu", GetCurrentProcessId());
    CHECK(pipe_find(mine, found, sizeof(found), true) && !strcmp(found, name));
    HANDLE in_r, in_w, out_r, out_w;
    CreatePipe(&in_r, &in_w, nullptr, 0);
    CreatePipe(&out_r, &out_w, nullptr, 0);
    const char* script =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}\n"
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"info\",\"arguments\":{}}}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n";
    write_all(in_w, script, (u32)strlen(script));
    CloseHandle(in_w);
    PipeBridgeOptions o = { "pg/flush", "pg-flush-", PIPE_WAIT_FOREVER };
    CHECK(pipe_bridge(in_r, out_w, name, PIPE_CONNECT_OWNER_USER_ONLY, nullptr, &o, err, sizeof(err)) == 0);
    CloseHandle(out_w);
    Vec<char> out = {};
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(out_r, buf, sizeof(buf), &n, nullptr) && n) buf_append(&out, buf, n);
    u32 lines = 0;
    for (u32 i = 0; i < out.count; ++i) lines += out.data[i] == '\n';
    CHECKF(lines == 3 && strstr(out.data, "ran info") && !strstr(out.data, "pg-flush"), "%u lines: %s", lines, out.data ? out.data : "");
    CHECK(s_dispatched >= 5);        // 4 lines + the flush request (+ pipe_find's probe sends nothing)
    CloseHandle(in_r);
    CloseHandle(out_r);
    vec_free(&out);
    mcp_pipe_host_stop(h);
}
