// Fuzz tests of the net area's live I/O: the MCP core in-process (mutated JSON-RPC, reply invariants), the pipe
// server's framing against a reference model (random bytes in random chunks, disconnects mid-line), the MCP pipe host
// with garbage between well-formed requests, and the HTTP client against a raw socket server answering with mutated
// responses (and with mutated requests). Invariants: no crash / hang (FuzzWatchdog), every error is reported cleanly,
// the servers keep serving well-formed clients afterwards.
#include "fuzz.h"
#include "zc/http.h"
#include "zc/json.h"
#include "zc/jsonrpc.h"
#include "zc/mcp_server.h"
#include "zc/pipe.h"
#include "zc/str.h"
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

// Raw HTTP server of test_net_io_more.cpp.
struct NioRawServer;
typedef bool (*NioServeFn)(void* user, NioRawServer* srv, SOCKET s, const char* req, u32 len);
NioRawServer* nio_raw_start(NioServeFn fn, void* user);
u16 nio_raw_port(const NioRawServer* srv);
u32 nio_raw_accepted(const NioRawServer* srv);
void nio_raw_stop(NioRawServer* srv);
bool nio_send(SOCKET s, const void* p, u32 n);

namespace {

// ---- MCP core ------------------------------------------------------------------------------------------------------

// Echoes arguments.text (raw, NULs included) and the whole arguments object as structuredContent.
void fz_echo(void*, const JsonDoc* a, u32 obj, McpToolResult* out) {
    const JsonNode* n = json_node(a, json_get(a, obj, "text"));
    if (n && n->kind == JSON_STRING) mcp_result_text(out, a->strs.data + n->str, n->len);
    JsonWriter w;
    jw_init(&w, &out->structured);
    jrpc_write_value(&w, a, obj);
}
void fz_fail(void*, const JsonDoc*, u32, McpToolResult* out) { mcp_result_error(out, "failed"); }
void fz_big(void*, const JsonDoc*, u32, McpToolResult* out) {
    for (u32 i = 0; i < 40; ++i) mcp_result_text(out, "0123456789", 10);
}

const McpToolDef FZ_TOOLS[] = {
    { "echo", "Echo", "{\"type\":\"object\"}", fz_echo, MCP_TOOL_READONLY },
    { "fail", "Fail", nullptr, fz_fail, MCP_TOOL_DESTRUCTIVE },
    { "big", "Big", "{bad", fz_big, MCP_TOOL_IDEMPOTENT },
    { "nofn", "None", nullptr, nullptr, 0 },
};
const McpServerCore FZ_CORES[] = {
    { "fz", "1", "inst", FZ_TOOLS, ARRAY_COUNT(FZ_TOOLS), nullptr, nullptr, 0, "fz/caller", 0 },
    { "fz", "1", nullptr, FZ_TOOLS, ARRAY_COUNT(FZ_TOOLS), nullptr, "Title", MCP_SERVER_LEGACY_ONLY | MCP_SERVER_IDEMPOTENT_HINT,
      nullptr, 100 },
};

const char* const RPC_SEEDS[] = {
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}",
    "{\"jsonrpc\":\"2.0\",\"id\":\"s\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"clientInfo\":{\"name\":\"c\"}}}",
    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}",
    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"text\":\"hi\\u0000\\n\",\"n\":[1,{\"a\":null}]}}}",
    "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"fail\",\"arguments\":{}}}",
    "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"big\"}}",
    "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}",
    "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"},\"arguments\":{\"text\":\"m\"}}}",
    "[{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"method\":\"x\"},{\"id\":9,\"result\":{}}]",
    "{\"jsonrpc\":\"2.0\",\"method\":\"fz/caller\",\"params\":{\"token\":\"0a1b\"}}",
    "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"nofn\",\"arguments\":null}}",
};

const char* const RPC_DICT[] = {
    "{", "}", "[", "]", ",", ":", "\"", "\\", "\\u0000", "\\ud800", "\\udc00", "\\u2028", "\\\"", "null", "true", "false",
    "\"jsonrpc\":\"2.0\",", "\"id\":", "\"id\":null,", "\"id\":\"x\",", "\"method\":", "\"params\":", "\"params\":{},",
    "\"tools/call\"", "\"tools/list\"", "\"initialize\"", "\"ping\"", "\"server/discover\"", "\"notifications/initialized\"",
    "\"name\":\"echo\"", "\"name\":\"nofn\"", "\"arguments\":", "\"text\":", "\"result\":", "\"error\":",
    "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}", "\"io.modelcontextprotocol/protocolVersion\"",
    "\"protocolVersion\":", "\"2025-11-25\"", "\"clientInfo\":{\"name\":", "\"fz/caller\"", "\"token\":\"ff\"",
    "{\"id\":1,\"method\":\"ping\"}", "[[[[[[[[", "]]]]]]]]", " ", "\t", "\r", "\n", "\xC3\xA9", "\xF0\x9F\x98\x80", "\xED\xA0\x80",
};

u32 trimmed_len(const char* p, u32 len) {
    while (len && (p[len - 1] == '\r' || p[len - 1] == ' ' || p[len - 1] == '\t' || p[len - 1] == '\n')) --len;
    return len;
}

// One reply object of the envelope: "jsonrpc":"2.0", an id, exactly one of result / error (code + message).
bool envelope_ok(const JsonDoc* d, u32 o) {
    if (json_kind(d, o) != JSON_OBJECT || strcmp(json_str(d, json_get(d, o, "jsonrpc")), "2.0")) return false;
    if (json_get(d, o, "id") == JSON_NONE) return false;
    const u32 res = json_get(d, o, "result"), err = json_get(d, o, "error");
    if ((res == JSON_NONE) == (err == JSON_NONE)) return false;
    if (res != JSON_NONE) return json_kind(d, res) == JSON_OBJECT;
    return json_kind(d, json_get(d, err, "code")) == JSON_NUMBER && json_kind(d, json_get(d, err, "message")) == JSON_STRING;
}

// Checks the reply in out[start..) for the message in[0..len). Returns false (after reporting) on a violation.
bool check_mcp_reply(const char* in, u32 len, const Vec<char>* out, u32 start, u32 it) {
    const u32 tl = trimmed_len(in, len);
    const u32 n = out->count - start;
    const char* r = out->data ? out->data + start : "";
    if (!tl) {
        FUZZ_CHECK(n == 0, it, in, len);
        return n == 0;
    }
    bool ok = true;
    JsonDoc rd = {};
    if (n) {
        ok = r[n - 1] == '\n' && !memchr(r, '\n', n - 1) && !memchr(r, '\r', n);
        FUZZ_CHECK(ok, it, in, len);
        const bool parsed = json_parse(&rd, r, n);
        FUZZ_CHECK(parsed, it, in, len);
        ok = ok && parsed;
        if (parsed) {
            bool env = true;
            if (json_kind(&rd, 0) == JSON_ARRAY) {
                env = json_node(&rd, 0)->count > 0;
                for (u32 c = json_node(&rd, 0)->first; c != JSON_NONE; c = json_node(&rd, c)->next) env = env && envelope_ok(&rd, c);
            } else {
                env = envelope_ok(&rd, 0);
            }
            FUZZ_CHECK(env, it, in, len);
            if (!env) fprintf(stderr, "  reply: %.*s\n", (int)(n < 400 ? n : 400), r);
            ok = ok && env;
        }
    }
    // What the request itself says about the reply.
    JsonDoc qd = {};
    if (tl > JRPC_MAX_MESSAGE || !json_parse(&qd, in, tl)) {
        const bool parse_err = n && json_kind(&rd, 0) == JSON_OBJECT &&
                               json_node(&rd, json_get(&rd, json_get(&rd, 0, "error"), "code")) &&
                               json_node(&rd, json_get(&rd, json_get(&rd, 0, "error"), "code"))->num == (f64)JRPC_PARSE_ERROR;
        FUZZ_CHECK(parse_err, it, in, len);
        ok = ok && parse_err;
    } else if (json_kind(&qd, 0) == JSON_OBJECT && json_kind(&qd, json_get(&qd, 0, "method")) == JSON_STRING) {
        const u32 id = json_get(&qd, 0, "id");
        const bool notification = id == JSON_NONE || json_kind(&qd, id) == JSON_NULL;
        JrpcId rid;
        if (notification) {
            FUZZ_CHECK(n == 0, it, in, len);
            ok = ok && n == 0;
        } else if (jrpc_id_from(&qd, id, &rid)) {
            // The id comes back as the writer encodes it (invalid UTF-8 in a string id becomes U+FFFD).
            Vec<char> idj = {};
            JsonWriter w;
            jw_init(&w, &idj);
            jrpc_write_id(&w, &rid);
            JsonDoc idd = {};
            const bool same = n && json_kind(&rd, 0) == JSON_OBJECT && json_parse(&idd, idj.data, idj.count) &&
                              !strcmp(json_str(&rd, json_get(&rd, 0, "id")), json_str(&idd, 0));
            json_free(&idd);
            vec_free(&idj);
            FUZZ_CHECK(same, it, in, len);
            ok = ok && same;
        }
    }
    json_free(&qd);
    json_free(&rd);
    return ok;
}

}  // namespace

TEST(test_fuzz_mcp_handle, "fuzz: mcp handle in-process (mutated JSON-RPC, one valid reply line or none)") {
    FuzzWatchdog wd(60);
    FuzzRng r = fuzz_rng("fuzz: mcp handle");
    constexpr u32 CAP = 4096;
    u8 buf[CAP];
    McpServerSession sessions[2] = {};
    Vec<char> out = {};
    u32 failures = 0;
    for (u32 it = 0, n = fuzz_iters(40000); it < n && failures < 5; ++it) {
        u32 len;
        if (fuzz_chance(&r, 20)) {                  // pure noise
            len = fuzz_below(&r, 200);
            if (fuzz_chance(&r, 2)) fuzz_bytes(&r, buf, len);
            else fuzz_bytes_from(&r, buf, len, "{}[]\",:0123456789.eE+-truefalsnul \\\n\t\r");
        } else {
            const char* seed = RPC_SEEDS[fuzz_below(&r, ARRAY_COUNT(RPC_SEEDS))];
            len = (u32)strlen(seed);
            memcpy(buf, seed, len);
            len = fuzz_mutate(&r, buf, len, CAP, RPC_DICT, ARRAY_COUNT(RPC_DICT), 6);
        }
        const u32 core = fuzz_below(&r, 2);
        McpServerSession* s = fuzz_chance(&r, 8) ? nullptr : &sessions[core];
        if (fuzz_chance(&r, 50)) sessions[core] = {};
        out.count = 0;
        u32 start = 0;
        if (fuzz_chance(&r, 4)) {                   // appending to a buffer that already holds data
            buf_append(&out, "keep\n", 5);
            start = 5;
        }
        mcp_server_handle(&FZ_CORES[core], s, (const char*)buf, len, &out);
        if (start) FUZZ_CHECK(!memcmp(out.data, "keep\n", 5), it, buf, len);
        if (!check_mcp_reply((const char*)buf, len, &out, start, it)) ++failures;
        if (s) {
            FUZZ_CHECK(memchr(s->protocol, 0, sizeof(s->protocol)) && memchr(s->client, 0, sizeof(s->client)) &&
                           memchr(s->caller, 0, sizeof(s->caller)),
                       it, buf, len);
            FUZZ_CHECK(!s->caller[0] || mcp_caller_token_ok(s->caller), it, buf, len);
        }
    }
    CHECK(!strcmp(mcp_call_ctx().caller, ""));      // never left set by a call
    vec_free(&out);
}

TEST(test_fuzz_mcp_call, "fuzz: mcp server call in-process (mutated arguments)") {
    FuzzWatchdog wd(60);
    FuzzRng r = fuzz_rng("fuzz: mcp call");
    const char* const seeds[] = { "{}", "{\"text\":\"abc\"}", "{\"text\":\"\\u0000x\",\"k\":[1,2,{\"z\":null}]}", "[]", "null", " { } " };
    constexpr u32 CAP = 1024;
    u8 buf[CAP];
    for (u32 it = 0, n = fuzz_iters(20000); it < n; ++it) {
        const char* seed = seeds[fuzz_below(&r, ARRAY_COUNT(seeds))];
        u32 len = (u32)strlen(seed);
        memcpy(buf, seed, len);
        len = fuzz_mutate(&r, buf, len, CAP, RPC_DICT, ARRAY_COUNT(RPC_DICT), 4);
        const char* tool = FZ_TOOLS[fuzz_below(&r, ARRAY_COUNT(FZ_TOOLS))].name;
        McpToolResult res = {};
        const bool ok = mcp_server_call(&FZ_CORES[fuzz_below(&r, 2)], tool, (const char*)buf, len, &res);
        JsonDoc d = {};
        const bool obj = !len || (json_parse(&d, (const char*)buf, len) && json_kind(&d, 0) == JSON_OBJECT);
        json_free(&d);
        FUZZ_CHECK(ok == obj, it, buf, len);
        FUZZ_CHECK(res.text.data && res.text.data[res.text.count] == 0, it, buf, len);
        FUZZ_CHECK(ok || res.is_error, it, buf, len);
        // The echo tool's structuredContent is the arguments re-serialized: valid JSON, one line.
        if (ok && res.structured.count) {
            JsonDoc sd = {};
            FUZZ_CHECK(json_parse(&sd, res.structured.data, res.structured.count) && json_kind(&sd, 0) == JSON_OBJECT, it, buf, len);
            FUZZ_CHECK(!memchr(res.structured.data, '\n', res.structured.count), it, buf, len);
            json_free(&sd);
        }
        mcp_result_free(&res);
    }
}

// ---- pipe server framing vs a reference model ----------------------------------------------------------------------

namespace {

struct FzEcho {
    volatile LONG lines, disconnects;
    HANDLE disc_ev;         // auto-reset: set by every disconnect
};
void fz_line(void* user, void*, const char* line, u32 len, Vec<char>* reply) {
    InterlockedIncrement(&((FzEcho*)user)->lines);
    buf_append(reply, "[", 1);
    buf_append(reply, line, len);
    buf_append(reply, "]\n", 2);
}
void fz_disc(void* user, void*) {
    FzEcho* e = (FzEcho*)user;
    InterlockedIncrement(&e->disconnects);
    SetEvent(e->disc_ev);
}

// LineSplitter's rules for one raw line (bytes between newlines): appends the echo reply, returns whether one is sent.
bool model_line(const u8* p, u32 n, u32 flags, u32 max, Vec<char>* want) {
    if (!max) max = LINES_MAX_DEFAULT;
    if (n > max) {
        if (!(flags & LINES_TRUNCATE_LONG)) return false;
        n = max;
    }
    if (n && p[n - 1] == '\r') --n;
    u32 s = 0;
    if (flags & LINES_SKIP_BLANK) {
        while (s < n && (p[s] == ' ' || p[s] == '\t')) ++s;
        if (s == n) return false;
    }
    buf_append(want, "[", 1);
    buf_append(want, (const char*)p + s, n - s);
    buf_append(want, "]\n", 2);
    return true;
}

// Replies the server must send for `in` (complete lines; the unterminated tail too when run_last).
u32 model(const u8* in, u32 len, u32 flags, u32 max, bool run_last, Vec<char>* want) {
    u32 lines = 0, at = 0;
    for (u32 i = 0; i < len; ++i) {
        if (in[i] != '\n') continue;
        lines += model_line(in + at, i - at, flags, max, want);
        at = i + 1;
    }
    if (run_last && at < len) lines += model_line(in + at, len - at, flags, max, want);
    return lines;
}

HANDLE fz_connect(const char* name) {
    char err[256];
    for (u32 i = 0; i < 100; ++i) {
        HANDLE h = (HANDLE)pipe_connect(name, 0, err, sizeof(err));
        if (h) return h;
        Sleep(5);
    }
    return nullptr;
}

bool fz_read_until(HANDLE h, HANDLE ev, Vec<char>* out, u32 want_bytes, u32 timeout_ms) {
    const u64 end = GetTickCount64() + timeout_ms;
    char b[8192];
    while (out->count < want_bytes) {
        const u64 now = GetTickCount64();
        u32 got = 0;
        if (now >= end || !pipe_io(h, b, sizeof(b), false, ev, &got, (u32)(end - now))) return false;
        buf_append(out, b, got);
    }
    return true;
}

}  // namespace

TEST(test_fuzz_pipe_framing, "fuzz: pipe server framing matches the line model (random bytes, chunking, disconnects)") {
    FuzzWatchdog wd(90);
    FuzzRng r = fuzz_rng("fuzz: pipe framing");
    struct Cfg {
        u32 line_flags, max, server_flags;
    };
    const Cfg cfgs[] = { { 0, 24, 0 }, { LINES_TRUNCATE_LONG, 24, PIPE_SERVER_RUN_LAST_LINE }, { LINES_SKIP_BLANK, 0, PIPE_SERVER_RUN_LAST_LINE },
                         { LINES_SKIP_BLANK | LINES_TRUNCATE_LONG, 5, 0 } };
    FzEcho echo[ARRAY_COUNT(cfgs)] = {};
    PipeServer* servers[ARRAY_COUNT(cfgs)] = {};
    char names[ARRAY_COUNT(cfgs)][256];
    for (u32 i = 0; i < ARRAY_COUNT(cfgs); ++i) {
        echo[i].disc_ev = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        PipeServerConfig c = {};
        c.prefix = "zc-fz-frame-";
        c.user = &echo[i];
        c.on_line = fz_line;
        c.on_disconnect = fz_disc;
        c.line_flags = cfgs[i].line_flags;
        c.max_line = cfgs[i].max;
        c.flags = cfgs[i].server_flags;
        servers[i] = pipe_server_start(&c, names[i], sizeof(names[i]));
        CHECK(servers[i] != nullptr);
        if (!servers[i]) {
            for (u32 j = 0; j <= i; ++j) {
                if (servers[j]) pipe_server_stop(servers[j]);
                if (echo[j].disc_ev) CloseHandle(echo[j].disc_ev);
            }
            return;
        }
    }
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    constexpr u32 CAP = 2048;
    u8 in[CAP + 8];
    Vec<char> want = {}, got = {};
    u32 failures = 0;
    for (u32 it = 0, n = fuzz_iters(600); it < n && failures < 3; ++it) {
        const u32 ci = fuzz_below(&r, ARRAY_COUNT(cfgs));
        const Cfg& cf = cfgs[ci];
        u32 len = fuzz_below(&r, CAP);
        if (fuzz_chance(&r, 3)) fuzz_bytes(&r, in, len);
        else fuzz_bytes_from(&r, in, len, "ab \t\r\n\n\n\r\x01\xFF{}");
        const bool hang_up = fuzz_chance(&r, 4);    // leave mid-line instead of finishing with a newline
        if (!hang_up) in[len++] = '\n';
        const LONG lines0 = echo[ci].lines, disc0 = echo[ci].disconnects;
        want.count = got.count = 0;
        // Replies to the complete lines are read before leaving (a reply to a client that left fails its write and
        // ends that client: its later lines are skipped). The unterminated tail runs (with RUN_LAST_LINE) after we left.
        u32 want_lines = model(in, len, cf.line_flags, cf.max, false, &want);
        if (hang_up && (cf.server_flags & PIPE_SERVER_RUN_LAST_LINE)) {
            Vec<char> tail = {};
            u32 at = len;
            while (at && in[at - 1] != '\n') --at;
            if (at < len) want_lines += model_line(in + at, len - at, cf.line_flags, cf.max, &tail);
            vec_free(&tail);
        }
        ResetEvent(echo[ci].disc_ev);
        HANDLE h = fz_connect(names[ci]);
        FUZZ_CHECK(h != nullptr, it, in, len);
        if (!h) break;
        bool ok = true;
        for (u32 at = 0; ok && at < len;) {         // random write sizes: lines split across reads
            const u32 k = 1 + fuzz_below(&r, fuzz_chance(&r, 3) ? 8 : 600);
            const u32 put = at + k > len ? len - at : k;
            ok = pipe_write_all(h, (const char*)in + at, put, ev, 5000);
            at += put;
        }
        FUZZ_CHECK(ok, it, in, len);
        {
            ok = fz_read_until(h, ev, &got, want.count, 5000) && got.count == want.count && !memcmp(got.data, want.data, want.count);
            FUZZ_CHECK(ok, it, in, len);
            if (!ok) fprintf(stderr, "  config %u: got %u bytes, want %u\n", ci, got.count, want.count);
        }
        CloseHandle(h);
        const u64 disc_end = GetTickCount64() + 5000;
        while (echo[ci].disconnects < disc0 + 1) {
            const u64 now = GetTickCount64();
            if (now >= disc_end) break;
            WaitForSingleObject(echo[ci].disc_ev, (DWORD)(disc_end - now));
        }
        const LONG handled = echo[ci].lines - lines0;
        FUZZ_CHECK(echo[ci].disconnects == disc0 + 1 && handled == (LONG)want_lines, it, in, len);
        if (handled != (LONG)want_lines) fprintf(stderr, "  config %u: %ld lines handled, model %u\n", ci, handled, want_lines);
        if (!ok || handled != (LONG)want_lines) ++failures;
    }
    for (u32 i = 0; i < ARRAY_COUNT(cfgs); ++i) {
        const u64 end = GetTickCount64() + 5000;       // the last client thread may still be finishing
        while (pipe_server_clients(servers[i]) && GetTickCount64() < end) Sleep(1);
        CHECK(pipe_server_clients(servers[i]) == 0);
        pipe_server_stop(servers[i]);
        CloseHandle(echo[i].disc_ev);
    }
    vec_free(&want);
    vec_free(&got);
    CloseHandle(ev);
}

TEST(test_fuzz_mcp_pipe, "fuzz: mcp pipe host with garbage between requests keeps answering (sentinel pings)") {
    FuzzWatchdog wd(90);
    FuzzRng r = fuzz_rng("fuzz: mcp pipe");
    PipeServerConfig cfg = {};
    cfg.prefix = "zc-fz-mcp-";
    cfg.line_flags = fuzz_chance(&r, 2) ? LINES_SKIP_BLANK : 0;
    cfg.max_line = 8192;
    char name[256], err[256];
    McpPipeHost* host = mcp_pipe_host_start(&FZ_CORES[0], &cfg, name, sizeof(name), err, sizeof(err));
    CHECKF(host != nullptr, "%s", err);
    if (!host) return;
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE h = fz_connect(name);
    constexpr u32 CAP = 4096;
    u8 msg[CAP];
    Vec<char> stream = {}, got = {};
    u32 failures = 0, answered = 0;
    const u32 iters = fuzz_iters(1500);
    for (u32 it = 0, n = iters; it < n && h && failures < 3; ++it) {
        stream.count = 0;
        const u32 count = 1 + fuzz_below(&r, 4);
        for (u32 k = 0; k < count; ++k) {
            const char* seed = RPC_SEEDS[fuzz_below(&r, ARRAY_COUNT(RPC_SEEDS))];
            u32 len = (u32)strlen(seed);
            memcpy(msg, seed, len);
            if (!fuzz_chance(&r, 4)) len = fuzz_mutate(&r, msg, len, CAP, RPC_DICT, ARRAY_COUNT(RPC_DICT), 6);
            buf_append(&stream, (const char*)msg, len);
            buf_append(&stream, "\n", 1);
        }
        if (fuzz_chance(&r, 10)) {                  // disconnect mid-message, reconnect
            const u32 cut = fuzz_below(&r, stream.count);
            FUZZ_CHECK(pipe_write_all(h, stream.data, cut, ev, 5000), it, stream.data, cut);
            CloseHandle(h);
            h = fz_connect(name);
            FUZZ_CHECK(h != nullptr, it, stream.data, cut);
            continue;
        }
        char sentinel[96];
        const int sl = snprintf(sentinel, sizeof(sentinel), "\n{\"jsonrpc\":\"2.0\",\"id\":\"zz-sentinel-%u\",\"method\":\"ping\"}\n", it);
        buf_append(&stream, sentinel, (u32)sl);
        bool ok = true;
        for (u32 at = 0; ok && at < stream.count;) {
            const u32 k = 1 + fuzz_below(&r, 300);
            const u32 put = at + k > stream.count ? stream.count - at : k;
            ok = pipe_write_all(h, stream.data + at, put, ev, 5000);
            at += put;
        }
        FUZZ_CHECK(ok, it, stream.data, stream.count);
        // Read replies until the sentinel's; every reply line is one valid JSON-RPC envelope.
        char want_id[64];
        snprintf(want_id, sizeof(want_id), "\"id\":\"zz-sentinel-%u\"", it);
        got.count = 0;
        bool found = false;
        u32 line_start = 0;
        const u64 end = GetTickCount64() + 10000;
        while (ok && !found) {
            char b[8192];
            u32 g = 0;
            const u64 now = GetTickCount64();
            if (now >= end || !pipe_io(h, b, sizeof(b), false, ev, &g, (u32)(end - now))) {
                ok = false;
                break;
            }
            buf_append(&got, b, g);
            for (;;) {
                const char* nl = (const char*)memchr(got.data + line_start, '\n', got.count - line_start);
                if (!nl) break;
                const u32 ll = (u32)(nl - (got.data + line_start)) + 1;
                JsonDoc d = {};
                const bool parsed = json_parse(&d, got.data + line_start, ll);
                bool env = parsed;
                if (parsed && json_kind(&d, 0) == JSON_ARRAY) {
                    for (u32 c = json_node(&d, 0)->first; c != JSON_NONE; c = json_node(&d, c)->next) env = env && envelope_ok(&d, c);
                } else if (parsed) {
                    env = envelope_ok(&d, 0);
                }
                json_free(&d);
                FUZZ_CHECK(env, it, stream.data, stream.count);
                if (!env) ok = false;
                char* line = got.data + line_start;
                const char saved = line[ll - 1];
                line[ll - 1] = 0;
                if (strstr(line, want_id)) found = true;
                line[ll - 1] = saved;
                line_start += ll;
            }
        }
        FUZZ_CHECK(ok && found, it, stream.data, stream.count);
        answered += found;
        if (!ok || !found) {
            ++failures;
            CloseHandle(h);
            h = fz_connect(name);
        }
    }
    CHECKF(answered > iters / 2, "%u of %u rounds answered", answered, iters);
    // A fresh, well-formed client is still served.
    HANDLE c2 = fz_connect(name);
    CHECK(c2 != nullptr);
    if (c2) {
        const char* ping = "{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"ping\"}\n";
        got.count = 0;
        CHECK(pipe_write_all(c2, ping, (u32)strlen(ping), ev, 5000) && fz_read_until(c2, ev, &got, 38, 5000));
        CHECKF(got.count == 38 && !memcmp(got.data, "{\"jsonrpc\":\"2.0\",\"id\":42,\"result\":{}}\n", 38), "%.*s", (int)got.count,
               got.data ? got.data : "");
        CloseHandle(c2);
    }
    if (h) CloseHandle(h);
    mcp_pipe_host_stop(host);
    vec_free(&stream);
    vec_free(&got);
    CloseHandle(ev);
}

// ---- HTTP client against mutated responses -------------------------------------------------------------------------

namespace {

constexpr u32 RESP_CAP = 160 * 1024;

struct FzHttp {
    CRITICAL_SECTION cs;
    u8* resp;               // the response every connection gets (set per iteration)
    u32 len;
    u32 split;              // send in pieces of at most this many bytes (0 = at once)
    bool reset;             // close with RST instead of FIN
};

bool fz_serve(void* user, NioRawServer*, SOCKET s, const char*, u32) {
    FzHttp* f = (FzHttp*)user;
    EnterCriticalSection(&f->cs);
    u8* copy = (u8*)malloc(f->len ? f->len : 1);
    const u32 len = f->len, split = f->split;
    const bool reset = f->reset;
    if (copy) memcpy(copy, f->resp, len);
    LeaveCriticalSection(&f->cs);
    if (!copy) return false;
    for (u32 at = 0; at < len;) {
        const u32 k = split && len - at > split ? split : len - at;
        if (!nio_send(s, copy + at, k)) break;
        at += k;
    }
    free(copy);
    return !reset;
}

// Never let a mutated response redirect the client anywhere: "Location" headers are defused.
void defuse_location(u8* p, u32 len) {
    for (u32 i = 0; i + 8 <= len; ++i)
        if (!_strnicmp((const char*)p + i, "location", 8)) p[i] = 'X';
}

const char* const RESP_SEEDS[] = {
    "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6;x=y\r\n world\r\n0\r\nT: v\r\n\r\n",
    "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nclose delimited body",
    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
    "HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok",
    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nRetry-After: 1\r\n\r\nboom",
    ("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 35\r\n\r\n\x1F\x8B\x08\x00\x00\x00\x00\x00\x04\x00\xCB\x48\xCD"
     "\xC9\xC9\x57\x48\xAF\xCA\x2C\x50\xC8\xC0\xC6\xE4\x02\x00\xF4\x08\xA4\xD1\x21\x00\x00\x00"),
    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nSet-Cookie: a=b\r\nX-A: 1\r\nX-A: 2\r\n\r\n",
};

const char* const HTTP_DICT[] = {
    "HTTP/1.1 ", "HTTP/1.0 ", "HTTP/2 ", "HTTP/9.9 ", "200 OK", "100 Continue\r\n\r\n", "101 Switching\r\n", "\r\n", "\r\n\r\n", "\n",
    "\r", "Content-Length: ", "Content-Length: 18446744073709551616\r\n", "Content-Length: -1\r\n", "Content-Length: 5, 7\r\n",
    "Transfer-Encoding: chunked\r\n", "Transfer-Encoding: gzip, chunked\r\n", "Transfer-Encoding: identity\r\n",
    "Content-Encoding: gzip\r\n", "Content-Encoding: deflate\r\n", "Content-Encoding: br\r\n", "Connection: keep-alive\r\n",
    "Connection: close\r\n", "0\r\n\r\n", "ffffffff\r\n", "FFFFFFFFFFFFFFFFF\r\n", "1;\r\n", ": ", ";ext=\"q\"", " ", "\t",
    "X-Long: ", "Trailer: X\r\n", "\x1F\x8B\x08\x00", "\x00", "\xFF\xFE", "\xC3\xA9", "WWW-Authenticate: Basic realm=x\r\n",
    "Content-Type: text/event-stream\r\n", "Keep-Alive: timeout=1\r\n", "Upgrade: h2c\r\n",
};

struct FzRec {
    CRITICAL_SECTION cs;
    HANDLE done;
    u64 delivered;
    u32 status, responses, data_calls, dones;
    bool order_bad;
    HttpResult result;
};
void fz_resp(void* u, u32 status, const char* headers) {
    FzRec* r = (FzRec*)u;
    EnterCriticalSection(&r->cs);
    if (r->responses || r->data_calls || r->dones || !headers) r->order_bad = true;
    ++r->responses;
    r->status = status;
    LeaveCriticalSection(&r->cs);
}
void fz_data(void* u, const char*, u32 n) {
    FzRec* r = (FzRec*)u;
    EnterCriticalSection(&r->cs);
    if (!r->responses || r->dones || !n) r->order_bad = true;
    ++r->data_calls;
    r->delivered += n;
    LeaveCriticalSection(&r->cs);
}
void fz_done(void* u, const HttpResult* res) {
    FzRec* r = (FzRec*)u;
    EnterCriticalSection(&r->cs);
    if (r->dones) r->order_bad = true;
    ++r->dones;
    r->result = *res;
    LeaveCriticalSection(&r->cs);
    SetEvent(r->done);
}

// One request; checks the outcome invariants. Returns false on a violation.
bool fz_request(const HttpRequest* req, u32 it, const void* input, u32 input_len, u32* status_out = nullptr) {
    FzRec rec = {};
    InitializeCriticalSection(&rec.cs);
    rec.done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const HttpHandlers h = { &rec, fz_resp, fz_data, fz_done };
    HttpCall* c = http_start(req, &h);
    bool ok = c != nullptr;
    FUZZ_CHECK(c != nullptr, it, input, input_len);
    if (c) {
        const bool done = WaitForSingleObject(rec.done, 30000) == WAIT_OBJECT_0;
        FUZZ_CHECK(done, it, input, input_len);
        if (!done) {
            http_cancel(c);
            WaitForSingleObject(rec.done, INFINITE);
        }
        http_release(c);
        ok = done;
    }
    if (ok) {
        const HttpResult& x = rec.result;
        const bool inv = rec.dones == 1 && !rec.order_bad && x.bytes == rec.delivered && (x.win32_error != 0) == (x.error[0] != 0) &&
                         memchr(x.error, 0, sizeof(x.error)) && x.status == rec.status && (x.win32_error || (x.status >= 100 && x.status <= 999)) &&
                         (!req->max_response_bytes || rec.delivered <= req->max_response_bytes) && !x.cancelled;
        FUZZ_CHECK(inv, it, input, input_len);
        if (!inv)
            fprintf(stderr, "  dones %u order_bad %d bytes %llu delivered %llu err %u '%s' status %u/%u\n", rec.dones, rec.order_bad,
                    (unsigned long long)x.bytes, (unsigned long long)rec.delivered, x.win32_error, x.error, x.status, rec.status);
        ok = inv;
        if (status_out) *status_out = x.win32_error ? 0 : x.status;
    }
    // on_done has signalled; it may still be returning: wait for the lock it holds to be released.
    EnterCriticalSection(&rec.cs);
    LeaveCriticalSection(&rec.cs);
    DeleteCriticalSection(&rec.cs);
    CloseHandle(rec.done);
    return ok;
}

}  // namespace

TEST(test_fuzz_http_responses, "fuzz: http client against mutated responses (bad status, lengths, chunks, huge headers, early close)") {
    FuzzWatchdog wd(120);
    FuzzRng r = fuzz_rng("fuzz: http responses");
    FzHttp f = {};
    InitializeCriticalSection(&f.cs);
    f.resp = (u8*)malloc(RESP_CAP);
    NioRawServer* srv = f.resp ? nio_raw_start(fz_serve, &f) : nullptr;
    CHECK(srv != nullptr);
    if (!srv) {
        free(f.resp);
        DeleteCriticalSection(&f.cs);
        return;
    }
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/fz", nio_raw_port(srv));
    u8* resp = (u8*)malloc(RESP_CAP);
    u32 failures = 0;
    for (u32 it = 0, n = fuzz_iters(1000); it < n && failures < 3; ++it) {
        const char* seed = RESP_SEEDS[fuzz_below(&r, ARRAY_COUNT(RESP_SEEDS))];
        u32 len = (u32)strlen(seed);
        if (seed == RESP_SEEDS[7]) len = (u32)(strstr(seed, "\r\n\r\n") - seed) + 4 + 35;     // binary gzip body
        memcpy(resp, seed, len);
        if (fuzz_chance(&r, 12)) {                  // a huge header (over WinHTTP's limit, or just under)
            const u32 big = fuzz_chance(&r, 2) ? 100 * 1024 : 20 * 1024;
            u8* at = (u8*)strstr((const char*)resp, "\r\n");
            if (at && len + big + 16 < RESP_CAP) {
                const u32 off = (u32)(at - resp) + 2;
                memmove(resp + off + big + 10, resp + off, len - off);
                memcpy(resp + off, "X-Huge: ", 8);
                memset(resp + off + 8, 'h', big);
                memcpy(resp + off + 8 + big, "\r\n", 2);
                len += big + 10;
            }
        }
        if (!fuzz_chance(&r, 5)) len = fuzz_mutate(&r, resp, len, RESP_CAP - 1, HTTP_DICT, ARRAY_COUNT(HTTP_DICT), 6);
        defuse_location(resp, len);
        EnterCriticalSection(&f.cs);
        memcpy(f.resp, resp, len);
        f.len = len;
        f.split = fuzz_chance(&r, 3) ? 1 + fuzz_below(&r, 40) : 0;
        f.reset = fuzz_chance(&r, 6);
        LeaveCriticalSection(&f.cs);
        HttpRequest req = {};
        req.url = url;
        req.headers = "Connection: close\r\n";
        req.connect_timeout_ms = 5000;
        req.idle_timeout_ms = 5000;
        req.max_response_bytes = fuzz_chance(&r, 4) ? fuzz_below(&r, 16) : 0;
        if (fuzz_chance(&r, 8)) req.method = "HEAD";
        if (!fz_request(&req, it, resp, len)) ++failures;
    }
    // The client still works against a well-formed answer.
    const char* good = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood";
    EnterCriticalSection(&f.cs);
    f.len = (u32)strlen(good);
    memcpy(f.resp, good, f.len);
    f.split = 0;
    f.reset = false;
    LeaveCriticalSection(&f.cs);
    HttpRequest req = {};
    req.url = url;
    Vec<char> body = {};
    HttpResult res;
    CHECK(http_request_sync(&req, &body, &res) && res.status == 200 && body.count == 4 && !strcmp(body.data, "good"));
    vec_free(&body);
    nio_raw_stop(srv);
    DeleteCriticalSection(&f.cs);
    free(f.resp);
    free(resp);
}

TEST(test_fuzz_http_requests, "fuzz: http client with mutated paths, methods, headers and bodies (loopback only)") {
    FuzzWatchdog wd(120);
    FuzzRng r = fuzz_rng("fuzz: http requests");
    FzHttp f = {};
    InitializeCriticalSection(&f.cs);
    const char* ok_resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    f.resp = (u8*)malloc(64);
    memcpy(f.resp, ok_resp, strlen(ok_resp));
    f.len = (u32)strlen(ok_resp);
    NioRawServer* srv = nio_raw_start(fz_serve, &f);
    CHECK(srv != nullptr);
    if (!srv) {
        free(f.resp);
        DeleteCriticalSection(&f.cs);
        return;
    }
    const char* const path_seeds[] = { "/", "/a/b?c=d&e=%20f", "/x#frag", "/%00%ff/../..", "/\xC3\xA9t\xC3\xA9", "/?" };
    const char* const path_dict[] = { "%", "%2", "%zz", "?", "#", "&", "=", "/", "..", "\\", "@", ":", "[", "]", " ", "\t", "\r\n",
                                      "\x7F", "\xC0\xAF", "\xED\xA0\x80", "\xF4\x90\x80\x80", "\xFF" };
    const char* const methods[] = { "GET", "POST", "PUT", "HEAD", "OPTIONS", "DELETE", "", "G ET", "GET\r\n", "(GET)", "X-CUSTOM",
                                    "get", "\xC3\xA9", "TRACE", "PATCH" };
    const char* const header_seeds[] = { "X-A: 1\r\n", "X-Api-Key: secret-value\r\nAccept: */*\r\n", "Content-Type: text/plain\r\n",
                                         "Bad Header\r\n", ": empty name\r\n", "X-B:\r\n\r\nX-C: 3\r\n", "" };
    const char* const header_dict[] = { "\r\n", "\n", ": ", "X-", "Cookie: a=b", "Authorization: Bearer abcdefgh", "Expect: 100-continue",
                                        "\xC3\xA9", "\x01", "Transfer-Encoding: chunked", "Content-Length: 3", "Connection: keep-alive" };
    constexpr u32 CAP = 1024;
    u8 path[CAP + 1], hdr[CAP + 1];
    char url[CAP + 64];
    u8 body[512];
    u32 failures = 0;
    for (u32 it = 0, n = fuzz_iters(600); it < n && failures < 3; ++it) {
        const char* ps = path_seeds[fuzz_below(&r, ARRAY_COUNT(path_seeds))];
        u32 pl = (u32)strlen(ps);
        memcpy(path, ps, pl);
        pl = fuzz_mutate(&r, path, pl, CAP, path_dict, ARRAY_COUNT(path_dict), 4);
        if (!pl || path[0] != '/') {                // the authority must stay 127.0.0.1:<port>
            memmove(path + 1, path, pl < CAP ? pl : CAP - 1);
            path[0] = '/';
            pl = pl < CAP ? pl + 1 : CAP;
        }
        path[pl] = 0;
        snprintf(url, sizeof(url), "http://127.0.0.1:%u%s", nio_raw_port(srv), (const char*)path);
        const char* hs = header_seeds[fuzz_below(&r, ARRAY_COUNT(header_seeds))];
        u32 hl = (u32)strlen(hs);
        memcpy(hdr, hs, hl);
        if (fuzz_chance(&r, 2)) hl = fuzz_mutate(&r, hdr, hl, CAP, header_dict, ARRAY_COUNT(header_dict), 3);
        hdr[hl] = 0;
        HttpRequest req = {};
        req.url = url;
        req.method = fuzz_chance(&r, 6) ? nullptr : methods[fuzz_below(&r, ARRAY_COUNT(methods))];
        req.headers = (const char*)hdr;
        req.connect_timeout_ms = 5000;
        req.idle_timeout_ms = 5000;
        if (fuzz_chance(&r, 3)) {
            req.body_len = fuzz_below(&r, sizeof(body));
            fuzz_bytes(&r, body, req.body_len);
            req.body = (const char*)body;
        }
        u32 status = 0;
        if (!fz_request(&req, it, url, (u32)strlen(url), &status)) {
            fprintf(stderr, "  method '%s' headers '%s'\n", req.method ? req.method : "(null)", (const char*)hdr);
            ++failures;
        }
        // A URL with a control character, or a method that isn't a token, never reaches the server.
        bool bad_line = false;
        for (const u8* p = path; *p; ++p) bad_line = bad_line || *p < 0x20 || *p == 0x7F;
        if (bad_line) FUZZ_CHECK(status == 0, it, url, (u32)strlen(url));
    }
    HttpRequest req = {};
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/after", nio_raw_port(srv));
    req.url = url;
    Vec<char> b = {};
    HttpResult res;
    CHECK(http_request_sync(&req, &b, &res) && res.status == 200 && b.count == 2);
    vec_free(&b);
    nio_raw_stop(srv);
    DeleteCriticalSection(&f.cs);
    free(f.resp);
}
