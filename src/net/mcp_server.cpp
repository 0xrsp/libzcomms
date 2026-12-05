// MCP server core (see zc/mcp_server.h): multi-acc-ade's src/mcp/server.cpp, whose envelope, batch and initialize
// handling came from peregrine's src/mcp/mcp.cpp; peregrine's differences are McpServerCore options.
#include "zc/mcp_server.h"
#include "zc/jsonrpc.h"
#include <stdio.h>
#include <string.h>

const char* const MCP_SERVER_VERSIONS[] = { "2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05" };
const u32 MCP_SERVER_VERSION_COUNT = (u32)ARRAY_COUNT(MCP_SERVER_VERSIONS);

namespace {
constexpr const char* MODERN = "2026-07-28";
constexpr const char* META_VERSION = "io.modelcontextprotocol/protocolVersion";
constexpr i32 ERR_UNSUPPORTED_VERSION = -32022;
constexpr u32 LIST_TTL_MS = 60000;

struct Req {
    const McpServerCore* core;
    McpServerSession* s;
    const JsonDoc* d;
    u32 id, params;
    bool modern;            // served statelessly (2026-07-28)
};
}  // namespace

static void write_id(JsonWriter* w, const JsonDoc* d, u32 id) {
    JrpcId rid;
    if (id != JSON_NONE && jrpc_id_from(d, id, &rid)) jrpc_write_id(w, &rid);
    else jw_null(w);
}

static void error_reply(Vec<char>* out, const JsonDoc* d, u32 id, i32 code, const char* msg, const char* data = nullptr) {
    JsonWriter w;
    jw_init(&w, out);
    jw_obj_begin(&w);
    jw_key(&w, "jsonrpc");
    jw_str(&w, "2.0");
    jw_key(&w, "id");
    write_id(&w, d, id);
    jw_key(&w, "error");
    jw_obj_begin(&w);
    jw_key(&w, "code");
    jw_i64(&w, code);
    jw_key(&w, "message");
    jw_str(&w, msg);
    if (data) {
        jw_key(&w, "data");
        jw_raw(&w, data, (u32)strlen(data));
    }
    jw_obj_end(&w);
    jw_obj_end(&w);
}

// Opens {"jsonrpc","id","result":{ ... (resultType + serverInfo for modern requests); close with end_result.
static void begin_result(JsonWriter* w, Vec<char>* out, const Req* r) {
    jw_init(w, out);
    jw_obj_begin(w);
    jw_key(w, "jsonrpc");
    jw_str(w, "2.0");
    jw_key(w, "id");
    write_id(w, r->d, r->id);
    jw_key(w, "result");
    jw_obj_begin(w);
    if (!r->modern) return;
    jw_key(w, "resultType");
    jw_str(w, "complete");
    jw_key(w, "_meta");
    jw_obj_begin(w);
    jw_key(w, "io.modelcontextprotocol/serverInfo");
    jw_obj_begin(w);
    jw_key(w, "name");
    jw_str(w, r->core->name);
    jw_key(w, "version");
    jw_str(w, r->core->version);
    jw_obj_end(w);
    jw_obj_end(w);
}

static void end_result(JsonWriter* w) {
    jw_obj_end(w);
    jw_obj_end(w);
}

static void cacheable(JsonWriter* w, const Req* r) {
    if (!r->modern) return;
    jw_key(w, "ttlMs");
    jw_u64(w, LIST_TTL_MS);
    jw_key(w, "cacheScope");
    jw_str(w, "private");
}

static void capabilities(JsonWriter* w) {
    jw_key(w, "capabilities");
    jw_obj_begin(w);
    jw_key(w, "tools");
    jw_obj_begin(w);
    jw_key(w, "listChanged");
    jw_bool(w, false);
    jw_obj_end(w);
    jw_obj_end(w);
}

const McpToolDef* mcp_server_find(const McpServerCore* core, const char* name) {
    for (u32 i = 0; i < core->tool_count; ++i)
        if (!strcmp(core->tools[i].name, name)) return &core->tools[i];
    return nullptr;
}

static void write_tools(JsonWriter* wp, const McpServerCore* core) {
    JsonWriter& w = *wp;
    jw_key(&w, "tools");
    jw_arr_begin(&w);
    for (u32 i = 0; i < core->tool_count; ++i) {
        const McpToolDef* t = &core->tools[i];
        jw_obj_begin(&w);
        jw_key(&w, "name");
        jw_str(&w, t->name);
        jw_key(&w, "description");
        jw_str(&w, t->description ? t->description : "");
        jw_key(&w, "inputSchema");
        const char* s = t->input_schema_json;
        if (!s || !jrpc_write_json(&w, s, (u32)strlen(s), JSON_OBJECT)) jw_raw(&w, "{\"type\":\"object\"}", 17);
        jw_key(&w, "annotations");
        jw_obj_begin(&w);
        jw_key(&w, "readOnlyHint");
        jw_bool(&w, (t->hints & MCP_TOOL_READONLY) != 0);
        jw_key(&w, "destructiveHint");
        jw_bool(&w, (t->hints & MCP_TOOL_DESTRUCTIVE) != 0);
        if (core->flags & MCP_SERVER_IDEMPOTENT_HINT) {
            jw_key(&w, "idempotentHint");
            jw_bool(&w, (t->hints & MCP_TOOL_IDEMPOTENT) != 0);
        }
        jw_key(&w, "openWorldHint");
        jw_bool(&w, (t->hints & MCP_TOOL_OPEN_WORLD) != 0);
        jw_obj_end(&w);
        jw_obj_end(&w);
    }
    jw_arr_end(&w);
}

static void tools_list(const Req* r, Vec<char>* out) {
    JsonWriter w;
    begin_result(&w, out, r);
    write_tools(&w, r->core);
    cacheable(&w, r);
    end_result(&w);
}

void mcp_server_tools_json(const McpServerCore* core, Vec<char>* out) {
    JsonWriter w;
    jw_init(&w, out);
    jw_obj_begin(&w);
    write_tools(&w, core);
    jw_obj_end(&w);
}

// ---- caller context ---------------------------------------------------------------------------------------

static thread_local McpCallCtx t_ctx;

void mcp_call_ctx_set(const McpCallCtx* ctx) { t_ctx = ctx ? *ctx : McpCallCtx{}; }

McpCallCtx mcp_call_ctx() {
    McpCallCtx c = t_ctx;
    if (!c.caller) c.caller = "";
    return c;
}

bool mcp_caller_token_ok(const char* token) {
    if (!token || !*token) return false;
    u32 n = 0;
    for (const char* p = token; *p; ++p, ++n)
        if (n == 64 || !((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return false;
    return true;
}

static void run_tool(const McpServerCore* core, const McpToolDef* t, const JsonDoc* d, u32 args, McpToolResult* res) {
    JsonDoc empty = {};
    if (args == JSON_NONE) {
        json_parse(&empty, "{}", 2);
        d = &empty;
        args = 0;
    }
    if (!res->text_max) res->text_max = core->result_text_max;
    if (t->fn) t->fn(core->user, d, args, res);
    else if (t->call) t->call(core->user, t, d, args, res);
    else mcp_result_error(res, "tool %.120s has no function", t->name);
    json_free(&empty);
    if (!res->text.data) buf_append(&res->text, "", 0);
}

static void tools_call(const Req* r, Vec<char>* out) {
    const JsonDoc* d = r->d;
    const u32 name = json_get(d, r->params, "name");
    if (json_kind(d, name) != JSON_STRING) {
        error_reply(out, d, r->id, JRPC_INVALID_PARAMS, "tools/call needs a tool name");
        return;
    }
    const McpToolDef* t = mcp_server_find(r->core, json_str(d, name));
    if (!t) {
        char msg[200];
        snprintf(msg, sizeof(msg), "Unknown tool: %.120s", json_str(d, name));
        error_reply(out, d, r->id, JRPC_INVALID_PARAMS, msg);
        return;
    }
    const u32 args = json_get(d, r->params, "arguments");
    if (args != JSON_NONE && json_kind(d, args) != JSON_OBJECT && json_kind(d, args) != JSON_NULL) {
        error_reply(out, d, r->id, JRPC_INVALID_PARAMS, "tools/call arguments must be an object");
        return;
    }
    McpToolResult res = {};
    const McpCallCtx saved = t_ctx;
    if (r->s && r->s->caller[0]) t_ctx = McpCallCtx{ r->s->caller, nullptr };
    run_tool(r->core, t, d, json_kind(d, args) == JSON_OBJECT ? args : JSON_NONE, &res);
    t_ctx = saved;
    JsonWriter w;
    begin_result(&w, out, r);
    // The result object is open: write its members by reusing the CallToolResult writer's body.
    Vec<char> body = {};
    JsonWriter bw;
    jw_init(&bw, &body);
    mcp_result_to_json(&res, &bw);
    if (body.count > 2) {   // strip the braces of {"content":...,"isError":...}
        if (r->modern) buf_append(out, ",", 1);
        buf_append(out, body.data + 1, body.count - 2);
    }
    vec_free(&body);
    end_result(&w);
    mcp_result_free(&res);
}

static void initialize(const Req* r, Vec<char>* out) {
    const JsonDoc* d = r->d;
    const char* want = json_str(d, json_get(d, r->params, "protocolVersion"));
    const char* chosen = MCP_SERVER_VERSIONS[1];    // newest legacy version: initialize is the legacy handshake
    for (u32 i = 1; i < MCP_SERVER_VERSION_COUNT; ++i)
        if (!strcmp(want, MCP_SERVER_VERSIONS[i])) chosen = MCP_SERVER_VERSIONS[i];
    strncpy_s(r->s->protocol, chosen, _TRUNCATE);
    strncpy_s(r->s->client, json_str(d, json_get(d, json_get(d, r->params, "clientInfo"), "name")), _TRUNCATE);
    r->s->initialized = true;
    JsonWriter w;
    begin_result(&w, out, r);
    jw_key(&w, "protocolVersion");
    jw_str(&w, chosen);
    capabilities(&w);
    jw_key(&w, "serverInfo");
    jw_obj_begin(&w);
    jw_key(&w, "name");
    jw_str(&w, r->core->name);
    if (r->core->title) {
        jw_key(&w, "title");
        jw_str(&w, r->core->title);
    }
    jw_key(&w, "version");
    jw_str(&w, r->core->version);
    jw_obj_end(&w);
    if (r->core->instructions) {
        jw_key(&w, "instructions");
        jw_str(&w, r->core->instructions);
    }
    end_result(&w);
}

static void discover(const Req* r, Vec<char>* out) {
    JsonWriter w;
    begin_result(&w, out, r);
    jw_key(&w, "supportedVersions");
    jw_arr_begin(&w);
    for (u32 i = 0; i < MCP_SERVER_VERSION_COUNT; ++i) jw_str(&w, MCP_SERVER_VERSIONS[i]);
    jw_arr_end(&w);
    capabilities(&w);
    if (r->core->instructions) {
        jw_key(&w, "instructions");
        jw_str(&w, r->core->instructions);
    }
    cacheable(&w, r);
    end_result(&w);
}

// One message object. Returns true when a reply was written.
static bool handle_one(const McpServerCore* core, McpServerSession* s, const JsonDoc* d, u32 msg, Vec<char>* out) {
    if (json_kind(d, msg) != JSON_OBJECT) {
        error_reply(out, d, JSON_NONE, JRPC_INVALID_REQUEST, "Invalid Request");
        return true;
    }
    const u32 id = json_get(d, msg, "id");
    const u32 method_node = json_get(d, msg, "method");
    if (json_kind(d, method_node) != JSON_STRING) {
        if (json_get(d, msg, "result") != JSON_NONE || json_get(d, msg, "error") != JSON_NONE) return false;     // a response
        error_reply(out, d, id, JRPC_INVALID_REQUEST, "Invalid Request: no method");
        return true;
    }
    const char* method = json_str(d, method_node);
    Req r = { core, s, d, id, json_get(d, msg, "params"), false };
    if (id == JSON_NONE || json_kind(d, id) == JSON_NULL) {      // notifications: no reply
        if (!strcmp(method, "notifications/initialized")) {
            s->ready = true;
        } else if (core->caller_method && !strcmp(method, core->caller_method) && !s->caller[0]) {
            const u32 tok = json_get(d, r.params, "token");
            if (json_kind(d, tok) == JSON_STRING && mcp_caller_token_ok(json_str(d, tok)))
                snprintf(s->caller, sizeof(s->caller), "%s", json_str(d, tok));
        }
        return false;
    }
    JrpcId rid;
    if (!jrpc_id_from(d, id, &rid)) {
        error_reply(out, d, JSON_NONE, JRPC_INVALID_REQUEST, "Invalid Request: bad id");
        return true;
    }
    const bool legacy_only = (core->flags & MCP_SERVER_LEGACY_ONLY) != 0;
    const u32 ver = legacy_only ? JSON_NONE : json_get(d, json_get(d, r.params, "_meta"), META_VERSION);
    if (ver != JSON_NONE) {
        if (strcmp(json_str(d, ver), MODERN)) {
            Vec<char> data = {};
            JsonWriter w;
            jw_init(&w, &data);
            jw_obj_begin(&w);
            jw_key(&w, "supported");
            jw_arr_begin(&w);
            for (u32 i = 0; i < MCP_SERVER_VERSION_COUNT; ++i) jw_str(&w, MCP_SERVER_VERSIONS[i]);
            jw_arr_end(&w);
            jw_key(&w, "requested");
            jw_str(&w, json_str(d, ver));
            jw_obj_end(&w);
            error_reply(out, d, id, ERR_UNSUPPORTED_VERSION, "Unsupported protocol version", data.data);
            vec_free(&data);
            return true;
        }
        r.modern = true;
    }
    if (!strcmp(method, "server/discover") && !legacy_only) {
        if (!r.modern) error_reply(out, d, id, JRPC_INVALID_PARAMS, "server/discover needs _meta with the protocol version (supported: 2026-07-28)");
        else discover(&r, out);
    } else if (!strcmp(method, "initialize")) {
        initialize(&r, out);
    } else if (!strcmp(method, "ping")) {
        JsonWriter w;
        begin_result(&w, out, &r);
        end_result(&w);
    } else if (!strcmp(method, "tools/list")) {
        tools_list(&r, out);
    } else if (!strcmp(method, "tools/call")) {
        if (json_kind(d, r.params) != JSON_OBJECT) error_reply(out, d, id, JRPC_INVALID_PARAMS, "tools/call needs params");
        else tools_call(&r, out);
    } else {
        char m[200];
        snprintf(m, sizeof(m), "Method not found: %.120s", method);
        error_reply(out, d, id, JRPC_METHOD_NOT_FOUND, m);
    }
    return true;
}

void mcp_server_handle(const McpServerCore* core, McpServerSession* s, const char* msg, u32 len, Vec<char>* out) {
    McpServerSession scratch = {};
    if (!s) s = &scratch;
    while (len && (msg[len - 1] == '\r' || msg[len - 1] == ' ' || msg[len - 1] == '\t' || msg[len - 1] == '\n')) --len;
    if (!len) return;
    const u32 start = out->count;
    JsonDoc d = {};
    if (len > JRPC_MAX_MESSAGE || !json_parse(&d, msg, len)) {
        char m[200];
        snprintf(m, sizeof(m), "Parse error: %s", len > JRPC_MAX_MESSAGE ? "message too large" : d.err);
        error_reply(out, &d, JSON_NONE, JRPC_PARSE_ERROR, m);
    } else if (json_kind(&d, 0) == JSON_ARRAY) {       // batch (2025-03-26)
        if (d.nodes.data[0].count > JRPC_MAX_BATCH || !d.nodes.data[0].count) {
            error_reply(out, &d, JSON_NONE, JRPC_INVALID_REQUEST, d.nodes.data[0].count ? "Invalid Request: batch too large" : "Invalid Request: empty batch");
        } else {
            buf_append(out, "[", 1);
            bool any = false;
            for (u32 c = d.nodes.data[0].first; c != JSON_NONE; c = d.nodes.data[c].next) {
                const u32 mark = out->count;
                if (any) buf_append(out, ",", 1);
                if (handle_one(core, s, &d, c, out)) any = true;
                else out->count = mark;
            }
            if (any) buf_append(out, "]", 1);
            else out->count = start;
        }
    } else if (!handle_one(core, s, &d, 0, out)) {
        out->count = start;
    }
    if (out->count > start) {
        // One reply = one line. Raw newlines can only be insignificant whitespace in valid JSON (a tool's
        // pretty-printed structuredContent): blank them so the reply can't split into extra lines on the wire.
        for (u32 i = start; i < out->count; ++i)
            if (out->data[i] == '\n' || out->data[i] == '\r') out->data[i] = ' ';
        buf_append(out, "\n", 1);
    }
    if (out->data && out->count < out->cap) out->data[out->count] = 0;
    json_free(&d);
}

bool mcp_server_call(const McpServerCore* core, const char* name, const char* args_json, u32 len, McpToolResult* out) {
    const McpToolDef* t = mcp_server_find(core, name);
    if (!t) {
        mcp_result_error(out, "unknown tool: %.120s", name);
        return false;
    }
    JsonDoc d = {};
    const bool empty = !args_json || !len;
    if (!empty && (!json_parse(&d, args_json, len) || json_kind(&d, 0) != JSON_OBJECT)) {
        json_free(&d);
        mcp_result_error(out, "the tool arguments must be a JSON object");
        return false;
    }
    run_tool(core, t, &d, empty ? JSON_NONE : 0, out);
    json_free(&d);
    return true;
}

// ---- transports --------------------------------------------------------------------------------------------

namespace {
struct LinesConn {
    const McpServerCore* core;
    McpServerSession session;
    void* out;
    Vec<char> reply;
};
}  // namespace

static void serve_line(void* user, const char* line, u32 len) {
    LinesConn* c = (LinesConn*)user;
    c->reply.count = 0;
    mcp_server_handle(c->core, &c->session, line, len, &c->reply);
    if (c->reply.count) write_all(c->out, c->reply.data, c->reply.count);
}

void mcp_serve_lines(const McpServerCore* core, void* in, void* out, u32 line_flags) {
    LinesConn c = {};
    c.core = core;
    c.out = out;
    read_lines(in, serve_line, &c, line_flags, JRPC_MAX_MESSAGE);
    vec_free(&c.reply);
}

struct McpPipeHost {
    const McpServerCore* core;
    PipeServer* server;
};

static void* host_connect(void*) { return calloc(1, sizeof(McpServerSession)); }
static void host_disconnect(void*, void* client) { free(client); }

static void host_line(void* user, void* client, const char* line, u32 len, Vec<char>* reply) {
    McpPipeHost* h = (McpPipeHost*)user;
    if (client) mcp_server_handle(h->core, (McpServerSession*)client, line, len, reply);    // null: out of memory
}

McpPipeHost* mcp_pipe_host_start(const McpServerCore* core, const PipeServerConfig* cfg, char* name_out, u32 cap, char* err,
                                 u32 err_cap) {
    if (!core || !cfg) {
        if (err && err_cap) snprintf(err, err_cap, "mcp_pipe_host_start needs a core and a pipe config");
        return nullptr;
    }
    McpPipeHost* h = (McpPipeHost*)calloc(1, sizeof(McpPipeHost));
    if (!h) return nullptr;
    h->core = core;
    PipeServerConfig c = *cfg;
    c.user = h;
    c.on_connect = host_connect;
    c.on_disconnect = host_disconnect;
    c.on_line = host_line;
    h->server = pipe_server_start(&c, name_out, cap, err, err_cap);
    if (!h->server) {
        free(h);
        return nullptr;
    }
    return h;
}

void mcp_pipe_host_stop(McpPipeHost* h) {
    if (!h) return;
    pipe_server_stop(h->server);
    free(h);
}

u32 mcp_pipe_host_clients(McpPipeHost* h) { return h ? pipe_server_clients(h->server) : 0; }
bool mcp_pipe_host_stopping(const McpPipeHost* h) { return !h || pipe_server_stopping(h->server); }
PipeServer* mcp_pipe_host_server(McpPipeHost* h) { return h ? h->server : nullptr; }
