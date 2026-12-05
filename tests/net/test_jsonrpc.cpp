// JSON-RPC framing and connection: line splitting, request / response matching, errors, timeouts, cancel, close,
// batches, malformed input, peer requests.
#include "zc/jsonrpc.h"
#include "zc/test.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

struct Lines {
    char got[8][64];
    u32 n;
};

void collect_line(void* user, const char* line, u32 len) {
    Lines* l = (Lines*)user;
    if (l->n < 8) {
        memcpy(l->got[l->n], line, len < 63 ? len : 63);
        l->got[l->n][len < 63 ? len : 63] = 0;
    }
    ++l->n;
}

// Loopback peer: records what the connection sends.
struct Peer {
    SRWLOCK lock;
    Vec<char> sent;             // every message, '\n'-terminated
    u32 count;
    u64 last_id;
    char last_method[64];
    u32 abandoned;
    bool abandon_timeout;
    u32 notes;
    char note_method[64];
    u32 requests;
    bool answer_later;
    JrpcId held;
    bool fail_send;
};

bool peer_send(void* user, const JrpcOutMsg* m) {
    Peer* p = (Peer*)user;
    if (p->fail_send) return false;
    AcquireSRWLockExclusive(&p->lock);
    buf_append(&p->sent, m->json, m->len + 1);
    ++p->count;
    if (m->is_request) p->last_id = m->id;
    strncpy_s(p->last_method, m->method ? m->method : "", _TRUNCATE);
    ReleaseSRWLockExclusive(&p->lock);
    return true;
}

void peer_abandon(void* user, u64, bool timed_out) {
    Peer* p = (Peer*)user;
    ++p->abandoned;
    p->abandon_timeout = timed_out;
}

void peer_note(void* user, const char* method, const JsonDoc*, u32) {
    Peer* p = (Peer*)user;
    ++p->notes;
    strncpy_s(p->note_method, method, _TRUNCATE);
}

void peer_request(void* user, JrpcConn* c, const JrpcId* id, const char* method, const JsonDoc* d, u32 params) {
    Peer* p = (Peer*)user;
    ++p->requests;
    if (p->answer_later) {
        p->held = *id;
        return;
    }
    if (!strcmp(method, "add")) {
        const JsonNode* a = json_node(d, json_get(d, params, "a"));
        char r[64];
        snprintf(r, sizeof(r), "{\"sum\":%g}", a ? a->num + 1 : -1);
        jrpc_respond(c, id, r, (u32)strlen(r));
    } else {
        jrpc_respond_error(c, id, JRPC_METHOD_NOT_FOUND, "nope");
    }
}

JrpcConn* open_peer(Peer* p, bool with_request_handler = true) {
    *p = {};
    InitializeSRWLock(&p->lock);
    JrpcHandlers h = {};
    h.user = p;
    h.send = peer_send;
    h.on_abandon = peer_abandon;
    h.on_notification = peer_note;
    if (with_request_handler) h.on_request = peer_request;
    return jrpc_open(&h);
}

struct Got {
    HANDLE ev;
    JrpcReply r;
    u32 calls;
};

void got_fn(void* user, JrpcReply* r) {
    Got* g = (Got*)user;
    ++g->calls;
    g->r = *r;
    r->doc = {};
    SetEvent(g->ev);
}

void reply_text(JrpcConn* c, const char* s) { jrpc_feed(c, s, (u32)strlen(s)); }

}  // namespace

TEST(test_jrpc_lines, "net: JSON-RPC line framing (split, joined, CRLF, oversize)") {
    JrpcLines l = {};
    Lines got = {};
    const char* s = "{\"a\":1}\n{\"b\":2}\r\n\n  \n{\"c\"";
    for (u32 i = 0; s[i]; ++i) jrpc_lines_feed(&l, s + i, 1, collect_line, &got);     // byte by byte
    CHECKF(got.n == 2, "lines %u", got.n);
    CHECK(!strcmp(got.got[0], "{\"a\":1}"));
    CHECK(!strcmp(got.got[1], "{\"b\":2}"));
    jrpc_lines_feed(&l, ":3}\n", 4, collect_line, &got);
    CHECK(got.n == 3 && !strcmp(got.got[2], "{\"c\":3}"));
    // Oversize line (limit 16) dropped, the next one survives.
    got = {};
    const char* big = "0123456789012345678901234567890\nok\n";
    jrpc_lines_feed(&l, big, (u32)strlen(big), collect_line, &got, 16);
    CHECK(got.n == 1 && !strcmp(got.got[0], "ok"));
    CHECK(l.dropped == 1);
    jrpc_lines_free(&l);
}

TEST(test_jrpc_request_response, "net: JSON-RPC request / result / error matching") {
    Peer p;
    JrpcConn* c = open_peer(&p);
    Got g = { CreateEventW(nullptr, FALSE, FALSE, nullptr) };
    const u64 id = jrpc_request(c, "tools/list", "{\"x\":1}", 7, 0, got_fn, &g);
    CHECK(id != 0 && p.last_id == id && !strcmp(p.last_method, "tools/list"));
    CHECK(strstr(p.sent.data, "\"method\":\"tools/list\"") && strstr(p.sent.data, "\"params\":{\"x\":1}"));
    CHECK(p.sent.data[p.sent.count - 1] == '\n');
    CHECK(jrpc_pending(c, id));
    // A response for an unknown id is ignored; then the real one (id echoed as a string) arrives in two pieces.
    reply_text(c, "{\"jsonrpc\":\"2.0\",\"id\":999,\"result\":{}}\n");
    char msg[128];
    snprintf(msg, sizeof(msg), "{\"jsonrpc\":\"2.0\",\"id\":\"%llu\",\"result\":{\"v\":42}}\n", (unsigned long long)id);
    jrpc_feed(c, msg, 10);
    CHECK(g.calls == 0);
    jrpc_feed(c, msg + 10, (u32)strlen(msg) - 10);
    CHECK(g.calls == 1 && g.r.status == JRPC_OK);
    u64 v = 0;
    CHECK(json_u64(&g.r.doc, json_get(&g.r.doc, g.r.result, "v"), &v) && v == 42);
    CHECK(!jrpc_pending(c, id));
    CHECK(jrpc_stats(c).unmatched == 1);
    jrpc_reply_free(&g.r);

    // Error response.
    const u64 id2 = jrpc_request(c, "x", nullptr, 0, 0, got_fn, &g);
    snprintf(msg, sizeof(msg), "{\"jsonrpc\":\"2.0\",\"id\":%llu,\"error\":{\"code\":-32601,\"message\":\"no such\",\"data\":[1]}}\n",
             (unsigned long long)id2);
    reply_text(c, msg);
    CHECK(g.calls == 2 && g.r.status == JRPC_ERROR && g.r.code == -32601 && !strcmp(g.r.message, "no such"));
    CHECK(json_kind(&g.r.doc, g.r.error_data) == JSON_ARRAY);
    jrpc_reply_free(&g.r);

    // Batch of two responses + garbage element.
    const u64 a = jrpc_request(c, "a", nullptr, 0, 0, got_fn, &g);
    const u64 b = jrpc_request(c, "b", nullptr, 0, 0, got_fn, &g);
    snprintf(msg, sizeof(msg), "[{\"jsonrpc\":\"2.0\",\"id\":%llu,\"result\":1},7,{\"jsonrpc\":\"2.0\",\"id\":%llu,\"result\":2}]\n",
             (unsigned long long)a, (unsigned long long)b);
    reply_text(c, msg);
    CHECK(g.calls == 4 && !jrpc_pending(c, a) && !jrpc_pending(c, b));
    jrpc_reply_free(&g.r);

    // Malformed lines are counted and ignored.
    reply_text(c, "not json\n{\"jsonrpc\":\"2.0\"}\n[]\n");
    CHECKF(jrpc_stats(c).malformed >= 2, "malformed %u", jrpc_stats(c).malformed);
    jrpc_free(c);
    CloseHandle(g.ev);
    vec_free(&p.sent);
}

TEST(test_jrpc_timeout_cancel_close, "net: JSON-RPC timeout, cancel, close, send failure") {
    Peer p;
    JrpcConn* c = open_peer(&p);
    Got g = { CreateEventW(nullptr, FALSE, FALSE, nullptr) };
    // Timeout fires on the timer thread.
    jrpc_request(c, "slow", nullptr, 0, 100, got_fn, &g);
    CHECK(WaitForSingleObject(g.ev, 3000) == WAIT_OBJECT_0);
    CHECK(g.r.status == JRPC_TIMEOUT && p.abandoned == 1 && p.abandon_timeout);
    jrpc_reply_free(&g.r);
    // Blocking call cancelled through the flag.
    volatile bool cancel = false;
    struct Arg { JrpcConn* c; volatile bool* cancel; JrpcReply r; bool ok; } arg = { c, &cancel, {}, true };
    HANDLE t = CreateThread(nullptr, 0, [](void* x) -> DWORD {
        Arg* a = (Arg*)x;
        a->ok = jrpc_call(a->c, "wait", nullptr, 0, 0, a->cancel, &a->r);
        return 0;
    }, &arg, 0, nullptr);
    CHECK(t != nullptr);
    Sleep(100);
    cancel = true;
    if (t) {
        const bool joined = WaitForSingleObject(t, 10000) == WAIT_OBJECT_0;
        CHECK(joined);
        if (!joined) {
            jrpc_close(c, "cancel timeout");
            WaitForSingleObject(t, INFINITE);
        }
        CloseHandle(t);
    }
    CHECK(!arg.ok && arg.r.status == JRPC_CANCELLED && p.abandoned == 2 && !p.abandon_timeout);
    jrpc_reply_free(&arg.r);
    // Close fails what is pending and every later request.
    jrpc_request(c, "pending", nullptr, 0, 0, got_fn, &g);
    jrpc_close(c, "peer went away");
    CHECK(g.r.status == JRPC_CLOSED && !strcmp(g.r.message, "peer went away"));
    jrpc_reply_free(&g.r);
    CHECK(jrpc_request(c, "after", nullptr, 0, 0, got_fn, &g) == 0 && g.r.status == JRPC_CLOSED);
    jrpc_reply_free(&g.r);
    jrpc_free(c);
    vec_free(&p.sent);
    // Send failure completes at once.
    c = open_peer(&p);
    p.fail_send = true;
    CHECK(jrpc_request(c, "x", nullptr, 0, 0, got_fn, &g) == 0 && g.r.status == JRPC_FAILED);
    jrpc_reply_free(&g.r);
    jrpc_free(c);
    CloseHandle(g.ev);
    vec_free(&p.sent);
}

TEST(test_jrpc_peer_messages, "net: JSON-RPC notifications and peer requests") {
    Peer p;
    JrpcConn* c = open_peer(&p);
    reply_text(c, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n");
    CHECK(p.notes == 1 && !strcmp(p.note_method, "notifications/tools/list_changed"));
    reply_text(c, "{\"jsonrpc\":\"2.0\",\"id\":\"req-1\",\"method\":\"add\",\"params\":{\"a\":2}}\n");
    CHECK(p.requests == 1 && strstr(p.sent.data, "\"id\":\"req-1\"") && strstr(p.sent.data, "\"result\":{\"sum\":3}"));
    // Answered later from another call site.
    p.answer_later = true;
    reply_text(c, "{\"jsonrpc\":\"2.0\",\"id\":17,\"method\":\"ask\"}\n");
    CHECK(p.requests == 2 && p.held.valid && !p.held.is_string && !strcmp(p.held.text, "17"));
    jrpc_respond(c, &p.held, "{\"ok\":true}", 11);
    CHECK(strstr(p.sent.data, "{\"jsonrpc\":\"2.0\",\"id\":17,\"result\":{\"ok\":true}}\n") != nullptr);
    // Ids that are objects are malformed.
    reply_text(c, "{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"x\"}\n");
    CHECK(p.requests == 2);
    jrpc_free(c);
    vec_free(&p.sent);

    // Without a request handler: method not found.
    c = open_peer(&p, false);
    reply_text(c, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"sampling/createMessage\"}\n");
    CHECK(strstr(p.sent.data, "\"code\":-32601") != nullptr);
    jrpc_free(c);
    vec_free(&p.sent);
}

TEST(test_jrpc_sanitize, "net: JSON-RPC re-serialization strips raw newlines") {
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    const char* pretty = "{\n  \"a\": [1, 2,\n 3],\n  \"s\": \"x\\ny\"\n}";
    CHECK(jrpc_write_json(&w, pretty, (u32)strlen(pretty), JSON_OBJECT));
    CHECKF(!strcmp(out.data, "{\"a\":[1,2,3],\"s\":\"x\\ny\"}"), "got %s", out.data);
    out.count = 0;
    jw_init(&w, &out);
    CHECK(!jrpc_write_json(&w, "[1]", 3, JSON_OBJECT));
    CHECK(!jrpc_write_json(&w, "{bad", 4));
    vec_free(&out);
    // Raw newlines handed to jrpc_request params never reach the wire.
    Peer p;
    JrpcConn* c = open_peer(&p);
    Got g = { CreateEventW(nullptr, FALSE, FALSE, nullptr) };
    jrpc_request(c, "m", "{\n\"a\":1\n}", 9, 0, got_fn, &g);
    CHECK(p.sent.count && !memchr(p.sent.data, '\n', p.sent.count - 1));
    jrpc_free(c);
    jrpc_reply_free(&g.r);
    CloseHandle(g.ev);
    vec_free(&p.sent);
}
