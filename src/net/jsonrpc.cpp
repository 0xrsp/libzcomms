// JSON-RPC 2.0 connection: pending-request table with timeouts, dispatch of incoming messages (see jsonrpc.h).
#include "zc/jsonrpc.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct Pending {
    u64 id;
    u64 deadline;           // GetTickCount64 ms, 0 = none
    JrpcReplyFn fn;
    void* user;
    bool used;
};
}  // namespace

struct JrpcConn {
    JrpcHandlers h;
    SRWLOCK lock;           // pending, next_id, closed, timer_due
    SRWLOCK send_lock;
    Pending pending[JRPC_MAX_PENDING];
    u64 next_id;
    bool closed;
    char close_reason[256];
    PTP_TIMER timer;
    u64 timer_due;          // armed deadline, 0 = idle
    JrpcLines lines;        // reader thread only
    volatile LONG malformed, oversized, unmatched;
};

static void complete(JrpcReplyFn fn, void* user, JrpcReply* r) {
    fn(user, r);
    jrpc_reply_free(r);
}

static void fail_reply(JrpcReply* r, u8 status, const char* msg) {
    *r = {};
    r->status = status;
    r->result = r->error_data = JSON_NONE;
    strncpy_s(r->message, msg ? msg : "", _TRUNCATE);
}

void jrpc_reply_free(JrpcReply* r) {
    json_free(&r->doc);
}

// ---- timeouts ----

static void arm_timer_locked(JrpcConn* c, u64 deadline) {
    if (!deadline || (c->timer_due && c->timer_due <= deadline)) return;
    c->timer_due = deadline;
    const u64 now = GetTickCount64();
    const u64 ms = deadline > now ? deadline - now : 0;
    LARGE_INTEGER due;
    due.QuadPart = -(LONGLONG)(ms * 10000 + 10000);     // relative, 100 ns units
    FILETIME ft;
    ft.dwLowDateTime = due.LowPart;
    ft.dwHighDateTime = (DWORD)due.HighPart;
    SetThreadpoolTimer(c->timer, &ft, 0, 50);
}

static void CALLBACK timer_cb(PTP_CALLBACK_INSTANCE, void* ctx, PTP_TIMER) {
    JrpcConn* c = (JrpcConn*)ctx;
    Pending expired[JRPC_MAX_PENDING];
    u32 n = 0;
    AcquireSRWLockExclusive(&c->lock);
    const u64 now = GetTickCount64();
    u64 next = 0;
    for (u32 i = 0; i < JRPC_MAX_PENDING; ++i) {
        Pending* p = &c->pending[i];
        if (!p->used || !p->deadline) continue;
        if (p->deadline <= now) {
            expired[n++] = *p;
            p->used = false;
        } else if (!next || p->deadline < next) {
            next = p->deadline;
        }
    }
    c->timer_due = 0;
    arm_timer_locked(c, next);
    ReleaseSRWLockExclusive(&c->lock);
    for (u32 i = 0; i < n; ++i) {       // the peer hears about it before the caller sees the timeout
        if (c->h.on_abandon) c->h.on_abandon(c->h.user, expired[i].id, true);
        JrpcReply r;
        fail_reply(&r, JRPC_TIMEOUT, "request timed out");
        complete(expired[i].fn, expired[i].user, &r);
    }
}

// ---- open / close ----

JrpcConn* jrpc_open(const JrpcHandlers* h) {
    JrpcConn* c = (JrpcConn*)calloc(1, sizeof(JrpcConn));
    if (!c) return nullptr;
    c->h = *h;
    InitializeSRWLock(&c->lock);
    InitializeSRWLock(&c->send_lock);
    c->timer = CreateThreadpoolTimer(timer_cb, c, nullptr);
    if (!c->timer) {
        free(c);
        return nullptr;
    }
    return c;
}

// Takes the entry for `id` out of the table. False when it isn't pending.
static bool take(JrpcConn* c, u64 id, Pending* out) {
    bool found = false;
    AcquireSRWLockExclusive(&c->lock);
    for (u32 i = 0; i < JRPC_MAX_PENDING && !found; ++i) {
        if (c->pending[i].used && c->pending[i].id == id) {
            *out = c->pending[i];
            c->pending[i].used = false;
            found = true;
        }
    }
    ReleaseSRWLockExclusive(&c->lock);
    return found;
}

void jrpc_close(JrpcConn* c, const char* reason) {
    Pending all[JRPC_MAX_PENDING];
    u32 n = 0;
    AcquireSRWLockExclusive(&c->lock);
    if (!c->closed) {
        c->closed = true;
        strncpy_s(c->close_reason, reason && *reason ? reason : "connection closed", _TRUNCATE);
    }
    for (u32 i = 0; i < JRPC_MAX_PENDING; ++i) {
        if (!c->pending[i].used) continue;
        all[n++] = c->pending[i];
        c->pending[i].used = false;
    }
    char why[256];
    strncpy_s(why, c->close_reason, _TRUNCATE);
    ReleaseSRWLockExclusive(&c->lock);
    for (u32 i = 0; i < n; ++i) {
        JrpcReply r;
        fail_reply(&r, JRPC_CLOSED, why);
        complete(all[i].fn, all[i].user, &r);
    }
}

bool jrpc_closed(const JrpcConn* c) {
    AcquireSRWLockShared((SRWLOCK*)&c->lock);
    const bool closed = c->closed;
    ReleaseSRWLockShared((SRWLOCK*)&c->lock);
    return closed;
}

void jrpc_free(JrpcConn* c) {
    if (!c) return;
    jrpc_close(c, "connection closed");
    SetThreadpoolTimer(c->timer, nullptr, 0, 0);
    WaitForThreadpoolTimerCallbacks(c->timer, TRUE);
    CloseThreadpoolTimer(c->timer);
    jrpc_lines_free(&c->lines);
    free(c);
}

JrpcStats jrpc_stats(JrpcConn* c) {
    JrpcStats s;
    s.malformed = (u32)c->malformed;
    s.oversized = (u32)c->oversized + c->lines.dropped;
    s.unmatched = (u32)c->unmatched;
    return s;
}

// ---- sending ----

// Raw newlines can only be insignificant whitespace in valid JSON: blank them so a message stays one line.
static bool send_msg(JrpcConn* c, Vec<char>* m, const char* method, u64 id, bool is_request, const void* hint) {
    if (!m->data || !m->count) return false;
    for (u32 i = 0; i < m->count; ++i)
        if (m->data[i] == '\n' || m->data[i] == '\r') m->data[i] = ' ';
    const u32 len = m->count;
    buf_append(m, "\n", 1);
    if (m->count != len + 1) return false;
    JrpcOutMsg out = { m->data, len, method, id, is_request, hint };
    AcquireSRWLockExclusive(&c->send_lock);
    const bool ok = c->h.send && c->h.send(c->h.user, &out);
    ReleaseSRWLockExclusive(&c->send_lock);
    return ok;
}

static void begin_msg(JsonWriter* w, Vec<char>* m) {
    jw_init(w, m);
    jw_obj_begin(w);
    jw_key(w, "jsonrpc");
    jw_str(w, "2.0");
}

u64 jrpc_request(JrpcConn* c, const char* method, const char* params, u32 params_len, u32 timeout_ms, JrpcReplyFn fn,
                 void* user, const void* hint) {
    JrpcReply r;
    AcquireSRWLockExclusive(&c->lock);
    if (c->closed) {
        fail_reply(&r, JRPC_CLOSED, c->close_reason);
        ReleaseSRWLockExclusive(&c->lock);
        complete(fn, user, &r);
        return 0;
    }
    Pending* slot = nullptr;
    for (u32 i = 0; i < JRPC_MAX_PENDING && !slot; ++i)
        if (!c->pending[i].used) slot = &c->pending[i];
    if (!slot) {
        ReleaseSRWLockExclusive(&c->lock);
        fail_reply(&r, JRPC_FAILED, "too many requests in flight");
        complete(fn, user, &r);
        return 0;
    }
    const u64 id = ++c->next_id;
    slot->id = id;
    slot->deadline = timeout_ms ? GetTickCount64() + timeout_ms : 0;
    slot->fn = fn;
    slot->user = user;
    slot->used = true;
    arm_timer_locked(c, slot->deadline);
    ReleaseSRWLockExclusive(&c->lock);

    Vec<char> m = {};
    JsonWriter w;
    begin_msg(&w, &m);
    jw_key(&w, "id");
    jw_u64(&w, id);
    jw_key(&w, "method");
    jw_str(&w, method);
    if (params && params_len) {
        jw_key(&w, "params");
        jw_raw(&w, params, params_len);
    }
    jw_obj_end(&w);
    const bool sent = send_msg(c, &m, method, id, true, hint);
    vec_free(&m);
    if (!sent) {
        Pending p;
        if (take(c, id, &p)) {
            fail_reply(&r, JRPC_FAILED, "could not send the request");
            complete(p.fn, p.user, &r);
        }
        return 0;
    }
    return id;
}

namespace {
struct Waiter {
    HANDLE ev;
    JrpcReply* out;
};
}  // namespace

static void waiter_fn(void* user, JrpcReply* r) {
    Waiter* w = (Waiter*)user;
    *w->out = *r;
    r->doc = {};
    SetEvent(w->ev);
}

bool jrpc_call(JrpcConn* c, const char* method, const char* params, u32 params_len, u32 timeout_ms,
               const volatile bool* cancel, JrpcReply* out, const void* hint) {
    fail_reply(out, JRPC_FAILED, "out of resources");
    Waiter w = { CreateEventW(nullptr, TRUE, FALSE, nullptr), out };
    if (!w.ev) return false;
    const u64 id = jrpc_request(c, method, params, params_len, timeout_ms, waiter_fn, &w, hint);
    bool cancelled = false;
    while (WaitForSingleObject(w.ev, cancel ? 50 : INFINITE) == WAIT_TIMEOUT) {
        if (!cancelled && cancel && *cancel && id) {
            cancelled = true;
            jrpc_cancel(c, id);
        }
    }
    CloseHandle(w.ev);
    return out->status == JRPC_OK;
}

bool jrpc_cancel(JrpcConn* c, u64 id) {
    Pending p;
    if (!take(c, id, &p)) return false;
    if (c->h.on_abandon) c->h.on_abandon(c->h.user, id, false);
    JrpcReply r;
    fail_reply(&r, JRPC_CANCELLED, "cancelled");
    complete(p.fn, p.user, &r);
    return true;
}

bool jrpc_fail(JrpcConn* c, u64 id, const char* message) {
    Pending p;
    if (!take(c, id, &p)) return false;
    JrpcReply r;
    fail_reply(&r, JRPC_FAILED, message);
    complete(p.fn, p.user, &r);
    return true;
}

bool jrpc_pending(JrpcConn* c, u64 id) {
    bool found = false;
    AcquireSRWLockShared(&c->lock);
    for (u32 i = 0; i < JRPC_MAX_PENDING && !found; ++i) found = c->pending[i].used && c->pending[i].id == id;
    ReleaseSRWLockShared(&c->lock);
    return found;
}

bool jrpc_notify(JrpcConn* c, const char* method, const char* params, u32 params_len) {
    if (jrpc_closed(c)) return false;
    Vec<char> m = {};
    JsonWriter w;
    begin_msg(&w, &m);
    jw_key(&w, "method");
    jw_str(&w, method);
    if (params && params_len) {
        jw_key(&w, "params");
        jw_raw(&w, params, params_len);
    }
    jw_obj_end(&w);
    const bool ok = send_msg(c, &m, method, 0, false, nullptr);
    vec_free(&m);
    return ok;
}

bool jrpc_respond(JrpcConn* c, const JrpcId* id, const char* result, u32 result_len) {
    Vec<char> m = {};
    JsonWriter w;
    begin_msg(&w, &m);
    jw_key(&w, "id");
    jrpc_write_id(&w, id);
    jw_key(&w, "result");
    if (result && result_len) jw_raw(&w, result, result_len);
    else jw_raw(&w, "{}", 2);
    jw_obj_end(&w);
    const bool ok = send_msg(c, &m, nullptr, 0, false, nullptr);
    vec_free(&m);
    return ok;
}

bool jrpc_respond_error(JrpcConn* c, const JrpcId* id, i32 code, const char* message, const char* data_json) {
    Vec<char> m = {};
    JsonWriter w;
    begin_msg(&w, &m);
    jw_key(&w, "id");
    jrpc_write_id(&w, id);
    jw_key(&w, "error");
    jw_obj_begin(&w);
    jw_key(&w, "code");
    jw_i64(&w, code);
    jw_key(&w, "message");
    jw_str(&w, message ? message : "");
    if (data_json && *data_json) {
        jw_key(&w, "data");
        if (!jrpc_write_json(&w, data_json, (u32)strlen(data_json))) jw_null(&w);
    }
    jw_obj_end(&w);
    jw_obj_end(&w);
    const bool ok = send_msg(c, &m, nullptr, 0, false, nullptr);
    vec_free(&m);
    return ok;
}

// ---- receiving ----

// Our ids are positive integers; peers may echo them as numbers or numeric strings.
static bool our_id(const JsonDoc* d, u32 node, u64* out) {
    const u8 k = json_kind(d, node);
    if (node == JSON_NONE || (k != JSON_NUMBER && k != JSON_STRING)) return false;
    const char* s = json_str(d, node);
    if (!*s || strlen(s) > 19) return false;    // 19 digits can't wrap u64 (a wrapped id could match another)
    u64 v = 0;
    for (const char* p = s; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
        v = v * 10 + (u64)(*p - '0');
    }
    *out = v;
    return v != 0;
}

static void on_response(JrpcConn* c, JsonDoc* d, u32 id_node) {
    u64 id;
    Pending p;
    if (!our_id(d, id_node, &id) || !take(c, id, &p)) {
        InterlockedIncrement(&c->unmatched);
        return;
    }
    JrpcReply r = {};
    r.result = JSON_NONE;
    r.error_data = JSON_NONE;
    const u32 err = json_get(d, 0, "error");
    if (err != JSON_NONE && json_kind(d, err) != JSON_NULL) {
        r.status = JRPC_ERROR;
        const JsonNode* code = json_node(d, json_get(d, err, "code"));
        // 1e999 / -1e300: out of i64 range, where the conversion would be undefined.
        const f64 cv = code && code->kind == JSON_NUMBER ? code->num : 0.0;
        r.code = cv >= -9.2e18 && cv <= 9.2e18 ? (i64)cv : 0;
        const u32 msg = json_get(d, err, "message");
        strncpy_s(r.message, json_kind(d, msg) == JSON_STRING ? json_str(d, msg) : "error", _TRUNCATE);
        r.error_data = json_get(d, err, "data");
    } else {
        r.status = JRPC_OK;
        r.result = json_get(d, 0, "result");
    }
    r.doc = *d;     // the reply owns the document now
    *d = {};
    complete(p.fn, p.user, &r);
}

static void dispatch(JrpcConn* c, JsonDoc* d) {
    if (json_kind(d, 0) != JSON_OBJECT) {
        InterlockedIncrement(&c->malformed);
        return;
    }
    const u32 method = json_get(d, 0, "method");
    const u32 id = json_get(d, 0, "id");
    const bool has_id = id != JSON_NONE && json_kind(d, id) != JSON_NULL;
    if (method != JSON_NONE) {
        if (json_kind(d, method) != JSON_STRING) {
            InterlockedIncrement(&c->malformed);
            return;
        }
        const char* m = json_str(d, method);
        const u32 params = json_get(d, 0, "params");
        if (!has_id) {
            if (c->h.on_notification) c->h.on_notification(c->h.user, m, d, params);
            return;
        }
        JrpcId rid;
        if (!jrpc_id_from(d, id, &rid)) {
            InterlockedIncrement(&c->malformed);
            return;
        }
        if (c->h.on_request) {
            c->h.on_request(c->h.user, c, &rid, m, d, params);
        } else {
            char msg[160];
            snprintf(msg, sizeof(msg), "Method not found: %.100s", m);
            jrpc_respond_error(c, &rid, JRPC_METHOD_NOT_FOUND, msg);
        }
        return;
    }
    if (has_id && (json_get(d, 0, "result") != JSON_NONE || json_get(d, 0, "error") != JSON_NONE)) {
        on_response(c, d, id);
        return;
    }
    // An error without an id (the peer couldn't read our message) has nothing to complete.
    InterlockedIncrement(&c->malformed);
}

void jrpc_receive(JrpcConn* c, const char* json, u32 len) {
    if (len > JRPC_MAX_MESSAGE) {
        InterlockedIncrement(&c->oversized);
        return;
    }
    JsonDoc d = {};
    if (!json_parse(&d, json, len)) {
        InterlockedIncrement(&c->malformed);
        json_free(&d);
        return;
    }
    if (json_kind(&d, 0) == JSON_ARRAY) {     // batch: every element on its own document
        if (d.nodes.data[0].count > JRPC_MAX_BATCH) {
            InterlockedIncrement(&c->malformed);
        } else {
            Vec<char> one = {};
            for (u32 e = d.nodes.data[0].first; e != JSON_NONE; e = d.nodes.data[e].next) {
                if (json_kind(&d, e) != JSON_OBJECT) {
                    InterlockedIncrement(&c->malformed);
                    continue;
                }
                one.count = 0;
                JsonWriter w;
                jw_init(&w, &one);
                jrpc_write_value(&w, &d, e);
                JsonDoc ed = {};
                if (one.count && json_parse(&ed, one.data, one.count)) dispatch(c, &ed);
                json_free(&ed);
            }
            vec_free(&one);
        }
    } else {
        dispatch(c, &d);
    }
    json_free(&d);
}

static void line_fn(void* user, const char* line, u32 len) {
    jrpc_receive((JrpcConn*)user, line, len);
}

void jrpc_feed(JrpcConn* c, const char* bytes, u32 len) {
    jrpc_lines_feed(&c->lines, bytes, len, line_fn, c, JRPC_MAX_MESSAGE);
}
