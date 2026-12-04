// Blocking request on top of the async client.
#include "zc/http.h"
#include <windows.h>
#include <string.h>

namespace {

struct SyncCtx {
    Vec<char>* body;
    Vec<char>* headers;
    HANDLE done;
    HttpResult result;
    bool oom;
};

void sync_response(void* user, u32, const char* headers) {
    SyncCtx* s = (SyncCtx*)user;
    if (!s->headers) return;
    s->headers->count = 0;
    if (!vec_append(s->headers, headers, (u32)strlen(headers) + 1)) s->oom = true;
    else --s->headers->count;
}

void sync_data(void* user, const char* bytes, u32 len) {
    SyncCtx* s = (SyncCtx*)user;
    if (!s->oom && !vec_append(s->body, bytes, len)) s->oom = true;
}

void sync_done(void* user, const HttpResult* r) {
    SyncCtx* s = (SyncCtx*)user;
    s->result = *r;
    SetEvent(s->done);
}

}  // namespace

bool http_request_sync(const HttpRequest* req, Vec<char>* body_out, HttpResult* out, const volatile bool* cancel,
                       Vec<char>* headers_out) {
    *out = {};
    SyncCtx s = {};
    s.body = body_out;
    s.headers = headers_out;
    s.done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HttpRequest r = *req;
    if (!r.max_response_bytes) r.max_response_bytes = 64u * 1024 * 1024;
    const HttpHandlers h = { &s, sync_response, sync_data, sync_done };
    HttpCall* c = s.done ? http_start(&r, &h) : nullptr;
    if (!c) {
        if (s.done) CloseHandle(s.done);
        out->win32_error = ERROR_NOT_ENOUGH_MEMORY;
        strcpy(out->error, "out of memory");
        return false;
    }
    bool cancel_sent = false;
    while (WaitForSingleObject(s.done, 50) == WAIT_TIMEOUT) {
        if (!cancel_sent && cancel && *cancel) {
            http_cancel(c);
            cancel_sent = true;
        }
    }
    http_release(c);
    CloseHandle(s.done);
    *out = s.result;
    if (s.oom && !out->win32_error) {
        out->win32_error = ERROR_NOT_ENOUGH_MEMORY;
        strcpy(out->error, "out of memory");
    }
    if (vec_push(body_out, '\0')) --body_out->count;
    return out->win32_error == 0;
}
