// Generic named-pipe server and client (zc/pipe.h): security, naming, per-client state, the dispatch hook (a UI-thread
// hand-off like peregrine's with_ctx), stop while a job waits, the last-line option, owner checks, I/O timeouts and the
// bridge with a first line.
#include "zc/json.h"
#include "zc/pipe.h"
#include "zc/test.h"
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// Echo server: replies "<client#>:<line>\n"; "slow" sleeps first.
struct Echo {
    volatile LONG connects, disconnects, client_threads, listener_threads, lines;
    volatile LONG next_id;
};

void* echo_connect(void* user) {
    Echo* e = (Echo*)user;
    InterlockedIncrement(&e->connects);
    return (void*)(uintptr_t)InterlockedIncrement(&e->next_id);
}

void echo_disconnect(void* user, void*) { InterlockedIncrement(&((Echo*)user)->disconnects); }

void echo_line(void* user, void* client, const char* line, u32 len, Vec<char>* reply) {
    Echo* e = (Echo*)user;
    InterlockedIncrement(&e->lines);
    buf_printf(reply, "%u:%.*s\n", (u32)(uintptr_t)client, (int)len, line);
}

void thread_start(void* user, bool listener) {
    Echo* e = (Echo*)user;
    InterlockedIncrement(listener ? &e->listener_threads : &e->client_threads);
}

HANDLE open_sync(const char* name) {
    char err[256];
    for (u32 i = 0; i < 50; ++i) {
        HANDLE h = (HANDLE)pipe_connect(name, PIPE_CONNECT_SYNC, err, sizeof(err));
        if (h) return h;
        Sleep(20);
    }
    return nullptr;
}

bool send_str(HANDLE h, const char* s) { return write_all(h, s, (u32)strlen(s)); }

// Reads until `lines` newlines arrived (or timeout / EOF).
u32 recv_lines(HANDLE h, Vec<char>* out, u32 lines, u32 timeout_ms = 5000) {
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

bool wait_for(volatile LONG* v, LONG want, u32 ms = 10000) {     // generous: only a failure waits this long
    const u64 end = GetTickCount64() + ms;
    while (*v != want && GetTickCount64() < end) Sleep(5);
    return *v == want;
}

}  // namespace

TEST(test_pipe_security, "net: pipe security descriptor, first-instance and owner checks") {
    void* sd = pipe_security_descriptor(true);
    CHECK(sd != nullptr);
    wchar_t* sddl = nullptr;
    if (sd && ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &sddl, nullptr)) {
        CHECKF(wcsstr(sddl, L"D:P(A;;GA;;;S-") && wcsstr(sddl, L"(A;;GA;;;BA)"), "%ls", sddl);
        LocalFree(sddl);
    }
    LocalFree(sd);
    sd = pipe_security_descriptor(false);
    if (sd && ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &sddl, nullptr)) {
        CHECKF(!wcsstr(sddl, L";BA)") && wcsstr(sddl, L"D:P(A;;GA;;;S-"), "%ls", sddl);
        LocalFree(sddl);
    }
    LocalFree(sd);

    Echo e = {};
    PipeServerConfig cfg = {};
    char name[256];
    snprintf(name, sizeof(name), "\\\\.\\pipe\\zc-test-fixed-%lu", GetCurrentProcessId());
    cfg.name = name;
    cfg.user = &e;
    cfg.on_line = echo_line;
    char got[256], err[256];
    PipeServer* s = pipe_server_start(&cfg, got, sizeof(got), err, sizeof(err));
    CHECKF(s && !strcmp(got, name), "%s", err);
    // FILE_FLAG_FIRST_PIPE_INSTANCE: nobody (not even we) can open a second server on the same name.
    PipeServer* s2 = pipe_server_start(&cfg, got, sizeof(got), err, sizeof(err));
    CHECK(!s2 && err[0] && !got[0]);
    pipe_server_stop(s2);
    HANDLE h = open_sync(name);
    CHECK(h != nullptr);
    if (h) {
        CHECK(pipe_owned_by_us(h) && pipe_owned_by_us(h, true));
        CloseHandle(h);
    }
    pipe_server_stop(s);
    // Bad configurations.
    cfg.name = "\\\\.\\mailslot\\x";
    CHECK(!pipe_server_start(&cfg, got, sizeof(got), err, sizeof(err)) && err[0]);
    cfg.name = nullptr;
    CHECK(!pipe_server_start(&cfg, got, sizeof(got), err, sizeof(err)));       // no prefix
    cfg.prefix = "a\\b";
    CHECK(!pipe_server_start(&cfg, got, sizeof(got), err, sizeof(err)));
    cfg.prefix = "ok-";
    cfg.on_line = nullptr;
    CHECK(!pipe_server_start(&cfg, got, sizeof(got), err, sizeof(err)));
    // Connecting to nothing / to a non-pipe path.
    u32 code = 0;
    char nobody[128];
    snprintf(nobody, sizeof(nobody), "\\\\.\\pipe\\zc-test-nobody-here-%lu", GetCurrentProcessId());
    CHECK(!pipe_connect(nobody, 0, err, sizeof(err), &code) && code == ERROR_FILE_NOT_FOUND && err[0]);
    CHECK(!pipe_connect("C:\\Windows\\win.ini", 0, err, sizeof(err), &code) && code == ERROR_INVALID_NAME);
}

TEST(test_pipe_server_echo, "net: pipe server per-client state, names, thread hook, find, stop with clients") {
    Echo e = {};
    PipeServerConfig cfg = {};
    cfg.prefix = "zc-test-echo-";
    cfg.flags = PIPE_SERVER_PID_NAME;
    cfg.user = &e;
    cfg.on_connect = echo_connect;
    cfg.on_disconnect = echo_disconnect;
    cfg.on_line = echo_line;
    cfg.dispatch_user = &e;
    cfg.on_thread_start = thread_start;
    cfg.max_clients = 2;
    char name[256];
    PipeServer* s = pipe_server_start(&cfg, name, sizeof(name));
    CHECK(s != nullptr);
    if (!s) return;
    char want[128];
    snprintf(want, sizeof(want), "\\\\.\\pipe\\zc-test-echo-%lu", GetCurrentProcessId());
    CHECKF(!strcmp(name, want) && !strcmp(pipe_server_name(s), want), "%s", name);
    char found[256];
    char mine[64];      // parallel test runs have their own zc-test-echo-<pid> pipes
    snprintf(mine, sizeof(mine), "zc-test-echo-%lu", GetCurrentProcessId());
    CHECK(pipe_find(mine, found, sizeof(found)) && !strcmp(found, want));
    CHECK(pipe_find(mine, found, sizeof(found), true));
    CHECK(!pipe_find("zc-test-nothing-like-this-", found, sizeof(found)) && !found[0]);
    // pipe_find's two probes came and went. A probe that hung up before the listener's ConnectNamedPipe returned
    // (ERROR_NO_DATA) never becomes a client, so count them only once stop has joined every thread, then start over.
    pipe_server_stop(s);
    CHECKF(e.connects == e.disconnects && e.connects <= 2, "%ld / %ld", e.connects, e.disconnects);
    memset((void*)&e, 0, sizeof(e));
    s = pipe_server_start(&cfg, name, sizeof(name));
    CHECK(s != nullptr);
    if (!s) return;
    const LONG base = 0;

    HANDLE a = open_sync(name), b = open_sync(name);
    CHECK(a && b);
    CHECK(send_str(a, "hello\r\nwor") && send_str(b, "x\n"));
    CHECK(send_str(a, "ld\n\n"));
    Vec<char> ra = {}, rb = {};
    CHECK(recv_lines(a, &ra, 3) == 3 && recv_lines(b, &rb, 1) == 1);
    // Default framing: CR stripped, blank lines delivered too; each client has its own state. Ids are handed out on
    // the server's client threads, so either client may have been numbered first.
    const LONG id_a = ra.count ? strtol(ra.data, nullptr, 10) : 0;
    CHECKF(id_a == base + 1 || id_a == base + 2, "%ld", id_a);
    const LONG id_b = id_a == base + 1 ? base + 2 : base + 1;
    char wa[64], wb[64];
    snprintf(wa, sizeof(wa), "%ld:hello\n%ld:world\n%ld:\n", id_a, id_a, id_a);
    snprintf(wb, sizeof(wb), "%ld:x\n", id_b);
    CHECKF(ra.count && !strcmp(ra.data, wa), "%s", ra.data);
    CHECKF(rb.count && !strcmp(rb.data, wb), "%s", rb.data);
    CHECK(wait_for(&e.connects, base + 2) && pipe_server_clients(s) == 2);
    // A third client is over max_clients: disconnected at once.
    HANDLE c = open_sync(name);
    if (c) {
        char tmp[8];
        DWORD got = 0;
        CHECK(!ReadFile(c, tmp, sizeof(tmp), &got, nullptr));
        CloseHandle(c);
    }
    CHECK(e.listener_threads == 1 && e.client_threads >= 2);
    CloseHandle(b);
    CHECK(wait_for(&e.disconnects, base + 1));
    const u64 t0 = GetTickCount64();
    pipe_server_stop(s);            // `a` still connected
    CHECK(GetTickCount64() - t0 < 10000);
    CHECK(e.disconnects == e.connects);
    CloseHandle(a);
    vec_free(&ra);
    vec_free(&rb);
}

TEST(test_pipe_last_line, "net: pipe server unterminated last line (default dropped, option runs it)") {
    for (u32 run_last = 0; run_last < 2; ++run_last) {
        Echo e = {};
        PipeServerConfig cfg = {};
        cfg.prefix = "zc-test-last-";
        cfg.flags = run_last ? PIPE_SERVER_RUN_LAST_LINE : 0;
        cfg.user = &e;
        cfg.on_connect = echo_connect;
        cfg.on_disconnect = echo_disconnect;
        cfg.on_line = echo_line;
        char name[256];
        PipeServer* s = pipe_server_start(&cfg, name, sizeof(name));
        CHECK(s != nullptr);
        if (!s) return;
        HANDLE a = open_sync(name);
        CHECK(send_str(a, "one\ntwo"));
        Vec<char> r = {};
        CHECK(recv_lines(a, &r, 1) == 1);
        CloseHandle(a);
        CHECK(wait_for(&e.disconnects, 1));
        CHECKF(e.lines == (LONG)(run_last ? 2 : 1), "run_last %u: %ld lines", run_last, e.lines);
        pipe_server_stop(s);
        vec_free(&r);
    }
}

// ---- dispatch: a "UI thread" runs the jobs (peregrine's with_ctx / host_ui_run_jobs pattern) ----

namespace {

struct UiJob {
    PipeJobFn fn;
    void* arg;
    HANDLE done;
    UiJob* next;
};

struct Ui {
    SRWLOCK lock;
    UiJob* head;
    volatile LONG paused;
    volatile LONG quit;
    volatile LONG ran;
    DWORD thread_id;
    volatile LONG wrong_thread;
};

bool remove_job(Ui* ui, UiJob* j) {
    for (UiJob** p = &ui->head; *p; p = &(*p)->next)
        if (*p == j) {
            *p = j->next;
            return true;
        }
    return false;
}

void ui_dispatch(void* user, const PipeServer* server, PipeJobFn fn, void* arg) {
    Ui* ui = (Ui*)user;
    if (pipe_server_stopping(server)) return;
    UiJob j = { fn, arg, CreateEventW(nullptr, TRUE, FALSE, nullptr), nullptr };
    AcquireSRWLockExclusive(&ui->lock);
    j.next = ui->head;
    ui->head = &j;
    ReleaseSRWLockExclusive(&ui->lock);
    for (;;) {
        if (WaitForSingleObject(j.done, 20) == WAIT_OBJECT_0) break;
        if (pipe_server_stopping(server)) {
            AcquireSRWLockExclusive(&ui->lock);
            const bool taken_back = remove_job(ui, &j);
            ReleaseSRWLockExclusive(&ui->lock);
            if (taken_back) break;
        }
    }
    CloseHandle(j.done);
}

bool ui_has_job(Ui* ui) {
    AcquireSRWLockExclusive(&ui->lock);
    const bool has = ui->head != nullptr;
    ReleaseSRWLockExclusive(&ui->lock);
    return has;
}

DWORD WINAPI ui_thread(void* p) {
    Ui* ui = (Ui*)p;
    while (!ui->quit) {
        Sleep(2);
        AcquireSRWLockExclusive(&ui->lock);
        UiJob* j = nullptr;
        if (!ui->paused) {
            j = ui->head;
            UiJob** link = &ui->head;
            while (j && j->next) {
                link = &j->next;
                j = j->next;
            }
            if (j) *link = nullptr;
        }
        ReleaseSRWLockExclusive(&ui->lock);
        if (!j) continue;
        if (GetCurrentThreadId() != ui->thread_id) InterlockedIncrement(&ui->wrong_thread);
        j->fn(j->arg);
        InterlockedIncrement(&ui->ran);
        SetEvent(j->done);
    }
    return 0;
}

void ui_line(void* user, void*, const char* line, u32 len, Vec<char>* reply) {
    Ui* ui = (Ui*)user;
    if (GetCurrentThreadId() != ui->thread_id) InterlockedIncrement(&ui->wrong_thread);
    buf_printf(reply, "ui:%.*s\n", (int)len, line);
}

}  // namespace

TEST(test_pipe_dispatch, "net: pipe server dispatch hook (UI-thread hand-off, stop while a job waits)") {
    Ui ui = {};
    InitializeSRWLock(&ui.lock);
    HANDLE t = CreateThread(nullptr, 0, ui_thread, &ui, CREATE_SUSPENDED, &ui.thread_id);
    ResumeThread(t);
    PipeServerConfig cfg = {};
    cfg.prefix = "zc-test-ui-";
    cfg.user = &ui;
    cfg.on_line = ui_line;
    cfg.dispatch_user = &ui;
    cfg.dispatch = ui_dispatch;
    char name[256];
    PipeServer* s = pipe_server_start(&cfg, name, sizeof(name));
    CHECK(s != nullptr);
    if (!s) {
        InterlockedExchange(&ui.quit, 1);
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
        return;
    }
    HANDLE a = open_sync(name);
    CHECK(send_str(a, "a\nb\n"));
    Vec<char> r = {};
    CHECK(recv_lines(a, &r, 2) == 2);
    CHECKF(r.count && !strcmp(r.data, "ui:a\nui:b\n"), "%s", r.data);
    CHECK(ui.ran == 2 && ui.wrong_thread == 0);
    // The UI stops running jobs; a request waits in the queue; stop must still return (the job is taken back).
    AcquireSRWLockExclusive(&ui.lock);
    ui.paused = 1;
    ReleaseSRWLockExclusive(&ui.lock);
    CHECK(send_str(a, "stuck\n"));
    const u64 wait_end = GetTickCount64() + 5000;
    while (!ui_has_job(&ui) && GetTickCount64() < wait_end) Sleep(5);
    CHECK(ui_has_job(&ui));
    const u64 t0 = GetTickCount64();
    pipe_server_stop(s);
    CHECK(GetTickCount64() - t0 < 10000);
    CHECK(!ui_has_job(&ui) && ui.ran == 2);
    InterlockedExchange(&ui.quit, 1);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    CloseHandle(a);
    vec_free(&r);
}

TEST(test_pipe_io_timeout, "net: pipe_io timeout and pipe_bridge with a first line") {
    Echo e = {};
    PipeServerConfig cfg = {};
    cfg.prefix = "zc-test-io-";
    cfg.user = &e;
    cfg.on_line = echo_line;
    cfg.on_connect = echo_connect;
    char name[256];
    PipeServer* s = pipe_server_start(&cfg, name, sizeof(name));
    CHECK(s != nullptr);
    if (!s) return;
    char err[256];
    HANDLE p = (HANDLE)pipe_connect(name, PIPE_CONNECT_OWNER_USER_ONLY, err, sizeof(err));     // overlapped
    CHECKF(p != nullptr, "%s", err);
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    char buf[64];
    u32 got = 0;
    const u64 t0 = GetTickCount64();
    CHECK(!pipe_io(p, buf, sizeof(buf), false, ev, &got, 100));       // nothing to read
    CHECK(GetLastError() == ERROR_TIMEOUT && got == 0);
    CHECK(GetTickCount64() - t0 < 10000);
    CHECK(pipe_write_all(p, "ping\n", 5, ev, 2000));
    Vec<char> reply = {};
    while (reply.count < 7 && pipe_io(p, buf, sizeof(buf), false, ev, &got, 2000)) buf_append(&reply, buf, got);
    CHECKF(reply.count == 7 && !memcmp(reply.data, "1:ping\n", 7), "%s", reply.data ? reply.data : "");
    vec_free(&reply);
    CloseHandle(ev);
    CloseHandle(p);

    // pipe_bridge: first line, then stdin; flush answered by the echo server ("<n>:{...flush id...}").
    HANDLE in_r, in_w, out_r, out_w;
    CreatePipe(&in_r, &in_w, nullptr, 0);
    CreatePipe(&out_r, &out_w, nullptr, 0);
    CHECK(send_str(in_w, "from stdin\n"));
    CloseHandle(in_w);
    PipeBridgeOptions o = {};
    o.flush_method = "x/flush";
    o.flush_ms = PIPE_WAIT_FOREVER;
    u32 code = 0;
    CHECK(pipe_bridge(in_r, out_w, name, PIPE_CONNECT_OWNER_USER_ONLY, "hello first\n", &o, err, sizeof(err), &code) == 0);
    CloseHandle(out_w);
    Vec<char> out = {};
    DWORD n = 0;
    while (ReadFile(out_r, buf, sizeof(buf), &n, nullptr) && n) buf_append(&out, buf, n);
    CHECKF(out.count && strstr(out.data, ":hello first\n") && strstr(out.data, ":from stdin\n") && !strstr(out.data, "flush"), "%s",
           out.data ? out.data : "");
    CloseHandle(in_r);
    CloseHandle(out_r);
    vec_free(&out);

    // stdout redirected to a file (synchronous handle): every reply is appended, none overwrites the last.
    wchar_t path[512];
    test_temp_path(L"bridge-out.txt", path, ARRAY_COUNT(path));
    HANDLE f = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(f != INVALID_HANDLE_VALUE);
    CreatePipe(&in_r, &in_w, nullptr, 0);
    CHECK(send_str(in_w, "one\ntwo\nthree\n"));
    CloseHandle(in_w);
    CHECK(pipe_bridge(in_r, f, name, PIPE_CONNECT_OWNER_USER_ONLY, nullptr, &o, err, sizeof(err), &code) == 0);
    CloseHandle(f);
    CloseHandle(in_r);
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(f != INVALID_HANDLE_VALUE);
    while (ReadFile(f, buf, sizeof(buf), &n, nullptr) && n) buf_append(&out, buf, n);
    CloseHandle(f);
    buf_append(&out, "", 1);
    CHECKF(strstr(out.data, ":one\n") && strstr(out.data, ":two\n") && strstr(out.data, ":three\n"), "%s", out.data);
    vec_free(&out);
    pipe_server_stop(s);
}
