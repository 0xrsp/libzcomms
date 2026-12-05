// Named-pipe server (see zc/pipe.h): listener thread + one thread per client. Listener / client-thread / stop logic
// from peregrine's src/mcp/host.cpp as made per instance by multi-acc-ade's src/mcp/pipe_host.cpp.
#include "zc/pipe.h"
#include "zc/err.h"
#include "zc/rand.h"
#include "zc/str.h"
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>

namespace {
struct PipeClientSlot {
    PipeServer* server;
    HANDLE pipe;
    HANDLE thread;
};

struct ClientState {
    PipeServer* server;
    HANDLE pipe;
    void* client;
    Vec<char> reply;
    bool broken;
};

struct LineJob {
    ClientState* st;
    const char* line;
    u32 len;
};
}  // namespace

struct PipeServer {
    PipeServerConfig cfg;
    wchar_t name[256];
    char name8[512];
    PSECURITY_DESCRIPTOR sd;
    HANDLE listener;
    volatile LONG stop;
    volatile LONG active;
    SRWLOCK lock;
    PipeClientSlot clients[PIPE_MAX_CLIENTS_LIMIT];
};

// Mandatory label at the process's own integrity level, no read / write up. Without one the pipe counts as medium:
// an elevated server would take requests from every non-elevated process of the user, and low-integrity processes
// could still open it for reading (taking a pipe instance). "" below medium (nothing to raise).
static const wchar_t* own_label(HANDLE tok) {
    alignas(8) u8 buf[128];
    DWORD n = 0;
    if (!GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &n)) return L"S:(ML;;NWNR;;;ME)";
    PSID sid = ((TOKEN_MANDATORY_LABEL*)buf)->Label.Sid;
    if (!sid || !IsValidSid(sid) || !*GetSidSubAuthorityCount(sid)) return L"S:(ML;;NWNR;;;ME)";
    const DWORD rid = *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1u);
    if (rid >= SECURITY_MANDATORY_SYSTEM_RID) return L"S:(ML;;NWNR;;;SI)";
    if (rid >= SECURITY_MANDATORY_HIGH_RID) return L"S:(ML;;NWNR;;;HI)";
    if (rid >= SECURITY_MANDATORY_MEDIUM_RID) return L"S:(ML;;NWNR;;;ME)";
    return L"";
}

void* pipe_security_descriptor(bool allow_admins, bool integrity_label) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return nullptr;
    union {
        TOKEN_USER user;
        u8 bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } info;
    DWORD n = 0;
    wchar_t* sid = nullptr;
    const bool ok = GetTokenInformation(tok, TokenUser, &info, sizeof(info), &n) && ConvertSidToStringSidW(info.user.User.Sid, &sid);
    const wchar_t* label = ok && integrity_label ? own_label(tok) : L"";
    CloseHandle(tok);
    if (!ok) return nullptr;
    wchar_t sddl[352];
    const int len = _snwprintf_s(sddl, ARRAY_COUNT(sddl), _TRUNCATE, L"D:P(A;;GA;;;%s)%s%s", sid, allow_admins ? L"(A;;GA;;;BA)" : L"", label);
    LocalFree(sid);
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (len <= 0 || !ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) return nullptr;
    return sd;
}

static HANDLE new_instance(PipeServer* s, bool first) {
    SECURITY_ATTRIBUTES sa = { sizeof(sa), s->sd, FALSE };
    const DWORD open_mode = PIPE_ACCESS_DUPLEX | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
    return CreateNamedPipeW(s->name, open_mode, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                            PIPE_UNLIMITED_INSTANCES, s->cfg.buf_size, s->cfg.buf_size, 0, &sa);
}

static void run_line(void* arg) {
    LineJob* j = (LineJob*)arg;
    ClientState* st = j->st;
    st->server->cfg.on_line(st->server->cfg.user, st->client, j->line, j->len, &st->reply);
}

static void client_line(void* user, const char* line, u32 len) {
    ClientState* st = (ClientState*)user;
    PipeServer* s = st->server;
    if (s->stop || st->broken) return;
    st->reply.count = 0;
    LineJob job = { st, line, len };
    if (s->cfg.dispatch) s->cfg.dispatch(s->cfg.dispatch_user, s, run_line, &job);
    else run_line(&job);
    if (st->reply.count && !write_all(st->pipe, st->reply.data, st->reply.count)) st->broken = true;
}

static DWORD WINAPI client_thread(void* arg) {
    PipeClientSlot* c = (PipeClientSlot*)arg;
    PipeServer* s = c->server;
    if (s->cfg.on_thread_start) s->cfg.on_thread_start(s->cfg.dispatch_user, false);
    ClientState st = {};
    st.server = s;
    st.pipe = c->pipe;
    st.client = s->cfg.on_connect ? s->cfg.on_connect(s->cfg.user) : nullptr;
    InterlockedIncrement(&s->active);
    LineSplitter lines = {};
    lines.flags = s->cfg.line_flags;
    lines.max = s->cfg.max_line;
    char* buf = (char*)malloc(s->cfg.buf_size);
    while (buf && !s->stop && !st.broken) {
        DWORD n = 0;
        if (!ReadFile(c->pipe, buf, s->cfg.buf_size, &n, nullptr) || !n) break;
        lines_feed(&lines, buf, n, client_line, &st);
    }
    if (buf && (s->cfg.flags & PIPE_SERVER_RUN_LAST_LINE)) lines_finish(&lines, client_line, &st);
    free(buf);
    lines_free(&lines);
    vec_free(&st.reply);
    if (s->cfg.on_disconnect) s->cfg.on_disconnect(s->cfg.user, st.client);
    FlushFileBuffers(c->pipe);
    DisconnectNamedPipe(c->pipe);
    AcquireSRWLockExclusive(&s->lock);
    CloseHandle(c->pipe);
    c->pipe = nullptr;
    ReleaseSRWLockExclusive(&s->lock);
    InterlockedDecrement(&s->active);
    return 0;
}

namespace {
struct ListenArg {
    PipeServer* s;
    HANDLE first;       // the instance pipe_server_start created, so the pipe exists as soon as start returns
};
}  // namespace

static DWORD WINAPI listener_thread(void* arg) {
    ListenArg a = *(ListenArg*)arg;
    free(arg);
    PipeServer* s = a.s;
    if (s->cfg.on_thread_start) s->cfg.on_thread_start(s->cfg.dispatch_user, true);
    HANDLE p = a.first;
    while (!s->stop && p != INVALID_HANDLE_VALUE) {
        const bool connected = ConnectNamedPipe(p, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED;
        // The next instance is created while this one is still open, so the pipe never has zero instances: otherwise
        // its name would be free for a moment (a client that just left), and a pipe someone else created under it
        // (with their own DACL) would be joined by our next instance.
        HANDLE next = s->stop ? INVALID_HANDLE_VALUE : new_instance(s, false);
        if (s->stop || !connected) {
            CloseHandle(p);
            p = next;
            continue;
        }
        PipeClientSlot* slot = nullptr;
        AcquireSRWLockExclusive(&s->lock);
        for (u32 i = 0; i < s->cfg.max_clients && !slot; ++i) {
            PipeClientSlot* c = &s->clients[i];
            if (c->thread && !c->pipe) {        // finished: reuse the slot
                WaitForSingleObject(c->thread, INFINITE);
                CloseHandle(c->thread);
                c->thread = nullptr;
            }
            if (!c->thread) slot = c;
        }
        if (slot) {
            slot->server = s;
            slot->pipe = p;
            slot->thread = CreateThread(nullptr, 0, client_thread, slot, 0, nullptr);
            if (!slot->thread) {
                slot->pipe = nullptr;
                CloseHandle(p);
            }
        } else {
            CloseHandle(p);                     // too many clients
        }
        ReleaseSRWLockExclusive(&s->lock);
        p = next;
    }
    if (p != INVALID_HANDLE_VALUE) CloseHandle(p);
    return 0;
}

static bool make_name(PipeServer* s, char* err, u32 cap) {
    const PipeServerConfig* c = &s->cfg;
    char name[512];
    if (c->name) {
        if (strncmp(c->name, "\\\\.\\pipe\\", 9) || !c->name[9]) return err_set(err, cap, "pipe name must start with \\\\.\\pipe\\");
        if (str_copy(name, sizeof(name), c->name) != strlen(c->name)) return err_set(err, cap, "pipe name too long");
    } else {
        if (!c->prefix || !c->prefix[0] || strlen(c->prefix) > 160 || strpbrk(c->prefix, "\\/"))
            return err_set(err, cap, "pipe name prefix missing or invalid");
        char hex[33] = "";
        if (!(c->flags & PIPE_SERVER_PID_NAME) && !rand_hex(hex, sizeof(hex), 16))
            return err_set(err, cap, "no random numbers for the pipe name");
        snprintf(name, sizeof(name), "\\\\.\\pipe\\%s%lu%s%s", c->prefix, GetCurrentProcessId(), hex[0] ? "-" : "", hex);
    }
    if (!wide_from_utf8(s->name, ARRAY_COUNT(s->name), name)) return err_set(err, cap, "pipe name too long");
    str_copy(s->name8, sizeof(s->name8), name);
    return true;
}

PipeServer* pipe_server_start(const PipeServerConfig* cfg, char* name_out, u32 cap, char* err, u32 err_cap) {
    if (name_out && cap) name_out[0] = 0;
    if (err && err_cap) err[0] = 0;
    if (!cfg || !cfg->on_line) {
        err_set(err, err_cap, "pipe server needs an on_line handler");
        return nullptr;
    }
    PipeServer* s = (PipeServer*)calloc(1, sizeof(PipeServer));
    if (!s) {
        err_set(err, err_cap, "out of memory");
        return nullptr;
    }
    s->cfg = *cfg;
    if (!s->cfg.max_clients) s->cfg.max_clients = PIPE_MAX_CLIENTS_DEFAULT;
    if (s->cfg.max_clients > PIPE_MAX_CLIENTS_LIMIT) s->cfg.max_clients = PIPE_MAX_CLIENTS_LIMIT;
    if (!s->cfg.buf_size) s->cfg.buf_size = PIPE_BUF_DEFAULT;
    InitializeSRWLock(&s->lock);
    if (!make_name(s, err, err_cap)) {
        free(s);
        return nullptr;
    }
    s->sd = pipe_security_descriptor((cfg->flags & PIPE_SERVER_ALLOW_ADMINS) != 0, !(cfg->flags & PIPE_SERVER_NO_INTEGRITY_LABEL));
    if (!s->sd) {
        err_set_win32(err, err_cap, GetLastError(), "could not build the pipe security descriptor");
        free(s);
        return nullptr;
    }
    HANDLE first = new_instance(s, true);
    ListenArg* a = first != INVALID_HANDLE_VALUE ? (ListenArg*)malloc(sizeof(ListenArg)) : nullptr;
    if (a) {
        a->s = s;
        a->first = first;
        s->listener = CreateThread(nullptr, 0, listener_thread, a, 0, nullptr);
    }
    if (!s->listener) {
        err_set_win32(err, err_cap, GetLastError(), "could not create %s", s->name8);
        if (first != INVALID_HANDLE_VALUE) CloseHandle(first);
        free(a);
        LocalFree(s->sd);
        free(s);
        return nullptr;
    }
    if (name_out) str_copy(name_out, cap, s->name8);
    return s;
}

void pipe_server_stop(PipeServer* s) {
    if (!s) return;
    InterlockedExchange(&s->stop, 1);
    // Unblock ConnectNamedPipe with throwaway connections until the listener has seen the flag (it may be between
    // two pipe instances when the first attempt runs).
    while (WaitForSingleObject(s->listener, 0) == WAIT_TIMEOUT) {
        HANDLE t = CreateFileW(s->name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                               SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr);
        if (t != INVALID_HANDLE_VALUE) CloseHandle(t);
        WaitForSingleObject(s->listener, 20);
    }
    CloseHandle(s->listener);
    // Clients block in ReadFile: cancel until each thread has left (a cancel between two reads is lost).
    for (u32 i = 0; i < s->cfg.max_clients; ++i) {
        PipeClientSlot* c = &s->clients[i];
        if (!c->thread) continue;
        while (WaitForSingleObject(c->thread, 20) == WAIT_TIMEOUT) CancelSynchronousIo(c->thread);
        CloseHandle(c->thread);
        c->thread = nullptr;
    }
    LocalFree(s->sd);
    free(s);
}

bool pipe_server_stopping(const PipeServer* s) { return !s || s->stop != 0; }
u32 pipe_server_clients(const PipeServer* s) { return s ? (u32)s->active : 0; }
const char* pipe_server_name(const PipeServer* s) { return s ? s->name8 : ""; }
