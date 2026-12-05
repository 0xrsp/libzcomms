// Pipe client side (see zc/pipe.h): connect + owner check (peregrine verify_pipe_owner / multi-acc-ade
// pipe_owned_by_us), overlapped I/O, and the byte-exact stdio <-> pipe relay with its flush handshake (multi-acc-ade's
// src/mcp/bridge.cpp, itself following peregrine's `mcp --attach` bridge).
#include "zc/pipe.h"
#include "zc/err.h"
#include "zc/json.h"
#include "zc/rand.h"
#include "zc/str.h"
#include <windows.h>
#include <aclapi.h>
#include <stdio.h>
#include <string.h>

// ---- owner check ----

static bool token_sid(TOKEN_INFORMATION_CLASS cls, u8* buf, DWORD cap, PSID* out) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    DWORD n = 0;
    const bool ok = GetTokenInformation(tok, cls, buf, cap, &n) != 0;
    CloseHandle(tok);
    if (!ok) return false;
    *out = cls == TokenUser ? ((TOKEN_USER*)buf)->User.Sid : ((TOKEN_OWNER*)buf)->Owner;
    return true;
}

// Integrity level (RID) of a mandatory label ACL; no label = medium.
static DWORD label_level(PACL sacl) {
    if (!sacl) return SECURITY_MANDATORY_MEDIUM_RID;
    for (DWORD i = 0; i < sacl->AceCount; ++i) {
        ACE_HEADER* ace = nullptr;
        if (!GetAce(sacl, i, (void**)&ace) || ace->AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE) continue;
        PSID sid = &((SYSTEM_MANDATORY_LABEL_ACE*)ace)->SidStart;
        if (!IsValidSid(sid) || !*GetSidSubAuthorityCount(sid)) return SECURITY_MANDATORY_UNTRUSTED_RID;
        return *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1u);
    }
    return SECURITY_MANDATORY_MEDIUM_RID;
}

static DWORD own_level() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return SECURITY_MANDATORY_MEDIUM_RID;
    alignas(8) u8 buf[128];
    DWORD n = 0;
    DWORD rid = SECURITY_MANDATORY_MEDIUM_RID;
    if (GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &n)) {
        PSID sid = ((TOKEN_MANDATORY_LABEL*)buf)->Label.Sid;
        if (sid && IsValidSid(sid) && *GetSidSubAuthorityCount(sid)) rid = *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1u);
    }
    CloseHandle(tok);
    return rid;
}

bool pipe_owned_by_us(void* pipe, bool user_only) {
    PSID owner = nullptr;
    PACL label = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo((HANDLE)pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION, &owner, nullptr,
                        nullptr, &label, &sd) != ERROR_SUCCESS)
        return false;
    alignas(8) u8 ub[512];
    alignas(8) u8 ob[512];
    PSID user = nullptr, def_owner = nullptr;
    bool match = owner && ((token_sid(TokenUser, ub, sizeof(ub), &user) && EqualSid(owner, user)) ||
                           (!user_only && token_sid(TokenOwner, ob, sizeof(ob), &def_owner) && EqualSid(owner, def_owner)));
    // A low-integrity process of the same user can create a pipe under the name (owned by the user SID): don't send
    // it our requests. An elevated client still accepts a medium server.
    if (match) {
        const DWORD own = own_level();
        const DWORD want = own < SECURITY_MANDATORY_MEDIUM_RID ? own : (DWORD)SECURITY_MANDATORY_MEDIUM_RID;
        match = label_level(label) >= want;
    }
    if (sd) LocalFree(sd);
    return match;
}

// ---- connect ----

void* pipe_connect(const char* name, u32 flags, char* err, u32 cap, u32* win32_error) {
    if (err && cap) err[0] = 0;
    if (win32_error) *win32_error = 0;
    wchar_t wname[300];
    if (!name || strncmp(name, "\\\\.\\pipe\\", 9) || !name[9] || !wide_from_utf8(wname, ARRAY_COUNT(wname), name)) {
        if (win32_error) *win32_error = ERROR_INVALID_NAME;
        err_set(err, cap, "not a pipe name (\\\\.\\pipe\\...)");
        return nullptr;
    }
    const DWORD attrs = (flags & PIPE_CONNECT_SYNC ? 0 : FILE_FLAG_OVERLAPPED) | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    DWORD e = 0;
    for (u32 tries = 0; tries < 20; ++tries) {
        pipe = CreateFileW(wname, GENERIC_READ | GENERIC_WRITE | READ_CONTROL, 0, nullptr, OPEN_EXISTING, attrs, nullptr);
        e = pipe == INVALID_HANDLE_VALUE ? GetLastError() : 0;
        if (e == ERROR_PIPE_BUSY) WaitNamedPipeW(wname, 500);
        else if (e == ERROR_FILE_NOT_FOUND && tries < 10) Sleep(50);     // between two instances of a busy server
        else break;
    }
    if (pipe == INVALID_HANDLE_VALUE) {
        if (win32_error) *win32_error = e;
        err_set_win32(err, cap, e, "can't connect to %s", name);
        SetLastError(e);
        return nullptr;
    }
    if (!pipe_owned_by_us(pipe, (flags & PIPE_CONNECT_OWNER_USER_ONLY) != 0)) {
        CloseHandle(pipe);
        if (win32_error) *win32_error = ERROR_INVALID_OWNER;
        err_set(err, cap, "refusing %s: the pipe isn't owned by the current user", name);
        SetLastError(ERROR_INVALID_OWNER);
        return nullptr;
    }
    return pipe;
}

// One pass over the pipe namespace.
static bool find_once(const wchar_t* wprefix, char* out, u32 cap, bool user_only) {
    const size_t plen = wcslen(wprefix);
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    if (f == INVALID_HANDLE_VALUE) return false;
    bool found = false;
    do {
        if (wcsncmp(fd.cFileName, wprefix, plen)) continue;
        wchar_t cand[300];
        if (_snwprintf_s(cand, ARRAY_COUNT(cand), _TRUNCATE, L"\\\\.\\pipe\\%s", fd.cFileName) < 0) continue;
        HANDLE probe = INVALID_HANDLE_VALUE;
        for (u32 tries = 0; tries < 5; ++tries) {      // busy: every instance is connected, the next one is coming
            probe = CreateFileW(cand, READ_CONTROL, 0, nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr);
            if (probe != INVALID_HANDLE_VALUE || GetLastError() != ERROR_PIPE_BUSY) break;
            if (!WaitNamedPipeW(cand, 200)) Sleep(20);
        }
        if (probe == INVALID_HANDLE_VALUE) continue;
        const bool mine = pipe_owned_by_us(probe, user_only);
        CloseHandle(probe);
        if (mine && utf8_from_wide(out, cap, cand)) found = true;
    } while (!found && FindNextFileW(f, &fd));
    FindClose(f);
    return found;
}

bool pipe_find(const char* prefix, char* out, u32 cap, bool user_only) {
    if (cap) out[0] = 0;
    wchar_t wprefix[200];
    if (!prefix || !prefix[0] || !wide_from_utf8(wprefix, ARRAY_COUNT(wprefix), prefix)) return false;
    // A server's name briefly disappears while it has no instance at all (its last client just left and the next
    // instance isn't created yet): look again a few times.
    for (u32 pass = 0; pass < 4; ++pass) {
        if (pass) Sleep(25);
        if (find_once(wprefix, out, cap, user_only)) return true;
    }
    return false;
}

// ---- I/O ----

// Works for overlapped and synchronous handles alike (a synchronous handle completes inside the call).
bool pipe_io(void* h, void* buf, u32 len, bool write, void* event, u32* done, u32 timeout_ms) {
    OVERLAPPED ov = {};
    ov.hEvent = (HANDLE)event;
    if (event) ResetEvent((HANDLE)event);
    DWORD n = 0;
    BOOL ok = write ? WriteFile((HANDLE)h, buf, len, &n, &ov) : ReadFile((HANDLE)h, buf, len, &n, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        if (timeout_ms != PIPE_WAIT_FOREVER && WaitForSingleObject(event ? (HANDLE)event : (HANDLE)h, timeout_ms) == WAIT_TIMEOUT) {
            CancelIoEx((HANDLE)h, &ov);
            ok = GetOverlappedResult((HANDLE)h, &ov, &n, TRUE);     // completed meanwhile: keep it
            if (!ok) {
                *done = 0;
                SetLastError(ERROR_TIMEOUT);
                return false;
            }
        } else {
            ok = GetOverlappedResult((HANDLE)h, &ov, &n, TRUE);
        }
    }
    *done = n;
    return ok && (n || write);
}

bool pipe_write_all(void* h, const char* p, u32 n, void* event, u32 timeout_ms) {
    while (n) {
        u32 put = 0;
        if (!pipe_io(h, (void*)p, n, true, event, &put, timeout_ms) || !put) return false;
        p += put;
        n -= put;
    }
    return true;
}

// ---- relay ----

namespace {

constexpr u32 RELAY_BUF = 64 * 1024;
constexpr u32 RELAY_MAX_LINE = 16u * 1024 * 1024;

struct Relay {
    HANDLE in, out, prd, pwr;
    bool out_sync;              // out is a file / console: plain writes (an OVERLAPPED would set a file offset)
    volatile LONG flushing;     // stdin ended, flush request sent: look for its answer
    volatile LONG out_broken;   // stdout or the pipe can't be written any more
    char flush_id[96];
    Vec<char> flush_msg;        // the flush request line (without a leading newline)
};

}  // namespace

// Writes to the relay's stdout. A pipe may be overlapped (pipe_write_all handles both kinds); a disk file or console
// is synchronous, where an OVERLAPPED would make every WriteFile start at its Offset (0) and overwrite the last one.
static bool out_write_all(const Relay* r, const char* p, u32 n, HANDLE wev) {
    if (!r->out_sync) return pipe_write_all(r->out, p, n, wev);
    while (n) {
        DWORD put = 0;
        if (!WriteFile(r->out, p, n, &put, nullptr) || !put) return false;
        p += put;
        n -= put;
    }
    return true;
}

// pipe -> stdout. Byte-exact; once flushing, complete lines are checked for the flush answer (not forwarded).
static DWORD WINAPI pipe_to_out(void* arg) {
    Relay* r = (Relay*)arg;
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE wev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    char* buf = (char*)malloc(RELAY_BUF);
    Vec<char> line = {};
    bool at_start = true, pass = false, done = false;
    while (buf && ev && wev && !done) {
        u32 got = 0;
        if (!pipe_io(r->prd, buf, RELAY_BUF, false, ev, &got)) break;
        u32 i = 0;
        while (i < got && !done) {
            if (!InterlockedCompareExchange(&r->flushing, 0, 0)) {
                if (!out_write_all(r, buf + i, got - i, wev)) done = true;
                at_start = buf[got - 1] == '\n';
                break;
            }
            const char* nl = (const char*)memchr(buf + i, '\n', got - i);
            const u32 end = nl ? (u32)(nl - buf) + 1 : got;
            if (!at_start || pass) {        // the rest of a line that started before flushing / was too long
                if (!out_write_all(r, buf + i, end - i, wev)) done = true;
                at_start = nl != nullptr;
                pass = pass && !nl;
                i = end;
                continue;
            }
            const u32 body_end = nl ? end - 1 : end;
            if (line.count + (body_end - i) > RELAY_MAX_LINE) {
                if (line.count && !out_write_all(r, line.data, line.count, wev)) done = true;
                line.count = 0;
                pass = true;
                continue;
            }
            if (body_end > i && !vec_append(&line, buf + i, body_end - i)) {
                pass = true;
                continue;
            }
            i = end;
            if (!nl) break;
            const bool flush_reply = line.count && vec_push(&line, (char)0) && strstr(line.data, r->flush_id);
            if (line.count && line.data[line.count - 1] == 0) --line.count;
            if (flush_reply) {
                done = true;
            } else {
                if (line.count && !out_write_all(r, line.data, line.count, wev)) done = true;
                if (!out_write_all(r, "\n", 1, wev)) done = true;
            }
            line.count = 0;
            at_start = true;
        }
    }
    if (!done && line.count) out_write_all(r, line.data, line.count, wev);    // pipe ended mid-line
    vec_free(&line);
    free(buf);
    if (ev) CloseHandle(ev);
    if (wev) CloseHandle(wev);
    return 0;
}

// stdin -> pipe; at the end of stdin, sends the flush request.
static DWORD WINAPI in_to_pipe(void* arg) {
    Relay* r = (Relay*)arg;
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    char* buf = (char*)malloc(RELAY_BUF);
    bool last_nl = true;
    bool broken = !buf || !ev;
    while (!broken) {
        DWORD got = 0;
        if (!ReadFile(r->in, buf, RELAY_BUF, &got, nullptr) || !got) break;
        if (!pipe_write_all(r->pwr, buf, got, ev)) broken = true;
        last_nl = buf[got - 1] == '\n';
    }
    if (!broken) {
        InterlockedExchange(&r->flushing, 1);
        if ((!last_nl && !pipe_write_all(r->pwr, "\n", 1, ev)) || !pipe_write_all(r->pwr, r->flush_msg.data, r->flush_msg.count, ev))
            broken = true;
    }
    if (broken) InterlockedExchange(&r->out_broken, 1);
    free(buf);
    if (ev) CloseHandle(ev);
    return 0;
}

// Cancels a thread's blocking read (synchronous or overlapped) until it has returned.
static void stop_thread(HANDLE t, HANDLE h) {
    while (WaitForSingleObject(t, 20) == WAIT_TIMEOUT) {
        CancelSynchronousIo(t);
        CancelIoEx(h, nullptr);
    }
}

int pipe_bridge_relay(void* in, void* out, void* pipe_rd, void* pipe_wr, const PipeBridgeOptions* opt) {
    const PipeBridgeOptions o = opt ? *opt : PipeBridgeOptions{};
    const char* method = o.flush_method && o.flush_method[0] ? o.flush_method : "bridge/flush";
    const char* prefix = o.flush_prefix && o.flush_prefix[0] ? o.flush_prefix : "bridge-flush-";
    const u32 flush_ms = o.flush_ms ? o.flush_ms : 5000;
    Relay r = {};
    r.in = (HANDLE)in;
    r.out = (HANDLE)out;
    r.out_sync = GetFileType(r.out) != FILE_TYPE_PIPE;
    r.prd = (HANDLE)pipe_rd;
    r.pwr = (HANDLE)pipe_wr;
    char hex[33];
    if (!rand_hex(hex, sizeof(hex), 16)) {
        LARGE_INTEGER q = {};
        QueryPerformanceCounter(&q);
        snprintf(hex, sizeof(hex), "%08lx%08llx%016llx", GetCurrentProcessId(), (unsigned long long)GetTickCount64() & 0xFFFFFFFFull,
                 (unsigned long long)q.QuadPart ^ (unsigned long long)(uintptr_t)&r);
    }
    snprintf(r.flush_id, sizeof(r.flush_id), "%.40s%s", prefix, hex);
    JsonWriter w;
    jw_init(&w, &r.flush_msg);
    jw_obj_begin(&w);
    jw_key(&w, "jsonrpc");
    jw_str(&w, "2.0");
    jw_key(&w, "id");
    jw_str(&w, r.flush_id);
    jw_key(&w, "method");
    jw_str(&w, method);
    jw_obj_end(&w);
    buf_append(&r.flush_msg, "\n", 1);
    HANDLE a = r.flush_msg.count ? CreateThread(nullptr, 0, pipe_to_out, &r, 0, nullptr) : nullptr;
    HANDLE b = a ? CreateThread(nullptr, 0, in_to_pipe, &r, 0, nullptr) : nullptr;
    if (!a || !b) {
        if (a) stop_thread(a, r.prd);
        if (a) CloseHandle(a);
        vec_free(&r.flush_msg);
        return 1;
    }
    HANDLE hs[2] = { a, b };
    const DWORD first = WaitForMultipleObjects(2, hs, FALSE, INFINITE);
    if (first == WAIT_OBJECT_0) {               // the pipe side ended: stop reading stdin
        stop_thread(b, r.in);
    } else {                                    // stdin ended: wait (bounded) for the flush answer
        if (!r.flushing || r.out_broken || WaitForSingleObject(a, flush_ms) == WAIT_TIMEOUT) stop_thread(a, r.prd);
    }
    WaitForSingleObject(a, INFINITE);
    WaitForSingleObject(b, INFINITE);
    CloseHandle(a);
    CloseHandle(b);
    vec_free(&r.flush_msg);
    return 0;
}

int pipe_bridge(void* in, void* out, const char* pipe_name, u32 connect_flags, const char* first_line,
                const PipeBridgeOptions* opt, char* err, u32 cap, u32* win32_error) {
    HANDLE pipe = (HANDLE)pipe_connect(pipe_name, connect_flags & ~(u32)PIPE_CONNECT_SYNC, err, cap, win32_error);
    if (!pipe) return 1;
    if (first_line && first_line[0]) {
        HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        const bool ok = ev && pipe_write_all(pipe, first_line, (u32)strlen(first_line), ev);
        const DWORD e = GetLastError();
        if (ev) CloseHandle(ev);
        if (!ok) {
            if (win32_error) *win32_error = e;
            err_set_win32(err, cap, e, "the pipe closed");
            CloseHandle(pipe);
            return 1;
        }
    }
    const int rc = pipe_bridge_relay(in, out, pipe, pipe, opt);
    CloseHandle(pipe);
    return rc;
}
