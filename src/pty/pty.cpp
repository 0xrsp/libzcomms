// Public pty API: a Pty is either a local ConPTY session (pty_local.cpp) or a session hosted by the elevated broker
// (pty_elevated.cpp, pty_broker.cpp).
#include "pty_internal.h"
#include "zc/str.h"
#include <stdlib.h>
#include <string.h>

struct Pty {
    LocalPty* local;
    RemotePty* remote;
    bool elevated;
};

bool pty_process_elevated() {
    static std::atomic<int> cached{ -1 };
    int v = cached;
    if (v < 0) {
        v = 0;
        HANDLE token = nullptr;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            TOKEN_ELEVATION te = {};
            DWORD n = 0;
            if (GetTokenInformation(token, TokenElevation, &te, sizeof(te), &n)) v = te.TokenIsElevated ? 1 : 0;
            CloseHandle(token);
        }
        cached = v;
    }
    return v == 1;
}

Pty* pty_spawn(const PtySpawn* spec, PtyOutputFn on_output, PtyExitFn on_exit, void* user, char* err, u32 err_cap) {
    if (err && err_cap) err[0] = 0;
    char dummy[8];
    if (!err || !err_cap) {
        err = dummy;
        err_cap = sizeof(dummy);
    }
    if (!spec || !spec->cmdline || !*spec->cmdline || !on_output || !on_exit) {
        str_copy(err, err_cap, "No command line");
        return nullptr;
    }
    Pty* p = (Pty*)calloc(1, sizeof(Pty));
    if (!p) {
        str_copy(err, err_cap, "Out of memory");
        return nullptr;
    }
    const bool self_elevated = pty_process_elevated();
    p->elevated = spec->elevated || self_elevated;
    if (spec->elevated && !self_elevated) p->remote = pty_remote_spawn(spec, on_output, on_exit, user, err, err_cap);
    else p->local = pty_local_spawn(spec, on_output, on_exit, user, err, err_cap);
    if (!p->local && !p->remote) {
        free(p);
        return nullptr;
    }
    return p;
}

bool pty_write(Pty* p, const void* data, u32 len) {
    if (!p) return false;
    if (len && !data) return false;
    return p->local ? pty_local_write(p->local, data, len) : pty_remote_write(p->remote, data, len);
}

void pty_resize(Pty* p, u32 cols, u32 rows) {
    if (!p) return;
    if (p->local) pty_local_resize(p->local, cols, rows);
    else pty_remote_resize(p->remote, cols, rows);
}

void pty_close(Pty* p) {
    if (!p) return;
    if (p->local) pty_local_close(p->local);
    else pty_remote_close(p->remote);
    free(p);
}

u32 pty_pid(const Pty* p) {
    if (!p) return 0;
    return p->local ? pty_local_pid(p->local) : pty_remote_pid(p->remote);
}

bool pty_is_elevated(const Pty* p) { return p && p->elevated; }

bool pty_query_cwd(const Pty* p, char* out, u32 cap) {
    if (cap) out[0] = 0;
    return p && p->local && pty_local_query_cwd(p->local, out, cap);
}

void pty_test_broker_without_uac(const wchar_t* exe) { pty_remote_set_test_exe(exe); }

// ---- host configuration --------------------------------------------------------------------------------------------

namespace {
constexpr u32 PIPE_PREFIX_CAP = 64;     // "\\.\pipe\" + up to 48 name characters + NUL
constexpr u32 FLAG_CAP = 40;
constexpr u32 NAME_CAP = 128;
struct HostConfig {
    wchar_t pipe_prefix[PIPE_PREFIX_CAP];
    wchar_t broker_flag[FLAG_CAP];
    char exe_name[NAME_CAP];
};
}  // namespace

static HostConfig g_host = { L"\\\\.\\pipe\\zc-pty-", L"--pty-broker", "the program" };

static bool pipe_prefix_ok(const char* s) {
    static const char ROOT[] = "\\\\.\\pipe\\";
    if (!str_starts_with(s, ROOT)) return false;
    const char* name = s + sizeof(ROOT) - 1;
    u32 n = 0;
    for (; name[n]; ++n) {
        const char c = name[n];
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
                        c == '_' || c == '-';
        if (!ok || n >= 48) return false;
    }
    return n > 0;
}

static bool flag_ok(const char* s) {
    u32 n = 0;
    for (; s[n]; ++n)
        if (s[n] <= ' ' || s[n] > '~' || s[n] == '"' || n >= 32) return false;
    return n > 0;
}

bool pty_configure(const PtyHostConfig* cfg) {
    if (!cfg) return false;
    if (cfg->pipe_prefix && !pipe_prefix_ok(cfg->pipe_prefix)) return false;
    if (cfg->broker_flag && !flag_ok(cfg->broker_flag)) return false;
    if (cfg->exe_display_name && (!cfg->exe_display_name[0] || strlen(cfg->exe_display_name) >= NAME_CAP)) return false;
    // Validated ASCII / bounded: the conversions below always fit.
    if (cfg->pipe_prefix) wide_from_utf8(g_host.pipe_prefix, PIPE_PREFIX_CAP, cfg->pipe_prefix);
    if (cfg->broker_flag) wide_from_utf8(g_host.broker_flag, FLAG_CAP, cfg->broker_flag);
    if (cfg->exe_display_name) str_copy(g_host.exe_name, NAME_CAP, cfg->exe_display_name);
    return true;
}

const wchar_t* pty_broker_flag() { return g_host.broker_flag; }
const wchar_t* pty_pipe_prefix() { return g_host.pipe_prefix; }
const char* pty_exe_display_name() { return g_host.exe_name; }
