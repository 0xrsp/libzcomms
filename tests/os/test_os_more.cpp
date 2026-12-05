// More area-os tests: proc_spawn / proc_run options and error paths (cwd, exit codes, exe + cmdline, non-ASCII
// program paths, environment values, stdin / output plumbing, keep limits, cancel from a callback, breakaway, search
// rules, detached cwd / env), crypto known answers and invalid input, jobs / threads edge cases, hardening checks
// in helper children (process DACL, children not restricted, DLL search), more crash kinds and report directories
// (helper children), shellopen validation paths (nothing is ever opened). Helper modes: this exe with --zc-os-....
#include "zc/crash.h"
#include "zc/crypto.h"
#include "zc/harden.h"
#include "zc/jobs.h"
#include "zc/json.h"
#include "zc/proc.h"
#include "zc/shellopen.h"
#include "zc/str.h"
#include "zc/test.h"
#include "zc/timer.h"
#include <windows.h>
#include <aclapi.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <atomic>

extern "C" int __cdecl _purecall(void);

static const char* m_self_exe8() {
    static char exe[PATH_CAP];
    if (!exe[0]) utf8_from_wide(exe, sizeof(exe), test_self_exe());
    return exe;
}

static void m_out(const char* s, u32 n) {
    DWORD put = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, n, &put, nullptr);
}

// DACL of a kernel object: ACE count and the first ACE's mask.
static bool m_dacl_info(HANDLE h, u32* count, u32* first_mask) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(h, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS)
        return false;
    bool ok = dacl != nullptr;
    if (ok) {
        *count = dacl->AceCount;
        void* ace = nullptr;
        ok = GetAce(dacl, 0, &ace) && ((ACE_HEADER*)ace)->AceType == ACCESS_ALLOWED_ACE_TYPE;
        if (ok) *first_mask = ((ACCESS_ALLOWED_ACE*)ace)->Mask;
    }
    LocalFree(sd);
    return ok;
}

constexpr u32 M_PROCESS_USER = PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE;

static bool m_process_restricted(HANDLE h) {
    u32 count = 0, mask = 0;
    return m_dacl_info(h, &count, &mask) && count == 4 && mask == M_PROCESS_USER;
}

static void m_crash2(const wchar_t* kind, const wchar_t* dir);

// ---- helper child modes -------------------------------------------------------------------------------

TEST_EARLY(os_more_helper) {
    if (argc < 2) return -1;
    const wchar_t* mode = argv[1];
    if (!wcscmp(mode, L"--zc-os-cwd")) {            // the working directory, UTF-8
        wchar_t w[PATH_CAP];
        char c[PATH_CAP * 3];
        const DWORD n = GetCurrentDirectoryW(PATH_CAP, w);
        if (!n || n >= PATH_CAP || !utf8_from_wide(c, sizeof(c), w)) return 2;
        m_out(c, (u32)strlen(c));
        return 0;
    }
    if (!wcscmp(mode, L"--zc-os-exit") && argc >= 3) {      // exits with a hex code (any u32)
        ExitProcess((UINT)wcstoul(argv[2], nullptr, 16));
    }
    if (!wcscmp(mode, L"--zc-os-ready-sleep") && argc >= 3) {
        m_out("ready\n", 6);
        Sleep((DWORD)_wtoi(argv[2]));
        return 0;
    }
    if (!wcscmp(mode, L"--zc-os-breakaway") && argc >= 3) {  // starts this exe sleeping, outside our job
        wchar_t cmd[PATH_CAP + 64];
        swprintf(cmd, ARRAY_COUNT(cmd), L"\"%s\" --zc-os-sleep %s", test_self_exe(), argv[2]);
        STARTUPINFOW si = { sizeof(si) };
        PROCESS_INFORMATION pi = {};
        char line[64];
        if (CreateProcessW(test_self_exe(), cmd, nullptr, nullptr, FALSE, CREATE_BREAKAWAY_FROM_JOB | CREATE_NO_WINDOW,
                           nullptr, nullptr, &si, &pi)) {
            snprintf(line, sizeof(line), "pid %lu\n", pi.dwProcessId);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            snprintf(line, sizeof(line), "fail %lu\n", GetLastError());
        }
        m_out(line, (u32)strlen(line));
        return 0;
    }
    if (!wcscmp(mode, L"--zc-os-dllsearch") && argc >= 3) {  // bit 0: found in the cwd before, bit 1: after hardening
        if (!SetCurrentDirectoryW(argv[2])) return 8;
        int r = 0;
        HMODULE m = LoadLibraryExW(L"zc-planted-dll.dll", nullptr, LOAD_LIBRARY_AS_DATAFILE);
        if (m) { r |= 1; FreeLibrary(m); }
        harden_dll_search();
        m = LoadLibraryExW(L"zc-planted-dll.dll", nullptr, LOAD_LIBRARY_AS_DATAFILE);
        if (m) { r |= 2; FreeLibrary(m); }
        return r;
    }
    if (!wcscmp(mode, L"--zc-os-harden-wait")) {    // process DACL on, "ready", then waits for stdin EOF
        if (!harden_process(HARDEN_PROCESS_DACL)) return 3;
        m_out("ready\n", 6);
        char b[256];
        DWORD got = 0;
        while (ReadFile(GetStdHandle(STD_INPUT_HANDLE), b, sizeof(b), &got, nullptr) && got) {}
        return 0;
    }
    if (!wcscmp(mode, L"--zc-os-dacl-self")) return m_process_restricted(GetCurrentProcess()) ? 1 : 0;
    if (!wcscmp(mode, L"--zc-os-harden-parent")) {   // hardened; its child must not be (exit code = child's + 4 bits)
        int r = harden_process() ? 0 : 4;
        if (!m_process_restricted(GetCurrentProcess())) r |= 8;
        const char* args[] = { "--zc-os-dacl-self" };
        ProcOpts o = {};
        o.exe = m_self_exe8();
        o.args = args;
        o.arg_count = 1;
        o.timeout_ms = 20000;
        ProcResult res;
        proc_run(&o, &res);
        if (!res.started) r |= 16;
        r |= (int)res.exit_code & 3;
        proc_result_free(&res);
        return r;
    }
    if (!wcscmp(mode, L"--zc-os-envfile") && argc >= 4) {   // writes NAME's value (or <unset>) to FILE atomically
        wchar_t v[4096];
        char v8[8192];
        const DWORD n = GetEnvironmentVariableW(argv[2], v, ARRAY_COUNT(v));
        if (!n || n >= ARRAY_COUNT(v)) str_copy(v8, sizeof(v8), "<unset>");
        else utf8_from_wide(v8, sizeof(v8), v);
        wchar_t dst[PATH_CAP], tmp[PATH_CAP], sys[PATH_CAP];
        const DWORD dn = GetFullPathNameW(argv[3], ARRAY_COUNT(dst), dst, nullptr);
        if (!dn || dn + 4 >= ARRAY_COUNT(dst)) return 2;
        swprintf(tmp, ARRAY_COUNT(tmp), L"%s.tmp", dst);
        // Leave the test temp folder before publishing the file so cleanup never races our cwd handle.
        if (GetSystemDirectoryW(sys, ARRAY_COUNT(sys))) SetCurrentDirectoryW(sys);
        HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) return 2;
        DWORD put = 0;
        WriteFile(h, v8, (DWORD)strlen(v8), &put, nullptr);
        CloseHandle(h);
        return MoveFileExW(tmp, dst, MOVEFILE_REPLACE_EXISTING) ? 0 : 3;
    }
    if (!wcscmp(mode, L"--zc-os-crash2") && argc >= 4) {
        m_crash2(argv[2], argv[3]);
        return 2;
    }
    return -1;
}

// ---- small helpers ----------------------------------------------------------------------------------------

static bool m_write_file(const char* path8, const char* text) {
    wchar_t w[PATH_CAP];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path8)) return false;
    HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD put = 0;
    const bool ok = WriteFile(h, text, (DWORD)strlen(text), &put, nullptr) != 0;
    CloseHandle(h);
    return ok;
}

static bool m_mkdir(const char* path8) {
    wchar_t w[PATH_CAP];
    return wide_from_utf8(w, ARRAY_COUNT(w), path8) && (CreateDirectoryW(w, nullptr) || GetLastError() == ERROR_ALREADY_EXISTS);
}

static bool m_copy(const char* from8, const char* to8) {
    wchar_t f[PATH_CAP], t[PATH_CAP];
    return wide_from_utf8(f, ARRAY_COUNT(f), from8) && wide_from_utf8(t, ARRAY_COUNT(t), to8) && CopyFileW(f, t, FALSE);
}

static bool m_system_file(const char* name, char* out, u32 cap) {
    char pat[64];
    snprintf(pat, sizeof(pat), "%%SystemRoot%%\\System32\\%s", name);
    return str_expand_env(out, cap, pat) && path_is_file(out);
}

// proc_run of this exe with helper args; the result stays in r.
static bool m_run_self(const char* const* args, u32 n, ProcResult* r, ProcOpts* base = nullptr) {
    ProcOpts o = base ? *base : ProcOpts{};
    o.exe = m_self_exe8();
    o.args = args;
    o.arg_count = n;
    if (!o.timeout_ms) o.timeout_ms = 30000;
    return proc_run(&o, r);
}

// ---- proc: quoting --------------------------------------------------------------------------------------

TEST(test_os_more_quote, "os/proc: quoting edge cases (null, backslash runs, blanks, UTF-16)") {
    struct Row { const char* arg; const char* expect; };
    static const Row rows[] = {
        { "\\", "\\" },
        { "\\\\", "\\\\" },
        { "\"", "\"\\\"\"" },
        { "\\\"", "\"\\\\\\\"\"" },
        { " ", "\" \"" },
        { "a\\\\ b", "\"a\\\\ b\"" },
        { "a b\\\\\\", "\"a b\\\\\\\\\\\\\"" },
        { "\"\"", "\"\\\"\\\"\"" },
        { "v\vt", "\"v\vt\"" },
        { "nl\nx", "\"nl\nx\"" },
        { "\xE6\x97\xA5 \xE6\x9C\xAC", "\"\xE6\x97\xA5 \xE6\x9C\xAC\"" },
    };
    for (const Row& r : rows) {
        Vec<char> cmd = {};
        cmdline_arg(&cmd, r.arg);
        CHECKF(cmd.data && !strcmp(cmd.data, r.expect), "cmdline_arg(%s) = %s, want %s", r.arg, cmd.data ? cmd.data : "", r.expect);
        vec_free(&cmd);
    }
    Vec<char> c = {};
    cmdline_arg(&c, nullptr);
    CHECK(c.data && !strcmp(c.data, "\"\""));
    CHECK(!cmdline_arg_cmd(&c, nullptr) && !strcmp(c.data, "\"\""));
    CHECK(cmdline_arg_cmd(&c, "a\\") && !strcmp(c.data, "\"\" a\\"));
    CHECK(cmdline_arg_cmd(&c, "(x)\\\\") && !strcmp(c.data, "\"\" a\\ \"(x)\\\\\\\\\""));
    CHECK(cmdline_arg_cmd(&c, "t\tv\v") && !strcmp(c.data + c.count - 7, " \"t\tv\v\""));
    vec_free(&c);
    Vec<wchar_t> w = {};
    proc_quote_arg(&w, nullptr);
    CHECK(w.data && !wcscmp(w.data, L"\"\""));
    proc_quote_arg(&w, L"\xD83D\xDE00 \xD800");      // surrogate pair, lone surrogate: copied as they are
    CHECK(!wcscmp(w.data, L"\"\" \"\xD83D\xDE00 \xD800\""));
    vec_free(&w);
}

// ---- proc: spawn options ---------------------------------------------------------------------------------

TEST(test_os_more_cwd, "os/proc: working directory (set, non-ASCII, missing, empty = inherit)") {
    char dir[PATH_CAP], udir[PATH_CAP], missing[PATH_CAP];
    test_temp_path8("cwd-plain", dir, sizeof(dir));
    test_temp_path8("cwd-\xC3\xBC\xE6\x97\xA5 x", udir, sizeof(udir));
    test_temp_path8("cwd-missing", missing, sizeof(missing));
    CHECK(m_mkdir(dir) && m_mkdir(udir));
    const char* args[] = { "--zc-os-cwd" };
    ProcOpts o = {};
    ProcResult r;
    const char* dirs[] = { dir, udir };
    for (const char* d : dirs) {
        o.cwd = d;
        CHECKF(m_run_self(args, 1, &r, &o) && !_stricmp(r.out.data, d), "cwd %s: child saw %s (%s)", d, r.out.data, r.error);
        proc_result_free(&r);
    }
    o.cwd = missing;
    CHECKF(!m_run_self(args, 1, &r, &o) && !r.started && strstr(r.error, "can't start process"), "%s", r.error);
    proc_result_free(&r);
    // "" inherits ours.
    char mine[PATH_CAP];
    wchar_t wm[PATH_CAP];
    GetCurrentDirectoryW(PATH_CAP, wm);
    utf8_from_wide(mine, sizeof(mine), wm);
    o.cwd = "";
    CHECK(m_run_self(args, 1, &r, &o) && !_stricmp(r.out.data, mine));
    proc_result_free(&r);
}

TEST(test_os_more_exit_codes, "os/proc: exit codes (large, NTSTATUS-like, all bits) and result flags") {
    static const u32 codes[] = { 0, 1, 255, 256, 0x7FFFFFFF, 0xC0000005u, 0xFFFFFFFEu };
    for (u32 c : codes) {
        char hex[16];
        snprintf(hex, sizeof(hex), "%x", c);
        const char* args[] = { "--zc-os-exit", hex };
        ProcResult r;
        const bool ok = m_run_self(args, 2, &r);
        CHECKF(ok == (c == 0) && r.started && r.exit_code == c && !r.error[0] && !r.cancelled && !r.timed_out && !r.out_limited,
               "code 0x%x: ok %d exit 0x%x error %s", c, ok, r.exit_code, r.error);
        proc_result_free(&r);
        // proc_spawn / proc_wait see the same bits as an i32.
        Vec<char> cmd = {};
        cmdline_arg(&cmd, m_self_exe8());
        cmdline_arg(&cmd, "--zc-os-exit");
        cmdline_arg(&cmd, hex);
        ProcOpts o = {};
        o.cmdline = cmd.data;
        Proc p;
        char err[256];
        i32 code = 12345;
        CHECKF(proc_spawn(&p, &o, err, sizeof(err)) && proc_wait(&p, 20000, &code) && (u32)code == c, "spawn 0x%x: %s", c, err);
        CHECK(proc_wait(&p, 0, nullptr));       // exited: waiting again works, no code pointer needed
        proc_close(&p);
        vec_free(&cmd);
    }
}

// Lines of --zc-os-argvhex output decoded back to UTF-8 (argv[0] first).
static bool m_argv_line(const char* out, u32 index, char* line, u32 cap) {
    const char* p = out;
    for (u32 i = 0; p && i < index; ++i) {
        p = strchr(p, '\n');
        if (p) ++p;
    }
    if (!p) return false;
    wchar_t w[512];
    u32 n = 0;
    while (p[0] && p[0] != '\n' && n + 1 < ARRAY_COUNT(w)) {
        char h[5] = { p[0], p[1], p[2], p[3], 0 };
        w[n++] = (wchar_t)strtoul(h, nullptr, 16);
        p += 4;
    }
    w[n] = 0;
    return n ? utf8_from_wide(line, cap, w) > 0 : (line[0] = 0, true);
}

TEST(test_os_more_exe_and_cmdline, "os/proc: exe + cmdline together (the cmdline's argv[0] is kept), non-ASCII program path") {
    ProcOpts o = {};
    o.exe = m_self_exe8();
    o.cmdline = "\"fake argv0\" --zc-os-argvhex a \"b c\"";
    o.timeout_ms = 30000;
    ProcResult r;
    CHECKF(proc_run(&o, &r), "%s", r.error);
    char l0[256] = "", l2[256] = "", l3[256] = "";
    CHECK(r.out.data && m_argv_line(r.out.data, 0, l0, sizeof(l0)) && m_argv_line(r.out.data, 2, l2, sizeof(l2)) &&
          m_argv_line(r.out.data, 3, l3, sizeof(l3)));
    CHECKF(!strcmp(l0, "fake argv0") && !strcmp(l2, "a") && !strcmp(l3, "b c"), "argv: [%s] [%s] [%s]", l0, l2, l3);
    proc_result_free(&r);

    // A copy of this exe under a non-ASCII folder and name.
    char dir[PATH_CAP], exe[PATH_CAP];
    test_temp_path8("exe-\xC3\xA9\xE6\x97\xA5 (x)", dir, sizeof(dir));
    CHECK(m_mkdir(dir));
    snprintf(exe, sizeof(exe), "%s\\zc-\xC3\xBC-\xF0\x9F\x98\x80.exe", dir);
    CHECK(m_copy(m_self_exe8(), exe));
    const char* args[] = { "--zc-os-args", "x y" };
    o = {};
    o.exe = exe;
    o.args = args;
    o.arg_count = 2;
    o.timeout_ms = 30000;
    CHECKF(proc_run(&o, &r) && r.out.data && !strcmp(r.out.data, "|x y|\n"), "unicode exe: %s / %s", r.error, r.out.data);
    proc_result_free(&r);
    char found[PATH_CAP];
    CHECK(proc_find_exe(exe, found, sizeof(found)) && !strcmp(found, exe));
}

TEST(test_os_more_env_values, "os/proc: environment values with '=', Unicode, long values, null entries, prepend") {
    const char* args[] = { "--zc-os-env", "ZCM_V" };
    ProcOpts o = {};
    ProcResult r;
    char big[3001];
    memset(big, 'v', sizeof(big) - 1);
    big[sizeof(big) - 1] = 0;
    char longv[3100];
    snprintf(longv, sizeof(longv), "ZCM_V=%s", big);
    struct Row { const char* entry; const char* want; };
    const Row rows[] = {
        { "ZCM_V=b=c", "b=c" },
        { "ZCM_V==", "=" },
        { "zcm_v=\xE6\x97\xA5 \xC3\xA9", "\xE6\x97\xA5 \xC3\xA9" },
        { longv, big },
        { "ZCM_V", "<unset>" },          // no '=': ignored
    };
    for (const Row& row : rows) {
        const char* env[] = { nullptr, row.entry, nullptr };      // null entries are skipped
        o.env = env;
        o.env_count = 3;
        CHECKF(m_run_self(args, 2, &r, &o) && r.out.data && !strcmp(r.out.data, row.want), "%.40s: %.80s", row.entry,
               r.out.data ? r.out.data : r.error);
        proc_result_free(&r);
    }
    // Removing a variable that isn't set, env_count 0 with a non-null array.
    const char* rm[] = { "ZCM_NOT_SET_ANYWHERE=" };
    o.env = rm;
    o.env_count = 1;
    CHECK(m_run_self(args, 2, &r, &o) && !strcmp(r.out.data, "<unset>"));
    proc_result_free(&r);
    o.env_count = 0;
    CHECK(m_run_self(args, 2, &r, &o) && !strcmp(r.out.data, "<unset>"));
    proc_result_free(&r);
    // path_prepend in front of the inherited PATH.
    wchar_t* path = (wchar_t*)malloc(32767 * sizeof(wchar_t));
    const DWORD pn = path ? GetEnvironmentVariableW(L"PATH", path, 32767) : 0;
    char* path8 = (pn > 0 && pn < 32767) ? utf8_dup(path) : nullptr;
    const char* pargs[] = { "--zc-os-env", "PATH" };
    o = {};
    o.path_prepend = "C:\\zc-more-first";
    if (path8 && strlen(path8) < 4000) {
        Vec<char> want = {};
        buf_printf(&want, "C:\\zc-more-first;%s", path8);
        CHECKF(m_run_self(pargs, 2, &r, &o) && !strcmp(r.out.data, want.data), "PATH: %.200s", r.out.data);
        proc_result_free(&r);
        vec_free(&want);
    }
    free(path8);
    free(path);
}

namespace {
struct MStream {
    std::atomic<u64> bytes;
    u64 hash;               // FNV-1a over everything (reader thread only, read after proc_close)
    HANDLE ready;           // set on the first output
    std::atomic<bool>* cancel;
};
}  // namespace

static void m_on_bytes(void* user, const char* s, u32 n) {
    MStream* m = (MStream*)user;
    for (u32 i = 0; i < n; ++i) m->hash = (m->hash ^ (u8)s[i]) * 0x100000001B3ull;
    m->bytes.fetch_add(n);
    if (m->ready) SetEvent(m->ready);
    if (m->cancel) m->cancel->store(true);
}

TEST(test_os_more_stdin_pipe, "os/proc: 1 MiB through a stdin pipe and back, capture reset by take, writes after exit fail") {
    const u32 size = 1u << 20;
    u8* data = (u8*)malloc(size);
    u64 want_hash = 0xCBF29CE484222325ull;
    for (u32 i = 0; i < size; ++i) {
        data[i] = (u8)(i * 13 + (i >> 11));
        want_hash = (want_hash ^ data[i]) * 0x100000001B3ull;
    }
    MStream m = {};
    m.hash = 0xCBF29CE484222325ull;
    const char* args[] = { "--zc-os-cat" };
    ProcOpts o = {};
    o.exe = m_self_exe8();
    o.args = args;
    o.arg_count = 1;
    o.flags = PROC_STDIN_PIPE;
    o.on_out = m_on_bytes;
    o.user = &m;
    o.reader_stack = 1u << 20;
    Proc p;
    char err[256];
    CHECKF(proc_spawn(&p, &o, err, sizeof(err)), "%s", err);
    bool wrote = true;
    for (u32 off = 0; off < size && wrote; off += 65536) wrote = proc_write(&p, data + off, 65536);
    CHECK(wrote);
    proc_close_stdin(&p);
    i32 code = -1;
    CHECK(proc_wait(&p, 20000, &code) && code == 0);
    CHECK(proc_wait_output(&p, 5000));
    Vec<char> out = {};
    proc_take(&p, &out);
    CHECK(out.count > 60 * 1024 && out.count < 62 * 1024 && !memcmp(out.data, data, 30 * 1024));
    CHECK(strstr(out.data + 30 * 1024, "bytes of output omitted") != nullptr);
    CHECK(!memcmp(out.data + out.count - 30 * 1024, data + size - 30 * 1024, 30 * 1024));
    out.count = 0;
    proc_take(&p, &out);
    CHECK(out.count == 0);
    proc_close(&p);
    CHECK(m.bytes.load() == size && m.hash == want_hash);
    vec_free(&out);
    free(data);

    // The child exits without reading: a write to its stdin fails instead of blocking.
    const char* quit[] = { "--zc-os-exit", "0" };
    o = {};
    o.exe = m_self_exe8();
    o.args = quit;
    o.arg_count = 2;
    o.flags = PROC_STDIN_PIPE;
    CHECKF(proc_spawn(&p, &o, err, sizeof(err)), "%s", err);
    CHECK(proc_wait(&p, 20000, &code) && code == 0);
    static u8 chunk[256 * 1024];
    CHECK(!proc_write(&p, chunk, sizeof(chunk)));
    proc_close(&p);
}

TEST(test_os_more_stderr_caps, "os/proc: separate stderr stream + callback, small head / tail caps") {
    Vec<char> got = {};
    const char* args[] = { "--zc-os-err", "boom on stderr", "3" };
    ProcOpts o = {};
    o.exe = m_self_exe8();
    o.args = args;
    o.arg_count = 3;
    o.flags = PROC_STDERR_SEPARATE;
    MStream m = {};
    o.on_err = m_on_bytes;
    o.user = &m;
    Proc p;
    char err[256];
    i32 code = 0;
    CHECKF(proc_spawn(&p, &o, err, sizeof(err)), "%s", err);
    CHECK(proc_wait(&p, 20000, &code) && code == 3 && proc_wait_output(&p, 5000));
    proc_take(&p, &got, true);
    CHECK(got.data && !strcmp(got.data, "boom on stderr"));
    got.count = 0;
    proc_take(&p, &got);
    CHECK(got.data && !strcmp(got.data, "out\n"));
    proc_close(&p);
    CHECK(m.bytes.load() == 14);

    // 10000 bytes into a 100-byte head and a 50-byte tail.
    const char* big[] = { "--zc-os-big", "10000" };
    o = {};
    o.exe = m_self_exe8();
    o.args = big;
    o.arg_count = 2;
    o.head_cap = 100;
    o.tail_cap = 50;
    CHECKF(proc_spawn(&p, &o, err, sizeof(err)), "%s", err);
    CHECK(proc_wait(&p, 20000, &code) && proc_wait_output(&p, 5000));
    got.count = 0;
    proc_take(&p, &got);
    proc_close(&p);
    CHECKF(got.count == 100 + 50 + strlen("\n\n... [9850 bytes of output omitted] ...\n\n") && strstr(got.data, "[9850 bytes"),
           "%u bytes: %s", got.count, got.data);
    vec_free(&got);
}

TEST(test_os_more_run_stdin_ignored, "os/proc: proc_run returns when the child ignores a large stdin") {
    const u32 size = 16u << 20;
    u8* data = (u8*)calloc(size, 1);
    const char* args[] = { "--zc-os-exit", "0" };
    ProcOpts o = {};
    o.stdin_data = data;
    o.stdin_size = size;
    ProcResult r;
    const f64 t0 = timer_now();
    CHECKF(m_run_self(args, 2, &r, &o) && r.exit_code == 0, "%s", r.error);
    CHECK(timer_now() - t0 < 10.0);
    proc_result_free(&r);
    // stdin_size without data: nothing written, stdin closed.
    const char* cat[] = { "--zc-os-cat" };
    o.stdin_data = nullptr;
    CHECK(m_run_self(cat, 1, &r, &o) && r.out.count == 0);
    proc_result_free(&r);
    free(data);
}

TEST(test_os_more_cancel_callback, "os/proc: cancel set from the output callback stops the run") {
    std::atomic<bool> cancel{ false };
    MStream m = {};
    m.cancel = &cancel;
    const char* args[] = { "--zc-os-ready-sleep", "30000" };
    ProcOpts o = {};
    o.on_out = m_on_bytes;
    o.user = &m;
    o.cancel = &cancel;
    ProcResult r;
    const f64 t0 = timer_now();
    CHECK(!m_run_self(args, 2, &r, &o));
    CHECKF(r.started && r.cancelled && !r.timed_out && !strcmp(r.error, "cancelled") && r.out.data &&
               !strcmp(r.out.data, "ready\n"),
           "%s / %s", r.error, r.out.data);
    CHECK(timer_now() - t0 < 10.0);
    proc_result_free(&r);
}

TEST(test_os_more_keep_limits, "os/proc: stdout_keep / stderr_keep / KEEP_HEAD boundaries, max_stdout with keep") {
    ProcResult r;
    ProcOpts o = {};
    const char* exact[] = { "--zc-os-big", "4096" };
    o.stdout_keep = 4096;
    CHECK(m_run_self(exact, 2, &r, &o) && r.out.count == 4096 && !strstr(r.out.data, "[...]"));
    proc_result_free(&r);
    o.stdout_keep = 4095;
    CHECK(m_run_self(exact, 2, &r, &o) && r.out.count == 4095 && strstr(r.out.data, "\n[...]\n"));
    proc_result_free(&r);
    o.flags = PROC_KEEP_HEAD;
    o.stdout_keep = 10;
    CHECK(m_run_self(exact, 2, &r, &o) && r.out.count == 10 && !strcmp(r.out.data, "abcdefghij"));
    proc_result_free(&r);

    // stderr: 200 bytes kept as 100 (head only, or head + marker + tail; under 64 counts as 64).
    char text[201];
    for (u32 i = 0; i < 200; ++i) text[i] = (char)('A' + i % 26);
    text[200] = 0;
    const char* err_args[] = { "--zc-os-err", text, "0" };
    o = {};
    o.stderr_keep = 100;
    o.flags = PROC_KEEP_HEAD;
    CHECK(m_run_self(err_args, 3, &r, &o) && r.err.count == 100 && !strncmp(r.err.data, text, 100));
    proc_result_free(&r);
    o.flags = 0;
    CHECK(m_run_self(err_args, 3, &r, &o) && r.err.count == 100 && strstr(r.err.data, "\n[...]\n") &&
          !strcmp(r.err.data + 100 - 43, text + 200 - 43));
    proc_result_free(&r);
    o.stderr_keep = 10;
    CHECK(m_run_self(err_args, 3, &r, &o) && r.err.count == 64);
    proc_result_free(&r);

    // max_stdout and stdout_keep together: limited, memory bounded by the keep.
    const char* huge[] = { "--zc-os-big", "8388608" };
    o = {};
    o.max_stdout = 256 * 1024;
    o.stdout_keep = 1000;
    CHECK(!m_run_self(huge, 2, &r, &o));
    CHECK(r.out_limited && r.out.count <= 1000 && strstr(r.error, "output larger than 262144 bytes"));
    proc_result_free(&r);
}

TEST(test_os_more_zeroed, "os/proc: functions on a zeroed / closed Proc and ProcResult are safe") {
    Proc z = {};
    i32 code = 77;
    CHECK(proc_wait(&z, 0, &code) && code == 77);
    CHECK(proc_wait_output(&z, 0));
    Vec<char> out = {};
    proc_take(&z, &out);
    proc_take(&z, &out, true);
    CHECK(out.count == 0);
    CHECK(!proc_write(&z, "x", 1));
    proc_close_stdin(&z);
    proc_kill(&z);
    const char* names[] = { "cmd.exe" };
    CHECK(!proc_job_runs_any(&z, names, 1) && !proc_job_runs_any(nullptr, names, 1));
    proc_close(&z);
    proc_close(&z);
    ProcResult r = {};
    proc_result_free(&r);
    proc_result_free(&r);

    // A real one, closed twice; then nothing in its job.
    const char* args[] = { "--zc-os-sleep", "30000" };
    ProcOpts o = {};
    o.exe = m_self_exe8();
    o.args = args;
    o.arg_count = 2;
    o.flags = PROC_NO_CAPTURE;
    Proc p;
    char err[256];
    CHECKF(proc_spawn(&p, &o, err, sizeof(err)), "%s", err);
    CHECK(!proc_job_runs_any(&p, nullptr, 1));
    proc_close(&p);
    proc_close(&p);
    CHECK(p.process == nullptr && p.job == nullptr);
}

TEST(test_os_more_search, "os/proc: search: quoted / relative PATH entries, .com fallback, bin_dir rules, small buffers") {
    char host[PATH_CAP];
    CHECK(m_system_file("hostname.exe", host, sizeof(host)));
    char d1[PATH_CAP], d2[PATH_CAP], d3[PATH_CAP], t[PATH_CAP];
    test_temp_path8("path q dir", d1, sizeof(d1));       // quoted PATH entry
    test_temp_path8("path-com", d2, sizeof(d2));
    test_temp_path8("path-rel", d3, sizeof(d3));
    CHECK(m_mkdir(d1) && m_mkdir(d2) && m_mkdir(d3));
    snprintf(t, sizeof(t), "%s\\zc-m-tool.exe", d1);
    CHECK(m_copy(host, t));
    snprintf(t, sizeof(t), "%s\\zc-m-com.com", d2);
    CHECK(m_copy(host, t));
    snprintf(t, sizeof(t), "%s\\zc-m-tool2.exe", d2);
    CHECK(m_copy(host, t));
    snprintf(t, sizeof(t), "%s\\zc-m-rel.exe", d3);
    CHECK(m_copy(host, t));

    wchar_t* saved = (wchar_t*)malloc(32767 * sizeof(wchar_t));
    const DWORD sn = saved ? GetEnvironmentVariableW(L"PATH", saved, 32767) : 0;
    wchar_t cwd[PATH_CAP], wd3[PATH_CAP];
    const DWORD cn = GetCurrentDirectoryW(PATH_CAP, cwd);
    wide_from_utf8(wd3, PATH_CAP, d3);
    Vec<char> np = {};
    buf_printf(&np, "\"%s\";%s;.;path-rel", d1, d2);
    wchar_t* wnp = wide_dup(np.data);
    SetEnvironmentVariableW(L"PATH", wnp);
    SetCurrentDirectoryW(wd3);      // "." and "path-rel" are relative: never searched by the safe modes

    char out[PATH_CAP];
    const bool quoted = proc_find_exe("zc-m-tool", out, sizeof(out)) && strstr(out, "path q dir");
    const bool com = proc_find_exe("zc-m-com", out, sizeof(out)) && strstr(out, ".com");
    const bool rel = proc_find_exe("zc-m-rel", out, sizeof(out));
    const bool rel_sys = proc_find_exe_ex("zc-m-rel", PROC_SEARCH_SYSTEM, nullptr, out, sizeof(out));
    const bool rel_legacy = proc_find_exe_ex("zc-m-rel.exe", PROC_SEARCH_LEGACY, nullptr, out, sizeof(out));
    // bin_dir: relative is ignored by the safe search; a too-small output buffer fails cleanly.
    const bool bin_rel = proc_find_exe_ex("zc-m-rel", PROC_SEARCH_SAFE, ".", out, sizeof(out));
    const bool tiny = proc_find_exe("zc-m-tool", out, 8);
    const bool small_empty = out[0] == 0;
    // PROC_SEARCH_PATH: the cmdline's first token gets ".exe"; it runs.
    ProcOpts o = {};
    o.cmdline = "zc-m-com.com";
    o.search = PROC_SEARCH_PATH;
    ProcResult r;
    const bool ran_com = proc_run(&o, &r) && r.out.count > 0;
    char run_err[300];
    snprintf(run_err, sizeof(run_err), "%s", r.error);
    proc_result_free(&r);
    o.cmdline = "zc-m-tool2";
    const bool ran_tool = proc_run(&o, &r) && r.out.count > 0;
    if (!run_err[0]) snprintf(run_err, sizeof(run_err), "%s", r.error);
    proc_result_free(&r);

    if (cn > 0 && cn < PATH_CAP) SetCurrentDirectoryW(cwd);
    SetEnvironmentVariableW(L"PATH", (sn > 0 && sn < 32767) ? saved : nullptr);
    free(saved);
    free(wnp);
    vec_free(&np);

    CHECK(quoted);
    CHECK(com);
    CHECK(!rel && !rel_sys && !bin_rel);
    CHECK(rel_legacy);      // Windows' own search includes the current directory: what PROC_SEARCH_LEGACY is
    CHECK(!tiny && small_empty);
    CHECKF(ran_com && ran_tool, "com %d tool %d: %s", ran_com, ran_tool, run_err);
    CHECK(!proc_find_exe(nullptr, out, sizeof(out)) && !out[0]);
    CHECK(!proc_find_exe("", out, sizeof(out)));
    CHECK(!proc_find_exe("C:\\zc-not-here\\x.exe", out, sizeof(out)));
    CHECK(proc_find_exe_ex("cmd.exe", PROC_SEARCH_LEGACY, nullptr, out, sizeof(out)) && path_is_file(out));
    CHECK(!proc_find_exe_ex("cmd", PROC_SEARCH_LEGACY, nullptr, out, sizeof(out)));     // SearchPathW adds no extension
    // SearchPathW finds directories too ("..", "."): never reported as a program.
    CHECK(!proc_find_exe_ex("..", PROC_SEARCH_PATH, nullptr, out, sizeof(out)));
    CHECK(!proc_find_exe_ex(".", PROC_SEARCH_PATH, nullptr, out, sizeof(out)));
    CHECK(!proc_find_exe_ex("..", PROC_SEARCH_LEGACY, nullptr, out, sizeof(out)));
    CHECK(!proc_find_exe("..", "C:\\Windows", out, sizeof(out)));
}

TEST(test_os_more_bad_programs, "os/proc: empty / blank command lines, batch names, directories are refused") {
    ProcOpts o = {};
    ProcResult r;
    static const char* const blank[] = { "   ", "\"\" x", "\t" };
    for (const char* b : blank) {
        o = {};
        o.cmdline = b;
        CHECKF(!proc_run(&o, &r) && !r.started && strstr(r.error, "empty command line"), "[%s]: %s", b, r.error);
        proc_result_free(&r);
        o.search = PROC_SEARCH_SYSTEM;
        CHECKF(!proc_run(&o, &r) && !r.started && r.error[0], "system [%s]: %s", b, r.error);
        proc_result_free(&r);
    }
    o = {};
    o.exe = "tool.cmd";
    CHECK(!proc_run(&o, &r) && strstr(r.error, "batch files are not started"));
    proc_result_free(&r);
    o.exe = "zc-no-such-program-xyz";
    o.search = PROC_SEARCH_PATH;
    CHECK(!proc_run(&o, &r) && !strcmp(r.error, "zc-no-such-program-xyz not found"));
    proc_result_free(&r);
    o.search = PROC_SEARCH_SYSTEM;
    o.exe = nullptr;
    o.cmdline = "zc-no-such-program-xyz --x";
    CHECK(!proc_run(&o, &r) && strstr(r.error, "wasn't found"));
    proc_result_free(&r);
    // A directory named like a program.
    char dir[PATH_CAP];
    test_temp_path8("dir.exe", dir, sizeof(dir));
    CHECK(m_mkdir(dir));
    o = {};
    o.exe = dir;
    CHECK(!proc_run(&o, &r) && !r.started);
    proc_result_free(&r);
    // Batch path with % (legacy: used as given) is refused before anything runs.
    o = {};
    o.exe = "C:\\zc%PATH%\\t.cmd";
    o.search = PROC_SEARCH_LEGACY;
    CHECK(!proc_run(&o, &r) && strstr(r.error, "batch file path"));
    proc_result_free(&r);
    // Detached: the same errors, nothing started.
    char err[256];
    o = {};
    o.cmdline = "   ";
    CHECK(!proc_spawn_detached(&o, err, sizeof(err)) && strstr(err, "empty command line"));
}

// True when this process runs in a job that doesn't allow breakaway (then no grandchild can leave any job).
static bool m_outer_job_blocks_breakaway() {
    BOOL in = FALSE;
    if (!IsProcessInJob(GetCurrentProcess(), nullptr, &in) || !in) return false;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {};
    if (!QueryInformationJobObject(nullptr, JobObjectExtendedLimitInformation, &li, sizeof(li), nullptr)) return true;
    return !(li.BasicLimitInformation.LimitFlags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK));
}

TEST(test_os_more_breakaway, "os/proc: PROC_BREAKAWAY_OK lets a grandchild leave the job; default refuses") {
    const char* args[] = { "--zc-os-breakaway", "20000" };
    ProcOpts o = {};
    ProcResult r;
    CHECK(m_run_self(args, 2, &r, &o));
    CHECKF(r.out.data && !strncmp(r.out.data, "fail ", 5), "default job allowed breakaway: %s", r.out.data);
    proc_result_free(&r);
    if (m_outer_job_blocks_breakaway()) return;
    o.flags = PROC_BREAKAWAY_OK;
    CHECK(m_run_self(args, 2, &r, &o));
    const bool started = r.out.data && !strncmp(r.out.data, "pid ", 4);
    CHECKF(started, "breakaway refused: %s", r.out.data);
    if (started) {
        // Outside the job: still running after the run (and its job) ended. Ended here.
        const DWORD pid = (DWORD)strtoul(r.out.data + 4, nullptr, 10);
        HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
        CHECK(h != nullptr);
        if (h) {
            CHECK(WaitForSingleObject(h, 0) == WAIT_TIMEOUT);
            TerminateProcess(h, 1);
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
        }
    }
    proc_result_free(&r);
    // PROC_JOB_OPTIONAL still makes a job when it can.
    const char* sleep[] = { "--zc-os-sleep", "1" };
    o = {};
    o.exe = m_self_exe8();
    o.args = sleep;
    o.arg_count = 2;
    o.flags = PROC_JOB_OPTIONAL;
    Proc p;
    char err[256];
    CHECKF(proc_spawn(&p, &o, err, sizeof(err)) && p.job != nullptr, "%s", err);
    proc_close(&p);
}

TEST(test_os_more_detached, "os/proc: detached spawn gets cwd and env, never NoDefaultCurrentDirectoryInExePath") {
    char dir[PATH_CAP];
    test_temp_path8("detached-cwd", dir, sizeof(dir));
    CHECK(m_mkdir(dir));
    const bool shell_has_it = GetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", nullptr, 0) > 0;
    struct Row { const char* name; const char* file; const char* want; };
    const Row rows[] = {
        { "ZCM_DET", "det-env.txt", "det-value \xC3\xA9" },
        { "NoDefaultCurrentDirectoryInExePath", "det-nocwd.txt", "<unset>" },
    };
    for (const Row& row : rows) {
        if (!strcmp(row.want, "<unset>") && shell_has_it) continue;
        const char* args[] = { "--zc-os-envfile", row.name, row.file };       // relative: lands in cwd
        const char* env[] = { "ZCM_DET=det-value \xC3\xA9" };
        ProcOpts o = {};
        o.exe = m_self_exe8();
        o.args = args;
        o.arg_count = 3;
        o.cwd = dir;
        o.env = env;
        o.env_count = 1;
        char err[256];
        CHECKF(proc_spawn_detached(&o, err, sizeof(err)), "%s", err);
        char path[PATH_CAP];
        snprintf(path, sizeof(path), "%s\\%s", dir, row.file);
        char* text = nullptr;
        for (u32 i = 0; i < 750 && !text; ++i) {
            text = test_read_file(path, nullptr);
            if (!text) Sleep(20);
        }
        CHECKF(text && !strcmp(text, row.want), "%s: %s", row.name, text ? text : "(no file)");
        free(text);
    }
}

// ---- crypto -----------------------------------------------------------------------------------------------

static bool m_unhex(const char* s, u8* out, u32 n) {
    for (u32 i = 0; i < n; ++i) {
        char h[3] = { s[2 * i], s[2 * i + 1], 0 };
        if (!h[0] || !h[1]) return false;
        out[i] = (u8)strtoul(h, nullptr, 16);
    }
    return s[2 * n] == 0;
}

static bool m_digest_hex(u8 alg, const void* p, u64 n, const char* want) {
    u8 d[BCR_MAX_DIGEST];
    char hex[2 * BCR_MAX_DIGEST + 1];
    if (!bcr_hash(alg, p, n, d)) return false;
    bcr_hex(d, bcr_hash_size(alg), hex);
    return !strcmp(hex, want);
}

TEST(test_os_more_crypto_digests, "os/crypto: more known answers (MD5 suite, empty / two-block messages, a million a)") {
    struct Row { u8 alg; const char* msg; const char* want; };
    static const Row rows[] = {
        { BCR_MD5, "", "d41d8cd98f00b204e9800998ecf8427e" },
        { BCR_MD5, "a", "0cc175b9c0f1b6a831c399e269772661" },
        { BCR_MD5, "message digest", "f96b697d7cb7938d525a2f31aaf161d0" },
        { BCR_MD5, "abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b" },
        { BCR_SHA1, "", "da39a3ee5e6b4b0d3255bfef95601890afd80709" },
        { BCR_SHA1, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "84983e441c3bd26ebaae4aa1f95129e5e54670f1" },
        { BCR_SHA384, "", "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b" },
        { BCR_SHA512, "",
          "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e" },
        { BCR_SHA512,
          "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
          "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909" },
    };
    for (const Row& r : rows) CHECKF(m_digest_hex(r.alg, r.msg, strlen(r.msg), r.want), "%s(\"%.20s\")", bcr_hash_name(r.alg), r.msg);
    const u32 million = 1000000;
    char* a = (char*)malloc(million);
    memset(a, 'a', million);
    CHECK(m_digest_hex(BCR_SHA256, a, million, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    CHECK(m_digest_hex(BCR_SHA1, a, million, "34aa973cd4c4daa4f61eeb2bdbad27316534016f"));
    free(a);
    static const char* const names[] = { "md5", "sha1", "sha256", "sha384", "sha512" };
    static const u32 sizes[] = { 16, 20, 32, 48, 64 };
    for (u8 i = 0; i < BCR_HASH_COUNT; ++i) CHECK(!strcmp(bcr_hash_name(i), names[i]) && bcr_hash_size(i) == sizes[i]);
}

TEST(test_os_more_crypto_hmac, "os/crypto: HMAC RFC 4231 / 2202 vectors, keys longer than a block") {
    u8 k20[20], k131[131], d[64];
    char hex[129];
    memset(k20, 0x0b, sizeof(k20));
    memset(k131, 0xaa, sizeof(k131));
    struct Row { u8 alg; const u8* key; u32 kl; const char* msg; const char* want; };
    const Row rows[] = {
        { BCR_SHA256, k20, 20, "Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7" },
        { BCR_SHA384, k20, 20, "Hi There",
          "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6" },
        { BCR_SHA512, k20, 20, "Hi There",
          "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854" },
        { BCR_SHA512, (const u8*)"Jefe", 4, "what do ya want for nothing?",
          "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737" },
        { BCR_SHA256, k131, 131, "Test Using Larger Than Block-Size Key - Hash Key First",
          "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54" },
        { BCR_SHA512, k131, 131, "Test Using Larger Than Block-Size Key - Hash Key First",
          "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598" },
        { BCR_SHA1, k20, 20, "Hi There", "b617318655057264e28bc0b6fb378c8ef146be00" },
        { BCR_SHA1, (const u8*)"Jefe", 4, "what do ya want for nothing?", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79" },
        { BCR_MD5, k20, 16, "Hi There", "9294727a3638bb1c13f48ef8158bfc9d" },
    };
    for (const Row& r : rows) {
        CHECK(bcr_hmac(r.alg, r.key, r.kl, r.msg, strlen(r.msg), d));
        bcr_hex(d, bcr_hash_size(r.alg), hex);
        CHECKF(!strcmp(hex, r.want), "hmac-%s key %u: %s", bcr_hash_name(r.alg), r.kl, hex);
    }
    CHECK(!bcr_hmac(BCR_HASH_COUNT, k20, 20, "x", 1, d));
    CHECK(!bcr_hmac(BCR_SHA256, k20, 20, nullptr, 5, d));
}

TEST(test_os_more_crypto_aes, "os/crypto: AES-192 / AES-256 SP 800-38A vectors") {
    u8 pt[32], k192[24], k256[32], iv[16], ctr[16], ct[32], out[32];
    m_unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51", pt, 32);
    m_unhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", k192, 24);
    m_unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", k256, 32);
    m_unhex("000102030405060708090a0b0c0d0e0f", iv, 16);
    m_unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", ctr, 16);
    struct Row { u8 mode; const u8* key; u32 kl; const u8* iv; u32 n; const char* ct; };
    const Row rows[] = {
        { BCR_AES_ECB, k192, 24, nullptr, 16, "bd334f1d6e45f25ff712a214571fa5cc" },
        { BCR_AES_ECB, k256, 32, nullptr, 32, "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870" },
        { BCR_AES_CBC, k192, 24, iv, 16, "4f021db243bc633d7178183a9fa071e8" },
        { BCR_AES_CBC, k256, 32, iv, 32, "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d" },
        { BCR_AES_CFB128, k192, 24, iv, 16, "cdc80d6fddf18cab34c25909c99a4174" },
        { BCR_AES_CFB128, k256, 32, iv, 16, "dc7e84bfda79164b7ecd8486985d3860" },
        { BCR_AES_CTR, k192, 24, ctr, 16, "1abc932417521ca24f2b0459fe7e6e0b" },
        { BCR_AES_CTR, k256, 32, ctr, 16, "601ec313775789a5b7a7f504bbf3d228" },
    };
    for (const Row& r : rows) {
        CHECK(m_unhex(r.ct, ct, r.n));
        CHECKF(bcr_aes_encrypt(r.mode, r.key, r.kl, r.iv, pt, r.n, out) && !memcmp(out, ct, r.n), "encrypt mode %u key %u", r.mode, r.kl);
        CHECKF(bcr_aes_decrypt(r.mode, r.key, r.kl, r.iv, ct, r.n, out) && !memcmp(out, pt, r.n), "decrypt mode %u key %u", r.mode, r.kl);
    }
}

TEST(test_os_more_crypto_invalid, "os/crypto: invalid input is refused, empty input accepted") {
    u8 d[64], buf[32] = {}, key[16] = {}, iv[16] = {};
    BcrHash h = {};
    CHECK(!bcr_hash_begin(&h, 9) && h.handle == nullptr);
    CHECK(!bcr_hash_update(&h, "x", 1));
    CHECK(!bcr_hash_update(nullptr, "x", 1));
    CHECK(!bcr_hash_end(&h, d));
    CHECK(!bcr_hash_end(nullptr, d));
    bcr_hash_abort(&h);
    CHECK(bcr_hash_begin(&h, BCR_SHA256));
    CHECK(!bcr_hash_update(&h, nullptr, 3));
    CHECK(bcr_hash_update(&h, nullptr, 0));
    CHECK(!bcr_hash_end(&h, nullptr) && h.handle != nullptr);       // no digest buffer: the handle stays for abort
    bcr_hash_abort(&h);
    CHECK(h.handle == nullptr);
    CHECK(bcr_hash(BCR_SHA256, nullptr, 0, d));
    CHECK(!bcr_hash(BCR_SHA256, nullptr, 1, d));
    char hex[65] = "junk";
    CHECK(!bcr_sha256_hex(nullptr, 1, hex) && hex[0] == 0);
    CHECK(!bcr_sha256(nullptr, 1, d));
    bcr_hex(d, 0, hex);
    CHECK(hex[0] == 0);
    // AES: nothing to do succeeds; missing key / data / IV, unknown modes fail.
    CHECK(bcr_aes_encrypt(BCR_AES_CBC, nullptr, 0, nullptr, nullptr, 0, nullptr));
    CHECK(!bcr_aes_encrypt(BCR_AES_CTR, nullptr, 16, iv, buf, 16, buf));
    CHECK(!bcr_aes_encrypt(BCR_AES_CTR, key, 16, iv, nullptr, 16, buf));
    CHECK(!bcr_aes_decrypt(BCR_AES_CTR, key, 16, iv, buf, 16, nullptr));
    CHECK(!bcr_aes_decrypt(BCR_AES_CFB8, key, 16, nullptr, buf, 16, buf));
    CHECK(bcr_aes_encrypt(BCR_AES_ECB, key, 16, nullptr, buf, 16, buf));
    CHECK(!bcr_aes_encrypt(BCR_AES_ECB, key, 16, nullptr, buf, 8, buf));
    CHECK(!bcr_aes_encrypt(200, key, 16, iv, buf, 16, buf));
    CHECK(!bcr_aes_encrypt(BCR_AES_CTR, key, 0, iv, buf, 16, buf));
    // PKCS#7.
    u8 p[32];
    memset(p, 16, 16);
    CHECK(bcr_pkcs7_unpad(p, 16) == 0);
    p[15] = 0;
    CHECK(bcr_pkcs7_unpad(p, 16) == ~0ull);
    memset(p, 17, 32);
    CHECK(bcr_pkcs7_unpad(p, 32) == ~0ull);
    p[0] = 2;
    CHECK(bcr_pkcs7_unpad(p, 1) == ~0ull);      // longer than the data
    p[0] = 1;
    CHECK(bcr_pkcs7_unpad(p, 1) == 0);
}

// ---- jobs / threads ---------------------------------------------------------------------------------------

static void m_add_one(void* p) { ((std::atomic<u32>*)p)->fetch_add(1); }

static void m_nested(void* p) {
    Job inner[4];
    for (Job& j : inner) job_start(&j, m_add_one, p);
    for (Job& j : inner) job_wait(&j);
}

static u32 m_limit_two() { return 2; }

static void m_wait_event(void* p) { WaitForSingleObject((HANDLE)p, 20000); }

TEST(test_os_more_jobs, "os/jobs: nested jobs, job_for inline cases and limits, thread_join timeout, long names") {
    jobs_configure(nullptr);
    std::atomic<u32> n{ 0 };
    Job outer[4];
    for (Job& j : outer) job_start(&j, m_nested, &n);
    for (Job& j : outer) job_wait(&j);
    CHECK(n.load() == 16);
    job_wait(&outer[0]);        // waiting again: no-op

    // cap 1 / cap 0: everything on the caller's thread; block 0 counts as 1.
    const DWORD me = GetCurrentThreadId();
    std::atomic<u32> other{ 0 }, items{ 0 };
    job_for(1000, 0, 1, [&](u32 lo, u32 hi) {
        if (GetCurrentThreadId() != me) other.fetch_add(1);
        items.fetch_add(hi - lo);
        if (hi - lo != 1) other.fetch_add(100);
    });
    job_for(100, 7, 0, [&](u32 lo, u32 hi) {
        if (GetCurrentThreadId() != me) other.fetch_add(1);
        items.fetch_add(hi - lo);
    });
    CHECK(other.load() == 0 && items.load() == 1100);
    // A concurrency limit of 2: at most two distinct threads run a job_for.
    JobsConfig cfg = {};
    cfg.concurrency_limit = m_limit_two;
    jobs_configure(&cfg);
    CHECK(job_threads(64) <= 2 && job_threads_raw(64) >= job_threads(64));
    DWORD seen[8] = {};
    std::atomic<u32> nseen{ 0 };
    SRWLOCK lock = SRWLOCK_INIT;
    job_for(64, 1, 64, [&](u32, u32) {
        AcquireSRWLockExclusive(&lock);
        const DWORD t = GetCurrentThreadId();
        bool known = false;
        for (u32 i = 0; i < nseen.load() && i < 8; ++i) known = known || seen[i] == t;
        if (!known && nseen.load() < 8) seen[nseen.fetch_add(1)] = t;
        ReleaseSRWLockExclusive(&lock);
        Sleep(1);
    });
    CHECK(nseen.load() >= 1 && nseen.load() <= 2);
    jobs_configure(nullptr);

    // thread_join times out on a running thread, then joins.
    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    void* t = thread_start(m_wait_event, ev, nullptr, 0);
    CHECK(t != nullptr);
    CHECK(!thread_join(t, 0));
    CHECK(!thread_join(t, 20));
    SetEvent(ev);
    CHECK(thread_join(t, ~0u));
    CloseHandle(ev);

    // A long UTF-8 name is cut at a code point boundary (127 UTF-16 units).
    char name[400] = "zc-";
    for (u32 i = 0; i < 120; ++i) strcat_s(name, "\xC3\xA9");
    thread_set_name(name);
    PWSTR desc = nullptr;
    CHECK(SUCCEEDED(GetThreadDescription(GetCurrentThread(), &desc)) && desc);
    if (desc) {
        const size_t len = wcslen(desc);
        CHECKF(len > 100 && len <= 127 && desc[0] == L'z' && desc[len - 1] == 0xE9, "len %zu", len);
        LocalFree(desc);
    }
    thread_set_name(nullptr);
    thread_set_name("zc-test-main");
}

// ---- harden -----------------------------------------------------------------------------------------------

static bool m_elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION e = {};
    DWORD n = 0;
    const bool ok = GetTokenInformation(token, TokenElevation, &e, sizeof(e), &n) && e.TokenIsElevated;
    CloseHandle(token);
    return ok;
}

static int m_run_code(const char* const* args, u32 n) {
    ProcResult r;
    m_run_self(args, n, &r);
    const int code = r.started && !r.timed_out ? (int)r.exit_code : -1;
    proc_result_free(&r);
    return code;
}

TEST(test_os_more_harden, "os/harden: more flag sets, no-op here, other processes kept out, children not restricted") {
    // Nothing requested: nothing changes in this process.
    CHECK(harden_process(0));
    CHECK(harden_tls_thread_count() == 0);
    static const u32 sets[] = { HARDEN_PROCESS_DACL, HARDEN_NO_LOW_LABEL_IMAGES | HARDEN_PREFER_SYSTEM32,
                                HARDEN_PROCESS_DACL | HARDEN_THREAD_DACL, HARDEN_NO_EXTENSION_POINTS };
    for (u32 f : sets) {
        char fs[16];
        snprintf(fs, sizeof(fs), "%u", f);
        const char* args[] = { "--zc-os-harden", fs };      // tests/os/test_harden.cpp's helper
        const int code = m_run_code(args, 2);
        CHECKF(code == 0, "flags %u: child failures 0x%x", f, code);
    }
    // A hardened process starts children with ordinary DACLs (not through the token's default DACL).
    const char* parent[] = { "--zc-os-harden-parent" };
    const int code = m_run_code(parent, 1);
    CHECKF(code == 0, "hardened parent: 0x%x (4 harden failed, 8 parent not restricted, 16 child not started, 1 child restricted)", code);

    // Another process of the same user can't open it for memory access; query / terminate still work.
    HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    MStream m = {};
    m.ready = ready;
    const char* args[] = { "--zc-os-harden-wait" };
    ProcOpts o = {};
    o.exe = m_self_exe8();
    o.args = args;
    o.arg_count = 1;
    o.flags = PROC_STDIN_PIPE;
    o.on_out = m_on_bytes;
    o.user = &m;
    Proc p;
    char err[256];
    CHECKF(proc_spawn(&p, &o, err, sizeof(err)), "%s", err);
    CHECK(WaitForSingleObject(ready, 20000) == WAIT_OBJECT_0);
    HANDLE vm = OpenProcess(PROCESS_VM_READ, FALSE, p.pid);
    const DWORD vm_err = GetLastError();
    HANDLE q = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, p.pid);
    if (!m_elevated()) CHECKF(!vm && vm_err == ERROR_ACCESS_DENIED, "VM_READ opened (error %lu)", vm_err);
    CHECK(q != nullptr);
    if (vm) CloseHandle(vm);
    if (q) CloseHandle(q);
    proc_close_stdin(&p);
    i32 c = -1;
    CHECK(proc_wait(&p, 20000, &c) && c == 0);
    proc_close(&p);
    CloseHandle(ready);
}

TEST(test_os_more_dll_search, "os/harden: harden_dll_search stops DLL loads from the current directory") {
    char dir[PATH_CAP], dll[PATH_CAP], src[PATH_CAP];
    test_temp_path8("dll-search", dir, sizeof(dir));
    CHECK(m_mkdir(dir));
    snprintf(dll, sizeof(dll), "%s\\zc-planted-dll.dll", dir);
    CHECK(m_system_file("version.dll", src, sizeof(src)) && m_copy(src, dll));
    const char* args[] = { "--zc-os-dllsearch", dir };
    const int code = m_run_code(args, 2);
    CHECKF(code == 1, "child: 0x%x (1 = found before, not after)", code);
}

// ---- crash reporter ------------------------------------------------------------------------------------------

namespace {
HANDLE s_m_crash_go;
}  // namespace

static void m_crash_thread(void*) {
    WaitForSingleObject(s_m_crash_go, INFINITE);
    *(volatile int*)(uintptr_t)0x18 = 1;
}

static volatile int s_m_zero = 0;
__declspec(noinline) static int m_divide() { return 100 / s_m_zero; }

static void m_crash2(const wchar_t* kind_w, const wchar_t* dir) {
    char kind[32];
    utf8_from_wide(kind, sizeof(kind), kind_w);
    CrashConfig cfg = {};
    cfg.dir = dir;
    cfg.app_name = "crash2";
    cfg.write_minidump = false;
    const bool defaults = !strcmp(kind, "defaults");
    if (!strcmp(kind, "shared")) cfg.shared_files = true;
    if (!strcmp(kind, "nodialog")) {
        cfg.show_dialog = true;
        cfg.no_dialog_env_var = L"ZC_TEST_NO_CRASH_DIALOG";
        cfg.display_name = "Zc Display";
        cfg.dialog_title = "Zc Title";
    }
    if (!strcmp(kind, "fallback")) {        // dir unused: exe folder blocked, then LOCALAPPDATA / TEMP
        cfg.dir = nullptr;
        cfg.local_dir_name = L"zc-local";
    }
    if (!strcmp(kind, "envdir")) {
        cfg.dir = nullptr;
        cfg.dir_env_var = L"ZC_TEST_CRASH2_DIR";
    }
    crash_init(defaults ? nullptr : &cfg);
    crash_init(&cfg);       // a second init is ignored
    if (!strcmp(kind, "nodialog")) crash_set_show_dialog(true);
    crash_context_set_always("kind", kind);
    if (!strcmp(kind, "invalidparam")) _invalid_parameter_noinfo();
    if (!strcmp(kind, "purecall")) _purecall();
    if (!strcmp(kind, "divzero")) ExitProcess((UINT)m_divide());
    if (!strcmp(kind, "illegal")) __ud2();
    if (!strcmp(kind, "custom")) RaiseException(0xE0ABC001u, EXCEPTION_NONCONTINUABLE, 0, nullptr);
    if (!strcmp(kind, "thread")) {
        s_m_crash_go = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        void* t = thread_start(m_crash_thread, nullptr, "zc-crash-worker", 0);
        SetEvent(s_m_crash_go);
        thread_join(t, ~0u);
    }
    *(volatile int*)(uintptr_t)0x10 = 1;      // the rest: a write near NULL
}

// Runs `exe` (default: this exe) --zc-os-crash2 KIND DIR; returns the exit code and the report text (latest.txt in
// `report_dir`, default DIR; free()).
static char* m_crash_run(const char* kind, const char* dir, u32* code, const char* exe = nullptr,
                         const char* report_dir = nullptr, const char* const* env = nullptr, u32 env_count = 0) {
    const char* args[] = { "--zc-os-crash2", kind, dir };
    ProcOpts o = {};
    o.exe = exe ? exe : m_self_exe8();
    o.args = args;
    o.arg_count = 3;
    o.timeout_ms = 60000;
    o.env = env;
    o.env_count = env_count;
    ProcResult r;
    proc_run(&o, &r);
    *code = r.started && !r.timed_out ? r.exit_code : 0xFFFFFFFFu;
    proc_result_free(&r);
    char latest[PATH_CAP];
    snprintf(latest, sizeof(latest), "%s\\latest.txt", report_dir ? report_dir : dir);
    return test_read_file(latest, nullptr);
}

TEST(test_os_more_crash_kinds, "os/crash: invalid parameter, purecall, divide by zero, illegal instruction, custom code, worker thread") {
    if (IsDebuggerPresent()) return;
    struct Row { const char* kind; u32 code; const char* need1; const char* need2; };
    static const Row rows[] = {
        { "invalidparam", 0xC000000Du, "Kind:           CRT invalid parameter", "STATUS_INVALID_PARAMETER" },
        { "purecall", 0x40000015u, "Kind:           CRT pure virtual call", "STATUS_FATAL_APP_EXIT" },
        { "divzero", 0xC0000094u, "EXCEPTION_INT_DIVIDE_BY_ZERO", "Kind:           Unhandled SEH exception" },
        { "illegal", 0xC000001Du, "EXCEPTION_ILLEGAL_INSTRUCTION", "--- DISASSEMBLY AT RIP" },
        { "custom", 0xE0ABC001u, "Code:           0xE0ABC001 (UNKNOWN_EXCEPTION)", "kind               custom" },
        { "thread", 0xC0000005u, "(zc-crash-worker)", "WRITE at 0x0000000000000018" },
    };
    for (const Row& row : rows) {
        char sub[64], dir[PATH_CAP];
        snprintf(sub, sizeof(sub), "crash2-%s", row.kind);
        test_temp_path8(sub, dir, sizeof(dir));
        u32 code = 0;
        char* text = m_crash_run(row.kind, dir, &code);
        CHECKF(code == row.code, "%s: exit 0x%08X, want 0x%08X", row.kind, code, row.code);
        CHECKF(text && strstr(text, row.need1) && strstr(text, row.need2) && strstr(text, "App:            crash2"),
               "%s: report missing \"%s\" / \"%s\"", row.kind, row.need1, row.need2);
        free(text);
    }
}

// The report file's DACL: true when protected (not inherited from the folder).
static bool m_file_dacl_protected(const char* path8) {
    wchar_t w[PATH_CAP];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path8)) return false;
    PSECURITY_DESCRIPTOR sd = nullptr;
    PACL dacl = nullptr;
    if (GetNamedSecurityInfoW(w, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS)
        return false;
    SECURITY_DESCRIPTOR_CONTROL ctl = 0;
    DWORD rev = 0;
    const bool prot = GetSecurityDescriptorControl(sd, &ctl, &rev) && (ctl & SE_DACL_PROTECTED);
    LocalFree(sd);
    return prot;
}

TEST(test_os_more_crash_dirs, "os/crash: defaults, directory fallbacks, env dir, shared files, no dialog") {
    if (IsDebuggerPresent()) return;
    u32 code = 0;
    char dir[PATH_CAP], latest[PATH_CAP];
    // shared_files: latest.txt keeps the folder's (inherited) permissions; private is the default.
    test_temp_path8("crash2-shared", dir, sizeof(dir));
    char* text = m_crash_run("shared", dir, &code);
    snprintf(latest, sizeof(latest), "%s\\latest.txt", dir);
    CHECK(code == 0xC0000005u && text && !m_file_dacl_protected(latest));
    free(text);
    test_temp_path8("crash2-private", dir, sizeof(dir));
    text = m_crash_run("write", dir, &code);
    snprintf(latest, sizeof(latest), "%s\\latest.txt", dir);
    CHECK(code == 0xC0000005u && text && m_file_dacl_protected(latest) && strstr(text, "WRITE at 0x0000000000000010"));
    free(text);

    // No dialog when the configured variable is set (display name / title set too).
    test_temp_path8("crash2-nodialog", dir, sizeof(dir));
    const char* nd_env[] = { "ZC_TEST_NO_CRASH_DIALOG=1" };
    text = m_crash_run("nodialog", dir, &code, nullptr, nullptr, nd_env, 1);
    CHECKF(code == 0xC0000005u && text, "no-dialog child: 0x%08X (a dialog would time out)", code);
    free(text);

    // Directory from the configured variable.
    char envdir[PATH_CAP], env_entry[PATH_CAP + 32];
    test_temp_path8("crash2-envdir", envdir, sizeof(envdir));
    snprintf(env_entry, sizeof(env_entry), "ZC_TEST_CRASH2_DIR=%s", envdir);
    const char* e1[] = { env_entry };
    text = m_crash_run("envdir", "unused", &code, nullptr, envdir, e1, 1);
    CHECK(code == 0xC0000005u && text && strstr(text, "App:            crash2"));
    free(text);

    // Copies of this exe in the temp folder: crash_init(nullptr) writes to <exe dir>\crashes with the defaults.
    char cdir[PATH_CAP], cexe[PATH_CAP], crashes[PATH_CAP];
    test_temp_path8("crash2-copy", cdir, sizeof(cdir));
    CHECK(m_mkdir(cdir));
    snprintf(cexe, sizeof(cexe), "%s\\zc-crash-copy.exe", cdir);
    CHECK(m_copy(m_self_exe8(), cexe));
    snprintf(crashes, sizeof(crashes), "%s\\crashes", cdir);
    text = m_crash_run("defaults", "unused", &code, cexe, crashes);
    CHECK(code == 0xC0000005u && text);
    if (text) {
        CHECK(!strncmp(text, "========", 8) && strstr(text, "\nCRASH REPORT\n") && strstr(text, "App:            app (PID"));
        CHECK(strstr(text, "Minidump:") != nullptr);        // on by default
        free(text);
    }
    // <exe dir>\crashes blocked (a file of that name): %LOCALAPPDATA%\<local_dir_name>\crashes, then %TEMP%.
    char bdir[PATH_CAP], bexe[PATH_CAP], block[PATH_CAP], local[PATH_CAP], tmp[PATH_CAP];
    test_temp_path8("crash2-blocked", bdir, sizeof(bdir));
    CHECK(m_mkdir(bdir));
    snprintf(bexe, sizeof(bexe), "%s\\zc-crash-copy.exe", bdir);
    CHECK(m_copy(m_self_exe8(), bexe));
    snprintf(block, sizeof(block), "%s\\crashes", bdir);
    CHECK(m_write_file(block, "not a folder"));
    test_temp_path8("crash2-localappdata", local, sizeof(local));
    test_temp_path8("crash2-tmp", tmp, sizeof(tmp));
    CHECK(m_mkdir(local) && m_mkdir(tmp));
    char e_local[PATH_CAP + 32], e_tmp[PATH_CAP + 32], e_temp[PATH_CAP + 32], want_dir[PATH_CAP];
    snprintf(e_local, sizeof(e_local), "LOCALAPPDATA=%s", local);
    snprintf(e_tmp, sizeof(e_tmp), "TMP=%s\\", tmp);
    snprintf(e_temp, sizeof(e_temp), "TEMP=%s\\", tmp);
    const char* e2[] = { e_local, e_tmp, e_temp };
    snprintf(want_dir, sizeof(want_dir), "%s\\zc-local\\crashes", local);
    text = m_crash_run("fallback", "unused", &code, bexe, want_dir, e2, 3);
    CHECKF(code == 0xC0000005u && text, "LOCALAPPDATA fallback: 0x%08X, no report in %s", code, want_dir);
    free(text);
    const char* e3[] = { "LOCALAPPDATA=", e_tmp, e_temp };
    snprintf(want_dir, sizeof(want_dir), "%s\\zc-local-crashes", tmp);
    text = m_crash_run("fallback", "unused", &code, bexe, want_dir, e3, 3);
    CHECKF(code == 0xC0000005u && text, "TEMP fallback: 0x%08X, no report in %s", code, want_dir);
    free(text);
}

TEST(test_os_more_crash_api, "os/crash: always-on helpers before init, odd keys and values") {
    // Before / without crash_init these only fill static tables: must not crash.
    crash_breadcrumb_always(nullptr, nullptr);
    crash_breadcrumb_always("a-very-long-tag-name-over-twenty-four-bytes", "%s", "x");
    for (u32 i = 0; i < 200; ++i) crash_breadcrumb_always("loop", "%u", i);
    crash_context_set_always(nullptr, "x");
    crash_context_set_always("", "x");
    crash_context_set_always("k", nullptr);
    char longkey[100];
    memset(longkey, 'k', sizeof(longkey) - 1);
    longkey[sizeof(longkey) - 1] = 0;
    // A long key updates one slot (stored truncated): setting it again and again never fills the table.
    for (u32 i = 0; i < 40; ++i) crash_context_set_always(longkey, "v");
    crash_context_set_always(longkey, nullptr);
    for (u32 i = 0; i < 20; ++i) {
        char k[16];
        snprintf(k, sizeof(k), "zc-k%u", i);
        crash_context_set_always(k, "v");
    }
    for (u32 i = 0; i < 20; ++i) {
        char k[16];
        snprintf(k, sizeof(k), "zc-k%u", i);
        crash_context_set_always(k, nullptr);
    }
    CHECK(crash_last_report() != nullptr);
    crash_set_show_dialog(false);
    crash_shutdown();       // not initialized: no-op
}

// ---- shellopen ------------------------------------------------------------------------------------------------

TEST(test_os_more_shell, "os/shellopen: validation paths (nothing is opened), console detection, command templates") {
    char err[128];
    CHECK(!shell_open(nullptr) && !shell_open(""));
    CHECK(!shell_explore(nullptr) && !shell_explore(""));
    CHECK(!shell_open_ex("", SHELL_OPEN_EXPLORE | SHELL_OPEN_BACKSLASHES | SHELL_OPEN_WIPE, err, sizeof(err)) &&
          !strcmp(err, "nothing to open"));
    CHECK(!shell_open_ex(nullptr, 0, nullptr, 0));
    CHECK(!shell_select_in_folder("", err, sizeof(err)) && !strcmp(err, "Bad path"));
    CHECK(!shell_select_in_folder("C:/zc/definitely/not/here.txt", err, sizeof(err)) &&
          !strcmp(err, "\"C:/zc/definitely/not/here.txt\" does not exist."));
    char tiny[8];
    CHECK(!shell_select_in_folder("C:\\zc-not-here", tiny, sizeof(tiny)) && strlen(tiny) == 7);

    // Console detection: this exe yes; a DLL, a text file, a folder, garbage no.
    CHECK(shell_exe_is_console(m_self_exe8()));
    char dll[PATH_CAP], txt[PATH_CAP], dir[PATH_CAP];
    CHECK(m_system_file("kernel32.dll", dll, sizeof(dll)) && !shell_exe_is_console(dll));
    test_temp_path8("not-an-exe.exe", txt, sizeof(txt));
    CHECK(m_write_file(txt, "MZ but not really") && !shell_exe_is_console(txt));
    test_temp_path8("folder.exe", dir, sizeof(dir));
    CHECK(m_mkdir(dir) && !shell_exe_is_console(dir));
    CHECK(!shell_exe_is_console(""));

    // Templates.
    char buf[256];
    const char* argv[8];
    u32 n = ext_split_command("ed --a={path}:{path} \"x {path}\"", "P", true, buf, sizeof(buf), argv, 8);
    CHECK(n == 3 && !strcmp(argv[1], "--a=P:P") && !strcmp(argv[2], "x P"));
    n = ext_split_command("{path}.exe -x", "C:\\t", true, buf, sizeof(buf), argv, 8);
    CHECK(n == 2 && !strcmp(argv[0], "C:\\t.exe"));
    n = ext_split_command("ed {path}", nullptr, true, buf, sizeof(buf), argv, 8);       // no path: removed
    CHECK(n == 2 && !strcmp(argv[1], ""));
    n = ext_split_command("ed -x", nullptr, true, buf, sizeof(buf), argv, 8);           // nothing to append
    CHECK(n == 2);
    n = ext_split_command("ed", "{path}", true, buf, sizeof(buf), argv, 8);             // never re-expanded
    CHECK(n == 2 && !strcmp(argv[1], "{path}"));
    CHECK(ext_split_command("ed", "x", true, buf, sizeof(buf), argv, 1) == 0);         // no room for any argument
    CHECK(ext_split_command("ed", "x", true, nullptr, 0, argv, 8) == 0);
    CHECK(ext_split_command("ed", "x", true, buf, sizeof(buf), nullptr, 8) == 0);
    // Exact fit: "ed\0x\0" is 5 bytes and needs a 6-byte buffer.
    CHECK(ext_split_command("ed", "x", true, buf, 5, argv, 8) == 0);
    CHECK(ext_split_command("ed", "x", true, buf, 6, argv, 8) == 2);
    // A long command line (no fixed 4096-unit limit any more).
    Vec<char> lng = {};
    buf_append(&lng, "ed", 2);
    for (u32 i = 0; i < 600; ++i) buf_append(&lng, " --option-x", 11);
    buf_append(&lng, "", 1);
    static char big[16384];
    const char* many[700];
    n = ext_split_command(lng.data, "p", false, big, sizeof(big), many, ARRAY_COUNT(many));
    CHECK(n == 601 && !strcmp(many[600], "--option-x"));
    vec_free(&lng);
}
