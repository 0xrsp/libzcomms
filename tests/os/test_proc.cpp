// Child processes (zc/proc.h): quoting, program search, environment, async spawn (capture, stdin pipe, callbacks,
// tree kill) and proc_run (stdin bytes, stderr, limits, cancel, timeout), detached spawns. Starts only cmd.exe and
// this exe with a helper flag (os_proc_helper below).
#include "zc/proc.h"
#include "zc/json.h"
#include "zc/str.h"
#include "zc/test.h"
#include "zc/timer.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

// ---- helper child modes -------------------------------------------------------------------------------

static void out_raw(DWORD which, const char* s, u32 n) {
    DWORD put = 0;
    WriteFile(GetStdHandle(which), s, n, &put, nullptr);
}

TEST_EARLY(os_proc_helper) {
    if (argc < 2) return -1;
    const wchar_t* mode = argv[1];
    if (!wcscmp(mode, L"--zc-os-cat")) {          // stdin -> stdout
        char buf[65536];
        DWORD got = 0;
        while (ReadFile(GetStdHandle(STD_INPUT_HANDLE), buf, sizeof(buf), &got, nullptr) && got) out_raw(STD_OUTPUT_HANDLE, buf, got);
        return 0;
    }
    if (!wcscmp(mode, L"--zc-os-big") && argc >= 3) {     // N bytes of a pattern on stdout
        u64 n = _wcstoui64(argv[2], nullptr, 10);
        char buf[4096];
        for (u32 i = 0; i < sizeof(buf); ++i) buf[i] = (i % 64 == 63) ? '\n' : (char)('a' + i % 26);
        while (n) {
            const u32 k = n < sizeof(buf) ? (u32)n : (u32)sizeof(buf);
            DWORD put = 0;
            if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), buf, k, &put, nullptr) || !put) return 3;
            n -= put;
        }
        return 0;
    }
    if (!wcscmp(mode, L"--zc-os-err") && argc >= 4) {     // "out" on stdout, TEXT on stderr, exit CODE
        char t[512];
        utf8_from_wide(t, sizeof(t), argv[2]);
        out_raw(STD_OUTPUT_HANDLE, "out\n", 4);
        out_raw(STD_ERROR_HANDLE, t, (u32)strlen(t));
        return _wtoi(argv[3]);
    }
    if ((!wcscmp(mode, L"--zc-os-sleep") || !wcscmp(mode, L"--zc-os-ready-sleep")) && argc >= 3) {
        if (!wcscmp(mode, L"--zc-os-ready-sleep")) out_raw(STD_OUTPUT_HANDLE, "ready\n", 6);     // "I run"
        Sleep((DWORD)_wtoi(argv[2]));
        return 0;
    }
    if (!wcscmp(mode, L"--zc-os-env") && argc >= 3) {     // value of NAME, or <unset>
        wchar_t v[4096];
        const DWORD n = GetEnvironmentVariableW(argv[2], v, ARRAY_COUNT(v));
        char v8[8192];
        if (!n || n >= ARRAY_COUNT(v)) str_copy(v8, sizeof(v8), "<unset>");
        else utf8_from_wide(v8, sizeof(v8), v);
        out_raw(STD_OUTPUT_HANDLE, v8, (u32)strlen(v8));
        return 0;
    }
    if (!wcscmp(mode, L"--zc-os-args")) {     // argv[2..] as UTF-8 lines framed by '|'
        for (int i = 2; i < argc; ++i) {
            char* a = utf8_dup(argv[i]);
            out_raw(STD_OUTPUT_HANDLE, "|", 1);
            if (a) out_raw(STD_OUTPUT_HANDLE, a, (u32)strlen(a));
            out_raw(STD_OUTPUT_HANDLE, "|\n", 2);
            free(a);
        }
        return 0;
    }
    if (!wcscmp(mode, L"--zc-os-touch") && argc >= 3) {   // creates the file (detached spawn check)
        HANDLE h = CreateFileW(argv[2], GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) return 2;
        CloseHandle(h);
        return 0;
    }
    return -1;
}

static const char* self_exe8() {
    static char exe[PATH_CAP];
    if (!exe[0]) utf8_from_wide(exe, sizeof(exe), test_self_exe());
    return exe;
}

// ---- quoting --------------------------------------------------------------------------------------------

TEST(test_os_proc_quote, "os/proc: command-line quoting (UTF-8 and UTF-16)") {
    struct Row { const char* arg; const char* expect; };
    static const Row rows[] = {
        { "a", "a" },
        { "plain", "plain" },
        { "a b", "\"a b\"" },
        { "a\"b", "\"a\\\"b\"" },
        { "say \"hi\"", "\"say \\\"hi\\\"\"" },
        { "a\\", "a\\" },
        { "a b\\", "\"a b\\\\\"" },
        { "a\\\"b", "\"a\\\\\\\"b\"" },
        { "", "\"\"" },
        { "C:\\Program Files\\x.exe", "\"C:\\Program Files\\x.exe\"" },
        { "C:\\dir with space\\", "\"C:\\dir with space\\\\\"" },
        { "back\\\\slash", "back\\\\slash" },
        { "tab\there", "\"tab\there\"" },
    };
    for (const Row& r : rows) {
        Vec<char> cmd = {};
        cmdline_arg(&cmd, r.arg);
        CHECKF(cmd.data && !strcmp(cmd.data, r.expect), "cmdline_arg(%s) = %s, want %s", r.arg, cmd.data ? cmd.data : "", r.expect);
        // The UTF-16 version is the same algorithm.
        wchar_t* w = wide_dup(r.arg);
        Vec<wchar_t> wc = {};
        proc_quote_arg(&wc, w);
        char* back = wc.data ? utf8_dup(wc.data) : nullptr;
        CHECKF(back && !strcmp(back, r.expect), "proc_quote_arg(%s) = %s", r.arg, back ? back : "");
        free(back);
        free(w);
        vec_free(&wc);
        vec_free(&cmd);
    }
    Vec<char> cmd = {};
    cmdline_arg(&cmd, "x");
    cmdline_arg(&cmd, "y z");
    CHECK(!strcmp(cmd.data, "x \"y z\""));
    vec_free(&cmd);
}

TEST(test_os_proc_args_roundtrip, "os/proc: arguments reach the child unchanged") {
    static const char* args[] = { "--zc-os-args", "plain", "", "a b", "q\"uote", "trail\\", "sp ace\\", "\\\\server\\share",
                                  "x\\\"y", "\xC3\xA9t\xC3\xA9 \xE2\x82\xAC", "a&b|c<d>e^f%PATH%" };
    ProcOpts o = {};
    o.exe = self_exe8();
    o.args = args;
    o.arg_count = ARRAY_COUNT(args);
    ProcResult r;
    CHECKF(proc_run(&o, &r), "run: %s", r.error);
    Vec<char> want = {};
    for (u32 i = 1; i < ARRAY_COUNT(args); ++i) buf_printf(&want, "|%s|\n", args[i]);
    CHECKF(want.data && r.out.data && !strcmp(r.out.data, want.data), "child saw:\n%s", r.out.data ? r.out.data : "");
    vec_free(&want);
    proc_result_free(&r);
}

// ---- search ---------------------------------------------------------------------------------------------

TEST(test_os_proc_find, "os/proc: program search modes") {
    char out[PATH_CAP];
    CHECK(proc_find_exe("cmd", out, sizeof(out)) && path_is_file(out));
    CHECK(proc_find_exe("cmd.exe", out, sizeof(out)) && strstr(out, "cmd.exe"));
    CHECK(proc_find_exe("where.exe", nullptr, out, sizeof(out)) && path_is_file(out));
    CHECK(proc_find_exe(self_exe8(), out, sizeof(out)) && !strcmp(out, self_exe8()));
    CHECK(!proc_find_exe("zc-definitely-not-a-program", out, sizeof(out)) && !out[0]);
    CHECK(!proc_find_exe("zc-definitely-not-a-program.exe", nullptr, out, sizeof(out)));
    // Safe search: relative paths, non-programs and batch files are never found.
    CHECK(!proc_find_exe(".\\cmd.exe", out, sizeof(out)));
    CHECK(!proc_find_exe("sub\\x.exe", out, sizeof(out)));
    CHECK(!proc_find_exe("notepad.txt", out, sizeof(out)));

    // A batch file in bin_dir: found by PROC_SEARCH_PATH, refused by the safe search (also by full path).
    char dir[PATH_CAP], bat[PATH_CAP];
    test_temp_path8("bin", dir, sizeof(dir));
    wchar_t wdir[PATH_CAP];
    wide_from_utf8(wdir, ARRAY_COUNT(wdir), dir);
    CreateDirectoryW(wdir, nullptr);
    snprintf(bat, sizeof(bat), "%s\\zc-tool.cmd", dir);
    wchar_t wbat[PATH_CAP];
    wide_from_utf8(wbat, ARRAY_COUNT(wbat), bat);
    HANDLE h = CreateFileW(wbat, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    DWORD put = 0;
    WriteFile(h, "@echo from-batch\r\n", 18, &put, nullptr);
    CloseHandle(h);
    CHECK(proc_find_exe("zc-tool.cmd", dir, out, sizeof(out)) && !_stricmp(out, bat));
    CHECK(!proc_find_exe_ex("zc-tool.cmd", PROC_SEARCH_SAFE, dir, out, sizeof(out)));
    CHECK(!proc_find_exe(bat, out, sizeof(out)));

    ProcOpts o = {};
    o.exe = bat;
    ProcResult r;
    CHECK(!proc_run(&o, &r) && !r.started && strstr(r.error, "batch files are not started"));
    proc_result_free(&r);
    o.search = PROC_SEARCH_PATH;
    CHECKF(proc_run(&o, &r) && strstr(r.out.data, "from-batch"), "search path: %s", r.error);
    proc_result_free(&r);

    // bin_dir is searched first (safe search too): the test exe's folder.
    char exe_dir[PATH_CAP];
    str_copy(exe_dir, sizeof(exe_dir), self_exe8());
    *strrchr(exe_dir, '\\') = 0;
    const char* base = strrchr(self_exe8(), '\\') + 1;
    CHECK(proc_find_exe_ex(base, PROC_SEARCH_SAFE, exe_dir, out, sizeof(out)) && !_stricmp(out, self_exe8()));
}

// A .bat / .cmd from exe + args: cmd.exe re-parses the line, so operators are quoted and unescapable characters refused.
TEST(test_os_proc_batch_args, "os/proc: batch-file arguments can't inject cmd.exe commands") {
    char dir[PATH_CAP], bat[PATH_CAP];
    test_temp_path8("batbin", dir, sizeof(dir));
    wchar_t wdir[PATH_CAP], wbat[PATH_CAP];
    wide_from_utf8(wdir, ARRAY_COUNT(wdir), dir);
    CreateDirectoryW(wdir, nullptr);
    snprintf(bat, sizeof(bat), "%s\\zc-echo.cmd", dir);
    wide_from_utf8(wbat, ARRAY_COUNT(wbat), bat);
    HANDLE h = CreateFileW(wbat, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    DWORD put = 0;
    WriteFile(h, "@echo [%*]\r\n", 12, &put, nullptr);
    CloseHandle(h);

    ProcOpts o = {};
    o.exe = bat;
    o.search = PROC_SEARCH_PATH;
    ProcResult r;
    // An operator without spaces used to go unquoted: cmd.exe ran the second command.
    const char* op[] = { "x&echo.ZCINJECTED" };
    o.args = op;
    o.arg_count = 1;
    CHECKF(proc_run(&o, &r), "run: %s", r.error);
    CHECKF(r.out.data && strstr(r.out.data, "\"x&echo.ZCINJECTED\"") && !strstr(r.out.data, "\nZCINJECTED"), "out: %s",
           r.out.data ? r.out.data : "");
    proc_result_free(&r);
    // Plain arguments are unchanged.
    const char* plain[] = { "--version", "a b" };
    o.args = plain;
    o.arg_count = 2;
    CHECKF(proc_run(&o, &r) && strstr(r.out.data, "[--version \"a b\"]"), "out: %s", r.out.data ? r.out.data : "");
    proc_result_free(&r);
    // A quote (\" is no escape for cmd.exe), %VAR% / !VAR! expansion and line breaks are refused before anything runs.
    static const char* const bad[] = { "a\"&echo.ZCINJECTED&\"", "%PATH%", "x!y", "a\r\nb" };
    for (const char* b : bad) {
        o.args = &b;
        o.arg_count = 1;
        CHECKF(!proc_run(&o, &r) && !r.started && strstr(r.error, "batch file"), "arg %s: %s", b, r.error);
        proc_result_free(&r);
    }
    // A batch path with a space and an operator (quoted, so cmd.exe's quote stripping must not expose the argument's &).
    char dir2[PATH_CAP], bat2[PATH_CAP];
    test_temp_path8("bat dir&x", dir2, sizeof(dir2));
    wchar_t wdir2[PATH_CAP], wbat2[PATH_CAP];
    wide_from_utf8(wdir2, ARRAY_COUNT(wdir2), dir2);
    CreateDirectoryW(wdir2, nullptr);
    snprintf(bat2, sizeof(bat2), "%s\\zc-echo.cmd", dir2);
    wide_from_utf8(wbat2, ARRAY_COUNT(wbat2), bat2);
    CHECK(CopyFileW(wbat, wbat2, FALSE));
    o.exe = bat2;
    const char* op2[] = { "a b", "x&echo.ZCINJECTED" };
    o.args = op2;
    o.arg_count = 2;
    CHECKF(proc_run(&o, &r) && r.out.data && strstr(r.out.data, "[\"a b\" \"x&echo.ZCINJECTED\"]") &&
               !strstr(r.out.data, "\nZCINJECTED"),
           "spaced path: %s / %s", r.error, r.out.data ? r.out.data : "");
    proc_result_free(&r);
    o.exe = bat;
    // Trailing dots / spaces still name a batch file; legacy search applies the same rules to exe + args.
    o.search = PROC_SEARCH_LEGACY;
    o.exe = "C:\\zc-not-here\\tool.cmd. ";
    const char* pct[] = { "%x%" };
    o.args = pct;
    o.arg_count = 1;
    CHECKF(!proc_run(&o, &r) && !r.started && strstr(r.error, "batch file"), "legacy: %s", r.error);
    proc_result_free(&r);
    // Programs that aren't batch files get every character.
    o = {};
    const char* args[] = { "--zc-os-args", "%PATH%!x\"y" };
    o.exe = self_exe8();
    o.args = args;
    o.arg_count = 2;
    CHECKF(proc_run(&o, &r) && !strcmp(r.out.data, "|%PATH%!x\"y|\n"), "out: %s", r.out.data ? r.out.data : "");
    proc_result_free(&r);
}

// ---- proc_spawn (async) -------------------------------------------------------------------------------

static bool run_cmd(const char* script, ProcOpts* o, Vec<char>* out, i32* code, u32 wait_ms = 10000) {
    char comspec[512];
    str_expand_env(comspec, sizeof(comspec), "%ComSpec%");
    Vec<char> cmd = {};
    cmdline_arg(&cmd, comspec);
    buf_printf(&cmd, " /d /s /c \"%s\"", script);
    o->cmdline = cmd.data;
    Proc p;
    char err[256];
    const bool ok = proc_spawn(&p, o, err, sizeof(err));
    CHECKF(ok, "spawn: %s", err);
    vec_free(&cmd);
    if (!ok) return false;
    const bool exited = proc_wait(&p, wait_ms, code);
    CHECK(proc_wait_output(&p, 10000));
    proc_take(&p, out);
    proc_close(&p);
    return exited;
}

TEST(test_os_proc_basic, "os/proc: spawn, output, exit code, env, path_prepend") {
    Vec<char> out = {};
    i32 code = -5;
    ProcOpts o = {};
    CHECK(run_cmd("echo hello", &o, &out, &code) && code == 0);
    CHECK(out.data && !strncmp(out.data, "hello", 5));
    out.count = 0;
    o = {};
    CHECK(run_cmd("echo err 1>&2 & exit 3", &o, &out, &code) && code == 3);
    CHECK(out.data && strstr(out.data, "err"));     // stderr merged
    out.count = 0;
    const char* env[] = { "ZC_TEST_VAR=xyz42" };
    o = {};
    o.env = env;
    o.env_count = 1;
    o.path_prepend = "C:\\zc-marker-dir";
    CHECK(run_cmd("echo %ZC_TEST_VAR% & echo %PATH%", &o, &out, &code));
    CHECK(out.data && strstr(out.data, "xyz42") && strstr(out.data, "C:\\zc-marker-dir;"));
    out.count = 0;
    // Legacy search: CreateProcessW(nullptr, cmdline) still works.
    o = {};
    o.search = PROC_SEARCH_LEGACY;
    CHECK(run_cmd("echo legacy", &o, &out, &code) && code == 0 && out.data && strstr(out.data, "legacy"));
    out.count = 0;
    // Separate stderr.
    o = {};
    o.flags = PROC_STDERR_SEPARATE;
    {
        char comspec[512];
        str_expand_env(comspec, sizeof(comspec), "%ComSpec%");
        Vec<char> cmd = {};
        cmdline_arg(&cmd, comspec);
        buf_printf(&cmd, " /d /s /c \"echo out & echo bad 1>&2\"");
        o.cmdline = cmd.data;
        Proc p;
        char err[256];
        CHECK(proc_spawn(&p, &o, err, sizeof(err)));
        CHECK(proc_wait(&p, 10000, &code));
        CHECK(proc_wait_output(&p, 10000));
        Vec<char> e = {};
        proc_take(&p, &out);
        proc_take(&p, &e, true);
        CHECK(out.data && strstr(out.data, "out") && !strstr(out.data, "bad"));
        CHECK(e.data && strstr(e.data, "bad"));
        proc_close(&p);
        vec_free(&e);
        vec_free(&cmd);
    }
    vec_free(&out);
    // Bad program: error, no crash (also in legacy mode).
    Proc p;
    char err[256];
    o = {};
    o.cmdline = "C:\\definitely\\not\\here.exe";
    CHECK(!proc_spawn(&p, &o, err, sizeof(err)) && err[0]);
    proc_close(&p);
    o.search = PROC_SEARCH_LEGACY;
    CHECK(!proc_spawn(&p, &o, err, sizeof(err)) && strstr(err, "can't start process"));
    proc_close(&p);
    Proc zero = {};
    proc_close(&zero);      // safe on a zeroed Proc
}

TEST(test_os_proc_capture, "os/proc: head + tail capture") {
    Vec<char> out = {};
    i32 code = 0;
    ProcOpts o = {};
    o.head_cap = 1024;
    o.tail_cap = 1024;
    CHECK(run_cmd("for /L %i in (1,1,5000) do @echo line%i", &o, &out, &code, 30000));
    CHECK(out.data && strstr(out.data, "line1\r\n") && strstr(out.data, "line5000") && strstr(out.data, "bytes of output omitted"));
    CHECK(out.count < 3 * 1024);
    vec_free(&out);
}

namespace {
struct Collect {
    Vec<char> data;
    long calls;             // written on the reader thread, read after proc_close joined it
};
}  // namespace

static void collect(void* user, const char* bytes, u32 len) {
    Collect* c = (Collect*)user;
    buf_append(&c->data, bytes, len);
    ++c->calls;
}

TEST(test_os_proc_stdin, "os/proc: stdin pipe and output callback") {
    char comspec[512];
    str_expand_env(comspec, sizeof(comspec), "%ComSpec%");
    Vec<char> cmd = {};
    cmdline_arg(&cmd, comspec);
    buf_append(&cmd, " /d /c findstr /r .", 19);
    Collect c = {};
    ProcOpts o = {};
    o.cmdline = cmd.data;
    o.flags = PROC_STDIN_PIPE | PROC_NO_CAPTURE;
    o.on_out = collect;
    o.user = &c;
    Proc p;
    char err[256];
    CHECK(proc_spawn(&p, &o, err, sizeof(err)));
    CHECK(proc_write(&p, "abc\r\nxyz\r\n", 10));
    proc_close_stdin(&p);
    CHECK(!proc_write(&p, "x", 1));
    i32 code = -1;
    CHECK(proc_wait(&p, 10000, &code) && code == 0);
    CHECK(proc_wait_output(&p, 10000));
    Vec<char> taken = {};
    proc_take(&p, &taken);          // no capture: nothing
    CHECK(taken.count == 0);
    proc_close(&p);
    CHECK(c.data.data && strstr(c.data.data, "abc") && strstr(c.data.data, "xyz") && c.calls > 0);
    vec_free(&c.data);
    vec_free(&cmd);
}

static void sleeper_cmdline(Vec<char>* cmd, u32 ms, bool ready = false) {
    // cmd -> this exe (grandchild) sleeping `ms` unless the job kills it (`ready`: it prints "ready" first).
    char comspec[512], sleep[32];
    str_expand_env(comspec, sizeof(comspec), "%ComSpec%");
    snprintf(sleep, sizeof(sleep), "%u", ms);
    cmdline_arg(cmd, comspec);
    buf_append(cmd, " /d /c ", 7);
    Vec<char> inner = {};
    cmdline_arg(&inner, self_exe8());
    cmdline_arg(&inner, ready ? "--zc-os-ready-sleep" : "--zc-os-sleep");
    cmdline_arg(&inner, sleep);
    buf_append(cmd, inner.data, inner.count);
    vec_free(&inner);
}

TEST(test_os_proc_kill_tree, "os/proc: tree kill through the job") {
    Vec<char> cmd = {};
    sleeper_cmdline(&cmd, 30000, true);
    ProcOpts o = {};
    o.cmdline = cmd.data;
    Proc p;
    char err[256];
    CHECKF(proc_spawn(&p, &o, err, sizeof(err)), "spawn: %s", err);
    CHECK(p.job != nullptr);
    Vec<char> out = {};
    for (u32 i = 0; i < 750 && !(out.count && strstr(out.data, "ready")); ++i) {
        proc_take(&p, &out);
        if (!(out.count && strstr(out.data, "ready"))) Sleep(20);
    }
    CHECK(out.count && strstr(out.data, "ready"));
    vec_free(&out);
    i32 code = 0;
    CHECK(!proc_wait(&p, 0, &code));
    const f64 t0 = timer_now();
    proc_kill(&p);
    CHECK(proc_wait(&p, 10000, &code));
    // The pipe closes only when the grandchild is gone too.
    CHECK(proc_wait_output(&p, 10000));
    CHECK(timer_now() - t0 < 15.0);
    proc_close(&p);
    vec_free(&cmd);
}

TEST(test_os_proc_no_job, "os/proc: PROC_NO_JOB kills only the child") {
    Vec<char> cmd = {};
    sleeper_cmdline(&cmd, 4000, true);
    ProcOpts o = {};
    o.cmdline = cmd.data;
    o.flags = PROC_NO_JOB;
    Proc p;
    char err[256];
    CHECKF(proc_spawn(&p, &o, err, sizeof(err)), "spawn: %s", err);
    CHECK(p.job == nullptr);
    // Kill cmd only once the grandchild runs (and holds the pipe); under load it can take a while to start.
    Vec<char> out = {};
    for (u32 i = 0; i < 750 && !(out.count && strstr(out.data, "ready")); ++i) {
        proc_take(&p, &out);
        if (!(out.count && strstr(out.data, "ready"))) Sleep(20);
    }
    CHECK(out.count && strstr(out.data, "ready"));
    vec_free(&out);
    i32 code = 0;
    CHECK(!proc_wait(&p, 0, &code));
    proc_kill(&p);
    CHECK(proc_wait(&p, 5000, &code));
    // The grandchild still holds the pipe until its sleep ends.
    CHECK(!proc_wait_output(&p, 200));
    CHECK(proc_wait_output(&p, 15000));
    proc_close(&p);
    vec_free(&cmd);
}

// ---- proc_run -----------------------------------------------------------------------------------------

TEST(test_os_proc_run_basic, "os/proc: proc_run stdout, stderr, exit code, stdin bytes") {
    const char* args[] = { "--zc-os-err", "fatal: something broke", "7" };
    ProcOpts o = {};
    o.exe = self_exe8();
    o.args = args;
    o.arg_count = 3;
    ProcResult r;
    CHECK(!proc_run(&o, &r));
    CHECK(r.started && r.exit_code == 7 && !r.error[0]);
    CHECK(r.out.data && !strcmp(r.out.data, "out\n"));
    CHECK(r.err.data && !strcmp(r.err.data, "fatal: something broke"));
    proc_result_free(&r);

    // Merged stderr.
    o.flags = PROC_STDERR_MERGED;
    CHECK(!proc_run(&o, &r) && r.exit_code == 7);
    CHECK(r.out.data && strstr(r.out.data, "out\n") && strstr(r.out.data, "fatal:") && r.err.count == 0 && r.err.data);
    proc_result_free(&r);

    // 4 MiB through stdin and back (writer thread + readers at the same time).
    const u32 size = 4u << 20;
    u8* big = (u8*)malloc(size);
    for (u32 i = 0; i < size; ++i) big[i] = (u8)(i * 7 + (i >> 9));
    const char* cat[] = { "--zc-os-cat" };
    o = {};
    o.exe = self_exe8();
    o.args = cat;
    o.arg_count = 1;
    o.stdin_data = big;
    o.stdin_size = size;
    CHECKF(proc_run(&o, &r), "cat: %s", r.error);
    CHECK(r.out.count == size && !memcmp(r.out.data, big, size) && r.out.data[size] == 0);
    proc_result_free(&r);
    // No stdin data: the child reads EOF at once.
    o.stdin_data = nullptr;
    CHECK(proc_run(&o, &r) && r.out.count == 0 && r.out.data && !r.out.data[0]);
    proc_result_free(&r);
    free(big);
}

TEST(test_os_proc_run_missing, "os/proc: proc_run missing program") {
    const char* args[] = { "x" };
    ProcOpts o = {};
    o.exe = "zc-definitely-not-an-exe";
    o.args = args;
    o.arg_count = 1;
    ProcResult r;
    CHECK(!proc_run(&o, &r));
    CHECK(!r.started && strstr(r.error, "not found"));
    CHECK(r.out.data && r.err.data);
    proc_result_free(&r);
    o.exe = nullptr;
    CHECK(!proc_run(&o, &r) && !r.started && r.error[0]);
    proc_result_free(&r);
}

TEST(test_os_proc_run_max_stdout, "os/proc: max_stdout stops a large output") {
    const u32 size = 4u << 20;
    char n[32];
    snprintf(n, sizeof(n), "%u", size);
    const char* args[] = { "--zc-os-big", n };
    ProcOpts o = {};
    o.exe = self_exe8();
    o.args = args;
    o.arg_count = 2;
    ProcResult r;
    CHECK(proc_run(&o, &r) && r.out.count == size && !r.out_limited);
    proc_result_free(&r);
    o.max_stdout = 64 * 1024;
    CHECK(!proc_run(&o, &r));
    CHECKF(r.out_limited && r.out.count > o.max_stdout && r.out.count < size, "limited %d, %u bytes", r.out_limited, r.out.count);
    CHECK(r.out.data && r.out.data[r.out.count] == 0);
    CHECKF(strstr(r.error, "output larger than 65536 bytes") != nullptr, "error text: %s", r.error);
    proc_result_free(&r);
    // stdout_keep: bounded memory, keeps reading (exit 0, not limited).
    o.max_stdout = 0;
    o.stdout_keep = 4096;
    CHECK(proc_run(&o, &r) && !r.out_limited && r.out.count <= 4096 && strstr(r.out.data, "\n[...]\n"));
    proc_result_free(&r);
    o.flags = PROC_KEEP_HEAD;
    CHECK(proc_run(&o, &r) && r.out.count == 4096 && !strstr(r.out.data, "[...]") && !strncmp(r.out.data, "abcdef", 6));
    proc_result_free(&r);
}

static void count_err(void* user, const char* bytes, u32 len) {
    (void)bytes;
    *(u32*)user += len;
}

TEST(test_os_proc_run_stderr_cb, "os/proc: proc_run on_stderr callback and stderr_keep") {
    // 300 KB of stderr through cmd: kept to 1 KB head + marker + tail, all of it seen by the callback.
    char comspec[512];
    str_expand_env(comspec, sizeof(comspec), "%ComSpec%");
    const char* args[] = { "/d", "/c", "for /L %i in (1,1,30000) do @echo line%i 1>&2" };
    u32 seen = 0;
    ProcOpts o = {};
    o.exe = comspec;
    o.args = args;
    o.arg_count = 3;
    o.on_stderr = count_err;
    o.user = &seen;
    o.stderr_keep = 1024;
    ProcResult r;
    CHECKF(proc_run(&o, &r), "run: %s", r.error);
    CHECK(seen > 200 * 1024);
    CHECK(r.err.count <= 1024 && strstr(r.err.data, "line1 \r\n") && strstr(r.err.data, "line30000") && strstr(r.err.data, "[...]"));
    proc_result_free(&r);
}

TEST(test_os_proc_run_cancel_timeout, "os/proc: proc_run cancel and timeout kill the tree") {
    Vec<char> cmd = {};
    sleeper_cmdline(&cmd, 30000);
    std::atomic<bool> cancel{ false };
    ProcOpts o = {};
    o.cmdline = cmd.data;
    o.timeout_ms = 300;
    ProcResult r;
    f64 t0 = timer_now();
    CHECK(!proc_run(&o, &r));
    CHECK(r.started && r.timed_out && !r.cancelled && strstr(r.error, "timed out after 300 ms"));
    CHECK(timer_now() - t0 < 15.0);
    proc_result_free(&r);

    o.timeout_ms = 0;
    o.cancel = &cancel;
    cancel.store(true);
    t0 = timer_now();
    CHECK(!proc_run(&o, &r));
    CHECK(r.started && r.cancelled && !strcmp(r.error, "cancelled"));
    CHECK(timer_now() - t0 < 15.0);
    proc_result_free(&r);
    vec_free(&cmd);
}

TEST(test_os_proc_env, "os/proc: environment overrides, removal, last wins") {
    SetEnvironmentVariableW(L"ZC_TEST_INHERITED", L"inherited");
    const char* args[] = { "--zc-os-env", "ZC_TEST_INHERITED" };
    ProcOpts o = {};
    o.exe = self_exe8();
    o.args = args;
    o.arg_count = 2;
    ProcResult r;
    CHECK(proc_run(&o, &r) && !strcmp(r.out.data, "inherited"));
    proc_result_free(&r);
    const char* remove[] = { "zc_test_inherited=" };     // names are case-insensitive
    o.env = remove;
    o.env_count = 1;
    CHECK(proc_run(&o, &r) && !strcmp(r.out.data, "<unset>"));
    proc_result_free(&r);
    const char* twice[] = { "ZC_TEST_INHERITED=", "ZC_TEST_INHERITED=second", "NOEQUALS" };
    o.env = twice;
    o.env_count = 3;
    CHECK(proc_run(&o, &r) && !strcmp(r.out.data, "second"));
    proc_result_free(&r);
    // path_prepend goes in front of an overriding PATH too.
    const char* path_args[] = { "--zc-os-env", "PATH" };
    const char* path_env[] = { "PATH=C:\\zc-over" };
    o.args = path_args;
    o.env = path_env;
    o.env_count = 1;
    o.path_prepend = "C:\\zc-first";
    CHECK(proc_run(&o, &r) && !strcmp(r.out.data, "C:\\zc-first;C:\\zc-over"));
    proc_result_free(&r);
    SetEnvironmentVariableW(L"ZC_TEST_INHERITED", nullptr);
}

TEST(test_os_proc_detached, "os/proc: detached spawn") {
    char marker[PATH_CAP];
    test_temp_path8("detached-marker", marker, sizeof(marker));
    const char* args[] = { "--zc-os-touch", marker };
    ProcOpts o = {};
    o.exe = self_exe8();
    o.args = args;
    o.arg_count = 2;
    char err[256];
    CHECKF(proc_spawn(&o, err, sizeof(err)), "detached: %s", err);      // lw-github-gui's name
    bool seen = false;
    for (u32 i = 0; i < 750 && !seen; ++i) {
        seen = path_is_file(marker);
        if (!seen) Sleep(20);
    }
    CHECK(seen);
    o.exe = "zc-definitely-not-an-exe";
    CHECK(!proc_spawn_detached(&o, err, sizeof(err)) && strstr(err, "not found"));
}

TEST(test_os_proc_capped, "os/proc: proc_append_capped keeps head + latest tail") {
    Vec<char> b = {};
    bool cut = false;
    char chunk[100];
    for (u32 i = 0; i < 100; ++i) {
        memset(chunk, 'a' + (char)(i % 26), sizeof(chunk));
        proc_append_capped(&b, &cut, chunk, sizeof(chunk), 1000);
        CHECK(b.count <= 1000 && b.data[b.count] == 0);
    }
    CHECK(cut && b.count == 1000);
    CHECK(b.data[0] == 'a' && !memcmp(b.data + 500, "\n[...]\n", 7));
    CHECK(b.data[999] == 'a' + 99 % 26);        // the latest bytes are last
    vec_free(&b);
    // Under the cap: unchanged, no marker.
    cut = false;
    proc_append_capped(&b, &cut, "hello", 5, 1000);
    CHECK(!cut && b.count == 5 && !strcmp(b.data, "hello"));
    vec_free(&b);
}

// ---- from multi-acc-ade's security review -------------------------------------------------------------

TEST(test_os_proc_cmd_args, "os/proc: cmdline_arg_cmd keeps cmd.exe's operators as text, refuses what it can't pass") {
    struct Row {
        const char* arg;
        const char* want;   // null: refused
    };
    const Row rows[] = {
        { "plain", "plain" },
        { "a&calc", "\"a&calc\"" },
        { "x|y", "\"x|y\"" },
        { "<in", "\"<in\"" },
        { "a^b", "\"a^b\"" },
        { "(x)", "\"(x)\"" },
        { "has space", "\"has space\"" },
        { "C:\\dir with space\\", "\"C:\\dir with space\\\\\"" },
        { "", "\"\"" },
        { "%COMSPEC%", nullptr },
        { "!x!", nullptr },
        { "a\"&calc", nullptr },
        { "a\r\ncalc", nullptr },
    };
    for (const Row& r : rows) {
        Vec<char> cmd = {};
        const bool ok = cmdline_arg_cmd(&cmd, r.arg);
        if (!r.want) {
            CHECKF(!ok && !cmd.count, "\"%s\" should be refused", r.arg);
        } else {
            CHECKF(ok && cmd.data && !strcmp(cmd.data, r.want), "\"%s\" -> %s (want %s)", r.arg, cmd.data ? cmd.data : "", r.want);
        }
        vec_free(&cmd);
    }
    Vec<char> two = {};
    CHECK(cmdline_arg_cmd(&two, "a") && cmdline_arg_cmd(&two, "b&c") && !strcmp(two.data, "a \"b&c\""));
    vec_free(&two);
}

TEST(test_os_proc_job_runs, "os/proc: proc_job_runs_any sees grandchildren in the job") {
    Vec<char> cmd = {};
    sleeper_cmdline(&cmd, 30000);
    ProcOpts o = {};
    o.cmdline = cmd.data;
    Proc p;
    char err[256];
    CHECKF(proc_spawn(&p, &o, err, sizeof(err)), "%s", err);
    const char* self_base = strrchr(self_exe8(), '\\') + 1;
    const char* const SELF[] = { "bash.exe", self_base };
    const char* const OTHER[] = { "bash.exe", "pwsh.exe" };
    bool seen = false;
    for (u32 i = 0; i < 750 && !seen; ++i) {        // the grandchild starts a moment after cmd
        seen = proc_job_runs_any(&p, SELF, 2);
        if (!seen) Sleep(20);
    }
    CHECK(seen);
    CHECK(!proc_job_runs_any(&p, OTHER, 2));
    proc_kill(&p);
    CHECK(proc_wait(&p, 10000, nullptr));
    CHECK(proc_wait_output(&p, 10000));
    bool gone = false;
    for (u32 i = 0; i < 250 && !gone; ++i) {        // Windows job process rundown is asynchronous
        gone = !proc_job_runs_any(&p, SELF, 2);
        if (!gone) Sleep(20);
    }
    CHECK(gone);
    proc_close(&p);
    CHECK(!proc_job_runs_any(&p, SELF, 2));         // closed: no job
    vec_free(&cmd);
}

// <temp>\<dir>\<name>: a copy of System32\hostname.exe (harmless; prints the computer name).
static bool plant_hostname(const char* dir8, const wchar_t* name) {
    wchar_t dir[PATH_CAP], to[PATH_CAP], from[PATH_CAP];
    wide_from_utf8(dir, PATH_CAP, dir8);
    CreateDirectoryW(dir, nullptr);
    swprintf(to, PATH_CAP, L"%s\\%s", dir, name);
    const UINT n = GetSystemDirectoryW(from, PATH_CAP);
    if (!n || n >= PATH_CAP - 32) return false;
    swprintf(from + n, PATH_CAP - n, L"\\hostname.exe");
    return CopyFileW(from, to, FALSE) != 0;
}

// The test process's own NoDefaultCurrentDirectoryInExePath (a shell may set it) is cleared while a test runs and
// put back after: with it, Windows' own search skips the current directory too.
struct NoCwdExeSaved {
    wchar_t value[64];
    bool had;
};
static NoCwdExeSaved no_cwd_exe_clear() {
    NoCwdExeSaved s = {};
    const DWORD n = GetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", s.value, ARRAY_COUNT(s.value));
    s.had = n && n < ARRAY_COUNT(s.value);
    SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", nullptr);
    return s;
}
static void no_cwd_exe_restore(const NoCwdExeSaved* s) {
    SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", s->had ? s->value : nullptr);
}

// Runs `cmdline` (search mode, cwd, flags); true when it started. stdout + stderr in `out` (NUL-terminated).
static bool run_line(const char* cmdline, u8 search, const char* cwd, u32 flags, Vec<char>* out, char* err, u32 cap,
                     const char* const* env = nullptr, u32 env_count = 0) {
    ProcOpts o = {};
    o.cmdline = cmdline;
    o.search = search;
    o.cwd = cwd;
    o.flags = flags;
    o.env = env;
    o.env_count = env_count;
    Proc p;
    if (!proc_spawn(&p, &o, err, cap)) return false;
    CHECK(proc_wait(&p, 10000, nullptr));
    CHECK(proc_wait_output(&p, 10000));
    out->count = 0;
    proc_take(&p, out);
    vec_push(out, '\0');
    proc_close(&p);
    return true;
}

TEST(test_os_proc_search_system, "os/proc: PROC_SEARCH_SYSTEM never runs a bare name planted in the current directory") {
    char dir[PATH_CAP];
    test_temp_path8("search-system", dir, sizeof(dir));
    CHECK(plant_hostname(dir, L"cmd.exe"));
    CHECK(plant_hostname(dir, L"zc-sec-planted.exe"));
    const NoCwdExeSaved env = no_cwd_exe_clear();
    wchar_t wdir[PATH_CAP], saved[PATH_CAP];
    wide_from_utf8(wdir, PATH_CAP, dir);
    const DWORD sn = GetCurrentDirectoryW(PATH_CAP, saved);
    CHECK(sn && sn < PATH_CAP && SetCurrentDirectoryW(wdir));

    Vec<char> out = {}, planted = {}, quoted = {}, legacy = {};
    char err[512] = "", err2[512] = "", err3[512] = "";
    const bool started = run_line("cmd.exe /d /c echo sec-marker", PROC_SEARCH_SYSTEM, nullptr, 0, &out, err, sizeof(err));
    const bool planted_ran = run_line("zc-sec-planted.exe", PROC_SEARCH_SYSTEM, nullptr, 0, &planted, err2, sizeof(err2));
    const bool quoted_started = run_line("\"cmd\" /d /c echo sec-quoted", PROC_SEARCH_SYSTEM, nullptr, 0, &quoted, err3, sizeof(err3));
    // Windows' own search (PROC_SEARCH_LEGACY) does take the planted copy: what the mode is for.
    char err4[512] = "";
    const bool legacy_ran = run_line("zc-sec-planted.exe", PROC_SEARCH_LEGACY, nullptr, 0, &legacy, err4, sizeof(err4));
    if (sn && sn < PATH_CAP) SetCurrentDirectoryW(saved);
    no_cwd_exe_restore(&env);

    CHECKF(started && out.data && strstr(out.data, "sec-marker"), "%s / %s", err, out.data ? out.data : "");
    CHECKF(!planted_ran && strstr(err2, "wasn't found"), "the planted program ran (%s)", err2);
    CHECKF(quoted_started && quoted.data && strstr(quoted.data, "sec-quoted"), "%s / %s", err3, quoted.data ? quoted.data : "");
    CHECKF(legacy_ran, "legacy search: %s", err4);
    char found[PATH_CAP];
    CHECK(proc_find_exe_ex("cmd", PROC_SEARCH_SYSTEM, nullptr, found, sizeof(found)) && !strstr(found, dir));
    CHECK(!proc_find_exe_ex("zc-sec-planted.exe", PROC_SEARCH_SYSTEM, nullptr, found, sizeof(found)));
    vec_free(&out);
    vec_free(&planted);
    vec_free(&quoted);
    vec_free(&legacy);
}

TEST(test_os_proc_no_cwd_exe, "os/proc: children don't run programs planted in their working directory (cmd.exe)") {
    // The child's working directory (a project folder) holds a "whoami.exe" that is really hostname.exe.
    char dir[PATH_CAP];
    test_temp_path8("child-cwd", dir, sizeof(dir));
    CHECK(plant_hostname(dir, L"whoami.exe"));
    const NoCwdExeSaved env = no_cwd_exe_clear();
    Vec<char> out = {}, host = {};
    char err[512] = "";
    CHECKF(run_line("hostname.exe", PROC_SEARCH_SYSTEM, nullptr, 0, &host, err, sizeof(err)), "%s", err);
    CHECKF(run_line("cmd.exe /d /c whoami", PROC_SEARCH_SYSTEM, dir, 0, &out, err, sizeof(err)), "%s", err);
    // The planted whoami is hostname.exe; the real one prints the user name.
    CHECKF(out.data && host.data && strcmp(out.data, host.data) != 0, "the planted whoami ran: %s", out.data ? out.data : "");
    {
        const char* line = "cmd.exe /d /c echo [%NoDefaultCurrentDirectoryInExePath%]";
        CHECK(run_line(line, PROC_SEARCH_SYSTEM, dir, 0, &out, err, sizeof(err)));
        CHECKF(out.data && strstr(out.data, "[1]"), "%s", out.data ? out.data : "");
        // Opted out, or the caller decides through env ("NAME=" removes): not set.
        CHECK(run_line(line, PROC_SEARCH_SYSTEM, dir, PROC_CWD_EXE_SEARCH, &out, err, sizeof(err)));
        CHECKF(out.data && strstr(out.data, "[%NoDefault"), "%s", out.data ? out.data : "");
        const char* removed[] = { "NoDefaultCurrentDirectoryInExePath=" };
        CHECK(run_line(line, PROC_SEARCH_SYSTEM, dir, 0, &out, err, sizeof(err), removed, 1));
        CHECKF(out.data && strstr(out.data, "[%NoDefault"), "%s", out.data ? out.data : "");
    }
    no_cwd_exe_restore(&env);
    vec_free(&host);
    vec_free(&out);
}
