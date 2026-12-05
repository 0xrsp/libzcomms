// Fuzz tests for area os. The key one is command-line quoting: random argument arrays (quotes, backslash runs,
// blanks, empty args, Unicode, cmd.exe metacharacters, invalid UTF-8) are quoted by the library and parsed back with
// CommandLineToArgvW (CRT rules, cmd.exe rules, batch files), and a sample is sent to a real child (this exe with
// --zc-os-argvhex) directly, through cmd.exe and through a .cmd file. Also: environment blocks, the head + tail
// output capture, proc_append_capped, program resolution, AES / digests / HMAC against reference models, PKCS#7,
// command templates, job_for and the crash reporter's context table / breadcrumbs. Labels start with "fuzz:".
#include "../../src/os/proc_internal.h"     // proc_build_cmdline / proc_build_env / outcap_* (zc_os internals)
#include "fuzz.h"
#include "zc/crash.h"
#include "zc/crypto.h"
#include "zc/jobs.h"
#include "zc/json.h"
#include "zc/proc.h"
#include "zc/shellopen.h"
#include "zc/str.h"
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static const char* fz_self_exe8() {
    static char exe[PATH_CAP];
    if (!exe[0]) utf8_from_wide(exe, sizeof(exe), test_self_exe());
    return exe;
}

// ---- helper children ------------------------------------------------------------------------------------

static void fz_hex_line(Vec<char>* out, const wchar_t* w) {
    for (; *w; ++w) buf_printf(out, "%04x", (unsigned)*w);
    buf_append(out, "\n", 1);
}

static void fz_crash_child(const wchar_t* seed, const wchar_t* dir);

TEST_EARLY(os_fuzz_helper) {
    if (argc < 2) return -1;
    if (!wcscmp(argv[1], L"--zc-os-argvhex")) {     // every argv[i] (argv[0] too) as UTF-16 hex, one per line
        Vec<char> out = {};
        for (int i = 0; i < argc; ++i) fz_hex_line(&out, argv[i]);
        DWORD put = 0;
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), out.data, out.count, &put, nullptr);
        vec_free(&out);
        return 0;
    }
    if (!wcscmp(argv[1], L"--zc-os-fz-crashctx") && argc >= 4) {
        fz_crash_child(argv[2], argv[3]);
        return 2;       // not reached
    }
    return -1;
}

// ---- random argument arrays -----------------------------------------------------------------------------

namespace {
constexpr u32 FZ_MAX_ARGS = 8;
constexpr u32 FZ_ARG_CAP = 128;
struct FzArgs {
    char buf[FZ_MAX_ARGS][FZ_ARG_CAP];
    const char* ptr[FZ_MAX_ARGS];
    wchar_t* want[FZ_MAX_ARGS];         // wide_dup of each argument ("" for a null one)
    u32 n;
};
}  // namespace

static const char* const FZ_PIECES[] = {
    "a", "b", "Z", "0", "-", "/", ".", " ", "  ", "\t", "\"", "\"\"", "\\", "\\\\", "\\\\\\", "\\\"", "\\\\\"", "&", "|",
    "^", "%", "!", "<", ">", "(", ")", ",", ";", "=", "*", "?", "'", "`", "$", "@", "#", "~", "\v", "\f", "\n", "\r",
    "\xC3\xA9", "\xE6\x97\xA5\xE6\x9C\xAC", "\xF0\x9F\x98\x80", "\xE3\x80\x80", "\xC2\xA0", "%PATH%", "!x!", "x y",
    "a&calc", "\"&echo hi&\"",
};

// One argument: 0..6 pieces, sometimes a trailing backslash run, sometimes byte-level edits (invalid UTF-8 too).
static void fz_gen_arg(FuzzRng* r, char* out, u32 cap, bool mutate, const char* drop) {
    u32 len = 0;
    const u32 pieces = fuzz_below(r, 7);
    for (u32 i = 0; i < pieces; ++i) {
        const char* p = FZ_PIECES[fuzz_below(r, ARRAY_COUNT(FZ_PIECES))];
        const u32 pl = (u32)strlen(p);
        if (len + pl + 8 > cap) break;
        memcpy(out + len, p, pl);
        len += pl;
    }
    if (fuzz_chance(r, 4))
        for (u32 k = fuzz_range(r, 1, 4); k && len + 2 < cap; --k) out[len++] = '\\';
    if (mutate && fuzz_chance(r, 8)) {
        len = fuzz_mutate(r, (u8*)out, len, cap - 1, FZ_PIECES, ARRAY_COUNT(FZ_PIECES), 4);
        for (u32 i = 0; i < len; ++i)
            if (!out[i]) out[i] = 'n';
    }
    out[len] = 0;
    if (drop)       // characters the caller can't use (replaced, so the shape stays)
        for (char* p = out; *p; ++p)
            if (strchr(drop, *p)) *p = 'q';
}

static void fz_free_args(FzArgs* a) {
    for (u32 i = 0; i < a->n; ++i) free(a->want[i]);
    a->n = 0;
}

static void fz_gen_args(FuzzRng* r, FzArgs* a, bool mutate, const char* drop = nullptr, bool nulls = false) {
    a->n = fuzz_below(r, FZ_MAX_ARGS + 1);
    for (u32 i = 0; i < a->n; ++i) {
        fz_gen_arg(r, a->buf[i], FZ_ARG_CAP, mutate, drop);
        a->ptr[i] = nulls && fuzz_chance(r, 12) ? nullptr : a->buf[i];
        a->want[i] = wide_dup(a->ptr[i] ? a->ptr[i] : "");
    }
}

// The arguments joined with '|' for fuzz_fail.
static void fz_join(const FzArgs* a, Vec<char>* out) {
    out->count = 0;
    for (u32 i = 0; i < a->n; ++i) {
        if (i) buf_append(out, "|", 1);
        const char* s = a->ptr[i] ? a->ptr[i] : "(null)";
        buf_append(out, s, (u32)strlen(s));
    }
    buf_append(out, "", 1);
}

// CommandLineToArgvW(line): argv[1..] equal want[0..n) (and argv[0] == argv0 when given).
static bool fz_parse_matches(const wchar_t* line, wchar_t* const* want, u32 n, const wchar_t* argv0 = nullptr) {
    int c = 0;
    wchar_t** v = CommandLineToArgvW(line, &c);
    if (!v) return false;
    bool ok = c == (int)n + 1 && (!argv0 || !wcscmp(v[0], argv0));
    for (u32 i = 0; ok && i < n; ++i) ok = !wcscmp(v[i + 1], want[i]);
    LocalFree(v);
    return ok;
}

// What cmd.exe does to a line: outside double quotes & | < > ^ ( ) are operators; % ! (expansion) and line breaks
// act anywhere. Safe = none of them outside quotes, none of the others at all, and the quotes balanced.
template <class C> static bool fz_cmd_safe(const C* s) {
    bool q = false;
    for (; *s; ++s) {
        const C c = *s;
        if (c == '"') q = !q;
        else if (c == '%' || c == '!' || c == '\r' || c == '\n') return false;
        else if (!q && (c == '&' || c == '|' || c == '<' || c == '>' || c == '^' || c == '(' || c == ')')) return false;
    }
    return !q;
}

static bool fz_has_any(const char* s, const char* set) { return s && strpbrk(s, set) != nullptr; }

// ---- (a) quoting -----------------------------------------------------------------------------------------

TEST(test_fuzz_os_cmdline_quote, "fuzz: cmdline quoting round-trips through CommandLineToArgvW (CRT and cmd.exe rules)") {
    FuzzRng r = fuzz_rng("fuzz: cmdline quoting");
    FzArgs a = {};
    Vec<char> line = {}, cline = {}, joined = {};
    for (u32 it = 0, n = fuzz_iters(3000); it < n; ++it) {
        fz_gen_args(&r, &a, true);
        fz_join(&a, &joined);
        line.count = cline.count = 0;
        cmdline_arg(&line, "x");
        cmdline_arg(&cline, "x");
        bool cmd_all = true;
        for (u32 i = 0; i < a.n; ++i) {
            cmdline_arg(&line, a.ptr[i]);
            const u32 before = cline.count;
            const bool ok = cmdline_arg_cmd(&cline, a.ptr[i]);
            // Refused exactly when cmd.exe can't pass the argument as text; a refusal appends nothing.
            FUZZ_CHECK(ok == !fz_has_any(a.ptr[i], "\"%!\r\n"), it, a.ptr[i], strlen(a.ptr[i]));
            if (!ok) {
                FUZZ_CHECK(cline.count == before && cline.data[before] == 0, it, a.ptr[i], strlen(a.ptr[i]));
                cmd_all = false;
            }
        }
        wchar_t* wl = wide_dup(line.data);
        FUZZ_CHECK(wl && fz_parse_matches(wl, a.want, a.n), it, joined.data, joined.count - 1);
        free(wl);
        if (cmd_all) {
            wchar_t* wc = wide_dup(cline.data);
            FUZZ_CHECK(wc && fz_parse_matches(wc, a.want, a.n), it, joined.data, joined.count - 1);
            FUZZ_CHECK(fz_cmd_safe(cline.data), it, cline.data, cline.count);
            free(wc);
        }
        fz_free_args(&a);
    }

    // UTF-16: any code unit but NUL (lone surrogates, Unicode blanks).
    static const wchar_t* const WPIECES[] = { L"a", L" ", L"\t", L"\"", L"\\", L"\\\\", L"\\\"", L"\xD83D\xDE00", L"\xD800",
                                              L"\xDC00", L"\x3000", L"\x00A0", L"\x2028", L"\xFEFF", L"\xFFFF", L"&", L"\n" };
    Vec<wchar_t> wline = {};
    wchar_t wargs[FZ_MAX_ARGS][64];
    wchar_t* wptr[FZ_MAX_ARGS];
    for (u32 it = 0, n = fuzz_iters(2000); it < n; ++it) {
        const u32 na = fuzz_below(&r, FZ_MAX_ARGS + 1);
        wline.count = 0;
        proc_quote_arg(&wline, L"x");
        for (u32 i = 0; i < na; ++i) {
            u32 len = 0;
            for (u32 k = fuzz_below(&r, 8); k; --k) {
                const wchar_t* p = WPIECES[fuzz_below(&r, ARRAY_COUNT(WPIECES))];
                const u32 pl = (u32)wcslen(p);
                if (len + pl + 1 > 64) break;
                memcpy(wargs[i] + len, p, pl * sizeof(wchar_t));
                len += pl;
            }
            if (fuzz_chance(&r, 6) && len < 60) wargs[i][len++] = (wchar_t)fuzz_range(&r, 1, 0xFFFF);
            wargs[i][len] = 0;
            wptr[i] = wargs[i];
            proc_quote_arg(&wline, wargs[i]);
        }
        const bool ok = fz_parse_matches(wline.data, wptr, na);
        FUZZ_CHECK(ok, it, wline.data, wline.count * sizeof(wchar_t));
    }
    vec_free(&wline);
    vec_free(&line);
    vec_free(&cline);
    vec_free(&joined);
}

// proc_build_cmdline: a .bat / .cmd from exe + args becomes `cmd.exe /s /c "<line>"`; every argument either reaches
// the batch file as one CRT argument with no cmd.exe operator outside quotes, or the whole spawn is refused.
TEST(test_fuzz_os_cmdline_batch, "fuzz: cmdline batch-file lines can't inject cmd.exe commands") {
    static const wchar_t* const BATCH[] = { L"C:\\zc fuzz\\tool.cmd", L"C:\\zc\\t.bat", L"C:\\zc (x86)\\a&b\\t.cmd",
                                            L"C:\\zc\\t.cmd. ", L"C:\\zc\\t^x.BAT", L"\\\\srv\\share\\t.cmd" };
    static const wchar_t* const EXE[] = { L"C:\\zc fuzz\\tool.exe", L"C:\\zc\\t.exe", L"C:\\a&b (x)\\t.com" };
    FuzzRng r = fuzz_rng("fuzz: cmdline batch");
    FzArgs a = {};
    Vec<char> joined = {};
    Vec<wchar_t> cmd = {};
    wchar_t app[PATH_CAP], inner[4096];
    for (u32 it = 0, n = fuzz_iters(3000); it < n; ++it) {
        fz_gen_args(&r, &a, true, nullptr, true);
        fz_join(&a, &joined);
        const bool batch = fuzz_chance(&r, 3) ? false : true;
        const wchar_t* path = batch ? BATCH[fuzz_below(&r, ARRAY_COUNT(BATCH))] : EXE[fuzz_below(&r, ARRAY_COUNT(EXE))];
        wcscpy_s(app, path);
        ProcOpts o = {};
        o.args = a.ptr;
        o.arg_count = a.n;
        char err[256] = "";
        const bool ok = proc_build_cmdline(&o, app, ARRAY_COUNT(app), &cmd, err, sizeof(err));
        if (!batch) {
            FUZZ_CHECK(ok && fz_parse_matches(cmd.data, a.want, a.n, path), it, joined.data, joined.count - 1);
        } else {
            bool refuse = false;
            for (u32 i = 0; i < a.n; ++i) refuse = refuse || fz_has_any(a.ptr[i], "\"%!\r\n");
            FUZZ_CHECK(ok == !refuse, it, joined.data, joined.count - 1);
            if (!ok) {
                FUZZ_CHECK(strstr(err, "batch file") != nullptr, it, joined.data, joined.count - 1);
            } else {
                static const wchar_t PREFIX[] = L"cmd.exe /s /c \"";
                const u32 pl = ARRAY_COUNT(PREFIX) - 1;
                const bool shape = cmd.count > pl && !wcsncmp(cmd.data, PREFIX, pl) && cmd.data[cmd.count - 1] == L'"' &&
                                   cmd.count - pl - 1 < ARRAY_COUNT(inner);
                FUZZ_CHECK(shape, it, joined.data, joined.count - 1);
                const size_t al = wcslen(app);
                FUZZ_CHECK(al > 8 && !_wcsicmp(app + al - 8, L"\\cmd.exe"), it, joined.data, joined.count - 1);
                if (shape) {
                    const u32 il = cmd.count - pl - 1;
                    memcpy(inner, cmd.data + pl, il * sizeof(wchar_t));
                    inner[il] = 0;
                    FUZZ_CHECK(fz_cmd_safe(inner), it, joined.data, joined.count - 1);
                    FUZZ_CHECK(fz_parse_matches(inner, a.want, a.n, path), it, joined.data, joined.count - 1);
                }
            }
        }
        fz_free_args(&a);
    }
    // A batch path cmd.exe would expand or split is refused too.
    static const wchar_t* const BAD_PATHS[] = { L"C:\\zc%x%\\t.cmd", L"C:\\zc!x!\\t.bat", L"C:\\zc\"\\t.cmd" };
    for (const wchar_t* p : BAD_PATHS) {
        wcscpy_s(app, p);
        ProcOpts o = {};
        char err[256] = "";
        CHECKF(!proc_build_cmdline(&o, app, ARRAY_COUNT(app), &cmd, err, sizeof(err)) && strstr(err, "batch file path"),
               "%ls: %s", p, err);
    }
    vec_free(&cmd);
    vec_free(&joined);
}

// The child's view: --zc-os-argvhex prints argv; argv[2..] must be exactly the arguments.
static bool fz_child_saw(const ProcResult* r, const FzArgs* a) {
    if (!r->out.data) return false;
    const char* p = r->out.data;
    for (u32 skip = 0; skip < 2; ++skip) {      // argv[0] and the mode flag
        p = strchr(p, '\n');
        if (!p) return false;
        ++p;
    }
    Vec<char> want = {};
    for (u32 i = 0; i < a->n; ++i) fz_hex_line(&want, a->want[i]);
    buf_append(&want, "", 1);
    const bool ok = !strcmp(p, want.data);
    vec_free(&want);
    return ok;
}

static void fz_report_child(const char* how, u32 it, const FzArgs* a, const ProcResult* r) {
    Vec<char> j = {};
    fz_join(a, &j);
    fprintf(stderr, "  %s: error \"%s\", child printed:\n%s\n", how, r->error, r->out.data ? r->out.data : "");
    fuzz_fail(how, it, j.data, j.count - 1);
    vec_free(&j);
}

TEST(test_fuzz_os_cmdline_child, "fuzz: cmdline arguments reach a real child exactly (direct, cmd.exe, batch file)") {
    FuzzWatchdog wd(60);
    FuzzRng r = fuzz_rng("fuzz: cmdline child");
    FzArgs a = {};
    const char* self = fz_self_exe8();
    const char* ARGV_FLAG = "--zc-os-argvhex";

    // Direct: exe + args (CRT quoting), any bytes (invalid UTF-8 arrives as U+FFFD, like wide_dup).
    for (u32 it = 0, n = fuzz_iters(6); it < n; ++it) {
        fz_gen_args(&r, &a, true);
        const char* argv[FZ_MAX_ARGS + 1] = { ARGV_FLAG };
        for (u32 i = 0; i < a.n; ++i) argv[i + 1] = a.ptr[i];
        ProcOpts o = {};
        o.exe = self;
        o.args = argv;
        o.arg_count = a.n + 1;
        o.timeout_ms = 20000;
        ProcResult res;
        const bool ok = proc_run(&o, &res) && fz_child_saw(&res, &a);
        CHECK(ok);
        if (!ok) fz_report_child("direct", it, &a, &res);
        proc_result_free(&res);
        fz_free_args(&a);
    }

    // Through cmd.exe: cmd.exe /d /s /c "<self> --zc-os-argvhex <args quoted by cmdline_arg_cmd>".
    char comspec[PATH_CAP];
    CHECK(str_expand_env(comspec, sizeof(comspec), "%SystemRoot%\\System32\\cmd.exe"));
    for (u32 it = 0, n = fuzz_iters(4); it < n; ++it) {
        fz_gen_args(&r, &a, true, "\"%!\r\n");
        Vec<char> line = {}, inner = {};
        bool ok = cmdline_arg_cmd(&inner, self) && cmdline_arg_cmd(&inner, ARGV_FLAG);
        for (u32 i = 0; i < a.n; ++i) ok = cmdline_arg_cmd(&inner, a.ptr[i]) && ok;
        CHECK(ok);
        cmdline_arg(&line, comspec);
        buf_printf(&line, " /d /s /c \"%s\"", inner.data);
        ProcOpts o = {};
        o.cmdline = line.data;
        o.timeout_ms = 20000;
        ProcResult res;
        ok = ok && proc_run(&o, &res) && fz_child_saw(&res, &a);
        CHECK(ok);
        if (!ok) fz_report_child("cmd.exe", it, &a, &res);
        proc_result_free(&res);
        vec_free(&line);
        vec_free(&inner);
        fz_free_args(&a);
    }

    // Through a batch file that passes %* on: proc_run quotes for cmd.exe (operators quoted, % ! " refused).
    bool ascii = true;
    for (const char* p = self; *p; ++p) ascii = ascii && (u8)*p < 0x80 && *p != '%' && *p != '!';
    char dir[PATH_CAP], bat[PATH_CAP];
    test_temp_path8("fz bat (dir)", dir, sizeof(dir));
    wchar_t wdir[PATH_CAP], wbat[PATH_CAP];
    wide_from_utf8(wdir, ARRAY_COUNT(wdir), dir);
    CreateDirectoryW(wdir, nullptr);
    snprintf(bat, sizeof(bat), "%s\\zc-fz-echo.cmd", dir);
    wide_from_utf8(wbat, ARRAY_COUNT(wbat), bat);
    char script[PATH_CAP + 64];
    const int sl = snprintf(script, sizeof(script), "@\"%s\" %s %%*\r\n", self, ARGV_FLAG);
    HANDLE h = CreateFileW(wbat, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    DWORD put = 0;
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, script, (DWORD)sl, &put, nullptr));
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    for (u32 it = 0, n = ascii ? fuzz_iters(4) : 0; it < n; ++it) {
        const bool refused_case = fuzz_chance(&r, 4);
        fz_gen_args(&r, &a, true, refused_case ? nullptr : "\"%!\r\n");
        bool refuse = false;
        for (u32 i = 0; i < a.n; ++i) refuse = refuse || fz_has_any(a.ptr[i], "\"%!\r\n");
        ProcOpts o = {};
        o.exe = bat;
        o.search = PROC_SEARCH_PATH;
        o.args = a.ptr;
        o.arg_count = a.n;
        o.timeout_ms = 20000;
        ProcResult res;
        const bool ran = proc_run(&o, &res);
        const bool ok = refuse ? !ran && !res.started && strstr(res.error, "batch file") : ran && fz_child_saw(&res, &a);
        CHECK(ok);
        if (!ok) fz_report_child("batch", it, &a, &res);
        proc_result_free(&res);
        fz_free_args(&a);
    }
}

// ---- (c) parsers / builders in proc_util -----------------------------------------------------------------

// Name length of an environment entry ("=C:=C:\x" entries start with '='): an independent re-statement of the rule.
static u32 fz_env_name_len(const wchar_t* e) {
    u32 i = e[0] == L'=' ? 1 : 0;
    while (e[i] && e[i] != L'=') ++i;
    return i;
}

static bool fz_name_eq(const wchar_t* a, u32 al, const wchar_t* b, u32 bl) {
    return al == bl && CompareStringOrdinal(a, (int)al, b, (int)bl, TRUE) == CSTR_EQUAL;
}

static void fz_wpush(Vec<wchar_t*>* v, const wchar_t* s) {
    const size_t n = wcslen(s);
    wchar_t* c = (wchar_t*)malloc((n + 1) * sizeof(wchar_t));
    memcpy(c, s, (n + 1) * sizeof(wchar_t));
    vec_push(v, c);
}

static void fz_wfree(Vec<wchar_t*>* v) {
    for (u32 i = 0; i < v->count; ++i) free(v->data[i]);
    vec_free(v);
}

TEST(test_fuzz_os_env_block, "fuzz: env block building (overrides, removal, last wins, path_prepend) vs a model") {
    static const char* const NAMES[] = { "ZCFZ_A", "zcfz_a", "ZCFZ_B", "ZCFZ_C", "ZCFZ_\xC3\x89", "zcfz_\xC3\xA9", "PATH",
                                         "Path", "NoDefaultCurrentDirectoryInExePath", "", "=C:", "ZCFZ_=" };
    static const char* const VALUES[] = { "", "v", "a=b", "x;y", "\xE6\x97\xA5", "  spaced  ", "C:\\zc-dir" };
    static const char* const PREPEND[] = { nullptr, "", "C:\\zc-pre", "D:\\zc pre;x" };
    SetEnvironmentVariableW(L"ZCFZ_A", L"inherited-a");
    SetEnvironmentVariableW(L"ZCFZ_B", L"inherited-b");
    SetEnvironmentVariableW(L"ZCFZ_\x00C9", L"inherited-e");
    const bool had_nocwd = GetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", nullptr, 0) > 0;

    FuzzRng r = fuzz_rng("fuzz: env block");
    char ebuf[8][400];
    const char* env[8];
    Vec<wchar_t> out = {};
    Vec<wchar_t*> want = {}, inherited = {};
    wchar_t* cur = GetEnvironmentStringsW();
    for (const wchar_t* e = cur; e && *e; e += wcslen(e) + 1) fz_wpush(&inherited, e);
    FreeEnvironmentStringsW(cur);

    for (u32 it = 0, n = fuzz_iters(400); it < n; ++it) {
        ProcOpts o = {};
        const u32 ne = fuzz_below(&r, 9);
        Vec<char> desc = {};
        for (u32 i = 0; i < ne; ++i) {
            const char* name = NAMES[fuzz_below(&r, ARRAY_COUNT(NAMES))];
            if (fuzz_chance(&r, 12)) {
                env[i] = nullptr;
            } else if (fuzz_chance(&r, 10)) {
                snprintf(ebuf[i], sizeof(ebuf[i]), "%s", name);         // no '=': ignored
                env[i] = ebuf[i];
            } else {
                const char* v = VALUES[fuzz_below(&r, ARRAY_COUNT(VALUES))];
                if (fuzz_chance(&r, 16)) {      // a long value
                    char big[300];
                    memset(big, 'L', sizeof(big) - 1);
                    big[sizeof(big) - 1] = 0;
                    snprintf(ebuf[i], sizeof(ebuf[i]), "%s=%s", name, big);
                } else {
                    snprintf(ebuf[i], sizeof(ebuf[i]), "%s=%s", name, v);
                }
                env[i] = ebuf[i];
            }
            buf_printf(&desc, "[%s]", env[i] ? env[i] : "(null)");
        }
        o.env = ne ? env : nullptr;
        o.env_count = ne;
        o.path_prepend = PREPEND[fuzz_below(&r, ARRAY_COUNT(PREPEND))];
        buf_printf(&desc, " prepend=%s", o.path_prepend ? o.path_prepend : "(null)");
        const bool no_cwd = fuzz_chance(&r, 2);

        // Model.
        wchar_t* over[8] = {};
        for (u32 i = 0; i < ne; ++i)
            if (env[i] && strchr(env[i], '=')) over[i] = wide_dup(env[i]);
        wchar_t* pre = o.path_prepend && o.path_prepend[0] ? wide_dup(o.path_prepend) : nullptr;
        bool add_nocwd = no_cwd && !had_nocwd;
        for (u32 i = 0; i < ne; ++i)
            if (env[i] && !_strnicmp(env[i], "NoDefaultCurrentDirectoryInExePath=", 35)) add_nocwd = false;
        const int expect_rc = (!ne && !pre && !add_nocwd) ? 0 : 1;
        bool path_done = false;
        auto emit = [&](const wchar_t* e) {
            const u32 nl = fz_env_name_len(e);
            if (pre && fz_name_eq(e, nl, L"PATH", 4)) {
                Vec<wchar_t> p = {};
                vec_append(&p, L"PATH=", 5);
                vec_append(&p, pre, (u32)wcslen(pre));
                if (e[nl] == L'=' && e[nl + 1]) {
                    vec_push(&p, L';');
                    vec_append(&p, e + nl + 1, (u32)wcslen(e + nl + 1));
                }
                vec_push(&p, L'\0');
                vec_push(&want, p.data);
                path_done = true;
                return;
            }
            fz_wpush(&want, e);
        };
        for (u32 k = 0; k < inherited.count; ++k) {
            const wchar_t* e = inherited.data[k];
            const u32 nl = fz_env_name_len(e);
            bool overridden = false;
            for (u32 i = 0; i < ne && !overridden; ++i)
                overridden = over[i] && fz_name_eq(e, nl, over[i], fz_env_name_len(over[i]));
            if (!overridden) emit(e);
        }
        const u32 inh_kept = want.count;
        for (u32 i = 0; i < ne; ++i) {
            if (!over[i]) continue;
            const u32 nl = fz_env_name_len(over[i]);
            bool later = false;
            for (u32 j = i + 1; j < ne && !later; ++j) later = over[j] && fz_name_eq(over[j], fz_env_name_len(over[j]), over[i], nl);
            if (!later && over[i][nl] == L'=' && over[i][nl + 1]) emit(over[i]);
        }
        if (add_nocwd) fz_wpush(&want, L"NoDefaultCurrentDirectoryInExePath=1");
        if (pre && !path_done) {
            Vec<wchar_t> p = {};
            vec_append(&p, L"PATH=", 5);
            vec_append(&p, pre, (u32)wcslen(pre));
            vec_push(&p, L'\0');
            vec_push(&want, p.data);
        }

        out.count = 0;
        const int rc = proc_build_env(&o, no_cwd, &out);
        buf_append(&desc, "", 1);
        FUZZ_CHECK(rc == expect_rc, it, desc.data, desc.count - 1);
        if (rc == 1) {
            // Block shape: entries, then an empty one (two NULs at the end; an empty block is two NULs).
            bool shape = out.count >= 2 && out.data[out.count - 1] == 0 && out.data[out.count - 2] == 0;
            u32 k = 0, at = 0;
            bool same = shape;
            while (shape && same && at < out.count - 1 && out.data[at]) {
                const wchar_t* e = out.data + at;
                const u32 el = (u32)wcslen(e);
                same = k < want.count && !wcscmp(e, want.data[k]);
                // Every added/overridden entry names a variable once (case-insensitive) and has a value
                // (duplicate-cased keys already present in the host environment are preserved as-is).
                const u32 nl = fz_env_name_len(e);
                same = same && e[nl] == L'=';
                if (k >= inh_kept)
                    for (u32 j = 0; same && j < k; ++j) same = !fz_name_eq(want.data[j], fz_env_name_len(want.data[j]), e, nl);
                ++k;
                at += el + 1;
            }
            if (shape && !want.count) shape = out.count == 2;
            FUZZ_CHECK(shape && same && k == want.count, it, desc.data, desc.count - 1);
        }
        for (wchar_t* w : over) free(w);
        free(pre);
        for (u32 i = 0; i < want.count; ++i) free(want.data[i]);
        want.count = 0;
        vec_free(&desc);
    }
    fz_wfree(&want);
    fz_wfree(&inherited);
    vec_free(&out);
    SetEnvironmentVariableW(L"ZCFZ_A", nullptr);
    SetEnvironmentVariableW(L"ZCFZ_B", nullptr);
    SetEnvironmentVariableW(L"ZCFZ_\x00C9", nullptr);
}

// Bytes that matter to the capture: UTF-8 lead / continuation bytes (the tail never starts mid-sequence).
static u8 fz_capture_byte(FuzzRng* r) {
    switch (fuzz_below(r, 4)) {
        case 0: return (u8)fuzz_range(r, 0x80, 0xBF);
        case 1: return (u8)fuzz_range(r, 0xC2, 0xF4);
        case 2: return (u8)fuzz_range(r, 'a', 'z');
        default: return (u8)fuzz_next(r);
    }
}

TEST(test_fuzz_os_outcap, "fuzz: output capture (head + tail ring) matches a model") {
    FuzzRng r = fuzz_rng("fuzz: outcap");
    Vec<char> all = {}, got = {}, want = {};
    u8 chunk[512];
    for (u32 it = 0, n = fuzz_iters(600); it < n; ++it) {
        OutCap c;
        const u32 hc = fuzz_chance(&r, 20) ? 0 : fuzz_range(&r, 1, 64);
        const u32 tc = fuzz_chance(&r, 20) ? 0 : fuzz_range(&r, 1, 64);
        CHECK(outcap_init(&c, hc, tc));
        const u32 H = hc ? hc : 30 * 1024, T = tc ? tc : 30 * 1024;
        all.count = 0;
        for (u32 step = 0, steps = fuzz_range(&r, 1, 12); step < steps; ++step) {
            if (fuzz_chance(&r, 4)) {
                // Take: head, an omission note when bytes were dropped, the tail (not starting mid-sequence).
                got.count = want.count = 0;
                outcap_take(&c, &got);
                const u32 total = all.count;
                const u32 head = total < H ? total : H;
                const u32 tail = total - head < T ? total - head : T;
                const u32 omitted = total - head - tail;
                buf_append(&want, all.data, head);
                u32 skip = 0;
                if (omitted) {
                    while (skip < tail && skip < 3 && ((u8)all.data[total - tail + skip] & 0xC0) == 0x80) ++skip;
                    buf_printf(&want, "\n\n... [%u bytes of output omitted] ...\n\n", omitted + skip);
                }
                buf_append(&want, all.data + total - tail + skip, tail - skip);
                const bool same = got.count == want.count && (!got.count || !memcmp(got.data, want.data, got.count));
                FUZZ_CHECK(same, it, all.data, all.count);
                FUZZ_CHECK(c.total == 0 && c.head_len == 0 && c.tail_len == 0, it, all.data, all.count);
                all.count = 0;
                continue;
            }
            const u32 len = fuzz_chance(&r, 8) ? fuzz_range(&r, 64, sizeof(chunk)) : fuzz_below(&r, 40);
            for (u32 i = 0; i < len; ++i) chunk[i] = fz_capture_byte(&r);
            outcap_add(&c, (const char*)chunk, len);
            buf_append(&all, (const char*)chunk, len);
            FUZZ_CHECK(c.total == all.count && c.head_len <= c.head_cap && c.tail_len <= c.tail_cap, it, all.data, all.count);
        }
        outcap_free(&c);
    }
    vec_free(&all);
    vec_free(&got);
    vec_free(&want);
}

TEST(test_fuzz_os_append_capped, "fuzz: proc_append_capped / proc_append_head keep what the documentation says") {
    FuzzRng r = fuzz_rng("fuzz: append capped");
    static const char MARK[] = "\n[...]\n";
    const u32 ml = (u32)sizeof(MARK) - 1;
    Vec<char> all = {}, b = {}, hb = {}, want = {};
    char chunk[400];
    for (u32 it = 0, n = fuzz_iters(1500); it < n; ++it) {
        u32 cap = fuzz_below(&r, 300);
        const u32 eff = cap < 64 ? 64 : cap;
        const u32 hcap = fuzz_below(&r, 300);
        bool cut = false;
        all.count = 0;
        vec_free(&b);
        vec_free(&hb);
        for (u32 step = 0, steps = fuzz_range(&r, 1, 10); step < steps; ++step) {
            const u32 len = fuzz_chance(&r, 6) ? fuzz_range(&r, 100, sizeof(chunk)) : fuzz_below(&r, 50);
            fuzz_bytes_from(&r, chunk, len, "abcdefghijklmnopqrstuvwxyz0123456789");
            proc_append_capped(&b, &cut, chunk, len, cap);
            proc_append_head(&hb, chunk, len, hcap);
            buf_append(&all, chunk, len);
            // Model: everything while it fits; else the first cap/2 bytes, the marker, the latest bytes.
            want.count = 0;
            if (all.count <= eff && !cut) {
                buf_append(&want, all.data, all.count);
            } else {
                const u32 head = eff / 2, tail_cap = eff - head - ml;
                const u32 rest = all.count - head;
                const u32 tail = rest < tail_cap ? rest : tail_cap;
                buf_append(&want, all.data, head);
                buf_append(&want, MARK, ml);
                buf_append(&want, all.data + all.count - tail, tail);
            }
            const bool same = b.count == want.count && (!b.count || !memcmp(b.data, want.data, b.count)) && b.data &&
                              b.data[b.count] == 0 && cut == (all.count > eff || want.count > all.count);
            FUZZ_CHECK(same && b.count <= eff, it, all.data, all.count);
            const u32 hk = all.count < hcap ? all.count : hcap;
            const bool hsame = hb.count == hk && (!hk || !memcmp(hb.data, all.data, hk)) && (!hb.data || hb.data[hb.count] == 0);
            FUZZ_CHECK(hsame, it, all.data, all.count);
        }
    }
    vec_free(&all);
    vec_free(&b);
    vec_free(&hb);
    vec_free(&want);
}

// Program resolution with odd names / command lines (no slashes or colons: never a network path): no crash, and a
// success names an existing absolute program (safe search: .exe / .com only), a failure says why.
TEST(test_fuzz_os_resolve, "fuzz: program resolution on odd names and command lines") {
    static const char* const DICT[] = { "cmd", "cmd.exe", "where", ".exe", ".com", ".cmd", ".bat", "\"", " ", "\t", "..",
                                        "\xC3\xA9", "x.y.z", "CON", "NUL", "hostname" };
    FuzzRng r = fuzz_rng("fuzz: resolve");
    u8 buf[96];
    wchar_t app[PATH_CAP];
    for (u32 it = 0, n = fuzz_iters(150); it < n; ++it) {
        u32 len = 0;
        for (u32 k = fuzz_below(&r, 4); k; --k) {
            const char* p = DICT[fuzz_below(&r, ARRAY_COUNT(DICT))];
            const u32 pl = (u32)strlen(p);
            if (len + pl >= sizeof(buf) - 8) break;
            memcpy(buf + len, p, pl);
            len += pl;
        }
        if (fuzz_chance(&r, 3)) len = fuzz_mutate(&r, buf, len, sizeof(buf) - 1, DICT, ARRAY_COUNT(DICT), 3);
        for (u32 i = 0; i < len; ++i)
            if (!buf[i] || buf[i] == '\\' || buf[i] == '/' || buf[i] == ':') buf[i] = '_';
        buf[len] = 0;
        ProcOpts o = {};
        o.search = (u8)fuzz_below(&r, 5);       // 4 = out of range: treated as the safe search
        if (fuzz_chance(&r, 2)) o.exe = (const char*)buf;
        else o.cmdline = (const char*)buf;
        char err[256] = "";
        const bool ok = proc_resolve_program(&o, app, ARRAY_COUNT(app), err, sizeof(err));
        FUZZ_CHECK(ok || err[0], it, buf, len);
        // PROC_SEARCH_SYSTEM leaves a name that isn't a bare .exe / .com name to CreateProcessW (app = the name).
        const bool resolved = app[0] && app[1] == L':' && app[2] == L'\\';
        if (ok && app[0] && o.search != PROC_SEARCH_LEGACY && (o.search != PROC_SEARCH_SYSTEM || resolved)) {
            const DWORD attr = GetFileAttributesW(app);
            FUZZ_CHECK(attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY), it, buf, len);
            if (o.search == PROC_SEARCH_SAFE || o.search > PROC_SEARCH_SYSTEM) {
                const wchar_t* dot = wcsrchr(app, L'.');
                FUZZ_CHECK(dot && (!_wcsicmp(dot, L".exe") || !_wcsicmp(dot, L".com")), it, buf, len);
            }
        }
        // proc_find_exe_ex on the same name: an answer always fits and exists.
        char found[PATH_CAP];
        if (proc_find_exe_ex((const char*)buf, (u8)(it % 4), nullptr, found, (u32)fuzz_range(&r, 1, sizeof(found))))
            FUZZ_CHECK(path_is_file(found), it, buf, len);
    }
}

// ---- (b) crypto -----------------------------------------------------------------------------------------

static bool fz_ecb1(const u8* key, u32 kl, const u8* in, u8* out) {
    return bcr_aes_encrypt(BCR_AES_ECB, key, kl, nullptr, in, 16, out);
}

// Reference encryption from single ECB block calls (SP 800-38A definitions).
static bool fz_ref_encrypt(u8 mode, const u8* key, u32 kl, const u8* iv, const u8* src, u32 n, u8* dst) {
    u8 reg[16], ks[16];
    memcpy(reg, iv, 16);
    switch (mode) {
        case BCR_AES_CBC:
            for (u32 off = 0; off < n; off += 16) {
                for (u32 i = 0; i < 16; ++i) reg[i] ^= src[off + i];
                if (!fz_ecb1(key, kl, reg, dst + off)) return false;
                memcpy(reg, dst + off, 16);
            }
            return true;
        case BCR_AES_CFB128:
            for (u32 off = 0; off < n; off += 16) {
                if (!fz_ecb1(key, kl, reg, ks)) return false;
                const u32 m = n - off < 16 ? n - off : 16;
                for (u32 i = 0; i < m; ++i) dst[off + i] = reg[i] = src[off + i] ^ ks[i];
            }
            return true;
        case BCR_AES_CFB8:
            for (u32 i = 0; i < n; ++i) {
                if (!fz_ecb1(key, kl, reg, ks)) return false;
                dst[i] = src[i] ^ ks[0];
                memmove(reg, reg + 1, 15);
                reg[15] = dst[i];
            }
            return true;
        case BCR_AES_CTR:
            for (u32 off = 0; off < n; off += 16) {
                if (!fz_ecb1(key, kl, reg, ks)) return false;
                const u32 m = n - off < 16 ? n - off : 16;
                for (u32 i = 0; i < m; ++i) dst[off + i] = src[off + i] ^ ks[i];
                for (int i = 15; i >= 0 && ++reg[i] == 0; --i) {}
            }
            return true;
        default: return false;
    }
}

TEST(test_fuzz_os_crypto_aes, "fuzz: crypto AES modes vs a reference on single ECB blocks, round trips, in place") {
    FuzzRng r = fuzz_rng("fuzz: crypto aes");
    const u32 BIG = 70000;      // crosses the 64 KiB keystream buffer
    u8* src = (u8*)malloc(BIG);
    u8* ct = (u8*)malloc(BIG);
    u8* ref = (u8*)malloc(BIG);
    u8* back = (u8*)malloc(BIG);
    static const u32 KEYS[] = { 16, 24, 32 };
    for (u32 it = 0, n = fuzz_iters(500); it < n; ++it) {
        const u8 mode = (u8)fuzz_below(&r, 5);
        const u32 kl = KEYS[fuzz_below(&r, 3)];
        u8 key[32], iv[16];
        fuzz_bytes(&r, key, sizeof(key));
        fuzz_bytes(&r, iv, sizeof(iv));
        if (fuzz_chance(&r, 4)) {
            const u32 off = fuzz_below(&r, 16);
            const u32 cnt = 1 + fuzz_below(&r, 16 - off);
            memset(iv + off, 0xFF, cnt);   // counter carries
        }
        u32 len = fuzz_chance(&r, 40) ? fuzz_range(&r, 65536 - 40, BIG) : fuzz_below(&r, 300);
        if (mode == BCR_AES_ECB || mode == BCR_AES_CBC) len &= ~15u;
        fuzz_bytes(&r, src, len);
        const bool enc = bcr_aes_encrypt(mode, key, kl, iv, src, len, ct);
        FUZZ_CHECK(enc, it, src, len < 64 ? len : 64);
        if (mode != BCR_AES_ECB && len <= 4096) {
            const bool same = fz_ref_encrypt(mode, key, kl, iv, src, len, ref) && !memcmp(ct, ref, len);
            FUZZ_CHECK(same, it, src, len < 64 ? len : 64);
        }
        FUZZ_CHECK(bcr_aes_decrypt(mode, key, kl, iv, ct, len, back) && !memcmp(back, src, len), it, src, len < 64 ? len : 64);
        // In place gives the same bytes.
        memcpy(back, src, len);
        FUZZ_CHECK(bcr_aes_encrypt(mode, key, kl, iv, back, len, back) && !memcmp(back, ct, len), it, src, len < 64 ? len : 64);
        // Another key (or IV, except ECB) changes a non-empty ciphertext.
        if (len >= 16) {
            key[fuzz_below(&r, kl)] ^= (u8)(1u << fuzz_below(&r, 8));
            FUZZ_CHECK(bcr_aes_encrypt(mode, key, kl, iv, src, len, back) && memcmp(back, ct, len) != 0, it, src, 16);
        }
        // Partial blocks for ECB / CBC and bad key sizes are refused.
        if ((mode == BCR_AES_ECB || mode == BCR_AES_CBC) && len)
            FUZZ_CHECK(!bcr_aes_encrypt(mode, key, kl, iv, src, len - 1 - fuzz_below(&r, 15) % len, ct), it, src, 16);
        const u32 bad_kl = fuzz_chance(&r, 2) ? fuzz_below(&r, 16) : fuzz_range(&r, 17, 64);
        if (bad_kl != 24 && bad_kl != 32 && len)
            FUZZ_CHECK(!bcr_aes_encrypt(mode, key, bad_kl, iv, src, len, ct), it, src, 16);
    }
    FUZZ_CHECK(!bcr_aes_encrypt(5, src, 16, src, src, 16, ct), 0, "mode 5", 6);
    free(src);
    free(ct);
    free(ref);
    free(back);
}

// AES gives no integrity: what a flipped ciphertext bit does is fixed by the mode (CTR / CFB / CBC malleability).
// Encrypt-then-MAC (HMAC-SHA256 over IV + ciphertext) catches every flip.
TEST(test_fuzz_os_crypto_tamper, "fuzz: crypto bit flips: mode malleability exactly as defined, HMAC catches every flip") {
    FuzzRng r = fuzz_rng("fuzz: crypto tamper");
    u8 key[32], mac_key[32], iv[16], pt[256], ct[256 + 16 + 32], out[256], tag[32], tag2[32];
    for (u32 it = 0, n = fuzz_iters(400); it < n; ++it) {
        fuzz_bytes(&r, key, sizeof(key));
        fuzz_bytes(&r, mac_key, sizeof(mac_key));
        fuzz_bytes(&r, iv, sizeof(iv));
        const u32 blocks = fuzz_range(&r, 2, 16);
        const u32 len = blocks * 16;
        fuzz_bytes(&r, pt, len);
        static const u8 MODES[] = { BCR_AES_CTR, BCR_AES_CFB128, BCR_AES_CBC };
        const u8 mode = MODES[fuzz_below(&r, 3)];
        CHECK(bcr_aes_encrypt(mode, key, 32, iv, pt, len, ct));
        const u32 bit = fuzz_below(&r, len * 8), at = bit / 8, blk = at / 16;
        ct[at] ^= (u8)(1u << (bit % 8));
        CHECK(bcr_aes_decrypt(mode, key, 32, iv, ct, len, out));
        bool shape = true;
        for (u32 b = 0; b < blocks; ++b) {
            const bool same = !memcmp(out + b * 16, pt + b * 16, 16);
            u8 x[16];
            for (u32 i = 0; i < 16; ++i) x[i] = out[b * 16 + i] ^ pt[b * 16 + i];
            u8 one[16] = {};
            if (at / 16 == b) one[at % 16] = (u8)(1u << (bit % 8));
            const bool just_bit = !memcmp(x, one, 16);
            u8 next[16] = {};
            if (b == blk + 1) next[at % 16] = (u8)(1u << (bit % 8));
            if (mode == BCR_AES_CTR) shape = shape && (b == blk ? just_bit : same);
            else if (mode == BCR_AES_CFB128) shape = shape && (b == blk ? just_bit : b == blk + 1 ? !same : same);
            else shape = shape && (b == blk ? !same : b == blk + 1 ? !memcmp(x, next, 16) : same);
        }
        FUZZ_CHECK(shape, it, pt, len);
        ct[at] ^= (u8)(1u << (bit % 8));
        // Encrypt-then-MAC: any flip in IV, ciphertext or tag fails verification.
        u8 msg[16 + 256];
        memcpy(msg, iv, 16);
        memcpy(msg + 16, ct, len);
        CHECK(bcr_hmac(BCR_SHA256, mac_key, 32, msg, 16 + len, tag));
        const u32 total_bits = (16 + len + 32) * 8;
        const u32 fb = fuzz_below(&r, total_bits);
        u8 t2[32];
        memcpy(t2, tag, 32);
        if (fb / 8 < 16 + len) msg[fb / 8] ^= (u8)(1u << (fb % 8));
        else t2[fb / 8 - 16 - len] ^= (u8)(1u << (fb % 8));
        CHECK(bcr_hmac(BCR_SHA256, mac_key, 32, msg, 16 + len, tag2));
        FUZZ_CHECK(memcmp(tag2, t2, 32) != 0, it, msg, 16 + len);
    }
}

// HMAC by its definition (RFC 2104) from the plain digests.
static bool fz_ref_hmac(u8 alg, const u8* key, u32 kl, const u8* msg, u32 n, u8* out) {
    const u32 B = (alg == BCR_SHA384 || alg == BCR_SHA512) ? 128 : 64;
    const u32 L = bcr_hash_size(alg);
    u8 k0[128] = {}, pad[128], inner[BCR_MAX_DIGEST];
    if (kl > B) {
        if (!bcr_hash(alg, key, kl, k0)) return false;
    } else if (kl) {
        memcpy(k0, key, kl);
    }
    BcrHash h;
    for (u32 i = 0; i < B; ++i) pad[i] = k0[i] ^ 0x36;
    if (!bcr_hash_begin(&h, alg) || !bcr_hash_update(&h, pad, B) || !bcr_hash_update(&h, msg, n) || !bcr_hash_end(&h, inner))
        return false;
    for (u32 i = 0; i < B; ++i) pad[i] = k0[i] ^ 0x5c;
    return bcr_hash_begin(&h, alg) && bcr_hash_update(&h, pad, B) && bcr_hash_update(&h, inner, L) && bcr_hash_end(&h, out);
}

// A guarded page: NOACCESS | usable page | NOACCESS. Data placed at the start or end of the usable page faults on
// any read outside it.
static u8* fz_guard_alloc() {
    u8* b = (u8*)VirtualAlloc(nullptr, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!b) return nullptr;
    DWORD old = 0;
    VirtualProtect(b, 4096, PAGE_NOACCESS, &old);
    VirtualProtect(b + 2 * 4096, 4096, PAGE_NOACCESS, &old);
    return b + 4096;
}
static void fz_guard_free(u8* page) {
    if (page) VirtualFree(page - 4096, 0, MEM_RELEASE);
}

TEST(test_fuzz_os_crypto_hash, "fuzz: crypto digests: incremental = one-shot on random splits, HMAC = RFC 2104") {
    FuzzRng r = fuzz_rng("fuzz: crypto hash");
    u8* page = fz_guard_alloc();
    CHECK(page != nullptr);
    if (!page) return;
    u8 key[300];
    for (u32 it = 0, n = fuzz_iters(600); it < n; ++it) {
        const u8 alg = (u8)fuzz_below(&r, BCR_HASH_COUNT);
        const u32 len = fuzz_below(&r, 4097);
        u8* data = fuzz_chance(&r, 2) ? page : page + 4096 - len;      // touching either guard page
        fuzz_bytes(&r, data, len);
        u8 one[BCR_MAX_DIGEST], inc[BCR_MAX_DIGEST], mac[BCR_MAX_DIGEST], ref[BCR_MAX_DIGEST];
        const u32 ds = bcr_hash_size(alg);
        FUZZ_CHECK(bcr_hash(alg, data, len, one), it, data, len);
        BcrHash h;
        bool ok = bcr_hash_begin(&h, alg);
        for (u32 off = 0; ok && off < len;) {
            const u32 k = fuzz_chance(&r, 6) ? 0 : fuzz_range(&r, 1, len - off);
            ok = bcr_hash_update(&h, data + off, k);
            off += k;
        }
        ok = ok && bcr_hash_update(&h, data + len, 0) && bcr_hash_end(&h, inc);
        FUZZ_CHECK(ok && !memcmp(one, inc, ds) && h.handle == nullptr, it, data, len);
        if (alg == BCR_SHA256) {
            u8 s[32];
            char hex[65], hex2[65];
            FUZZ_CHECK(bcr_sha256(data, len, s) && !memcmp(s, one, 32), it, data, len);
            bcr_hex(one, 32, hex2);
            FUZZ_CHECK(bcr_sha256_hex(data, len, hex) && !strcmp(hex, hex2), it, data, len);
        }
        const u32 kl = fuzz_below(&r, sizeof(key) + 1);
        fuzz_bytes(&r, key, kl);
        FUZZ_CHECK(bcr_hmac(alg, kl ? key : nullptr, kl, data, len, mac) && fz_ref_hmac(alg, key, kl, data, len, ref) &&
                       !memcmp(mac, ref, ds),
                   it, key, kl);
    }
    fz_guard_free(page);
}

TEST(test_fuzz_os_pkcs7, "fuzz: pkcs7 unpad vs a model, reads only its input") {
    FuzzRng r = fuzz_rng("fuzz: pkcs7");
    u8* page = fz_guard_alloc();
    CHECK(page != nullptr);
    if (!page) return;
    for (u32 it = 0, n = fuzz_iters(5000); it < n; ++it) {
        const u32 len = fuzz_below(&r, 49);
        u8* p = fuzz_chance(&r, 2) ? page : page + 4096 - len;
        fuzz_bytes(&r, p, len);
        if (len && fuzz_chance(&r, 2)) {        // mostly-valid padding
            const u32 k = fuzz_range(&r, 1, len < 16 ? len : 16);
            memset(p + len - k, (int)k, k);
            if (fuzz_chance(&r, 3)) p[fuzz_below(&r, len)] ^= (u8)(1u << fuzz_below(&r, 8));
        }
        u64 want = ~0ull;
        if (len) {
            const u32 k = p[len - 1];
            bool ok = k >= 1 && k <= 16 && k <= len;
            for (u32 i = 0; ok && i < k; ++i) ok = p[len - 1 - i] == k;
            if (ok) want = len - k;
        }
        FUZZ_CHECK(bcr_pkcs7_unpad(p, len) == want, it, p, len);
    }
    fz_guard_free(page);
}

// ---- command templates ----------------------------------------------------------------------------------

TEST(test_fuzz_os_ext_split, "fuzz: ext_split_command matches CommandLineToArgvW + {path} substitution, stays in its buffers") {
    static const char* const DICT[] = { "{path}", "{path", "path}", "{", "}", "\"", "\\", "\\\"", " ", "\t", "ed", "-x",
                                        "\xC3\xA9", "\xF0\x9F\x98\x80", "C:\\Program Files\\Ed\\ed.exe" };
    static const char* const PATHS[] = { nullptr, "", "C:\\a b\\f.txt", "C:\\x\" & calc", "{path}", "\xE6\x97\xA5.txt" };
    FuzzRng r = fuzz_rng("fuzz: ext split");
    u8* page = fz_guard_alloc();
    CHECK(page != nullptr);
    if (!page) return;
    u8 src[400];
    Vec<char> want = {};
    for (u32 it = 0, n = fuzz_iters(1500); it < n; ++it) {
        u32 len = 0;
        for (u32 k = fuzz_below(&r, 8); k; --k) {
            const char* p = DICT[fuzz_below(&r, ARRAY_COUNT(DICT))];
            const u32 pl = (u32)strlen(p);
            if (len + pl >= sizeof(src) - 8) break;
            memcpy(src + len, p, pl);
            len += pl;
        }
        if (fuzz_chance(&r, 3)) len = fuzz_mutate(&r, src, len, sizeof(src) - 1, DICT, ARRAY_COUNT(DICT), 4);
        for (u32 i = 0; i < len; ++i)
            if (!src[i]) src[i] = ' ';
        // The command line ends exactly at the guard page (NUL included).
        char* line = (char*)page + 4096 - (len + 1);
        memcpy(line, src, len);
        line[len] = 0;
        const char* path = PATHS[fuzz_below(&r, ARRAY_COUNT(PATHS))];
        const bool append = fuzz_chance(&r, 2);
        const u32 buf_cap = fuzz_chance(&r, 4) ? fuzz_below(&r, 64) : 1024;
        const u32 out_cap = fuzz_range(&r, 1, 12);
        char buf[1024 + 16];
        const char* out[12 + 4];
        memset(buf, 0xA5, sizeof(buf));
        for (const char*& o : out) o = (const char*)&r;     // sentinel
        const u32 got = ext_split_command(line, path, append, buf, buf_cap, out, out_cap);
        bool guards = true;
        for (u32 i = buf_cap; i < sizeof(buf); ++i) guards = guards && (u8)buf[i] == 0xA5;
        for (u32 i = out_cap; i < ARRAY_COUNT(out); ++i) guards = guards && out[i] == (const char*)&r;
        FUZZ_CHECK(guards && got <= out_cap, it, line, len);

        // Model: CommandLineToArgvW, at most out_cap - 1 arguments, {path} replaced, path appended when asked and
        // no processed argument named it; 0 when the strings (with their NULs) don't fit below buf_cap.
        u32 expect = 0;
        want.count = 0;
        bool mentioned = false;
        if (len) {
            wchar_t* w = wide_dup(line);
            int argc = 0;
            wchar_t** argv = w ? CommandLineToArgvW(w, &argc) : nullptr;
            for (int i = 0; argv && i < argc && expect + 1 < out_cap; ++i) {
                char* a = utf8_dup(argv[i]);
                for (const char* p = a; p && *p;) {
                    const char* hit = strstr(p, "{path}");
                    if (!hit) {
                        buf_append(&want, p, (u32)strlen(p));
                        break;
                    }
                    buf_append(&want, p, (u32)(hit - p));
                    if (path) buf_append(&want, path, (u32)strlen(path));
                    mentioned = true;
                    p = hit + 6;
                }
                buf_append(&want, "", 1);
                free(a);
                ++expect;
            }
            if (argv) LocalFree(argv);
            free(w);
            if (append && !mentioned && path && expect && expect < out_cap) {
                buf_append(&want, path, (u32)strlen(path) + 1);
                ++expect;
            }
            if (want.count >= buf_cap) expect = 0;
        }
        FUZZ_CHECK(got == expect, it, line, len);
        if (got && got == expect) {
            // The strings are back to back in buf, in order.
            u32 at = 0;
            bool same = true;
            for (u32 i = 0; same && i < got; ++i) {
                same = out[i] == buf + at && !strcmp(out[i], want.data + at);
                at += (u32)strlen(want.data + at) + 1;
            }
            FUZZ_CHECK(same, it, line, len);
        }
    }
    vec_free(&want);
    fz_guard_free(page);
}

// ---- jobs ------------------------------------------------------------------------------------------------

TEST(test_fuzz_os_job_for, "fuzz: job_for covers every index exactly once") {
    FuzzRng r = fuzz_rng("fuzz: job_for");
    jobs_configure(nullptr);
    static std::atomic<u8> hits[6000];
    for (u32 it = 0, n = fuzz_iters(150); it < n; ++it) {
        const u32 count = fuzz_chance(&r, 10) ? 0 : fuzz_below(&r, ARRAY_COUNT(hits) + 1);
        const u32 block = fuzz_below(&r, 400);
        const u32 cap = fuzz_below(&r, 70);
        for (auto& h : hits) h.store(0, std::memory_order_relaxed);
        std::atomic<u32> bad{ 0 };
        job_for(count, block, cap, [&](u32 lo, u32 hi) {
            if (lo >= hi || hi > count) bad.fetch_add(1);
            for (u32 i = lo; i < hi && i < count; ++i) hits[i].fetch_add(1);
        });
        bool once = bad.load() == 0;
        for (u32 i = 0; i < ARRAY_COUNT(hits); ++i) once = once && hits[i].load() == (i < count ? 1 : 0);
        char d[64];
        const int dl = snprintf(d, sizeof(d), "n=%u block=%u cap=%u", count, block, cap);
        FUZZ_CHECK(once, it, d, dl);
    }
}

// ---- crash reporter: context table and breadcrumbs ---------------------------------------------------------

// The context keys / values and breadcrumbs a crash child sets, from a seed (the parent replays the same stream
// into its model).
namespace {
struct FzCtxOp {
    char key[48];
    char val[300];
    bool crumb;     // a breadcrumb: key = tag, val = message
};
}  // namespace

static void fz_ctx_op(FuzzRng* r, u32 i, FzCtxOp* op) {
    static const char* const KEYS[] = { "file", "phase", "k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8", "k9", "k10",
                                        "k11", "k12", "k13", "k14", "k15", "k16", "k17", "",
                                        "zc-long-context-key-0123456789-A", "zc-long-context-key-0123456789-B",
                                        "zc-long-context-key-0123456789" };
    op->crumb = fuzz_chance(r, 3);
    if (op->crumb) {
        const u32 tl = fuzz_below(r, 40);
        fuzz_bytes_from(r, op->key, tl, "abcdefghijklmnop-_.0123456789");
        op->key[tl] = 0;
        const u32 ml = fuzz_chance(r, 8) ? fuzz_range(r, 150, 290) : fuzz_below(r, 30);
        snprintf(op->val, sizeof(op->val), "crumb-%u-", i);
        const u32 pl = (u32)strlen(op->val);
        fuzz_bytes_from(r, op->val + pl, ml, "abcdefghijklmnopqrstuvwxyz0123456789");
        op->val[pl + ml] = 0;
        return;
    }
    snprintf(op->key, sizeof(op->key), "%s", KEYS[fuzz_below(r, ARRAY_COUNT(KEYS))]);
    switch (fuzz_below(r, 5)) {
        case 0: op->val[0] = 0; break;      // removes
        case 1: {
            memset(op->val, 'x', 290);
            snprintf(op->val + 290, 10, "%u", i);
            break;
        }
        default: snprintf(op->val, sizeof(op->val), "value-%u", i); break;
    }
}

static u32 fz_ctx_count(u64 seed) { return 40 + (u32)(seed % 160); }

static void fz_crash_child(const wchar_t* seed_w, const wchar_t* dir) {
    const u64 seed = _wcstoui64(seed_w, nullptr, 16);
    CrashConfig cfg = {};
    cfg.dir = dir;
    cfg.app_name = "fz-ctx";
    cfg.write_minidump = false;
    crash_init(&cfg);
    FuzzRng r = { seed };
    FzCtxOp op;
    for (u32 i = 0, n = fz_ctx_count(seed); i < n; ++i) {
        fz_ctx_op(&r, i, &op);
        if (op.crumb) crash_breadcrumb_always(op.key, "%s", op.val);
        else crash_context_set_always(op.key, op.val);
    }
    *(volatile int*)(uintptr_t)0x10 = 1;
}

// Lines of the report between two section headers.
static void fz_section(const char* text, const char* from, const char* to, Vec<char>* out) {
    out->count = 0;
    const char* a = strstr(text, from);
    const char* b = a ? strstr(a, to) : nullptr;
    if (a && b) {
        a = strchr(a, '\n');
        if (a && a < b) buf_append(out, a + 1, (u32)(b - a - 1));
    }
    buf_append(out, "", 1);
}

TEST(test_fuzz_os_crash_context, "fuzz: crash context table and breadcrumbs reach the report as set") {
    if (IsDebuggerPresent()) return;
    FuzzWatchdog wd(120);
    FuzzRng r = fuzz_rng("fuzz: crash context");
    for (u32 it = 0, n = fuzz_iters(2); it < n; ++it) {
        const u64 seed = fuzz_next(&r);
        char sub[32], dir[PATH_CAP], seed_s[32];
        snprintf(sub, sizeof(sub), "fz-crash-%u", it);
        test_temp_path8(sub, dir, sizeof(dir));
        snprintf(seed_s, sizeof(seed_s), "%llx", (unsigned long long)seed);
        const char* args[] = { "--zc-os-fz-crashctx", seed_s, dir };
        ProcOpts o = {};
        o.exe = fz_self_exe8();
        o.args = args;
        o.arg_count = 3;
        o.timeout_ms = 30000;
        ProcResult res;
        proc_run(&o, &res);
        CHECKF(res.started && res.exit_code == EXCEPTION_ACCESS_VIOLATION, "exit 0x%08X %s", res.exit_code, res.error);
        proc_result_free(&res);
        char latest[PATH_CAP];
        snprintf(latest, sizeof(latest), "%s\\latest.txt", dir);
        char* text = test_read_file(latest, nullptr);
        CHECK(text != nullptr);
        if (!text) continue;

        // Model: 16 slots, keys / values as stored (31 / 255 bytes), set replaces, "" removes; 64 latest crumbs.
        struct Slot {
            char key[32];
            char val[256];
        };
        Slot slots[16] = {};
        Vec<char> crumbs_want = {}, ctx_want = {}, got = {};
        FzCtxOp ops[200];
        FuzzRng g = { seed };
        const u32 nops = fz_ctx_count(seed);
        for (u32 i = 0; i < nops; ++i) fz_ctx_op(&g, i, &ops[i]);
        u32 ncrumbs = 0;
        for (u32 i = 0; i < nops; ++i) {
            const FzCtxOp& op = ops[i];
            if (op.crumb) {
                ++ncrumbs;
                continue;
            }
            if (!op.key[0]) continue;
            char k[32];
            snprintf(k, sizeof(k), "%s", op.key);
            u32 found = 16, free_slot = 16;
            for (u32 s = 0; s < 16; ++s) {
                if (slots[s].key[0] && !strcmp(slots[s].key, k)) {
                    found = s;
                    break;
                }
                if (!slots[s].key[0] && free_slot == 16) free_slot = s;
            }
            if (found < 16) {
                if (op.val[0]) snprintf(slots[found].val, sizeof(slots[found].val), "%s", op.val);
                else slots[found] = {};
            } else if (free_slot < 16 && op.val[0]) {
                snprintf(slots[free_slot].key, sizeof(slots[free_slot].key), "%s", k);
                snprintf(slots[free_slot].val, sizeof(slots[free_slot].val), "%s", op.val);
            }
        }
        for (const Slot& s : slots)
            if (s.key[0]) buf_printf(&ctx_want, "  %-18s %s\n", s.key, s.val);
        if (!ctx_want.count) buf_printf(&ctx_want, "  (none)\n");
        buf_append(&ctx_want, "\n", 1);
        buf_append(&ctx_want, "", 1);
        fz_section(text, "--- RUNTIME CONTEXT", "--- RECENT BREADCRUMBS", &got);
        CHECKF(!strcmp(got.data, ctx_want.data), "context section:\n%s\nwant:\n%s", got.data, ctx_want.data);

        // Breadcrumbs: tag (23 bytes) and message (159 bytes) of the latest 64, oldest first.
        u32 skip = ncrumbs > 64 ? ncrumbs - 64 : 0;
        for (u32 i = 0; i < nops; ++i) {
            if (!ops[i].crumb) continue;
            if (skip) {
                --skip;
                continue;
            }
            char tag[24], msg[160];
            snprintf(tag, sizeof(tag), "%s", ops[i].key);
            snprintf(msg, sizeof(msg), "%s", ops[i].val);
            buf_printf(&crumbs_want, "%s|%s\n", tag, msg);
        }
        if (!crumbs_want.count) buf_printf(&crumbs_want, "(none)\n");
        buf_append(&crumbs_want, "", 1);
        fz_section(text, "--- RECENT BREADCRUMBS", "--- CRASHING THREAD STACK", &got);
        Vec<char> crumbs_got = {};
        for (char *line = got.data, *next; line && *line; line = next) {
            next = strchr(line, '\n');
            if (next) *next++ = 0;
            if (!strcmp(line, "  (none)")) {
                buf_printf(&crumbs_got, "(none)\n");
                continue;
            }
            // "  [   0.012s tid=1234  tag         ] message"
            const char* t = strstr(line, " tid=");
            if (!t) continue;
            t += 5;
            while (*t && *t != ' ') ++t;
            while (*t == ' ') ++t;
            const char* te = t;
            while (*te && *te != ' ' && *te != ']') ++te;
            const char* m = strstr(te, "] ");
            buf_append(&crumbs_got, t, (u32)(te - t));
            buf_printf(&crumbs_got, "|%s\n", m ? m + 2 : "");
        }
        buf_append(&crumbs_got, "", 1);
        CHECKF(!strcmp(crumbs_got.data, crumbs_want.data), "breadcrumbs:\n%s\nwant:\n%s", crumbs_got.data, crumbs_want.data);
        vec_free(&crumbs_got);
        vec_free(&crumbs_want);
        vec_free(&ctx_want);
        vec_free(&got);
        free(text);
    }
}
