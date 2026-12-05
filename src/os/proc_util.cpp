// Child process helpers (proc.h): argument quoting, program search, environment blocks, output capture.
#include "proc_internal.h"
#include "zc/json.h"
#include "zc/str.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

namespace {
constexpr u32 DEFAULT_CAP = 30 * 1024;
constexpr u32 ENV_MAX = 32767;
}  // namespace

// ---- quoting ----------------------------------------------------------------------------------------

template <class C> static bool cvec_append(Vec<C>* v, const C* s, u32 n) {
    if (n >= 0xFFFFFFFFu - v->count || !vec_reserve(v, v->count + n + 1)) return false;
    memcpy(v->data + v->count, s, (size_t)n * sizeof(C));
    v->count += n;
    v->data[v->count] = 0;
    return true;
}

template <class C> static bool cvec_put(Vec<C>* v, C c, u32 times = 1) {
    bool ok = true;
    for (u32 i = 0; i < times; ++i) ok = cvec_append(v, &c, 1) && ok;
    return ok;
}

template <class C> static bool needs_quotes(const C* s) {
    if (!*s) return true;
    for (; *s; ++s)
        if (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\v' || *s == '"') return true;
    return false;
}

// MSVC CRT / CommandLineToArgvW rules: backslashes are literal unless they precede a quote; inside quotes, 2n
// backslashes + quote = n backslashes + end, 2n+1 + quote = n backslashes + literal quote. `force`: quoted even when
// not needed. All or nothing: false (cmd unchanged) when out of memory.
template <class C> static bool quote_arg(Vec<C>* cmd, const C* arg, bool force = false) {
    const u32 start = cmd->count;
    bool ok = true;
    if (cmd->count) ok = cvec_put(cmd, (C)' ');
    if (!force && !needs_quotes(arg)) {
        u32 n = 0;
        while (arg[n]) ++n;
        ok = cvec_append(cmd, arg, n) && ok;
    } else {
        ok = cvec_put(cmd, (C)'"') && ok;
        for (const C* p = arg;; ++p) {
            u32 slashes = 0;
            while (*p == '\\') { ++p; ++slashes; }
            if (!*p) {
                ok = cvec_put(cmd, (C)'\\', slashes * 2) && ok;     // before the closing quote
                break;
            }
            ok = cvec_put(cmd, (C)'\\', *p == '"' ? slashes * 2 + 1 : slashes) && ok;
            ok = cvec_put(cmd, *p) && ok;
        }
        ok = cvec_put(cmd, (C)'"') && ok;
    }
    if (!ok && cmd->data) {
        cmd->count = start;
        cmd->data[start] = 0;
    }
    return ok;
}

void cmdline_arg(Vec<char>* cmd, const char* arg) { quote_arg(cmd, arg ? arg : ""); }
void proc_quote_arg(Vec<wchar_t>* cmd, const wchar_t* arg) { quote_arg(cmd, arg ? arg : L""); }

bool cmdline_arg_cmd(Vec<char>* cmd, const char* arg) {
    if (!arg || strpbrk(arg, "\"%!\r\n")) return false;
    if (arg[0] && !strpbrk(arg, " \t\v&|<>^()")) {
        cmdline_arg(cmd, arg);
        return true;
    }
    // Quoted as a whole; backslashes before the closing quote are doubled so the program's own parser keeps them
    // (they would escape the quote otherwise).
    const u32 at = cmd->count, n = (u32)strlen(arg);
    u32 bs = 0;
    while (bs < n && arg[n - 1 - bs] == '\\') ++bs;
    const bool ok = (!at || cvec_put(cmd, ' ')) && cvec_put(cmd, '"') && cvec_append(cmd, arg, n) &&
                    cvec_put(cmd, '\\', bs) && cvec_put(cmd, '"');
    if (!ok && cmd->data) {
        cmd->count = at;
        cmd->data[at] = 0;
    }
    return ok;
}

// A .bat / .cmd runs as `cmd.exe /c "<command line>"`: cmd.exe parses the line again with its own rules, where `\"`
// is no escape, `%VAR%` (and `!VAR!` with delayed expansion) expands even inside quotes, a line break ends the
// command and `& | < > ^ ( )` outside quotes are operators. Arguments that can't reach the batch file as text are
// refused; ones holding an operator are always quoted.
template <class C> static bool batch_arg_ok(const C* s) {
    for (; *s; ++s)
        if (*s == '"' || *s == '%' || *s == '!' || *s == '\r' || *s == '\n') return false;
    return true;
}

template <class C> static bool batch_arg_has_operator(const C* s) {
    for (; *s; ++s)
        if (*s == '&' || *s == '|' || *s == '<' || *s == '>' || *s == '^' || *s == '(' || *s == ')') return true;
    return false;
}

// ---- program search ---------------------------------------------------------------------------------

static bool file_exists_w(const wchar_t* p) {
    const DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static bool is_absolute_w(const wchar_t* p) {
    return (p[0] && p[1] == L':' && (p[2] == L'\\' || p[2] == L'/')) || ((p[0] == L'\\' || p[0] == L'/') && p[0] == p[1]);
}

static const wchar_t* base_name_w(const wchar_t* p) {
    const wchar_t* base = p;
    for (; *p; ++p)
        if (*p == L'\\' || *p == L'/') base = p + 1;
    return base;
}

// Only real programs: CreateProcess starts a .bat / .cmd through cmd.exe, which re-parses the whole command line
// (`&`, `|`, `%` in an argument would run commands).
static bool runnable_ext_w(const wchar_t* name) {
    const wchar_t* dot = wcsrchr(base_name_w(name), L'.');
    return dot && (!_wcsicmp(dot, L".exe") || !_wcsicmp(dot, L".com"));
}

// Windows ignores trailing dots and spaces in a file name ("x.cmd." runs x.cmd).
static bool is_batch_w(const wchar_t* path) {
    const wchar_t* base = base_name_w(path);
    size_t n = wcslen(base);
    while (n && (base[n - 1] == L'.' || base[n - 1] == L' ')) --n;
    return n >= 4 && (!_wcsnicmp(base + n - 4, L".bat", 4) || !_wcsnicmp(base + n - 4, L".cmd", 4));
}

static bool copy_w(wchar_t* out, u32 cap, const wchar_t* s) {
    const size_t n = wcslen(s);
    if (n >= cap) return false;
    memcpy(out, s, (n + 1) * sizeof(wchar_t));
    return true;
}

// dir\name[ext] when it exists (never a truncated candidate).
static bool try_in_dir(const wchar_t* dir, const wchar_t* name, const wchar_t* ext, wchar_t* out, u32 cap) {
    const size_t dl = wcslen(dir);
    const bool slash = dl && (dir[dl - 1] == L'\\' || dir[dl - 1] == L'/');
    if (_snwprintf_s(out, cap, _TRUNCATE, L"%s%s%s%s", dir, slash ? L"" : L"\\", name, ext) < 0) return false;
    return file_exists_w(out);
}

// Absolute directories only: never the current directory or this exe's directory (a repository could plant a
// git.exe there), never a relative PATH entry.
static bool find_safe_w(const wchar_t* name, const wchar_t* bin_dir, wchar_t* out, u32 cap) {
    if (!name[0]) return false;
    if (wcschr(name, L'\\') || wcschr(name, L'/') || wcschr(name, L':')) {
        if (!is_absolute_w(name) || !runnable_ext_w(name) || !file_exists_w(name)) return false;
        return copy_w(out, cap, name);
    }
    const bool has_ext = wcschr(name, L'.') != nullptr;
    if (has_ext && !runnable_ext_w(name)) return false;
    static const wchar_t* const exts[] = { L".exe", L".com" };
    const u32 next = has_ext ? 1 : ARRAY_COUNT(exts);
    if (bin_dir && bin_dir[0] && is_absolute_w(bin_dir))
        for (u32 i = 0; i < next; ++i)
            if (try_in_dir(bin_dir, name, has_ext ? L"" : exts[i], out, cap)) return true;
    wchar_t* path = (wchar_t*)malloc(ENV_MAX * sizeof(wchar_t));
    if (!path) return false;
    bool found = false;
    const DWORD pn = GetEnvironmentVariableW(L"PATH", path, ENV_MAX);
    if (pn && pn < ENV_MAX) {
        for (wchar_t *ctx = nullptr, *dir = wcstok_s(path, L";", &ctx); dir && !found; dir = wcstok_s(nullptr, L";", &ctx)) {
            if (*dir == L'"') {
                ++dir;
                if (wchar_t* q = wcschr(dir, L'"')) *q = 0;
            }
            if (!is_absolute_w(dir)) continue;
            for (u32 i = 0; i < next && !found; ++i) found = try_in_dir(dir, name, has_ext ? L"" : exts[i], out, cap);
        }
    }
    free(path);
    if (!found && cap) out[0] = 0;
    return found;
}

// SearchPathW in bin_dir, then PATH (multi-acc-ade). `ext` is added when the name has none (may be null).
static bool find_searchpath_w(const wchar_t* name, const wchar_t* bin_dir, const wchar_t* ext, wchar_t* out, u32 cap) {
    if (!name[0]) return false;
    if (bin_dir && bin_dir[0]) {
        const DWORD n = SearchPathW(bin_dir, name, ext, cap, out, nullptr);
        if (n > 0 && n < cap && file_exists_w(out)) return true;
    }
    wchar_t* path = (wchar_t*)malloc(ENV_MAX * sizeof(wchar_t));
    if (!path) return false;
    bool ok = false;
    const DWORD pn = GetEnvironmentVariableW(L"PATH", path, ENV_MAX);
    if (pn > 0 && pn < ENV_MAX) {
        const DWORD m = SearchPathW(path, name, ext, cap, out, nullptr);
        ok = m > 0 && m < cap && file_exists_w(out);     // SearchPathW also finds directories ("..")
    }
    free(path);
    return ok;
}

enum SystemFind : u8 { SYSFIND_KEEP, SYSFIND_FOUND, SYSFIND_MISSING };

// PROC_SEARCH_SYSTEM: CreateProcess looks for a bare program name in the parent's current directory before System32
// and PATH, so a program planted there would run. A bare .exe / .com name (no extension: ".exe") is looked for the
// same way minus that directory: this exe's directory, System32, Windows, then the absolute PATH entries. KEEP: not
// a bare name, or another extension (CreateProcess decides as before).
static u8 find_system_w(const wchar_t* name, wchar_t* out, u32 cap) {
    const size_t len = wcslen(name);
    if (!len || len + 5 > MAX_PATH || wcschr(name, L'\\') || wcschr(name, L'/') || wcschr(name, L':')) return SYSFIND_KEEP;
    const wchar_t* dot = wcsrchr(name, L'.');
    if (dot && _wcsicmp(dot, L".exe") && _wcsicmp(dot, L".com")) return SYSFIND_KEEP;
    const wchar_t* ext = dot ? L"" : L".exe";
    wchar_t dir[PATH_CAP];
    DWORD n = GetModuleFileNameW(nullptr, dir, PATH_CAP);
    if (n && n < PATH_CAP) {
        if (wchar_t* slash = wcsrchr(dir, L'\\')) {
            *slash = 0;
            if (try_in_dir(dir, name, ext, out, cap)) return SYSFIND_FOUND;
        }
    }
    n = GetSystemDirectoryW(dir, PATH_CAP);
    if (n && n < PATH_CAP && try_in_dir(dir, name, ext, out, cap)) return SYSFIND_FOUND;
    n = GetWindowsDirectoryW(dir, PATH_CAP);
    if (n && n < PATH_CAP && try_in_dir(dir, name, ext, out, cap)) return SYSFIND_FOUND;
    wchar_t* path = (wchar_t*)malloc(ENV_MAX * sizeof(wchar_t));
    if (!path) return SYSFIND_MISSING;
    bool found = false;
    const DWORD pn = GetEnvironmentVariableW(L"PATH", path, ENV_MAX);
    if (pn && pn < ENV_MAX) {
        for (wchar_t *ctx = nullptr, *d = wcstok_s(path, L";", &ctx); d && !found; d = wcstok_s(nullptr, L";", &ctx)) {
            if (*d == L'"') {
                ++d;
                if (wchar_t* q = wcschr(d, L'"')) *q = 0;
            }
            // Only absolute entries: a relative one ("." or "bin") means the current directory again.
            if (is_absolute_w(d)) found = try_in_dir(d, name, ext, out, cap);
        }
    }
    free(path);
    if (!found && cap) out[0] = 0;
    return found ? SYSFIND_FOUND : SYSFIND_MISSING;
}

static bool find_w(const wchar_t* name, u8 search, const wchar_t* bin_dir, const wchar_t* ext, wchar_t* out, u32 cap) {
    switch (search) {
        case PROC_SEARCH_SAFE: return find_safe_w(name, bin_dir, out, cap);
        case PROC_SEARCH_PATH: return find_searchpath_w(name, bin_dir, ext, out, cap);
        case PROC_SEARCH_SYSTEM: {
            const u8 r = find_system_w(name, out, cap);
            if (r == SYSFIND_KEEP && is_absolute_w(name) && file_exists_w(name)) return copy_w(out, cap, name);
            return r == SYSFIND_FOUND;
        }
        default: {
            const DWORD n = SearchPathW(nullptr, name, ext, cap, out, nullptr);
            return n > 0 && n < cap && file_exists_w(out);
        }
    }
}

bool proc_find_exe_ex(const char* name, u8 search, const char* bin_dir, char* out, u32 cap) {
    if (cap) out[0] = 0;
    wchar_t* w = name ? wide_dup(name) : nullptr;
    wchar_t* b = bin_dir && bin_dir[0] ? wide_dup(bin_dir) : nullptr;
    wchar_t found[PATH_CAP];
    const bool ok = w && find_w(w, search, b, nullptr, found, ARRAY_COUNT(found)) && utf8_from_wide(out, cap, found) > 0;
    free(w);
    free(b);
    return ok;
}

static void not_found(const char* name, u8 search, char* err, u32 cap) {
    const char* dot = name ? strrchr(name, '.') : nullptr;
    if (search == PROC_SEARCH_SAFE && dot && (!_stricmp(dot, ".bat") || !_stricmp(dot, ".cmd")))
        snprintf(err, cap, "%s: batch files are not started (only .exe / .com programs)", name);
    else
        snprintf(err, cap, "%s not found", name ? name : "(null)");
}

// argv[0] of a command line (CommandLineToArgvW rules for the program name: quoted, or up to a blank).
static bool first_token_w(const wchar_t* cmd, wchar_t* out, u32 cap) {
    while (*cmd == L' ' || *cmd == L'\t') ++cmd;
    const wchar_t* end;
    if (*cmd == L'"') {
        ++cmd;
        end = wcschr(cmd, L'"');
        if (!end) end = cmd + wcslen(cmd);
    } else {
        end = cmd;
        while (*end && *end != L' ' && *end != L'\t') ++end;
    }
    const size_t n = (size_t)(end - cmd);
    if (!n || n >= cap) return false;
    memcpy(out, cmd, n * sizeof(wchar_t));
    out[n] = 0;
    return true;
}

bool proc_resolve_program(const ProcOpts* o, wchar_t* app, u32 app_cap, char* err, u32 cap) {
    app[0] = 0;
    const u8 search = o->search <= PROC_SEARCH_SYSTEM ? o->search : PROC_SEARCH_SAFE;
    wchar_t* bin = o->bin_dir && o->bin_dir[0] ? wide_dup(o->bin_dir) : nullptr;
    bool ok = false;
    if (o->exe && o->exe[0]) {
        wchar_t* w = wide_dup(o->exe);
        if (!w) {
            snprintf(err, cap, "bad program name");
        } else if (search == PROC_SEARCH_LEGACY) {
            ok = copy_w(app, app_cap, w);
        } else if (search == PROC_SEARCH_SYSTEM) {
            const u8 r = find_system_w(w, app, app_cap);
            ok = r == SYSFIND_FOUND || (r == SYSFIND_KEEP && copy_w(app, app_cap, w));
        } else {
            ok = find_w(w, search, bin, nullptr, app, app_cap);
        }
        if (w && !ok) not_found(o->exe, search, err, cap);
        free(w);
    } else if (o->cmdline && o->cmdline[0]) {
        if (search == PROC_SEARCH_LEGACY) {
            ok = true;      // CreateProcessW(nullptr, cmdline)
        } else if (search == PROC_SEARCH_SYSTEM) {
            wchar_t* w = wide_dup(o->cmdline);
            wchar_t tok[PATH_CAP];
            if (!w) {
                snprintf(err, cap, "bad command line");
            } else {
                // A first token that doesn't fit is no bare name: CreateProcessW(nullptr, cmdline) decides.
                const u8 r = first_token_w(w, tok, ARRAY_COUNT(tok)) ? find_system_w(tok, app, app_cap) : (u8)SYSFIND_KEEP;
                if (r == SYSFIND_MISSING) snprintf(err, cap, "can't start process: the program of \"%.200s\" wasn't found", o->cmdline);
                else ok = true;
                if (r == SYSFIND_KEEP) app[0] = 0;
            }
            free(w);
        } else {
            wchar_t* w = wide_dup(o->cmdline);
            wchar_t tok[PATH_CAP];
            if (!w || !first_token_w(w, tok, ARRAY_COUNT(tok))) {
                snprintf(err, cap, "empty command line");
            } else {
                ok = find_w(tok, search, bin, L".exe", app, app_cap);
                if (!ok) {
                    char t8[PATH_CAP];
                    utf8_from_wide_trunc(t8, sizeof(t8), tok);
                    not_found(t8, search, err, cap);
                }
            }
            free(w);
        }
    } else {
        snprintf(err, cap, "empty command line");
    }
    free(bin);
    if (!ok) app[0] = 0;
    return ok;
}

// A batch file runs through cmd.exe, which parses the whole line again. Started as `cmd.exe /s /c "<line>"` with
// the system's cmd.exe as the program: `/s` strips exactly the outer quote pair, so the line reaches cmd.exe as built
// here (CreateProcessW's implicit `cmd /c <line>` strips the first and last quote of a line that starts with one,
// which can move an operator out of its quotes).
static bool batch_cmdline(const ProcOpts* o, wchar_t* app, u32 app_cap, Vec<wchar_t>* cmd, char* err, u32 cap) {
    if (!batch_arg_ok(app)) { snprintf(err, cap, "batch file path can't hold \" %% ! or a line break"); return false; }
    Vec<wchar_t> line = {};
    bool ok = quote_arg(&line, (const wchar_t*)app, true);     // the path is parsed by cmd.exe too: always quoted
    for (u32 i = 0; ok && i < o->arg_count; ++i) {
        wchar_t* a = wide_dup(o->args && o->args[i] ? o->args[i] : "");
        if (!a) { vec_free(&line); snprintf(err, cap, "bad argument %u", i); return false; }
        if (!batch_arg_ok((const wchar_t*)a)) {
            free(a);
            vec_free(&line);
            snprintf(err, cap, "argument %u can't be passed to a batch file (\" %% ! or a line break)", i);
            return false;
        }
        ok = quote_arg(&line, (const wchar_t*)a, batch_arg_has_operator((const wchar_t*)a));
        free(a);
    }
    static const wchar_t PREFIX[] = L"cmd.exe /s /c \"";
    ok = ok && cvec_append(cmd, PREFIX, ARRAY_COUNT(PREFIX) - 1) && cvec_append(cmd, line.data, line.count) &&
         cvec_put(cmd, L'"');
    vec_free(&line);
    if (!ok) { snprintf(err, cap, "out of memory"); return false; }
    const UINT n = GetSystemDirectoryW(app, app_cap);
    if (!n || n + 9 > app_cap) { snprintf(err, cap, "can't find cmd.exe"); return false; }
    memcpy(app + n, L"\\cmd.exe", 9 * sizeof(wchar_t));
    return true;
}

bool proc_build_cmdline(const ProcOpts* o, wchar_t* app, u32 app_cap, Vec<wchar_t>* cmd, char* err, u32 cap) {
    cmd->count = 0;
    if (o->cmdline && o->cmdline[0]) {
        wchar_t* w = wide_dup(o->cmdline);
        if (!w) { snprintf(err, cap, "bad command line"); return false; }
        const bool ok = cvec_append(cmd, w, (u32)wcslen(w));
        free(w);
        if (!ok) { snprintf(err, cap, "out of memory"); return false; }
    } else if (is_batch_w(app)) {
        if (!batch_cmdline(o, app, app_cap, cmd, err, cap)) return false;
    } else {
        if (!quote_arg(cmd, (const wchar_t*)app)) { snprintf(err, cap, "out of memory"); return false; }
        for (u32 i = 0; i < o->arg_count; ++i) {
            wchar_t* a = wide_dup(o->args && o->args[i] ? o->args[i] : "");
            if (!a) { snprintf(err, cap, "bad argument %u", i); return false; }
            const bool ok = quote_arg(cmd, (const wchar_t*)a);
            free(a);
            if (!ok) { snprintf(err, cap, "out of memory"); return false; }
        }
    }
    if (!cmd->data) { snprintf(err, cap, "out of memory"); return false; }
    return true;
}

// ---- environment ------------------------------------------------------------------------------------

static u32 env_name_len(const wchar_t* e) {
    const wchar_t* eq = wcschr(e + (e[0] == L'=' ? 1 : 0), L'=');     // "=C:=C:\x" entries start with '='
    return eq ? (u32)(eq - e) : (u32)wcslen(e);
}

static bool env_name_eq(const wchar_t* a, u32 alen, const wchar_t* b, u32 blen) {
    return alen == blen && CompareStringOrdinal(a, (int)alen, b, (int)blen, TRUE) == CSTR_EQUAL;
}

// cmd.exe, SearchPath and libuv (Node) don't run a program found in the working directory for a bare command name
// while this is set (a project folder could hold a planted git.exe / node.exe).
static const wchar_t NO_CWD_EXE[] = L"NoDefaultCurrentDirectoryInExePath=1";
static constexpr u32 NO_CWD_EXE_NAME = 34;      // the name's length

// NO_CWD_EXE goes into the block: asked for, and neither the inherited environment nor an override names it.
static bool want_no_cwd_exe(const ProcOpts* o, bool no_cwd_exe) {
    if (!no_cwd_exe) return false;
    wchar_t name[NO_CWD_EXE_NAME + 1];
    memcpy(name, NO_CWD_EXE, NO_CWD_EXE_NAME * sizeof(wchar_t));
    name[NO_CWD_EXE_NAME] = 0;
    if (GetEnvironmentVariableW(name, nullptr, 0) || GetLastError() != ERROR_ENVVAR_NOT_FOUND) return false;
    for (u32 i = 0; i < o->env_count; ++i)
        if (o->env && o->env[i] && !_strnicmp(o->env[i], "NoDefaultCurrentDirectoryInExePath=", NO_CWD_EXE_NAME + 1))
            return false;
    return true;
}

// Inherited environment, overrides applied (the last entry per name wins, "NAME=" removes), path_prepend first on
// PATH (the overriding PATH when there is one), NO_CWD_EXE added (want_no_cwd_exe).
int proc_build_env(const ProcOpts* o, bool no_cwd_exe, Vec<wchar_t>* out) {
    const bool prepend = o->path_prepend && o->path_prepend[0];
    const bool add_no_cwd = want_no_cwd_exe(o, no_cwd_exe);
    if (!o->env_count && !prepend && !add_no_cwd) return 0;
    out->count = 0;
    wchar_t** over = o->env_count ? (wchar_t**)calloc(o->env_count, sizeof(wchar_t*)) : nullptr;
    wchar_t* pre = prepend ? wide_dup(o->path_prepend) : nullptr;
    if ((o->env_count && !over) || (prepend && !pre)) {
        free(over);
        free(pre);
        return -1;
    }
    for (u32 i = 0; i < o->env_count; ++i) {
        if (!o->env || !o->env[i] || !strchr(o->env[i], '=')) continue;
        // An override that can't be applied must not leave the inherited value (a secret it removes) in place.
        if (!(over[i] = wide_dup(o->env[i]))) {
            for (u32 j = 0; j < i; ++j) free(over[j]);
            free(over);
            free(pre);
            return -1;
        }
    }
    bool path_done = false, ok = true;
    auto add = [&](const wchar_t* s, u32 n) { ok = cvec_append(out, s, n) && ok; };
    auto emit = [&](const wchar_t* e, u32 nl) {
        if (pre && env_name_eq(e, nl, L"PATH", 4)) {
            const wchar_t* val = e + nl + 1;
            add(L"PATH=", 5);
            add(pre, (u32)wcslen(pre));
            if (*val) {
                add(L";", 1);
                add(val, (u32)wcslen(val));
            }
            add(L"", 1);
            path_done = true;
            return;
        }
        add(e, (u32)wcslen(e) + 1);
    };
    wchar_t* cur = GetEnvironmentStringsW();
    for (const wchar_t* e = cur; e && *e; e += wcslen(e) + 1) {
        const u32 nl = env_name_len(e);
        bool overridden = false;
        for (u32 i = 0; i < o->env_count && !overridden; ++i)
            overridden = over[i] && env_name_eq(e, nl, over[i], env_name_len(over[i]));
        if (!overridden) emit(e, nl);
    }
    if (cur) FreeEnvironmentStringsW(cur);
    for (u32 i = 0; i < o->env_count; ++i) {
        if (!over[i]) continue;
        const u32 nl = env_name_len(over[i]);
        bool later = false;
        for (u32 j = i + 1; j < o->env_count && !later; ++j)
            later = over[j] && env_name_eq(over[j], env_name_len(over[j]), over[i], nl);
        if (!later && over[i][nl] == L'=' && over[i][nl + 1]) emit(over[i], nl);
    }
    if (add_no_cwd) add(NO_CWD_EXE, ARRAY_COUNT(NO_CWD_EXE));      // with its NUL
    if (pre && !path_done) {
        add(L"PATH=", 5);
        add(pre, (u32)wcslen(pre));
        add(L"", 1);
    }
    if (!out->count) add(L"", 1);       // empty block: two NULs
    add(L"", 1);
    for (u32 i = 0; i < o->env_count; ++i) free(over[i]);
    free(over);
    free(pre);
    return ok && out->data ? 1 : -1;
}

// ---- capture ----------------------------------------------------------------------------------------

bool outcap_init(OutCap* c, u32 head, u32 tail) {
    *c = {};
    c->head_cap = head ? head : DEFAULT_CAP;
    c->tail_cap = tail ? tail : DEFAULT_CAP;
    c->head = (char*)malloc(c->head_cap);
    c->tail = (char*)malloc(c->tail_cap);
    return c->head && c->tail;
}

void outcap_free(OutCap* c) {
    free(c->head);
    free(c->tail);
    *c = {};
}

void outcap_add(OutCap* c, const char* s, u32 n) {
    c->total += n;
    const u32 h = c->head_cap - c->head_len < n ? c->head_cap - c->head_len : n;
    memcpy(c->head + c->head_len, s, h);
    c->head_len += h;
    s += h;
    n -= h;
    if (!n) return;
    if (n >= c->tail_cap) {     // only the last tail_cap bytes survive
        memcpy(c->tail, s + n - c->tail_cap, c->tail_cap);
        c->tail_pos = 0;
        c->tail_len = c->tail_cap;
        return;
    }
    for (u32 i = 0; i < n;) {
        const u32 at = (c->tail_pos + c->tail_len) % c->tail_cap;
        const u32 room = c->tail_cap - at;
        const u32 chunk = n - i < room ? n - i : room;
        memcpy(c->tail + at, s + i, chunk);
        i += chunk;
        const u32 grown = c->tail_len + chunk;
        if (grown > c->tail_cap) {
            c->tail_pos = (c->tail_pos + grown - c->tail_cap) % c->tail_cap;
            c->tail_len = c->tail_cap;
        } else {
            c->tail_len = grown;
        }
    }
}

void outcap_take(OutCap* c, Vec<char>* out) {
    buf_append(out, c->head, c->head_len);
    const u64 omitted = c->total - c->head_len - c->tail_len;
    // Don't start the tail inside a UTF-8 sequence when bytes were dropped before it.
    u32 skip = 0;
    if (omitted)
        while (skip < c->tail_len && skip < 3 && ((u8)c->tail[(c->tail_pos + skip) % c->tail_cap] & 0xC0) == 0x80) ++skip;
    if (omitted) buf_printf(out, "\n\n... [%llu bytes of output omitted] ...\n\n", (unsigned long long)(omitted + skip));
    for (u32 i = skip; i < c->tail_len;) {
        const u32 at = (c->tail_pos + i) % c->tail_cap;
        const u32 chunk = (c->tail_cap - at) < (c->tail_len - i) ? c->tail_cap - at : c->tail_len - i;
        buf_append(out, c->tail + at, chunk);
        i += chunk;
    }
    c->head_len = c->tail_len = c->tail_pos = 0;
    c->total = 0;
}

bool proc_buf_add(Vec<char>* b, const char* s, u32 n) {
    if (n >= 0xFFFFFFFFu - b->count || !vec_reserve(b, b->count + n + 1)) return false;
    if (n) memcpy(b->data + b->count, s, n);
    b->count += n;
    b->data[b->count] = 0;
    return true;
}

void proc_buf_terminate(Vec<char>* b) {
    if (vec_reserve(b, b->count + 1)) b->data[b->count] = 0;
}

void proc_append_head(Vec<char>* b, const char* s, u32 n, u32 cap) {
    if (b->count >= cap) return;
    proc_buf_add(b, s, cap - b->count < n ? cap - b->count : n);
}

void proc_append_capped(Vec<char>* b, bool* cut, const char* s, u32 n, u32 cap) {
    static const char mark[] = "\n[...]\n";
    const u32 ml = (u32)sizeof(mark) - 1;
    if (cap < 64) cap = 64;
    if (!*cut && b->count + (u64)n <= cap) {
        proc_buf_add(b, s, n);
        return;
    }
    const u32 head = cap / 2, tail_cap = cap - head - ml;
    if (!vec_reserve(b, cap + ml + 1)) return;
    if (!*cut) {
        // [head bytes][mark][what came after the head so far]
        if (b->count < head) {
            const u32 k = head - b->count < n ? head - b->count : n;
            memcpy(b->data + b->count, s, k);
            b->count += k;
            s += k;
            n -= k;
        }
        memmove(b->data + head + ml, b->data + head, b->count - head);
        memcpy(b->data + head, mark, ml);
        b->count += ml;
        *cut = true;
    }
    char* tail = b->data + head + ml;
    const u32 have = b->count - head - ml;
    if (n >= tail_cap) {
        memcpy(tail, s + (n - tail_cap), tail_cap);
        b->count = cap;
    } else {
        const u32 keep = have < tail_cap - n ? have : tail_cap - n;
        memmove(tail, tail + (have - keep), keep);
        memcpy(tail + keep, s, n);
        b->count = head + ml + keep + n;
    }
    b->data[b->count] = 0;
}
