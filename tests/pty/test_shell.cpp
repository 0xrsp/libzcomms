#include "zc/shell.h"
#include "zc/str.h"
#include "zc/test.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static bool ends_with_ci(const char* s, const char* suffix) {
    const size_t n = strlen(s), m = strlen(suffix);
    return n >= m && str_ieq(s + n - m, suffix);
}

static i32 index_of(const ShellList* l, const char* id) {
    const ShellProfile* p = shells_find(l, id);
    return p ? (i32)(p - l->items) : -1;
}

static ShellList s_list;      // big: keep it off the stack

TEST(test_shell_builtins, "shell: built-in profiles on this machine") {
    shells_build(&s_list);
    if (g_verbose)
        for (u32 i = 0; i < s_list.count; ++i) printf("    %-12s %s\n", s_list.items[i].id, s_list.items[i].cmdline);

    const ShellProfile* cmd = shells_find(&s_list, "cmd");
    CHECK(cmd && cmd->kind == SHK_CMD);
    if (cmd) CHECKF(ends_with_ci(cmd->cmdline, "cmd.exe"), "cmd '%s'", cmd->cmdline);
    CHECK(index_of(&s_list, "cmd") == 0);

    const ShellProfile* ps = shells_find(&s_list, "powershell");
    CHECK(ps && ps->kind == SHK_POWERSHELL);
    if (ps) CHECKF(ends_with_ci(ps->cmdline, "\\powershell.exe -NoLogo"), "ps '%s'", ps->cmdline);

    // Git Bash wherever it's installed in a standard place (on the dev machine: C:\Program Files\Git).
    char bash[SHELL_PATH_MAX], probe[SHELL_PATH_MAX];
    const bool found = shell_find_git_bash(bash, sizeof(bash));
    str_expand_env(probe, sizeof(probe), "%ProgramFiles%\\Git\\bin\\bash.exe");
    if (path_is_file(probe)) CHECK(found);
    const ShellProfile* gb = shells_find(&s_list, "git-bash");
    CHECK(found == (gb != nullptr));
    if (gb) {
        CHECK(path_is_file(bash) && ends_with_ci(bash, "\\bin\\bash.exe"));
        CHECK(strstr(gb->env, "CHERE_INVOKING=1") && strstr(gb->env, "MSYSTEM=MINGW64"));
        CHECKF(ends_with_ci(gb->cmdline, "bash.exe\" --login -i") || ends_with_ci(gb->cmdline, "bash.exe --login -i"),
               "bash '%s'", gb->cmdline);
        if (strchr(bash, ' ')) CHECK(gb->cmdline[0] == '"');
    }

    char pwsh[SHELL_PATH_MAX];
    const bool has_pwsh = shell_find_pwsh(pwsh, sizeof(pwsh));
    CHECK(has_pwsh == (shells_find(&s_list, "pwsh") != nullptr));
    if (has_pwsh) CHECK(path_is_file(pwsh) && ends_with_ci(pwsh, "pwsh.exe"));

    char wsl[SHELL_PATH_MAX];
    const bool has_wsl = shell_system_exe("wsl.exe", wsl, sizeof(wsl));
    CHECK(has_wsl == (shells_find(&s_list, "wsl") != nullptr));
    if (has_wsl) CHECK(!strcmp(shells_find(&s_list, "wsl")->cmdline, wsl));
    for (u32 i = 0; i < s_list.count; ++i)
        if (s_list.items[i].kind == SHK_CMD || s_list.items[i].kind == SHK_POWERSHELL || s_list.items[i].kind == SHK_WSL)
            CHECK(!s_list.items[i].per_user);

    // DESIGN.md §6 order, only the present ones.
    const char* order[] = { "cmd", "powershell", "pwsh", "git-bash", "wsl" };
    i32 last = -1;
    for (u32 i = 0; i < ARRAY_COUNT(order); ++i) {
        const i32 at = index_of(&s_list, order[i]);
        if (at < 0) continue;
        CHECKF(at == last + 1, "%s at %d", order[i], at);
        last = at;
    }
    CHECK((u32)(last + 1) == s_list.count);
}

static bool touch(const wchar_t* path) {
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    CloseHandle(f);
    return true;
}

namespace {
// Saves an environment variable and restores it at scope end.
struct EnvGuard {
    const wchar_t* name;
    wchar_t old[4096];
    bool had;
    EnvGuard(const wchar_t* n, const wchar_t* value) : name(n) {
        const DWORD k = GetEnvironmentVariableW(n, old, ARRAY_COUNT(old));
        had = k > 0 && k < ARRAY_COUNT(old);
        SetEnvironmentVariableW(n, value);
    }
    ~EnvGuard() { SetEnvironmentVariableW(name, had ? old : nullptr); }
};
}  // namespace

TEST(test_shell_trusted_sources, "shell: built-ins ignore %ComSpec% / %ProgramFiles% / relative PATH entries") {
    // A fake shell tree in the temp folder, offered through the environment variables a per-user setting can
    // override (HKCU\Environment).
    wchar_t root[MAX_PATH], p[MAX_PATH];
    test_temp_path(L"fakepf", root, MAX_PATH);
    CreateDirectoryW(root, nullptr);
    swprintf(p, MAX_PATH, L"%s\\cmd.exe", root);
    CHECK(touch(p));
    swprintf(p, MAX_PATH, L"%s\\PowerShell", root);
    CreateDirectoryW(p, nullptr);
    swprintf(p, MAX_PATH, L"%s\\PowerShell\\99", root);
    CreateDirectoryW(p, nullptr);
    swprintf(p, MAX_PATH, L"%s\\PowerShell\\99\\pwsh.exe", root);
    CHECK(touch(p));
    char root8[MAX_PATH * 3];
    utf8_from_wide(root8, sizeof(root8), root);
    {
        wchar_t comspec[MAX_PATH];
        swprintf(comspec, MAX_PATH, L"%s\\cmd.exe", root);
        EnvGuard g1(L"ComSpec", comspec), g2(L"ProgramFiles", root), g3(L"ProgramW6432", root);
        shells_build(&s_list);
    }
    char sys_cmd[SHELL_PATH_MAX];
    CHECK(shell_system_exe("cmd.exe", sys_cmd, sizeof(sys_cmd)));
    const ShellProfile* cmd = shells_find(&s_list, "cmd");
    CHECK(cmd && !strcmp(cmd->cmdline, sys_cmd) && !cmd->per_user);
    for (u32 i = 0; i < s_list.count; ++i) CHECKF(!strstr(s_list.items[i].cmdline, root8), "%s", s_list.items[i].cmdline);

    // PATH lookup: a relative entry (".", resolved against the current directory) is skipped, a quoted absolute
    // one is used; a tool outside Program Files / Windows is per-user.
    wchar_t cwd_dir[MAX_PATH], abs_dir[MAX_PATH], old_cwd[MAX_PATH];
    test_temp_path(L"path-cwd", cwd_dir, MAX_PATH);
    test_temp_path(L"path abs", abs_dir, MAX_PATH);
    CreateDirectoryW(cwd_dir, nullptr);
    CreateDirectoryW(abs_dir, nullptr);
    swprintf(p, MAX_PATH, L"%s\\zc-shell-test-tool.exe", cwd_dir);
    CHECK(touch(p));
    GetCurrentDirectoryW(MAX_PATH, old_cwd);
    SetCurrentDirectoryW(cwd_dir);
    char found[SHELL_PATH_MAX];
    bool per_user = false;
    {
        wchar_t path_var[MAX_PATH * 2];
        swprintf(path_var, ARRAY_COUNT(path_var), L".;sub;;\"%s\"", abs_dir);
        EnvGuard g(L"PATH", path_var);
        CHECK(!shell_find_on_path("zc-shell-test-tool.exe", found, sizeof(found)));    // only in the cwd: not found
        swprintf(p, MAX_PATH, L"%s\\zc-shell-test-tool.exe", abs_dir);
        CHECK(touch(p));
        CHECK(shell_find_on_path("zc-shell-test-tool.exe", found, sizeof(found), &per_user));
        char want[SHELL_PATH_MAX];
        utf8_from_wide(want, sizeof(want), p);
        CHECKF(!strcmp(found, want) && per_user, "found '%s'", found);
        DeleteFileW(p);
    }
    {
        // "<Windows>\..\<temp dir>" names a folder outside the Windows directory: still per-user.
        wchar_t win[MAX_PATH], path_var[MAX_PATH * 3];
        const UINT wn = GetSystemWindowsDirectoryW(win, MAX_PATH);
        if (wn > 2 && wn < MAX_PATH && _wcsnicmp(win, abs_dir, 2) == 0 && abs_dir[2] == L'\\') {
            swprintf(path_var, ARRAY_COUNT(path_var), L"\"%s\\..%s\"", win, abs_dir + 2);
            EnvGuard g(L"PATH", path_var);
            swprintf(p, MAX_PATH, L"%s\\zc-shell-test-tool.exe", abs_dir);
            CHECK(touch(p));
            per_user = false;
            CHECK(shell_find_on_path("zc-shell-test-tool.exe", found, sizeof(found), &per_user));
            CHECKF(per_user, "'%s' passed for the Windows directory", found);
            DeleteFileW(p);
        }
    }
    {
        char sys_dir[SHELL_PATH_MAX];
        CHECK(shell_system_exe("cmd.exe", sys_dir, sizeof(sys_dir)));
        *strrchr(sys_dir, '\\') = 0;
        wchar_t w[MAX_PATH];
        wide_from_utf8(w, MAX_PATH, sys_dir);
        EnvGuard g(L"PATH", w);
        CHECK(shell_find_on_path("cmd.exe", found, sizeof(found), &per_user) && !per_user);
    }
    SetCurrentDirectoryW(old_cwd);
    swprintf(p, MAX_PATH, L"%s\\zc-shell-test-tool.exe", cwd_dir);
    DeleteFileW(p);
    RemoveDirectoryW(cwd_dir);
    RemoveDirectoryW(abs_dir);
    swprintf(p, MAX_PATH, L"%s\\PowerShell\\99\\pwsh.exe", root);
    DeleteFileW(p);
    swprintf(p, MAX_PATH, L"%s\\PowerShell\\99", root);
    RemoveDirectoryW(p);
    swprintf(p, MAX_PATH, L"%s\\PowerShell", root);
    RemoveDirectoryW(p);
    swprintf(p, MAX_PATH, L"%s\\cmd.exe", root);
    DeleteFileW(p);
    RemoveDirectoryW(root);
}

static void expect_quote(const char* in, const char* want, u8 want_issue, u32 line) {
    char out[SHELL_CMDLINE_MAX];
    const u8 issue = shell_quote_program(in, out, sizeof(out));
    CHECKF(issue == want_issue && !strcmp(out, want), "line %u: '%s' -> '%s' (issue %u)", line, in, out, issue);
}

TEST(test_shell_quote_program, "shell: unquoted program paths with spaces get quoted") {
    // <tmp>\q dir\My Tools\nu.exe, and a planted <tmp>\q dir\My.exe that CreateProcess would run first.
    wchar_t base[MAX_PATH], p[MAX_PATH];
    test_temp_path(L"q dir", base, MAX_PATH);
    CreateDirectoryW(base, nullptr);
    swprintf(p, MAX_PATH, L"%s\\My Tools", base);
    CreateDirectoryW(p, nullptr);
    swprintf(p, MAX_PATH, L"%s\\My Tools\\nu.exe", base);
    CHECK(touch(p));
    swprintf(p, MAX_PATH, L"%s\\My.exe", base);
    CHECK(touch(p));
    char b[MAX_PATH * 3], in[SHELL_CMDLINE_MAX], want[SHELL_CMDLINE_MAX];
    utf8_from_wide(b, sizeof(b), base);

    snprintf(in, sizeof(in), "%s\\My Tools\\nu.exe -l", b);
    snprintf(want, sizeof(want), "\"%s\\My Tools\\nu.exe\" -l", b);
    expect_quote(in, want, SHELL_ISSUE_NONE, __LINE__);
    snprintf(in, sizeof(in), "%s\\My Tools\\nu -l x", b);               // ".exe" added, as CreateProcess does
    snprintf(want, sizeof(want), "\"%s\\My Tools\\nu\" -l x", b);
    expect_quote(in, want, SHELL_ISSUE_NONE, __LINE__);
    snprintf(in, sizeof(in), "  %s\\My Tools\\nu.exe", b);              // leading blanks kept
    snprintf(want, sizeof(want), "  \"%s\\My Tools\\nu.exe\"", b);
    expect_quote(in, want, SHELL_ISSUE_NONE, __LINE__);
    snprintf(in, sizeof(in), "%s\\Not Here\\x.exe -l", b);              // not installed (yet): by extension
    snprintf(want, sizeof(want), "\"%s\\Not Here\\x.exe\" -l", b);
    expect_quote(in, want, SHELL_ISSUE_NONE, __LINE__);
    snprintf(in, sizeof(in), "%s\\Not Here\\x -l", b);                  // can't tell where the program ends
    expect_quote(in, in, SHELL_ISSUE_UNQUOTED, __LINE__);
    snprintf(in, sizeof(in), "\"%s\\My Tools\\nu.exe\" -l", b);         // already quoted
    expect_quote(in, in, SHELL_ISSUE_NONE, __LINE__);

    expect_quote("py.exe -q", "py.exe -q", SHELL_ISSUE_NONE, __LINE__);
    expect_quote("cmd.exe /k echo hi.bat", "cmd.exe /k echo hi.bat", SHELL_ISSUE_NONE, __LINE__);
    expect_quote("My App.cmd --x", "\"My App.cmd\" --x", SHELL_ISSUE_NONE, __LINE__);
    expect_quote("C:\\bin\\tool -x", "C:\\bin\\tool -x", SHELL_ISSUE_NONE, __LINE__);
    expect_quote("C:\\bin\\tool /x", "C:\\bin\\tool /x", SHELL_ISSUE_NONE, __LINE__);
    expect_quote("nu", "nu", SHELL_ISSUE_NONE, __LINE__);
    expect_quote("", "", SHELL_ISSUE_NONE, __LINE__);
    expect_quote("\\\\server\\share\\My Tools\\x -l", "\\\\server\\share\\My Tools\\x -l", SHELL_ISSUE_UNQUOTED, __LINE__);
    char sys_cmd[SHELL_PATH_MAX];
    CHECK(shell_system_exe("cmd.exe", sys_cmd, sizeof(sys_cmd)));
    snprintf(in, sizeof(in), "%s /k dir", sys_cmd);
    expect_quote(in, in, SHELL_ISSUE_NONE, __LINE__);

    // The quoted line must fit; else unchanged + warning.
    snprintf(in, sizeof(in), "%s\\My Tools\\nu.exe", b);
    char out[SHELL_CMDLINE_MAX];
    const u32 n = (u32)strlen(in);
    CHECK(shell_quote_program(in, out, n + 2) == SHELL_ISSUE_UNQUOTED && !strcmp(out, in));
    CHECK(shell_quote_program(in, out, n + 3) == SHELL_ISSUE_NONE && out[0] == '"');

    // Through shells_build: custom profiles are launched quoted.
    char nu_cmd[SHELL_CMDLINE_MAX];
    snprintf(nu_cmd, sizeof(nu_cmd), "%s\\My Tools\\nu.exe -l", b);
    ShellCustom nu_custom = { "Nu", nu_cmd, "" };
    ShellBuildOpts opts = {};
    opts.customs = &nu_custom;
    opts.custom_count = 1;
    shells_build(&s_list, &opts);
    const ShellProfile* nu = shells_find(&s_list, "custom:Nu");
    snprintf(want, sizeof(want), "\"%s\\My Tools\\nu.exe\" -l", b);
    CHECK(nu && nu->issue == SHELL_ISSUE_NONE && !strcmp(nu->cmdline, want) && !shell_issue_text(nu));
    snprintf(nu_cmd, sizeof(nu_cmd), "%s\\Not Here\\x -l", b);
    shells_build(&s_list, &opts);
    nu = shells_find(&s_list, "custom:Nu");
    CHECK(nu && nu->issue == SHELL_ISSUE_UNQUOTED && shell_issue_text(nu) && strstr(shell_issue_text(nu), "Quote"));

    swprintf(p, MAX_PATH, L"%s\\My Tools\\nu.exe", base);
    DeleteFileW(p);
    swprintf(p, MAX_PATH, L"%s\\My.exe", base);
    DeleteFileW(p);
    swprintf(p, MAX_PATH, L"%s\\My Tools", base);
    RemoveDirectoryW(p);
    RemoveDirectoryW(base);
}

TEST(test_shell_custom_too_long, "shell: a custom profile too long after %VARS% expansion can't start") {
    static wchar_t big[1500];
    for (u32 i = 0; i < 1499; ++i) big[i] = L'x';
    big[1499] = 0;
    EnvGuard g(L"ZC_SHELL_TEST_BIG", big);
    const ShellCustom customs[] = {
        { "Long", "C:\\tools\\%ZC_SHELL_TEST_BIG%.exe", nullptr },
        { "LongEnv", "cmd.exe", "X=%ZC_SHELL_TEST_BIG%" },
    };
    ShellBuildOpts opts = {};
    opts.customs = customs;
    opts.custom_count = 2;
    shells_build(&s_list, &opts);
    char out[SHELL_CMDLINE_MAX + 64];
    for (u32 k = 0; k < 2; ++k) {
        const ShellProfile* p = shells_find(&s_list, k ? "custom:LongEnv" : "custom:Long");
        CHECK(p && p->issue == SHELL_ISSUE_TOO_LONG && !p->cmdline[0] && !p->env[0]);
        if (p) CHECK(!shell_command(p, "", out, sizeof(out)) && shell_issue_text(p));
    }
}

TEST(test_shell_customs, "shell: custom profiles") {
    static char long_name[SHELL_NAME_MAX + 1];
    memset(long_name, 'n', SHELL_NAME_MAX);
    const ShellCustom customs[] = {
        { "Python", "%SystemRoot%\\py.exe -q", "PYTHONUTF8=1\r\nHOMEDIR=%SystemRoot%\n\n" },
        { "python", "other.exe", nullptr },         // duplicate id (case-insensitive): skipped
        { "No command", "", nullptr },              // incomplete: skipped
        { "\xC3\xA9tude", "cmd.exe /k", nullptr },
        { nullptr, "cmd.exe", nullptr },            // no name: skipped
        { long_name, "cmd.exe", nullptr },          // name too long: skipped (never a truncated id)
    };
    ShellBuildOpts opts = {};
    opts.customs = customs;
    opts.custom_count = ARRAY_COUNT(customs);
    shells_build(&s_list, &opts);

    char root[SHELL_PATH_MAX], want[SHELL_CMDLINE_MAX];
    str_expand_env(root, sizeof(root), "%SystemRoot%");
    const ShellProfile* py = shells_find(&s_list, "CUSTOM:PYTHON");
    CHECK(py && py->kind == SHK_CUSTOM && !strcmp(py->id, "custom:Python") && !strcmp(py->name, "Python"));
    if (py) {
        str_copy(want, sizeof(want), root);
        str_append(want, sizeof(want), "\\py.exe -q");
        CHECKF(!strcmp(py->cmdline, want), "cmd '%s'", py->cmdline);
        str_copy(want, sizeof(want), "PYTHONUTF8=1\nHOMEDIR=");
        str_append(want, sizeof(want), root);
        CHECKF(!strcmp(py->env, want), "env '%s'", py->env);
    }
    CHECK(shells_find(&s_list, "custom:\xC3\xA9tude") != nullptr);
    CHECK(!shells_find(&s_list, "custom:No command"));
    u32 n_custom = 0;
    for (u32 i = 0; i < s_list.count; ++i) n_custom += s_list.items[i].kind == SHK_CUSTOM;
    CHECK(n_custom == 2);
    CHECK(s_list.items[s_list.count - 1].kind == SHK_CUSTOM);    // customs after the built-ins
    CHECK(!shells_find(&s_list, nullptr) && !shells_find(&s_list, "custom:"));

    // Default: preferred id (any case), else the fallback order, else the first profile.
    CHECK(shells_default(&s_list, "Custom:Python") == py);
    CHECK(shells_default(&s_list, "no-such-shell") == &s_list.items[0]);
    CHECK(shells_default(&s_list) == &s_list.items[0]);
    const char* order[] = { "no-such-shell", "custom:\xC3\xA9tude", "cmd" };
    CHECK(shells_default(&s_list, "no-such-shell", order, 3) == shells_find(&s_list, "custom:\xC3\xA9tude"));
    CHECK(shells_default(&s_list, "custom:python", order, 3) == py);
    static ShellList empty;
    empty.count = 0;
    CHECK(shells_default(&empty, "cmd", order, 3) == nullptr);
}

TEST(test_shell_command, "shell: command lines and quoting") {
    char out[256];
    CHECK(shell_quote_path("C:\\Windows\\System32\\cmd.exe", out, sizeof(out)) && !strcmp(out, "C:\\Windows\\System32\\cmd.exe"));
    CHECK(shell_quote_path("C:\\Program Files\\Git\\bin\\bash.exe", out, sizeof(out)));
    CHECK(!strcmp(out, "\"C:\\Program Files\\Git\\bin\\bash.exe\""));
    CHECK(shell_quote_path("\"C:\\a b\\x.exe\"", out, sizeof(out)) && !strcmp(out, "\"C:\\a b\\x.exe\""));
    CHECK(!shell_quote_path("C:\\a b", out, 8));
    CHECK(shell_quote_path("C:\\a b", out, 9) && !strcmp(out, "\"C:\\a b\""));

    ShellProfile wsl = {};
    str_copy(wsl.cmdline, sizeof(wsl.cmdline), "C:\\Windows\\System32\\wsl.exe");
    wsl.kind = SHK_WSL;
    CHECK(shell_command(&wsl, "", out, sizeof(out)) && !strcmp(out, "C:\\Windows\\System32\\wsl.exe"));
    CHECK(shell_command(&wsl, nullptr, out, sizeof(out)) && !strcmp(out, "C:\\Windows\\System32\\wsl.exe"));
    CHECK(shell_command(&wsl, "C:\\My Dir", out, sizeof(out)));
    CHECKF(!strcmp(out, "C:\\Windows\\System32\\wsl.exe --cd \"C:\\My Dir\""), "got '%s'", out);
    CHECK(shell_command(&wsl, "C:\\", out, sizeof(out)));
    CHECKF(!strcmp(out, "C:\\Windows\\System32\\wsl.exe --cd \"C:\\\\\""), "got '%s'", out);
    CHECK(shell_command(&wsl, "K:\\\xC3\xA9t\xC3\xA9\\x\"y", out, sizeof(out)));
    CHECKF(!strcmp(out, "C:\\Windows\\System32\\wsl.exe --cd \"K:\\\xC3\xA9t\xC3\xA9\\xy\""), "got '%s'", out);
    CHECK(!shell_command(&wsl, "C:\\My Dir", out, 40));

    ShellProfile cmd = {};
    str_copy(cmd.cmdline, sizeof(cmd.cmdline), "C:\\Windows\\System32\\cmd.exe");
    cmd.kind = SHK_CMD;
    CHECK(shell_command(&cmd, "C:\\My Dir", out, sizeof(out)) && !strcmp(out, "C:\\Windows\\System32\\cmd.exe"));
    CHECK(!shell_command(&cmd, "", out, 10));
    ShellProfile none = {};
    CHECK(!shell_command(&none, "", out, sizeof(out)) && !out[0]);     // no command line (custom too long)
}

// ---- multi-acc-ade's options: environment-variable sources, MSYSTEM detection, bash override, Git Bash first ----

TEST(test_shell_env_locations, "shell: env_locations + detect_msystem + git_bash_override + Git Bash first") {
    ShellBuildOpts opts = {};
    opts.env_locations = true;
    opts.detect_msystem = true;
    shells_build(&s_list, &opts);
    if (g_verbose)
        for (u32 i = 0; i < s_list.count; ++i) printf("    %-12s %s\n", s_list.items[i].id, s_list.items[i].cmdline);

    const ShellProfile* cmd = shells_find(&s_list, "cmd");
    CHECK(cmd && cmd->kind == SHK_CMD && index_of(&s_list, "cmd") == 0);
    char comspec[SHELL_PATH_MAX];
    if (cmd && str_expand_env(comspec, sizeof(comspec), "%ComSpec%") && path_is_file(comspec))
        CHECKF(!strcmp(cmd->cmdline, comspec) || cmd->cmdline[0] == '"', "cmd '%s'", cmd->cmdline);
    const ShellProfile* ps = shells_find(&s_list, "POWERSHELL");
    CHECK(ps && ps->kind == SHK_POWERSHELL);
    if (ps) CHECKF(ends_with_ci(ps->cmdline, "\\powershell.exe -NoLogo"), "ps '%s'", ps->cmdline);

    char bash[SHELL_PATH_MAX], probe[SHELL_PATH_MAX];
    const bool found = shell_find_git_bash(bash, sizeof(bash), nullptr, true);
    str_expand_env(probe, sizeof(probe), "%ProgramFiles%\\Git\\bin\\bash.exe");
    if (path_is_file(probe)) CHECK(found);
    const ShellProfile* gb = shells_find(&s_list, "git-bash");
    CHECK(found == (gb != nullptr));
    if (gb) {
        CHECK(path_is_file(bash) && ends_with_ci(bash, "\\bin\\bash.exe"));
        CHECK(strstr(gb->env, "CHERE_INVOKING=1") != nullptr);
        char probe_env[SHELL_PATH_MAX + 16];
        str_copy(probe_env, sizeof(probe_env), bash);
        *strrchr(probe_env, '\\') = 0;
        *strrchr(probe_env, '\\') = 0;
        str_append(probe_env, sizeof(probe_env), "\\ucrt64");
        const bool ucrt = path_is_dir(probe_env);
        CHECKF(strstr(gb->env, ucrt ? "MSYSTEM=UCRT64" : "MSYSTEM=") != nullptr, "env '%s'", gb->env);
        CHECKF(ends_with_ci(gb->cmdline, "bash.exe\" --login -i") || ends_with_ci(gb->cmdline, "bash.exe --login -i"),
               "bash '%s'", gb->cmdline);
        CHECK(shells_default(&s_list, nullptr, SHELL_ORDER_GIT_BASH_FIRST, ARRAY_COUNT(SHELL_ORDER_GIT_BASH_FIRST)) == gb);
    } else {
        CHECK(shells_default(&s_list, nullptr, SHELL_ORDER_GIT_BASH_FIRST, ARRAY_COUNT(SHELL_ORDER_GIT_BASH_FIRST)));
    }

    char pwsh[SHELL_PATH_MAX];
    const bool has_pwsh = shell_find_pwsh(pwsh, sizeof(pwsh), nullptr, true);
    CHECK(has_pwsh == (shells_find(&s_list, "pwsh") != nullptr));
    if (has_pwsh) CHECK(path_is_file(pwsh) && ends_with_ci(pwsh, "pwsh.exe"));

    char wsl[SHELL_PATH_MAX];
    str_expand_env(wsl, sizeof(wsl), "%SystemRoot%\\System32\\wsl.exe");
    CHECK(path_is_file(wsl) == (shells_find(&s_list, "wsl") != nullptr));

    // Override path: used when it exists, ignored (detection) when it doesn't.
    char cmd_exe[SHELL_PATH_MAX];
    CHECK(shell_system_exe("cmd.exe", cmd_exe, sizeof(cmd_exe)));
    opts.git_bash_override = cmd_exe;
    shells_build(&s_list, &opts);
    gb = shells_find(&s_list, "git-bash");
    CHECK(gb && strstr(gb->cmdline, "cmd.exe --login -i") && !gb->per_user);
    if (gb) CHECKF(!strcmp(gb->env, "CHERE_INVOKING=1"), "env '%s'", gb->env);    // no <git>\ucrt64 next to System32
    opts.git_bash_override = "Z:\\no\\such\\bash.exe";
    shells_build(&s_list, &opts);
    CHECK(found == (shells_find(&s_list, "git-bash") != nullptr));
    // The override works without env_locations too; without detect_msystem MSYSTEM is MINGW64.
    ShellBuildOpts plain = {};
    plain.git_bash_override = cmd_exe;
    shells_build(&s_list, &plain);
    gb = shells_find(&s_list, "git-bash");
    CHECK(gb && !strcmp(gb->env, "CHERE_INVOKING=1\nMSYSTEM=MINGW64"));
}

TEST(test_shell_env_sources, "shell: env_locations follows %ComSpec% / %ProgramFiles%") {
    wchar_t root[MAX_PATH], p[MAX_PATH], comspec[MAX_PATH];
    test_temp_path(L"envpf", root, MAX_PATH);
    CreateDirectoryW(root, nullptr);
    swprintf(comspec, MAX_PATH, L"%s\\cmd.exe", root);
    CHECK(touch(comspec));
    swprintf(p, MAX_PATH, L"%s\\PowerShell", root);
    CreateDirectoryW(p, nullptr);
    swprintf(p, MAX_PATH, L"%s\\PowerShell\\99", root);
    CreateDirectoryW(p, nullptr);
    swprintf(p, MAX_PATH, L"%s\\PowerShell\\99\\pwsh.exe", root);
    CHECK(touch(p));
    char root8[MAX_PATH * 3], want[MAX_PATH * 3 + 32];
    utf8_from_wide(root8, sizeof(root8), root);
    ShellBuildOpts opts = {};
    opts.env_locations = true;
    {
        EnvGuard g1(L"ComSpec", comspec), g2(L"ProgramFiles", root);
        shells_build(&s_list, &opts);
    }
    const ShellProfile* cmd = shells_find(&s_list, "cmd");
    snprintf(want, sizeof(want), "%s\\cmd.exe", root8);
    CHECKF(cmd && strstr(cmd->cmdline, want), "cmd '%s'", cmd ? cmd->cmdline : "");
    const ShellProfile* pw = shells_find(&s_list, "pwsh");
    snprintf(want, sizeof(want), "%s\\PowerShell\\99\\pwsh.exe", root8);
    CHECKF(pw && strstr(pw->cmdline, want), "pwsh '%s'", pw ? pw->cmdline : "");

    // shell_program_cmdline: System32 cmd.exe by default, %ComSpec% when asked.
    char out[1200], sys_cmd[SHELL_PATH_MAX];
    CHECK(shell_system_exe("cmd.exe", sys_cmd, sizeof(sys_cmd)));
    {
        EnvGuard g(L"ComSpec", comspec);
        CHECK(shell_program_cmdline("C:\\x\\a.cmd", nullptr, out, sizeof(out)));
        CHECKF(str_starts_with(out, sys_cmd), "got '%s'", out);
        CHECK(shell_program_cmdline("C:\\x\\a.cmd", nullptr, out, sizeof(out), true));
        snprintf(want, sizeof(want), "%s\\cmd.exe", root8);
        CHECKF(strstr(out, want) && ends_with_ci(out, " /c \"C:\\x\\a.cmd\""), "got '%s'", out);
    }
    {
        EnvGuard g(L"ComSpec", nullptr);
        CHECK(shell_program_cmdline("C:\\x\\a.bat", "-q", out, sizeof(out), true));
        CHECKF(!strcmp(out, "cmd.exe /c \"C:\\x\\a.bat -q\""), "got '%s'", out);
    }

    DeleteFileW(p);
    swprintf(p, MAX_PATH, L"%s\\PowerShell\\99", root);
    RemoveDirectoryW(p);
    swprintf(p, MAX_PATH, L"%s\\PowerShell", root);
    RemoveDirectoryW(p);
    DeleteFileW(comspec);
    RemoveDirectoryW(root);
}

// ---- launching (from multi-acc-ade) ----

TEST(test_shell_env_merge, "shell: terminal environment extras") {
    char out[256];
    const char* extras[] = { "CLAUDE_CONFIG_DIR=C:\\Data\\harness\\3", "msystem=UCRT64", "EMPTY=" };
    CHECK(shell_env_merge("CHERE_INVOKING=1\r\nMSYSTEM=MINGW64\n\n", extras, 3, out, sizeof(out)));
    CHECKF(!strcmp(out, "CHERE_INVOKING=1\nmsystem=UCRT64\nCLAUDE_CONFIG_DIR=C:\\Data\\harness\\3\nEMPTY=\n"), "got '%s'", out);
    CHECK(shell_env_merge(nullptr, nullptr, 0, out, sizeof(out)) && !strcmp(out, ""));
    CHECK(shell_env_merge("A=1", nullptr, 0, out, sizeof(out)) && !strcmp(out, "A=1\n"));
    const char* later[] = { "A=2", "a=3" };
    CHECK(shell_env_merge("A=1\nB=x=y", later, 2, out, sizeof(out)) && !strcmp(out, "a=3\nB=x=y\n"));

    // Malformed entries are refused (no silent partial environment).
    const char* bad[][1] = { { "NOEQUALS" }, { "=C:=C:\\" }, { "A=1\nB=2" }, { "A=1\r" }, { "" } };
    for (u32 i = 0; i < ARRAY_COUNT(bad); ++i) CHECKF(!shell_env_merge("X=1", bad[i], 1, out, sizeof(out)) && !out[0], "bad %u", i);
    const char* null_entry[] = { nullptr };
    CHECK(!shell_env_merge(nullptr, null_entry, 1, out, sizeof(out)));
    CHECK(!shell_env_merge("broken line", nullptr, 0, out, sizeof(out)));
    // Doesn't fit.
    CHECK(!shell_env_merge("ABC=123", nullptr, 0, out, 8) && !out[0]);
    CHECK(shell_env_merge("ABC=123", nullptr, 0, out, 9) && !strcmp(out, "ABC=123\n"));
}

TEST(test_shell_start_dir, "shell: terminal start directory") {
    char home[1024], out[1024];
    CHECK(str_expand_env(home, sizeof(home), "%USERPROFILE%") && path_is_dir(home));
    wchar_t tw[260];
    char tmp[1024];
    test_temp_path(L"", tw, 260);
    utf8_from_wide(tmp, sizeof(tmp), tw);
    shell_start_dir(tmp, out, sizeof(out));
    CHECKF(!strcmp(out, tmp), "got '%s'", out);
    shell_start_dir("Z:\\no\\such\\dir-xyz", out, sizeof(out));
    CHECKF(!strcmp(out, home), "got '%s'", out);
    shell_start_dir(nullptr, out, sizeof(out));
    CHECK(!strcmp(out, home));
    shell_start_dir("", out, sizeof(out));
    CHECK(!strcmp(out, home));
}

TEST(test_shell_program_cmdline, "shell: program command lines") {
    char out[512];
    CHECK(shell_program_cmdline("C:\\Tools\\codex.exe", "login", out, sizeof(out)) && !strcmp(out, "C:\\Tools\\codex.exe login"));
    CHECK(shell_program_cmdline("C:\\Program Files\\x\\claude.exe", nullptr, out, sizeof(out)));
    CHECK(!strcmp(out, "\"C:\\Program Files\\x\\claude.exe\""));
    for (u32 env = 0; env < 2; ++env) {
        CHECK(shell_program_cmdline("C:\\Users\\a b\\npm\\agy.CMD", "login --x", out, sizeof(out), env == 1));
        CHECKF(strstr(out, " /c \"\"C:\\Users\\a b\\npm\\agy.CMD\" login --x\"") && ends_with_ci(out, "\""), "got '%s'", out);
    }
    CHECK(!shell_program_cmdline("", nullptr, out, sizeof(out)) && !out[0]);
    CHECK(!shell_program_cmdline("C:\\Tools\\codex.exe", "login", out, 20));
    CHECK(shell_program_cmdline("C:\\Tools\\codex.exe", "login", out, 25));
}
