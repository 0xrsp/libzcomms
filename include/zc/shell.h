#pragma once
// Shell profiles for terminal tabs (area pty): the built-in shells present on this machine (in the order cmd,
// Windows PowerShell, PowerShell 7, Git Bash, WSL), then the caller's custom profiles; plus the pieces of a launch
// that are easy to get wrong (command line, environment extras, start directory). Admin is a launch flag
// (PtySpawn::elevated), not a profile property.
//
// Detection uses only trusted sources by default: the system directory, the Program Files known folder and HKLM,
// never %ComSpec% / %SystemRoot% / %ProgramFiles% (per-user environment variables can override them). Per-user
// installs (HKCU, %LocalAppData%, the user's PATH) are still found but reported through `per_user`.
#include "zc/types.h"

constexpr u32 SHELL_LIST_MAX = 48;
constexpr u32 SHELL_ID_MAX = 80;            // "cmd", "custom:<name>"
constexpr u32 SHELL_NAME_MAX = 64;
constexpr u32 SHELL_CMDLINE_MAX = 1024;
constexpr u32 SHELL_ENV_MAX = 512;
constexpr u32 SHELL_PATH_MAX = 1024;        // UTF-8 bytes of a detected exe / a start directory

enum ShellKind : u8 { SHK_CMD, SHK_POWERSHELL, SHK_PWSH, SHK_GIT_BASH, SHK_WSL, SHK_CUSTOM };

// Something wrong with a custom profile's command line (for a settings page).
enum ShellIssue : u8 {
    SHELL_ISSUE_NONE,
    SHELL_ISSUE_UNQUOTED,       // the program path may contain spaces but isn't quoted: Windows may run a prefix
    SHELL_ISSUE_TOO_LONG,       // too long after expanding %VARS%: the profile can't start (cmdline is empty)
};

struct ShellProfile {
    char id[SHELL_ID_MAX];              // "cmd", "powershell", "pwsh", "git-bash", "wsl", "custom:<name>"
    char name[SHELL_NAME_MAX];          // "Command Prompt", "Windows PowerShell", ...
    char cmdline[SHELL_CMDLINE_MAX];    // full command line, %VARS% expanded; empty = can't start (see issue)
    char env[SHELL_ENV_MAX];            // extra environment lines ("NAME=value\n...")
    u8 kind;                            // ShellKind
    u8 issue;                           // ShellIssue (custom profiles)
    bool per_user;                      // built-in found in a per-user location (HKCU, %LocalAppData%, user PATH)
};

struct ShellList {
    ShellProfile items[SHELL_LIST_MAX];
    u32 count;
};

// A custom profile: listed after the built-ins with id "custom:<name>" (a name already taken, case-insensitively,
// is skipped: the first one wins; so are entries without name or command line, and names of SHELL_NAME_MAX bytes or
// more). %VARS% in cmdline and in each env line are expanded; an unquoted program path with spaces gets quoted
// (shell_quote_program).
struct ShellCustom {
    const char* name;
    const char* cmdline;
    const char* env;        // "NAME=value" lines separated by '\n'; may be null
};

struct ShellBuildOpts {
    const char* git_bash_override;      // bash.exe to use for Git Bash when that file exists (else detection)
    const ShellCustom* customs;
    u32 custom_count;
    bool detect_msystem;    // Git Bash MSYSTEM = the environment the Git install ships (ucrt64, mingw64, clangarm64
                            // in that order; none: no MSYSTEM). Off: MSYSTEM=MINGW64
    bool env_locations;     // detect from environment variables instead of the trusted sources: cmd = %ComSpec%
                            // (else %SystemRoot%\System32\cmd.exe), powershell / wsl under %SystemRoot%\System32,
                            // shell_find_git_bash / shell_find_pwsh with env_locations
};

// Built-ins present on this machine (file checks + registry; a few ms), then opts->customs. opts may be null.
void shells_build(ShellList* out, const ShellBuildOpts* opts = nullptr);
// By id (case-insensitive); null when missing.
const ShellProfile* shells_find(const ShellList* list, const char* id);
// `preferred_id` when present, else the first of `fallback_order` (ids) present, else the first profile (null only
// when the list is empty).
const ShellProfile* shells_default(const ShellList* list, const char* preferred_id = nullptr,
                                   const char* const* fallback_order = nullptr, u32 fallback_count = 0);
// A fallback_order for shells_default: Git Bash, else PowerShell 7, Windows PowerShell, cmd.
constexpr const char* SHELL_ORDER_GIT_BASH_FIRST[] = { "git-bash", "pwsh", "powershell", "cmd" };

// The command line to start `p` in `dir` (UTF-8; dir may be empty): most shells just use the process start
// directory, WSL adds `--cd "<dir>"`. Returns false when it doesn't fit or the profile has no command line.
bool shell_command(const ShellProfile* p, const char* dir, char* out, u32 cap);
// One line for a settings page about p->issue; null when there is none.
const char* shell_issue_text(const ShellProfile* p);

// `path` as one command-line token: wrapped in double quotes when it contains spaces / tabs and isn't quoted yet.
// Returns false when it doesn't fit.
bool shell_quote_path(const char* path, char* out, u32 cap);
// A custom command line whose program is unquoted and may contain spaces ("D:\My Tools\nu.exe -l"): CreateProcess
// would try "D:\My.exe" first. Quotes the longest whitespace-delimited prefix that is an existing local file (also
// with ".exe" added), else the shortest one ending in .exe / .cmd / .bat (when the first word doesn't). Returns
// SHELL_ISSUE_UNQUOTED (out = cmd unchanged) when the first word looks like the start of a path but nothing could be
// resolved, or the quoted line doesn't fit; SHELL_ISSUE_NONE otherwise.
u8 shell_quote_program(const char* cmd, char* out, u32 cap);

// ---- launching ----

// Environment extras for a terminal: the "NAME=value\n" lines of `base` (a shell's env, may be null), then the
// `extras` entries ("NAME=VALUE" each); a later entry replaces an earlier one with the same name (case-insensitive).
// Output: "NAME=value\n" lines. False (out = "") when an entry is malformed (no name, no '=', CR / LF inside) or the
// result doesn't fit.
bool shell_env_merge(const char* base, const char* const* extras, u32 extra_count, char* out, u32 cap);
// Start directory: `wanted` when it is an existing folder, else the user's profile folder (%USERPROFILE%), else "".
void shell_start_dir(const char* wanted, char* out, u32 cap);
// Command line running `exe` (+ " " + `args` when given): quoted when needed; .cmd / .bat files run through
// "<System32>\cmd.exe /c" (CreateProcess can't start them directly), or "%ComSpec% /c" with comspec_from_env.
// False when it doesn't fit.
bool shell_program_cmdline(const char* exe, const char* args, char* out, u32 cap, bool comspec_from_env = false);

// ---- detection pieces (exposed for tests) ----

bool shell_system_exe(const char* name, char* out, u32 cap);    // <GetSystemDirectoryW>\<name>, when it exists
// Path of <Git>\bin\bash.exe: HKLM GitForWindows, <Program Files>\Git, HKCU, <LocalAppData>\Programs\Git.
// env_locations: HKLM, HKCU, %ProgramFiles%\Git, %ProgramW6432%\Git, %LocalAppData%\Programs\Git.
bool shell_find_git_bash(char* out, u32 cap, bool* per_user = nullptr, bool env_locations = false);
// Newest <Program Files>\PowerShell\*\pwsh.exe, else pwsh.exe on PATH (shell_find_on_path). env_locations:
// %ProgramFiles%\PowerShell, else SearchPathW over %PATH% (relative entries included).
bool shell_find_pwsh(char* out, u32 cap, bool* per_user = nullptr, bool env_locations = false);
// `name` in the first absolute PATH directory that has it (relative entries such as "." are skipped: they'd resolve
// against the current directory). *per_user unless it lies in Program Files or the Windows directory.
bool shell_find_on_path(const char* name, char* out, u32 cap, bool* per_user = nullptr);
