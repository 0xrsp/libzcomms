#pragma once
// Child processes behind a pseudo console (area pty): local ConPTY sessions, and admin sessions hosted by an elevated
// broker that lives only while an admin session runs (each new broker means a new UAC prompt). The broker is this
// same exe started with the broker flag (PtyHostConfig): the app routes that command line to pty_broker_main.
//
// Threading: callbacks run on internal threads (never the caller's). For one Pty, on_output calls are serialized
// and in order; on_exit is the last callback and runs exactly once (also when the spawn fails asynchronously).
// After pty_close returns, no callback for that Pty is running or will run.
#include "zc/types.h"

struct Pty;     // opaque

struct PtySpawn {
    const char* cmdline;    // UTF-8 command line (exe + arguments), as for CreateProcessW. The program is an absolute
                            // path (quote it when it has spaces; elevated sessions require that) or a plain name
                            // searched in System32, the Windows directory and the absolute PATH entries only
    const char* cwd;        // UTF-8 start directory; null / empty = %USERPROFILE% (never this process's directory),
                            // else System32
    const char* env;        // extra environment, UTF-8 "NAME=value\n..." lines merged over the inherited environment;
                            // null / empty = none. Elevated sessions drop code-injecting variables (NODE_OPTIONS,
                            // COR_PROFILER*, BASH_ENV, ...) and get NoDefaultCurrentDirectoryInExePath=1
    u32 cols, rows;         // initial size (clamped to [1, 1000])
    bool elevated;          // run as administrator (broker; local when this process is already elevated)

    // Compatibility switches (off = the hardened defaults above). They apply to sessions run in this process (also
    // when this process is elevated); a session hosted by the broker always uses the defaults.
    bool legacy_search;     // CreateProcessW(nullptr, cmdline): Windows' own program search (this exe's directory, the
                            // current directory, System32, Windows, every PATH entry incl. relative ones; an unquoted
                            // path with spaces tries its shortest prefix first), and no cwd = this process's current
                            // directory. Unquoted paths with spaces are not refused when elevated.
    bool plain_env;         // never harden the environment, also when this process runs elevated
};

// Bytes written by the child (VT output). `data` is only valid during the call.
typedef void (*PtyOutputFn)(void* user, const u8* data, u32 len);
// The child ended (`exit_code`), or the session failed (`error` non-null, UTF-8: spawn error, UAC declined, broker
// gone, ...; exit_code is then 0xFFFFFFFF).
typedef void (*PtyExitFn)(void* user, u32 exit_code, const char* error);

// Starts the child. Local spawns fail synchronously: returns null and fills `err` (UTF-8). Elevated spawns return
// a Pty immediately and report a failure later through on_exit.
Pty* pty_spawn(const PtySpawn* spec, PtyOutputFn on_output, PtyExitFn on_exit, void* user, char* err, u32 err_cap);

// Input to the child (keyboard bytes). Thread-safe; never blocks for long (queued for a writer thread). Returns
// false when the session has ended or too much input is pending.
bool pty_write(Pty* p, const void* data, u32 len);

// New size in cells. Thread-safe.
void pty_resize(Pty* p, u32 cols, u32 rows);

// Ends the session: terminates the child if it still runs (its process tree via the pseudo console), waits for the
// callbacks to finish, frees everything. Safe to call from any thread except inside this Pty's own callbacks.
// If on_exit hasn't run yet it runs during pty_close (on an internal thread; don't hold a lock it needs).
void pty_close(Pty* p);

// Process id of the child (0 while an elevated spawn is pending or after it failed).
u32 pty_pid(const Pty* p);
bool pty_is_elevated(const Pty* p);

// Current directory of the child process (PEB read; sessions run in this process only, not broker ones). UTF-8.
// Returns false when unknown (elevated child from a non-elevated process, process gone, buffer too small, ...).
bool pty_query_cwd(const Pty* p, char* out, u32 cap);

// Current directory of any 64-bit process from its PEB. `process` is a HANDLE with PROCESS_QUERY_LIMITED_INFORMATION
// | PROCESS_VM_READ. UTF-8, trailing backslash dropped except for a drive root ("C:\"). False when unknown.
bool process_query_cwd(void* process, char* out, u32 cap);

// True when this process runs elevated (admin token, not filtered).
bool pty_process_elevated();

// ---- broker host ----------------------------------------------------------------------------------------------

// App-specific names of the broker. Call pty_configure once at start-up, before pty_spawn / pty_broker_main, with
// the same values in the app and its broker (both are the same exe). Null fields keep the defaults.
struct PtyHostConfig {
    const char* pipe_prefix;        // broker pipe name prefix; the name is <prefix><gui pid>-<32 lowercase hex>.
                                    // "\\.\pipe\" + 1..48 of [A-Za-z0-9._-]. Default "\\.\pipe\zc-pty-"
    const char* exe_display_name;   // in "Could not find the path of <name>". Default "the program"
    const char* broker_flag;        // argv[1] of the broker command line: 1..32 printable ASCII, no blanks / quotes.
                                    // Default "--pty-broker"
};
// False (nothing changed) when a value is invalid.
bool pty_configure(const PtyHostConfig* cfg);
// The configured broker flag (UTF-16, for comparing with argv[1]).
const wchar_t* pty_broker_flag();

// Entry point of the elevated broker: the app calls it (before any UI) when argv[1] is the broker flag; `argv` /
// `argc` are the full CommandLineToArgvW result: exactly `<exe> <flag> <pipe> <gui pid> <gui creation time: 16 hex>`.
// Returns the process exit code: 0 done, 2 bad arguments, 3 not the GUI it names, 4 no pipe / wrong pipe server,
// 5 malformed frame, 6 out of resources.
int pty_broker_main(int argc, wchar_t** argv);

// Tests: start the broker with CreateProcess (not elevated, no UAC prompt) instead of ShellExecuteEx "runas" for
// elevated spawns of this process. `exe` = an exe that answers the broker flag (null = this exe).
void pty_test_broker_without_uac(const wchar_t* exe);
