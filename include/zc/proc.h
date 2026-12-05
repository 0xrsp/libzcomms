#pragma once
// Child processes (area os). One module for every way the apps start programs:
//   - proc_spawn(Proc*, ...)   async: pipes + reader threads, the caller waits / writes / takes output / kills.
//   - proc_run(...)            sync: runs to completion with captured stdout / stderr, stdin bytes, cancel, timeout
//                              (built on proc_spawn).
//   - proc_spawn_detached(...) fire and forget (editor, terminal): no wait, no capture, no job; outlives us.
// Every captured child runs suspended until it is in a kill-on-close job object, so proc_kill / proc_close /
// cancel / timeout / our own exit end its whole process tree. No console window is shown unless new_console.
// Strings are UTF-8 here; UTF-16 conversion and Windows argument quoting happen inside.
//
//     Vec<char> cmd = {};
//     cmdline_arg(&cmd, rg_path); cmdline_arg(&cmd, "--version");
//     ProcOpts o = {}; o.cmdline = cmd.data; o.cwd = root;
//     Proc p;
//     if (proc_spawn(&p, &o, err, sizeof(err))) {
//         i32 code; proc_wait(&p, 5000, &code); proc_wait_output(&p, 1000);
//         proc_take(&p, &text); proc_close(&p);
//     }
//
//     const char* args[] = { "--version" };
//     ProcOpts o = {}; o.exe = "git"; o.args = args; o.arg_count = 1;
//     ProcResult r; proc_run(&o, &r); ... proc_result_free(&r);
//
// The program: `exe` (+ `args`, quoted here) or a prebuilt `cmdline` (cmdline_arg), or both (exe is then the
// program and cmdline the whole command line, argv[0] included). How exe / the cmdline's first token is found is
// `search` (ProcSearch). Programs come from the caller: nothing here decides whether a program is trustworthy
// beyond the search rules.
#include "zc/vec.h"
#include "zc/shellopen.h"       // shell_open (lw-github-gui declared it in its proc.h)
#include <atomic>

// Captured output since the last take: the first head_cap and the last tail_cap bytes (bounded memory whatever the
// child prints).
struct OutCap {
    char* head;
    u32 head_len, head_cap;
    char* tail;                 // ring buffer
    u32 tail_pos, tail_len, tail_cap;
    u64 total;                  // bytes since the last take
};

enum ProcFlags : u32 {
    PROC_STDIN_PIPE = 1,        // proc_spawn: stdin is a pipe (proc_write / proc_close_stdin); else NUL
    PROC_STDERR_SEPARATE = 2,   // proc_spawn: stderr is its own stream (Proc.err, on_err); else merged into stdout
    PROC_NO_CAPTURE = 4,        // proc_spawn: output only goes to the callbacks (no OutCap)
    PROC_STDERR_MERGED = 8,     // proc_run: stderr goes into ProcResult.out (default there: separate, in .err)
    PROC_BREAKAWAY_OK = 16,     // grandchildren that ask for breakaway (daemons) may leave the job
    PROC_JOB_OPTIONAL = 32,     // job setup / assignment failure is ignored (child runs outside a job; kill ends
                                // only the child) instead of failing the spawn
    PROC_NO_JOB = 64,           // no job at all: kill / cancel / timeout end only the child, not its tree
    PROC_KEEP_HEAD = 128,       // proc_run: stdout_keep / stderr_keep keep only the first bytes (no "[...]" + tail)
    PROC_CWD_EXE_SEARCH = 256,  // proc_spawn / proc_run: don't add NoDefaultCurrentDirectoryInExePath=1 to the
                                // child's environment (see ProcOpts.env)
};

enum ProcSearch : u8 {
    // Default. A name without a directory is searched in bin_dir, then in the absolute PATH entries, as .exe / .com
    // (never the current directory or this exe's directory). A path must be absolute and exist. Only .exe / .com
    // programs run: a .bat / .cmd would go through cmd.exe, which re-parses the whole command line. A cmdline's
    // first token is resolved the same way and passed as lpApplicationName (the cmdline itself is unchanged).
    PROC_SEARCH_SAFE,
    // SearchPathW in bin_dir, then in PATH (any extension: .cmd / .bat run through cmd.exe). A cmdline's first token
    // without an extension gets ".exe". A .bat / .cmd started from `exe` + `args` (here or with PROC_SEARCH_LEGACY):
    // an argument with `"`, `%`, `!` or a line break is refused (cmd.exe would expand or re-split it), one with
    // `& | < > ^ ( )` is always quoted. A `cmdline` is passed as is: escaping it for cmd.exe is the caller's job.
    // Relative PATH entries are searched relative to the current directory, as Windows does.
    PROC_SEARCH_PATH,
    // Windows' own rules: cmdline only = CreateProcessW(nullptr, cmdline) (searches this exe's directory, the current
    // directory, System32, Windows, PATH); exe = used as given as lpApplicationName.
    PROC_SEARCH_LEGACY,
    // Windows' rules without the current directory (multi-acc-ade): a bare .exe / .com name ("cmd.exe", "git") is
    // looked for in this exe's directory, System32, Windows, then the absolute PATH entries, and passed as
    // lpApplicationName; not found = error (a copy planted in the current directory never runs). Anything else (a
    // path, another extension such as .cmd) is left to CreateProcessW as with PROC_SEARCH_LEGACY.
    PROC_SEARCH_SYSTEM,
};

typedef void (*ProcOutputFn)(void* user, const char* bytes, u32 len);    // called on a reader thread

struct ProcOpts {
    // Program (see the top of this file).
    const char* exe;                    // UTF-8 path or bare name; may be null when cmdline is set
    const char* const* args;            // argv[1..], UTF-8, quoted here (never pass pre-quoted strings)
    u32 arg_count;
    const char* cmdline;                // UTF-8 command line (build it with cmdline_arg); replaces exe + args
    const char* bin_dir;                // searched before PATH (may be null)
    u8 search;                          // ProcSearch
    const char* cwd;                    // null / "" = inherit
    // "NAME=value" entries added to / overriding the inherited environment (case-insensitive names; the last entry
    // for a name wins); "NAME=" removes. proc_spawn / proc_run children also get NoDefaultCurrentDirectoryInExePath=1
    // unless the environment or `env` names it, or PROC_CWD_EXE_SEARCH: cmd.exe, SearchPath and Node then don't run
    // a program found in the child's working directory (a project folder) for a bare command name.
    const char* const* env;
    u32 env_count;
    const char* path_prepend;           // directory put first on PATH; may be null
    u32 flags;                          // ProcFlags
    bool new_console;                   // own visible console (interactive tools), no pipes / capture

    // proc_spawn capture.
    u32 head_cap, tail_cap;             // capture per stream (0 = 30 KB each)
    ProcOutputFn on_out;                // stdout chunks (reader thread); proc_run calls it too
    union {
        ProcOutputFn on_err;            // stderr chunks (reader thread; separate stderr only)
        ProcOutputFn on_stderr;         // lw-github-gui's name for the same field (proc_run: progress lines)
    };
    void* user;
    u32 reader_stack;                   // reader threads' stack reservation in bytes (0 = 64 KB); callbacks doing
                                        // real work (protocol handlers, file I/O) need more

    // proc_run only.
    const u8* stdin_data;               // written to the child's stdin, then stdin is closed (null: closed at once)
    u64 stdin_size;
    std::atomic<bool>* cancel;          // set from any thread: the tree is killed, result.cancelled = true
    u32 timeout_ms;                     // 0 = none; on expiry the tree is killed, result.timed_out = true
    u64 max_stdout;                     // 0 = no limit; once stdout passes this many bytes the tree is killed:
                                        // result.out_limited = true, out keeps what was read
    u32 stdout_keep;                    // 0 = keep all stdout; else at most this many bytes (proc_append_capped)
    u32 stderr_keep;                    // 0 = PROC_STDERR_KEEP
};

struct ProcStream {
    void* pipe;                 // read end
    void* thread;               // reader thread (null: no stream)
    void* lock;                 // SRWLOCK storage (guards cap)
    OutCap cap;
    bool capture;
    ProcOutputFn fn;
    void* user;
    char* buf;                  // read buffer
};

struct Proc {
    void* process;
    void* job;                  // null: no job (PROC_NO_JOB, or PROC_JOB_OPTIONAL and setup failed)
    void* in;                   // stdin write end (PROC_STDIN_PIPE)
    u32 pid;
    ProcStream out, err;
};

// Starts the child. False (message in err) when it couldn't start; the Proc is then closed. A Proc must not move
// after proc_spawn (its reader threads point into it).
bool proc_spawn(Proc* p, const ProcOpts* o, char* err, u32 cap);
// Waits up to `ms` for the process to exit (not its children). True when it has exited (exit code stored).
bool proc_wait(Proc* p, u32 ms, i32* exit_code);
// Waits up to `ms` for the output pipes to close (every process holding them exited). True when drained.
bool proc_wait_output(Proc* p, u32 ms);
// Appends the output captured since the last take (head, an omission note, tail) and resets the capture.
void proc_take(Proc* p, Vec<char>* out, bool err_stream = false);
bool proc_write(Proc* p, const void* data, u32 len);
void proc_close_stdin(Proc* p);
void proc_kill(Proc* p);        // terminates the whole job (no job: the process)
// True when a process in p's job (the child or anything it started) runs one of `exe_names`: base names
// ("bash.exe"), case-insensitive. Looks at the first 256 processes; false without a job.
bool proc_job_runs_any(const Proc* p, const char* const* exe_names, u32 n);
// Kills what is still running, joins the reader threads and frees everything. Safe on a zeroed Proc. A reader
// stuck past ~4 s (a process outside the job holds the pipe) is abandoned: its memory is leaked, never freed under it.
void proc_close(Proc* p);

struct ProcResult {
    Vec<char> out;                      // stdout bytes, NUL-terminated (count excludes the NUL)
    Vec<char> err;                      // stderr bytes, NUL-terminated
    u32 exit_code;
    bool started;                       // false: the program wasn't found / didn't start (message in error)
    bool cancelled;
    bool timed_out;
    char error[256];                    // why it didn't start / was stopped; empty otherwise
    bool out_limited;                   // stopped because stdout passed ProcOpts.max_stdout (or out of memory)
};

// Runs the process and waits for it (stdin: stdin_data, else a pipe closed at once). True when it started and exited
// with code 0 (not cancelled / timed out / limited). Reader threads are always joined before it returns.
bool proc_run(const ProcOpts* o, ProcResult* r);
void proc_result_free(ProcResult* r);

// Starts a detached process and returns at once: no wait, no capture, no job (it outlives us), own process group.
// Uses the program fields, cwd, env, path_prepend and new_console (else console programs get no window).
bool proc_spawn_detached(const ProcOpts* o, char* err, u32 cap);
// lw-github-gui's name for proc_spawn_detached.
inline bool proc_spawn(const ProcOpts* o, char* err, u32 cap) { return proc_spawn_detached(o, err, cap); }

// Finds a program the way `search` (ProcSearch) does; UTF-8 full path out. PROC_SEARCH_LEGACY: SearchPathW with
// Windows' default search order.
bool proc_find_exe_ex(const char* name, u8 search, const char* bin_dir, char* out, u32 cap);
// PROC_SEARCH_SAFE (lw-github-gui): "git", "gh.exe", or an absolute path that must exist.
inline bool proc_find_exe(const char* name, char* out, u32 cap) {
    return proc_find_exe_ex(name, PROC_SEARCH_SAFE, nullptr, out, cap);
}
// PROC_SEARCH_PATH (multi-acc-ade): `name` ("rg.exe") in bin_dir (may be null), else on PATH.
inline bool proc_find_exe(const char* name, const char* bin_dir, char* out, u32 cap) {
    return proc_find_exe_ex(name, PROC_SEARCH_PATH, bin_dir, out, cap);
}

// Appends one argument to a command line (a space first unless empty), quoted per the MSVC CRT /
// CommandLineToArgvW rules. One algorithm, UTF-8 and UTF-16.
void cmdline_arg(Vec<char>* cmd, const char* arg);
// The same for a line cmd.exe parses first (a .cmd / .bat run through "cmd /s /c"): arguments holding cmd's
// operators (& | < > ^ ( )) are quoted too, so they stay text. False (nothing appended) for an argument cmd can't
// pass through unchanged: '"' (ends the quoting), '%' / '!' (variables expand even inside quotes), line breaks.
bool cmdline_arg_cmd(Vec<char>* cmd, const char* arg);
void proc_quote_arg(Vec<wchar_t>* cmd, const wchar_t* arg);

// proc_run keeps stderr up to this many bytes: the first half, "[...]", then the latest output.
constexpr u32 PROC_STDERR_KEEP = 8u << 20;
// Appends s to b keeping at most `cap` bytes that way (*cut: the marker is in place). b stays NUL-terminated.
void proc_append_capped(Vec<char>* b, bool* cut, const char* s, u32 n, u32 cap);
