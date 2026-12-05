#pragma once
// Crash reporter (area os): catches unhandled SEH exceptions (segfaults, stack overflow, illegal instruction, divide
// by zero, ...), CRT abort / assertions / invalid-parameter / purecall failures, and writes a detailed text crash
// log (.txt + latest.txt: exception, breadcrumbs, context values, every thread's stack, registers, modules) plus an
// optional minidump (.dmp), so crashes can be diagnosed from the log alone. Reports are written from a dormant
// writer thread with a clean stack and static buffers (works on stack overflow and heap corruption).
//
// The breadcrumb / context macros compile to calls when ZC_CRASH_REPORT is defined, else to nothing; the
// *_always functions are always available.
#include "zc/types.h"

struct CrashConfig {
    const wchar_t* dir;         // report directory; null / empty -> %<dir_env_var>%, <exe_dir>\crashes,
                                // %LOCALAPPDATA%\<local_dir_name>\crashes, %TEMP%\<local_dir_name>-crashes
    const char* app_name;       // in file names, the header and the stderr banner (null = "app")
    bool show_dialog;           // GUI: MessageBoxW after writing the report (not under a debugger or when
                                // no_dialog_env_var is set)
    bool write_minidump;        // also write a .dmp next to the .txt

    // Generalized settings (null = the neutral default).
    const char* report_title;           // first line of the report (null = "CRASH REPORT")
    const char* display_name;           // "<display_name> encountered a fatal crash" (null = app_name)
    const char* dialog_title;           // MessageBox caption (null = "<display_name> Crash Report")
    const wchar_t* local_dir_name;      // folder under %LOCALAPPDATA% / prefix in %TEMP% (null = app_name)
    const wchar_t* dir_env_var;         // environment variable naming the report directory (null = none)
    const wchar_t* no_dialog_env_var;   // set in the environment -> no dialog (null = none)

    // Optional callbacks, run on the writer thread while the process is crashing: keep them simple (no locks, no
    // heap if possible), and write only into `out`.
    // Decodes one instruction at `addr` from `bytes` (len available): text into `out`, returns its length in bytes
    // (0 = can't decode). Used for the "DISASSEMBLY AT RIP" section (null: the bytes are dumped in hex).
    u32 (*disasm)(const u8* bytes, u32 len, u64 addr, char* out, u32 cap);
    // Extra header lines (e.g. memory budget), each ending in '\n'.
    void (*header_extra)(char* out, u32 cap);

    // Report files (.txt, .dmp, latest.txt) hold memory contents, the command line and breadcrumbs, so by default only
    // this user, SYSTEM and Administrators can open them (protected DACL). true: they get the folder's inherited
    // permissions instead (readable by whoever can read the folder).
    bool shared_files;
};

// Installs the unhandled exception filter, CRT handlers, stack guarantee and a dormant writer thread (clean stack
// for stack-overflow reports and MiniDumpWriteDump). cfg may be null (defaults, minidump on).
void crash_init(const CrashConfig* cfg);
void crash_set_show_dialog(bool show);
void crash_shutdown();

// Reserves stack-overflow guarantee space on the current thread and sets its Win32 thread description.
void crash_thread_init(const wchar_t* name);

// Always-compiled helpers (used directly by tests and via the macros when ZC_CRASH_REPORT is defined).
void crash_breadcrumb_always(const char* tag, const char* fmt, ...) PRINTF_FMT(2, 3);
void crash_context_set_always(const char* key, const char* val);

// Resolved crash output directory (valid after crash_init).
const wchar_t* crash_dir();
// Path of the last report written by this process ("" when none; tests / after-crash UI).
const wchar_t* crash_last_report();

#ifdef ZC_CRASH_REPORT
#define crash_breadcrumb(...) crash_breadcrumb_always(__VA_ARGS__)
#define crash_context_set(key, val) crash_context_set_always((key), (val))
#else
#define crash_breadcrumb(...) ((void)0)
#define crash_context_set(key, val) ((void)0)
#endif
