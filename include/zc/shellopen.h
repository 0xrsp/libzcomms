#pragma once
// Opening things with the Windows shell (area os): a URL or file with its default program, a folder in Explorer, a
// file selected in its folder. These do no validation: callers pass input they already checked (web URLs only,
// absolute plain paths, no types that would run a program: the path / URL checks of area fs). Run them on a thread with
// COM initialized (STA), like any ShellExecute call.
#include "zc/types.h"

// ShellExecuteW "open" (SW_SHOWNORMAL): browser for a URL, default program for a file. True on success.
bool shell_open(const char* url_or_path);

enum ShellOpenFlags : u32 {
    SHELL_OPEN_WIPE = 1,            // the target holds a secret (OAuth URL): the UTF-16 copy is zeroed afterwards
    SHELL_OPEN_BACKSLASHES = 2,     // '/' -> '\' first (paths)
    SHELL_OPEN_EXPLORE = 4,         // verb "explore" instead of "open" (folders: only ever browses)
};
// shell_open with flags; on failure err gets the reason (ShellExecute's code).
bool shell_open_ex(const char* target, u32 flags, char* err, u32 cap);
// Explorer on a folder ("explore" verb: never picks a program for a name).
bool shell_explore(const char* dir);
// Explorer with the file selected (a folder: opened). err: "\"<path>\" does not exist." / "Explorer could not
// open \"<path>\"."
bool shell_select_in_folder(const char* path, char* err, u32 cap);
// True when `exe_path` is a console (CUI) program: start it with its own console (ProcOpts.new_console).
bool shell_exe_is_console(const char* exe_path);

// Splits a settings command line into arguments (Windows rules) and substitutes "{path}" inside each argument, so a
// path is never re-parsed as part of a command string. `append_path`: add `path` as the last argument when no
// argument mentions {path}. Returns the count (0 = empty / doesn't fit); out[0] = the program; strings live in buf.
u32 ext_split_command(const char* cmdline, const char* path, bool append_path, char* buf, u32 buf_cap, const char** out,
                      u32 out_cap);
