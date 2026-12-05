#pragma once
// Checks for untrusted names and paths (from a repository, git / gh output, a web API, a settings file, a child
// process's OSC 7 / 9;9) before they reach the file system, the shell or the browser, and network-path detection
// that never touches a server (probing a UNC / WebDAV path leaks NTLM credentials and can stall the UI thread).
// Each function has its own policy; pick the one that matches the use.
#include "zc/types.h"

// ---- names handed to the file system / shell (lw-github-gui pathsafe) ----

// A repository-relative path (git's '/' separators) that names something inside the working tree on Windows: not
// empty or absolute; no '\', ':' (drives, alternate data streams), control characters or <>"|?*; no empty, "." or
// ".." component; no component ending in '.' or ' ' (Windows drops those: "a.exe." is "a.exe"); no DOS device name
// (CON, NUL, COM1, LPT1.txt, CONIN$, ...); no ".git" / "git~1" component (the repository's own files). A trailing
// '/' (a directory entry) is allowed.
bool path_rel_safe(const char* rel);
// An absolute local path handed to Explorer, an editor or the shell: "X:\..." or "\\server\share\..." (never the
// "\\?\" / "\\.\" device forms), every component after the root by the rules above (minus the ".git" one; "a//b"
// empty components are allowed).
bool path_abs_safe(const char* path);
// True when the shell's default action on the file could run code: AssocIsDangerous types and a fixed list
// (programs, scripts incl. .sh (git-bash) / php / lua / tcl, shortcuts, installers, macro-capable / legacy Office documents, ...), a
// "{CLSID}" extension, no extension, or a name ending in '.' / ' ' / a separator.
bool path_opens_as_program(const char* path);
// A short allowlist of plain document / image types (txt, md, json, yaml, ini, log, png, jpg, pdf, ...) that an
// app may hand to their default program without the user asking for it; never a path_opens_as_program one.
bool path_plain_document(const char* path);
// False when `program` (argv[0]: a name or path, case-insensitive, ".exe" optional) re-parses its command line as
// shell text (cmd, powershell, pwsh, wsl, bash, sh, zsh, git-bash, wt, conhost) and `path` holds a character that
// text could act on: & | < > ^ % ! ; $ ` ' " ( ) { } , @ #, control characters or PowerShell's curly quotes. Windows
// Terminal splits on ';' even inside quotes. Other programs: always true (their argv is taken as is).
bool path_ok_for_program(const char* program, const char* path);
// An http(s) URL safe to give to the shell / browser: "http://" or "https://" + a host, printable ASCII only,
// without spaces, quotes, '<', '>', '\', '^', '`', '{', '|', '}' (what a browser's command line could split on);
// shorter than 8192 bytes.
bool url_web_safe(const char* url);
// One path component (`len` bytes) that Win32 maps to a DOS device: CON, PRN, AUX, NUL, COM0-9, LPT0-9 (also with
// superscript 1-3), CONIN$, CONOUT$, case-insensitive, with or without an extension or a ':' suffix ("con:x"),
// trailing spaces before the first '.' / ':' ignored ("nul .txt").
bool path_is_device_name(const char* s, u32 len);

// ---- directories reported by a child process (sane-win-term pathcheck) ----

// A local drive-absolute Windows path "X:\..." ('/' accepted as a separator), normalized into `out`: '\' only,
// repeated separators collapsed, "." / ".." segments resolved (".." above the root fails), upper-case drive letter,
// no trailing '\' except on the root. Rejects anything else: UNC and device forms ("\\", "//", "\\?\", "\\.\",
// "\??\"), drive-relative "X:foo", rooted "\foo", relative paths; control and bidi / format characters, invalid
// UTF-8; the characters Windows forbids in names (" * < > ? | and ':' after the drive); '%' (a saved path would be
// %VAR%-expanded later); segments ending in '.' or ' '; DOS device names; "@SSL" / "DavWWWRoot". Pure string check:
// no filesystem access. On failure out = "".
bool path_check_local(const char* in, char* out, u32 cap);
// A POSIX absolute path for a WSL tab ("/...", not "//..."), normalized the same way ("/.." stays "/"). Rejects
// backslashes, '"', '%', control and bidi / format characters, invalid UTF-8. Pure.
bool path_check_posix(const char* in, char* out, u32 cap);

// Starts with two separators (UNC "\\host", "//host", "\\?\", "\\.\", mixed "\/") or "\??\" (the NT namespace:
// "\??\UNC\host\x", "\??\C:\x"; '/' accepted for either separator). Pure.
bool path_is_network_form(const char* p);
// path_is_network_form of the full path (GetFullPathNameW, string-only), or its drive is a mapped network drive
// (GetDriveTypeW == DRIVE_REMOTE). True ("can't tell") when the path doesn't convert or fit. Such paths are never
// probed synchronously.
bool path_may_be_remote(const char* p);
// The drive of a path_check_local result is a local one (fixed, removable, CD, RAM disk): not remote, not missing.
bool path_drive_is_local(const char* checked);
// UI-thread folder check: false for an empty path, true without touching the filesystem when path_may_be_remote
// ("unknown, assume it's there"), else path_is_dir.
bool path_dir_ok_nonblocking(const char* p);
