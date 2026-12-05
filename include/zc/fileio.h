#pragma once
// File helpers over Win32 with UTF-8 paths: whole-file read, atomic replace (hardened temp file, optional
// attribute / ACL keeping), append, folders, setting aside a file that can't be read. Paths of any length work:
// long ones are converted to the "\?\" form (path_wide_long).
#include "zc/types.h"

// ---- paths ----

// UTF-8 path -> UTF-16 for Win32 calls. Short paths are converted as they are (Win32 normalizes them); a path too
// long for the classic API is made absolute (GetFullPathNameW, which only does string work) and prefixed "\?\"
// ("\?\UNC\" for "\server\share"). Device ("\.\") and "\?\" paths are kept. False when it doesn't fit or the
// input is empty / not valid UTF-8.
bool path_wide_long(const char* path8, wchar_t* out, u32 cap);
// multi-acc-ade's fs_wide: always prefixed, never normalized ("C:\x" -> "\?\C:\x", "\srv\share\x" ->
// "\?\UNC\srv\share\x"); only for paths that are already absolute and normalized. False (out = "") when it doesn't
// fit or the input is empty / not valid UTF-8.
bool fs_wide(const char* path8, wchar_t* out, u32 cap);
// Joins `dir` and `name` with one backslash (none added after a trailing '\' or '/'). False (out = "") when it
// doesn't fit.
bool path_join(char* out, u32 cap, const char* dir, const char* name);
// Folder part of a file path ("C:\a\b.ini" -> "C:\a", "C:\b.ini" -> "C:\"); "" when there is none or the path
// doesn't fit in `cap` (never the folder of a cut path).
void path_dir_of(char* out, u32 cap, const char* path8);

// ---- reading ----

// Reads a whole file into a malloc'ed, NUL-terminated buffer (free with free()). Null when missing, unreadable or
// bigger than `max` bytes (max is capped at 4 GiB - 16).
char* file_read_all(const char* path8, u64 max, u32* len);
// Reads at most `cap - 1` bytes from the start of a file (NUL-terminated). Returns the byte count, ~0u on error.
u32 file_read_head(const char* path8, char* out, u32 cap);

// ---- writing ----

// WriteFile until everything is written (`h` is a HANDLE). False on the first failure.
bool file_write_all(void* h, const void* data, u64 len);

enum AtomicWriteFlags : u32 {
    ATOMIC_CREATE_DIRS        = 1u << 0,    // create the missing parent folders first
    ATOMIC_FLUSH              = 1u << 1,    // FlushFileBuffers on the temp file before it replaces the target
    ATOMIC_WRITE_THROUGH      = 1u << 2,    // MOVEFILE_WRITE_THROUGH on the rename
    ATOMIC_REPLACE_KEEP_ACL   = 1u << 3,    // an existing target is replaced with ReplaceFileW: its attributes, ACL,
                                            // owner, streams stay (falls back to the rename when that fails)
    ATOMIC_OVERWRITE_FALLBACK = 1u << 4,    // when the rename fails (target open without FILE_SHARE_DELETE), the
                                            // target is overwritten in place: not atomic, last resort; never through
                                            // a symlink / junction at the target, nor a hidden / system file
    ATOMIC_NO_NORMALIZE       = 1u << 5,    // convert the paths with fs_wide (always "\\?\", no Win32 normalization:
                                            // "a." or "con" are literal names); the path must be absolute and normalized
    ATOMIC_NO_RETRY           = 1u << 6,    // fail at once when the target is held (access denied / sharing or lock
                                            // violation on the rename) instead of retrying for about 0.5 s
};
constexpr u32 ATOMIC_DEFAULT = ATOMIC_CREATE_DIRS | ATOMIC_FLUSH | ATOMIC_WRITE_THROUGH;

// Writes `data` to a new temp file next to the target, "<path>.<16 random hex>.tmp", created with CREATE_NEW and
// FILE_FLAG_OPEN_REPARSE_POINT (never opens, truncates or follows anything planted there), then renames it over
// the target (MoveFileExW REPLACE_EXISTING; a target held for a moment, e.g. by a virus scanner, is waited for unless
// ATOMIC_NO_RETRY). On failure the temp file is removed and the old file is untouched
// (except with ATOMIC_OVERWRITE_FALLBACK). `err` (may be null) gets "<path>: <reason>".
bool file_write_atomic_ex(const char* path8, const void* data, u64 len, u32 flags, char* err, u32 cap);
// multi-acc-ade file_io.h: file_write_atomic_ex(ATOMIC_DEFAULT) without an error message.
bool file_write_atomic(const char* path8, const void* data, u32 len);
// Appends to a file (created when missing; parent folders too), optionally FlushFileBuffers. When the file doesn't
// end with '\n' (a torn line from a crash) a '\n' is written first so the new data starts on its own line.
bool file_append_line(const char* path8, const void* data, u32 len, bool flush);
bool file_delete(const char* path8);
bool file_mtime_ms(const char* path8, u64* unix_ms);
bool file_set_mtime_ms(const char* path8, u64 unix_ms);

// ---- folders ----

// Creates a folder and every missing parent. True when it exists (as a folder) afterwards.
bool dir_create_all(const char* path8);

// ---- multi-acc-ade agent/fsutil.h names (fs_wide paths, error messages for tool results) ----

// "<what>: access denied" / "file not found" / ... or the system message for other codes.
void fs_error(char* err, u32 cap, const char* what, u32 code);
// Creates `dir` and its missing parents; "<dir>: exists and is not a directory" when a file is in the way.
bool fs_mkdirs(const char* dir, char* err, u32 cap);
// fs_mkdirs(parent) + file_write_atomic_ex(ATOMIC_FLUSH | ATOMIC_WRITE_THROUGH | ATOMIC_REPLACE_KEEP_ACL |
// ATOMIC_OVERWRITE_FALLBACK | ATOMIC_NO_NORMALIZE).
bool fs_write_atomic(const char* path, const void* data, u32 len, char* err, u32 cap);

// ---- files that can't be read ----

// Renames `path8` to "<path>.bad-<yyyymmdd-hhmmss>" (local time; "-2" .. "-9" appended when taken), never
// replacing an existing file. The new name goes to `moved_to` (may be null). False when it couldn't be moved.
bool file_set_aside(const char* path8, char* moved_to, u32 cap);

enum FileLoadStatus : u8 {
    FILE_LOAD_OK,           // data / len hold the contents
    FILE_LOAD_MISSING,      // no such file (or path): a first run
    FILE_LOAD_NOT_FILE,     // a folder has that name: left alone
    FILE_LOAD_SET_ASIDE,    // unreadable / too big / refused by the check: moved to moved_to
    FILE_LOAD_STUCK,        // unreadable and it couldn't be moved aside either: don't overwrite it
};
// Content check for file_load_or_set_aside: false (with a reason in `why`) rejects the file.
typedef bool (*FileCheckFn)(const char* data, u32 len, char* why, u32 cap, void* user);
// A FileCheckFn: text without NUL bytes (rejects UTF-16 and binary files: "not a UTF-8 text file").
bool file_check_text(const char* data, u32 len, char* why, u32 cap, void* user);

struct FileLoad {
    char* data;             // FILE_LOAD_OK: malloc'ed, NUL-terminated (free with free()); else null
    u32 len;
    u8 status;              // FileLoadStatus
    char reason[128];       // SET_ASIDE / STUCK: why it couldn't be used ("larger than 1 MiB", "read error", ...)
    char moved_to[PATH_CAP];    // SET_ASIDE: the new name
};
// Reads a whole file of at most `max` bytes. A file that exists but can't be opened (other than missing / a
// folder), is too big, can't be read or fails `check` (may be null) is moved aside with file_set_aside so saving
// defaults never overwrites it. Returns out->status.
u8 file_load_or_set_aside(const char* path8, u64 max, FileCheckFn check, void* user, FileLoad* out);
