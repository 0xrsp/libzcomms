// File helpers (zc/fileio.h).
#include "zc/fileio.h"
#include "zc/rand.h"
#include "zc/str.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {
constexpr u32 WPATH = 4096;             // UTF-16 units for the paths handed to Win32
constexpr u32 LONG_PATH_AT = MAX_PATH - 12;     // CreateDirectoryW's limit: longer paths get the "\\?\" form
}  // namespace

// ---- paths ----

static bool is_sep(wchar_t c) { return c == L'\\' || c == L'/'; }

bool path_wide_long(const char* path8, wchar_t* out, u32 cap) {
    if (!cap) return false;
    out[0] = 0;
    if (!path8 || !*path8) return false;
    // Invalid UTF-8 would become U+FFFD: a different name. Refuse it instead of acting on that one.
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path8, -1, nullptr, 0)) return false;
    const u32 n = wide_from_utf8(out, cap, path8);
    if (!n) return false;
    if (n < LONG_PATH_AT) return true;
    if (is_sep(out[0]) && is_sep(out[1]) && (out[2] == L'?' || out[2] == L'.') && is_sep(out[3])) return true;
    if (out[0] == L'\\' && out[1] == L'?' && out[2] == L'?' && out[3] == L'\\') return true;
    const DWORD need = GetFullPathNameW(out, 0, nullptr, nullptr);
    if (!need) return false;
    wchar_t* full = (wchar_t*)malloc((size_t)need * sizeof(wchar_t));
    if (!full) return false;
    const DWORD got = GetFullPathNameW(out, need, full, nullptr);
    bool ok = got > 0 && got < need;
    if (ok) {
        const bool drive = full[0] && full[1] == L':' && full[2] == L'\\';
        // "\\server\..." but not a device path "\\?\" / "\\.\" (a server name may start with '?' or '.').
        const bool device = (full[2] == L'?' || full[2] == L'.') && full[3] == L'\\';
        const bool unc = full[0] == L'\\' && full[1] == L'\\' && full[2] && !device;
        const wchar_t* prefix = drive ? L"\\\\?\\" : unc ? L"\\\\?\\UNC\\" : L"";
        const wchar_t* rest = unc ? full + 2 : full;
        ok = _snwprintf_s(out, cap, _TRUNCATE, L"%s%s", prefix, rest) >= 0;
    }
    free(full);
    if (!ok) out[0] = 0;
    return ok;
}

bool fs_wide(const char* path8, wchar_t* out, u32 cap) {
    if (cap) out[0] = 0;
    if (!path8 || !*path8 || cap < 16) return false;
    // Invalid UTF-8 would become U+FFFD: a different name. Refuse it instead of acting on that one.
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path8, -1, nullptr, 0)) return false;
    u32 n;
    if (path8[0] == '\\' && path8[1] == '\\') {
        wcscpy_s(out, cap, L"\\\\?\\UNC\\");
        n = wide_from_utf8(out + 8, cap - 8, path8 + 2);
    } else {
        wcscpy_s(out, cap, L"\\\\?\\");
        n = wide_from_utf8(out + 4, cap - 4, path8);
    }
    if (n > 0 && n + 9 < cap) return true;
    out[0] = 0;
    return false;
}

bool path_join(char* out, u32 cap, const char* dir, const char* name) {
    if (!cap) return false;
    const u32 dn = (u32)strlen(dir), nn = (u32)strlen(name);
    const bool sep = dn && dir[dn - 1] != '\\' && dir[dn - 1] != '/';
    if ((u64)dn + nn + (sep ? 1 : 0) + 1 > cap) {
        out[0] = 0;
        return false;
    }
    memmove(out, dir, dn);
    u32 n = dn;
    if (sep) out[n++] = '\\';
    memcpy(out + n, name, nn);
    out[n + nn] = 0;
    return true;
}

void path_dir_of(char* out, u32 cap, const char* path8) {
    if (!cap) return;
    // A cut path would name an ancestor folder (or another one): no folder at all instead.
    if (!path8 || strlen(path8) >= cap) {
        out[0] = 0;
        return;
    }
    str_copy(out, cap, path8);
    char* slash = nullptr;
    for (char* p = out; *p; ++p)
        if (*p == '\\' || *p == '/') slash = p;
    if (!slash) {
        if (cap) out[0] = 0;
        return;
    }
    if (slash > out && slash[-1] == ':') slash[1] = 0;      // "C:\x" -> "C:\"
    else *slash = 0;
}

// ---- reading ----

static HANDLE open_read(const char* path8) {
    wchar_t w[WPATH];
    if (!path_wide_long(path8, w, WPATH)) return INVALID_HANDLE_VALUE;
    return CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, nullptr);
}

// Reads up to `n` bytes; returns the count read before EOF or an error.
static u32 read_upto(HANDLE f, char* buf, u32 n, bool* error) {
    u32 got = 0;
    while (got < n) {
        DWORD chunk = 0;
        const DWORD want = n - got > (1u << 30) ? (1u << 30) : n - got;
        if (!ReadFile(f, buf + got, want, &chunk, nullptr)) {
            if (error) *error = true;
            break;
        }
        if (!chunk) break;
        got += chunk;
    }
    return got;
}

char* file_read_all(const char* path8, u64 max, u32* len) {
    if (len) *len = 0;
    HANDLE f = open_read(path8);
    if (f == INVALID_HANDLE_VALUE) return nullptr;
    LARGE_INTEGER size = {};
    if (max > 0xFFFFFFF0u) max = 0xFFFFFFF0u;
    char* buf = nullptr;
    if (GetFileSizeEx(f, &size) && size.QuadPart >= 0 && (u64)size.QuadPart <= max) {
        const u32 n = (u32)size.QuadPart;
        buf = (char*)malloc((size_t)n + 1);
        bool error = false;
        const u32 got = buf ? read_upto(f, buf, n, &error) : 0;
        if (error) {                // e.g. a locked byte range: unreadable, never a partial buffer
            free(buf);
            buf = nullptr;
        } else if (buf) {
            buf[got] = 0;           // a file that shrank while reading: whatever was read
            if (len) *len = got;
        }
    }
    CloseHandle(f);
    return buf;
}

u32 file_read_head(const char* path8, char* out, u32 cap) {
    if (!cap) return ~0u;
    out[0] = 0;
    HANDLE f = open_read(path8);
    if (f == INVALID_HANDLE_VALUE) return ~0u;
    DWORD got = 0;
    const bool ok = ReadFile(f, out, cap - 1, &got, nullptr);
    CloseHandle(f);
    if (!ok) return ~0u;
    out[got] = 0;
    return got;
}

// ---- writing ----

bool file_write_all(void* h, const void* data, u64 len) {
    const u8* p = (const u8*)data;
    while (len) {
        DWORD wrote = 0;
        const DWORD want = len > (1u << 24) ? (1u << 24) : (DWORD)len;
        if (!WriteFile((HANDLE)h, p, want, &wrote, nullptr) || !wrote) return false;
        p += wrote;
        len -= wrote;
    }
    return true;
}

void fs_error(char* err, u32 cap, const char* what, u32 code) {
    if (!err || !cap) return;
    const char* msg = nullptr;
    switch (code) {
    case ERROR_FILE_NOT_FOUND: msg = "file not found"; break;
    case ERROR_PATH_NOT_FOUND: msg = "path not found"; break;
    case ERROR_ACCESS_DENIED: msg = "access denied"; break;
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION: msg = "the file is in use by another process"; break;
    case ERROR_DISK_FULL: msg = "disk full"; break;
    case ERROR_FILENAME_EXCED_RANGE: msg = "path too long"; break;
    case ERROR_INVALID_NAME: msg = "invalid file name"; break;
    case ERROR_DIRECTORY: msg = "not a directory"; break;
    }
    if (msg) { snprintf(err, cap, "%s: %s", what, msg); return; }
    wchar_t w[256];
    char m[512];
    const DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, w, 256, nullptr);
    if (n) {
        utf8_from_wide_trunc(m, sizeof(m), w);
        u32 len = (u32)strlen(m);
        while (len && (m[len - 1] == '\n' || m[len - 1] == '\r' || m[len - 1] == '.')) m[--len] = 0;
        snprintf(err, cap, "%s: %s", what, m);
    } else {
        snprintf(err, cap, "%s: error %u", what, code);
    }
}

static bool fail(char* err, u32 cap, const char* path8, u32 code) {
    fs_error(err, cap, path8, code);
    return false;
}

// A new "<path>.<random>.tmp" next to the target. CREATE_NEW never opens what's already there, and with
// FILE_FLAG_OPEN_REPARSE_POINT a planted link at that name is not followed either.
static bool to_wide(const char* path8, wchar_t* out, u32 cap, u32 flags) {
    return (flags & ATOMIC_NO_NORMALIZE) ? fs_wide(path8, out, cap) : path_wide_long(path8, out, cap);
}

static HANDLE create_temp(const char* path8, wchar_t* wtmp, u32 cap, u32 flags) {
    static volatile LONG s_counter;
    const size_t n = strlen(path8);
    char* tmp8 = (char*)malloc(n + 32);
    if (!tmp8) return INVALID_HANDLE_VALUE;
    HANDLE f = INVALID_HANDLE_VALUE;
    DWORD e = ERROR_FILE_EXISTS;
    for (u32 attempt = 0; attempt < 16; ++attempt) {
        u64 r = rand_u64();
        if (!r) r = GetTickCount64() ^ ((u64)GetCurrentProcessId() << 32) ^ ((u64)InterlockedIncrement(&s_counter) * 0x9E3779B97F4A7C15ull);
        snprintf(tmp8, n + 32, "%s.%016llx.tmp", path8, (unsigned long long)r);
        if (!to_wide(tmp8, wtmp, cap, flags)) {
            e = ERROR_FILENAME_EXCED_RANGE;
            break;
        }
        f = CreateFileW(wtmp, GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                        nullptr);
        if (f != INVALID_HANDLE_VALUE) break;
        e = GetLastError();
        if (e != ERROR_FILE_EXISTS && e != ERROR_ALREADY_EXISTS) break;
    }
    free(tmp8);
    if (f == INVALID_HANDLE_VALUE) SetLastError(e);     // the caller reports it
    return f;
}

bool file_write_atomic_ex(const char* path8, const void* data, u64 len, u32 flags, char* err, u32 cap) {
    if (err && cap) err[0] = 0;
    wchar_t w[WPATH], wtmp[WPATH];
    if (!to_wide(path8, w, WPATH, flags)) {
        if (err && cap) snprintf(err, cap, "%s: invalid or too long path", path8 ? path8 : "");
        return false;
    }
    if (flags & ATOMIC_CREATE_DIRS) {
        const size_t n = strlen(path8);
        char* dir = (char*)malloc(n + 1);
        if (!dir) return fail(err, cap, path8, ERROR_NOT_ENOUGH_MEMORY);
        path_dir_of(dir, (u32)n + 1, path8);
        const bool ok = !dir[0] || dir_create_all(dir);
        const DWORD e = GetLastError();
        if (!ok && err && cap) snprintf(err, cap, "%s: can't create the folder (error %lu)", path8, e);
        free(dir);
        if (!ok) return false;
    }
    HANDLE h = create_temp(path8, wtmp, WPATH, flags);
    if (h == INVALID_HANDLE_VALUE) return fail(err, cap, path8, GetLastError());
    bool ok = file_write_all(h, data, len) && (!(flags & ATOMIC_FLUSH) || FlushFileBuffers(h));
    const DWORD werr = GetLastError();
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(wtmp);
        return fail(err, cap, path8, werr);
    }
    if ((flags & ATOMIC_REPLACE_KEEP_ACL) && GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES) {
        if (ReplaceFileW(w, wtmp, nullptr, REPLACEFILE_IGNORE_MERGE_ERRORS | REPLACEFILE_IGNORE_ACL_ERRORS, nullptr, nullptr))
            return true;
    }
    // A file just written is often held for a moment by an antivirus scanner or the search indexer without
    // FILE_SHARE_DELETE, and the rename fails with access denied / a sharing violation: retried with growing pauses
    // (about 0.5 s in all) unless ATOMIC_NO_RETRY.
    const DWORD move_flags = MOVEFILE_REPLACE_EXISTING | ((flags & ATOMIC_WRITE_THROUGH) ? MOVEFILE_WRITE_THROUGH : 0);
    DWORD merr = 0;
    for (DWORD pause_ms = 1;; pause_ms *= 2) {
        if (MoveFileExW(wtmp, w, move_flags)) return true;
        merr = GetLastError();
        const bool held = merr == ERROR_ACCESS_DENIED || merr == ERROR_SHARING_VIOLATION || merr == ERROR_LOCK_VIOLATION;
        if (!held || (flags & ATOMIC_NO_RETRY) || pause_ms > 256) break;
        Sleep(pause_ms);
    }
    DeleteFileW(wtmp);
    if (!(flags & ATOMIC_OVERWRITE_FALLBACK)) return fail(err, cap, path8, merr);
    // Last resort (e.g. the target is open without FILE_SHARE_DELETE): overwrite in place. The handle is to the name
    // itself (FILE_FLAG_OPEN_REPARSE_POINT): a symlink / junction there (e.g. a directory-type link to a file, which
    // the rename can't replace) is refused, never written through. Hidden / system files are refused as
    // CREATE_ALWAYS + FILE_ATTRIBUTE_NORMAL did.
    h = CreateFileW(w, GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return fail(err, cap, path8, merr);
    FILE_ATTRIBUTE_TAG_INFO tag = {};
    const DWORD refuse = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
    if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) || (tag.FileAttributes & refuse)) {
        CloseHandle(h);
        return fail(err, cap, path8, merr);
    }
    ok = SetEndOfFile(h) && file_write_all(h, data, len) && (!(flags & ATOMIC_FLUSH) || FlushFileBuffers(h));
    const DWORD e2 = GetLastError();
    CloseHandle(h);
    return ok || fail(err, cap, path8, e2);
}

bool file_write_atomic(const char* path8, const void* data, u32 len) {
    return file_write_atomic_ex(path8, data, len, ATOMIC_DEFAULT, nullptr, 0);
}

bool file_append_line(const char* path8, const void* data, u32 len, bool flush) {
    wchar_t w[WPATH];
    if (!path_wide_long(path8, w, WPATH)) return false;
    const size_t n = strlen(path8);
    if (char* dir = (char*)malloc(n + 1)) {
        path_dir_of(dir, (u32)n + 1, path8);
        if (dir[0]) dir_create_all(dir);
        free(dir);
    }
    HANDLE f = CreateFileW(w, GENERIC_READ | FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    bool ok = true;
    LARGE_INTEGER size = {}, pos = {};
    if (GetFileSizeEx(f, &size) && size.QuadPart > 0) {
        pos.QuadPart = size.QuadPart - 1;
        char last = '\n';
        DWORD got = 0;
        if (SetFilePointerEx(f, pos, nullptr, FILE_BEGIN) && ReadFile(f, &last, 1, &got, nullptr) && got == 1 && last != '\n')
            ok = file_write_all(f, "\n", 1);
    }
    ok = ok && file_write_all(f, data, len);
    if (ok && flush) ok = FlushFileBuffers(f) != 0;
    CloseHandle(f);
    return ok;
}

bool file_delete(const char* path8) {
    wchar_t w[WPATH];
    return path_wide_long(path8, w, WPATH) && DeleteFileW(w);
}

bool file_mtime_ms(const char* path8, u64* unix_ms) {
    wchar_t w[WPATH];
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!path_wide_long(path8, w, WPATH) || !GetFileAttributesExW(w, GetFileExInfoStandard, &fa)) return false;
    const u64 ft = ((u64)fa.ftLastWriteTime.dwHighDateTime << 32) | fa.ftLastWriteTime.dwLowDateTime;
    *unix_ms = ft >= 116444736000000000ull ? (ft - 116444736000000000ull) / 10000 : 0;
    return true;
}

bool file_set_mtime_ms(const char* path8, u64 unix_ms) {
    wchar_t w[WPATH];
    if (!path_wide_long(path8, w, WPATH)) return false;
    HANDLE f = CreateFileW(w, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    const u64 ft = unix_ms * 10000 + 116444736000000000ull;
    FILETIME t = { (DWORD)ft, (DWORD)(ft >> 32) };
    const bool ok = SetFileTime(f, nullptr, nullptr, &t) != 0;
    CloseHandle(f);
    return ok;
}

// ---- folders ----

bool dir_create_all(const char* path8) {
    wchar_t w[WPATH];
    if (!path_wide_long(path8, w, WPATH)) return false;
    const DWORD a = GetFileAttributesW(w);
    if (a != INVALID_FILE_ATTRIBUTES) return (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
    const size_t n = strlen(path8);
    char* dir = (char*)malloc(n + 1);
    if (!dir) return false;
    memcpy(dir, path8, n + 1);
    wchar_t part[WPATH];
    for (char* p = dir; *p; ++p) {
        if ((*p != '\\' && *p != '/') || p == dir || p[-1] == ':' || p[-1] == '\\' || p[-1] == '/') continue;
        const char keep = *p;
        *p = 0;
        if (path_wide_long(dir, part, WPATH)) CreateDirectoryW(part, nullptr);
        *p = keep;
    }
    free(dir);
    CreateDirectoryW(w, nullptr);
    const DWORD b = GetFileAttributesW(w);
    return b != INVALID_FILE_ATTRIBUTES && (b & FILE_ATTRIBUTE_DIRECTORY);
}

bool fs_mkdirs(const char* dir, char* err, u32 cap) {
    wchar_t w[WPATH];
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (fs_wide(dir, w, WPATH) && GetFileAttributesExW(w, GetFileExInfoStandard, &a)) {
        if (a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return true;
        if (err && cap) snprintf(err, cap, "%s: exists and is not a directory", dir);
        return false;
    }
    char path[PATH_CAP];
    if (!dir || !dir[0] || strlen(dir) >= sizeof(path)) {
        if (err && cap) snprintf(err, cap, "%s: invalid path", dir ? dir : "");
        return false;
    }
    str_copy(path, PATH_CAP, dir);
    const u32 full = (u32)strlen(path);
    // Up (a loop, not recursion: a deeply nested path can't exhaust the stack): cut the last component off until an
    // existing folder or a top-level one ("C:\x", "\\srv") is reached. Each cut leaves a NUL in `path`.
    u32 have = 0;       // length of the existing folder prefix (0: none)
    for (;;) {
        char* slash = strrchr(path, '\\');
        if (!slash || slash - path < 2 || slash[-1] == ':') break;
        *slash = 0;
        if (fs_wide(path, w, WPATH) && GetFileAttributesExW(w, GetFileExInfoStandard, &a)) {
            if (!(a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                if (err && cap) snprintf(err, cap, "%s: exists and is not a directory", path);
                return false;
            }
            have = (u32)(slash - path);
            break;
        }
    }
    // Down: create each missing level (shallowest first), then `dir` itself.
    for (u32 i = have; i <= full; ++i) {
        if (i < full && path[i]) continue;
        if (i > have) {
            if (!fs_wide(path, w, WPATH)) {
                if (err && cap) snprintf(err, cap, "%s: invalid path", path);
                return false;
            }
            if (!CreateDirectoryW(w, nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
                return fail(err, cap, path, GetLastError());
        }
        if (i < full) path[i] = '\\';
    }
    return true;
}

bool fs_write_atomic(const char* path, const void* data, u32 len, char* err, u32 cap) {
    char parent[PATH_CAP];
    if (!path || strlen(path) >= sizeof(parent)) {
        if (err && cap) snprintf(err, cap, "%s: path too long", path ? path : "");
        return false;
    }
    str_copy(parent, PATH_CAP, path);
    char* slash = strrchr(parent, '\\');
    if (slash && slash > parent) {
        if (slash[-1] == ':') slash[1] = 0;     // "C:\"
        else *slash = 0;
        if (!fs_mkdirs(parent, err, cap)) return false;
    }
    return file_write_atomic_ex(path, data, len,
                                ATOMIC_FLUSH | ATOMIC_WRITE_THROUGH | ATOMIC_REPLACE_KEEP_ACL | ATOMIC_OVERWRITE_FALLBACK |
                                    ATOMIC_NO_NORMALIZE,
                                err, cap);
}

// ---- files that can't be read ----

bool file_set_aside(const char* path8, char* moved_to, u32 cap) {
    if (moved_to && cap) moved_to[0] = 0;
    wchar_t w[WPATH], wbad[WPATH];
    if (!path_wide_long(path8, w, WPATH)) return false;
    SYSTEMTIME t;
    GetLocalTime(&t);
    const size_t n = strlen(path8);
    char* bad = (char*)malloc(n + 40);
    if (!bad) return false;
    bool moved = false;
    for (u32 i = 1; i <= 9 && !moved; ++i) {
        if (i == 1)
            snprintf(bad, n + 40, "%s.bad-%04u%02u%02u-%02u%02u%02u", path8, t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute,
                     t.wSecond);
        else
            snprintf(bad, n + 40, "%s.bad-%04u%02u%02u-%02u%02u%02u-%u", path8, t.wYear, t.wMonth, t.wDay, t.wHour,
                     t.wMinute, t.wSecond, i);
        if (!path_wide_long(bad, wbad, WPATH)) break;
        moved = MoveFileExW(w, wbad, MOVEFILE_WRITE_THROUGH) != 0;     // never replaces an existing file
        if (!moved && GetLastError() != ERROR_ALREADY_EXISTS && GetLastError() != ERROR_FILE_EXISTS) break;
    }
    if (moved && moved_to && cap) str_copy(moved_to, cap, bad);
    free(bad);
    return moved;
}

bool file_check_text(const char* data, u32 len, char* why, u32 cap, void* user) {
    for (u32 i = 0; i < len; ++i)
        if (!data[i]) {
            if (why && cap) str_copy(why, cap, "not a UTF-8 text file");
            return false;
        }
    return true;
}

static u8 set_aside(const char* path8, FileLoad* out) {
    out->status = file_set_aside(path8, out->moved_to, sizeof(out->moved_to)) ? FILE_LOAD_SET_ASIDE : FILE_LOAD_STUCK;
    return out->status;
}

u8 file_load_or_set_aside(const char* path8, u64 max, FileCheckFn check, void* user, FileLoad* out) {
    *out = {};
    out->status = FILE_LOAD_MISSING;
    wchar_t w[WPATH];
    if (!path_wide_long(path8, w, WPATH)) return out->status;
    HANDLE f = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return out->status;     // first run
        const DWORD a = GetFileAttributesW(w);
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) return out->status = FILE_LOAD_NOT_FILE;
        snprintf(out->reason, sizeof(out->reason), "error %lu opening it", e);
        return set_aside(path8, out);
    }
    if (max > 0xFFFFFFF0u) max = 0xFFFFFFF0u;
    LARGE_INTEGER size = {};
    char* text = nullptr;
    u32 got = 0;
    if (!GetFileSizeEx(f, &size) || size.QuadPart < 0) {
        str_copy(out->reason, sizeof(out->reason), "can't get its size");
    } else if ((u64)size.QuadPart > max) {
        if (max && max % MiB == 0) snprintf(out->reason, sizeof(out->reason), "larger than %llu MiB", (unsigned long long)(max / MiB));
        else snprintf(out->reason, sizeof(out->reason), "larger than %llu bytes", (unsigned long long)max);
    } else if (!(text = (char*)malloc((size_t)size.QuadPart + 1))) {
        str_copy(out->reason, sizeof(out->reason), "out of memory");
    } else {
        bool error = false;
        got = read_upto(f, text, (u32)size.QuadPart, &error);
        text[got] = 0;
        if (error || got != (u32)size.QuadPart) str_copy(out->reason, sizeof(out->reason), "read error");
        else if (check) {
            char why[sizeof(out->reason)] = "";
            if (!check(text, got, why, sizeof(why), user))
                str_copy(out->reason, sizeof(out->reason), why[0] ? why : "rejected by the content check");
        }
    }
    CloseHandle(f);
    if (out->reason[0]) {
        free(text);
        return set_aside(path8, out);
    }
    out->data = text;
    out->len = got;
    return out->status = FILE_LOAD_OK;
}
