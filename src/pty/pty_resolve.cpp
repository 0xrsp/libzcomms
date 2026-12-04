// Which program a command line runs. CreateProcessW(nullptr, cmdline) searches the parent's exe directory and its
// current directory before PATH, and tries `D:\My.exe` for an unquoted `D:\My Tools\x.exe`; pty_local_spawn resolves the
// program here instead and passes the result as lpApplicationName (the command line itself stays as it is).
#include "pty_internal.h"
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

constexpr u32 MAX_CANDIDATES = 64;      // unquoted absolute path: program ends at one of the first 64 spaces
constexpr u32 MAX_EXT_LEN = 16;

static bool is_sep(wchar_t c) { return c == L'\\' || c == L'/'; }
static bool is_blank(wchar_t c) { return c == L' ' || c == L'\t'; }

// `X:\...` or `\\...` (UNC, \\?\, \\.\). Drive-relative `X:a` and rooted `\a` depend on the current directory.
static bool is_absolute(const wchar_t* s, u32 n) {
    if (n >= 3 && ((s[0] >= L'A' && s[0] <= L'Z') || (s[0] >= L'a' && s[0] <= L'z')) && s[1] == L':' && is_sep(s[2]))
        return true;
    return n >= 3 && is_sep(s[0]) && is_sep(s[1]);
}

static bool has_dir_part(const wchar_t* s, u32 n) {
    for (u32 i = 0; i < n; ++i)
        if (is_sep(s[i]) || s[i] == L':') return true;
    return false;
}

static bool has_extension(const wchar_t* s, u32 n) {
    for (u32 i = n; i > 1; --i) {
        if (is_sep(s[i - 1])) return false;
        if (s[i - 1] == L'.' && !is_sep(s[i - 2])) return true;
    }
    return false;
}

static bool is_file(const wchar_t* path) {
    const DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// out = dir [\] name ext; true when that names an existing file.
static bool try_file(const wchar_t* dir, u32 dir_len, const wchar_t* name, u32 name_len, const wchar_t* ext, u32 ext_len,
                     wchar_t* out, u32 cap) {
    const bool add_sep = dir_len && !is_sep(dir[dir_len - 1]);
    const u64 need = (u64)dir_len + (add_sep ? 1 : 0) + name_len + ext_len + 1;
    if (need > cap) return false;
    u32 n = 0;
    memcpy(out, dir, dir_len * sizeof(wchar_t));
    n += dir_len;
    if (add_sep) out[n++] = L'\\';
    memcpy(out + n, name, name_len * sizeof(wchar_t));
    n += name_len;
    memcpy(out + n, ext, ext_len * sizeof(wchar_t));
    n += ext_len;
    out[n] = 0;
    if (is_file(out)) return true;
    out[0] = 0;
    return false;
}

// Absolute path: as given when it has an extension, else with ".exe" (what CreateProcessW appends), else as given.
// Win32 drops trailing dots and blanks, so `C:\x.exe .` would name C:\x.exe: such candidates never count.
static bool try_absolute(const wchar_t* s, u32 n, wchar_t* out, u32 cap) {
    if (!n || is_blank(s[n - 1]) || s[n - 1] == L'.') return false;
    if (has_extension(s, n)) return try_file(nullptr, 0, s, n, nullptr, 0, out, cap);
    return try_file(nullptr, 0, s, n, L".exe", 4, out, cap) || try_file(nullptr, 0, s, n, nullptr, 0, out, cap);
}

// Next `;`-separated entry of `list` starting at *pos (surrounding quotes and blanks trimmed); false at the end.
static bool next_entry(const wchar_t* list, u32* pos, const wchar_t** s, u32* n) {
    while (list[*pos]) {
        u32 a = *pos, b = a;
        while (list[b] && list[b] != L';') ++b;
        *pos = list[b] ? b + 1 : b;
        while (a < b && (is_blank(list[a]) || list[a] == L'"')) ++a;
        while (b > a && (is_blank(list[b - 1]) || list[b - 1] == L'"')) --b;
        if (b > a) {
            *s = list + a;
            *n = b - a;
            return true;
        }
    }
    return false;
}

static bool search_dirs(const wchar_t* name, u32 n, const wchar_t* dirs, const wchar_t* pathext, wchar_t* out, u32 cap) {
    const bool ext = has_extension(name, n);
    u32 pos = 0;
    const wchar_t* dir;
    u32 dir_len;
    while (dirs && next_entry(dirs, &pos, &dir, &dir_len)) {
        if (!is_absolute(dir, dir_len)) continue;       // ".", "bin", "C:" ... resolve against the current directory
        if (ext && try_file(dir, dir_len, name, n, nullptr, 0, out, cap)) return true;
        u32 epos = 0;
        const wchar_t* e;
        u32 e_len;
        while (pathext && next_entry(pathext, &epos, &e, &e_len))
            if (e[0] == L'.' && e_len <= MAX_EXT_LEN && try_file(dir, dir_len, name, n, e, e_len, out, cap)) return true;
    }
    return false;
}

wchar_t* pty_resolve_search_dirs() {
    constexpr u32 PATH_CAP = 32768;
    const u32 cap = 2 * MAX_PATH + 2 + PATH_CAP;
    wchar_t* out = (wchar_t*)malloc(cap * sizeof(wchar_t));
    if (!out) return nullptr;
    u32 n = GetSystemDirectoryW(out, MAX_PATH);
    if (n >= MAX_PATH) n = 0;
    out[n++] = L';';
    const u32 w = GetWindowsDirectoryW(out + n, MAX_PATH);
    n += w < MAX_PATH ? w : 0;
    out[n++] = L';';
    const u32 p = GetEnvironmentVariableW(L"PATH", out + n, PATH_CAP);
    out[n + (p < PATH_CAP ? p : 0)] = 0;
    return out;
}

void pty_resolve_pathext(wchar_t* out, u32 cap) {
    static const wchar_t* const RUNNABLE[] = { L".COM", L".EXE", L".BAT", L".CMD" };    // what CreateProcessW starts
    out[0] = 0;
    wchar_t env[1024];
    const u32 n = GetEnvironmentVariableW(L"PATHEXT", env, ARRAY_COUNT(env));
    if (n && n < ARRAY_COUNT(env)) {
        u32 pos = 0;
        const wchar_t* e;
        u32 e_len;
        while (next_entry(env, &pos, &e, &e_len))
            for (const wchar_t* r : RUNNABLE)
                if (e_len == 4 && CompareStringOrdinal(e, 4, r, 4, TRUE) == CSTR_EQUAL && !wcsstr(out, r)) {
                    if (out[0]) wcsncat_s(out, cap, L";", _TRUNCATE);
                    wcsncat_s(out, cap, r, _TRUNCATE);
                }
    }
    if (!out[0]) wcsncpy_s(out, cap, L".COM;.EXE;.BAT;.CMD", _TRUNCATE);
}

PtyResolveResult pty_resolve_program(const wchar_t* cmdline, const wchar_t* dirs, const wchar_t* pathext, bool elevated,
                              wchar_t* out, u32 cap) {
    if (!cap) return PTY_RESOLVE_NOT_FOUND;
    out[0] = 0;
    const wchar_t* p = cmdline;
    while (is_blank(*p)) ++p;
    const u32 total = (u32)wcsnlen(p, cap);
    if (total >= cap) return PTY_RESOLVE_NOT_FOUND;

    if (*p == L'"') {
        const wchar_t* start = p + 1;
        const wchar_t* end = wcschr(start, L'"');
        const u32 n = end ? (u32)(end - start) : total - 1;
        if (!n) return PTY_RESOLVE_EMPTY;
        if (is_absolute(start, n)) return try_absolute(start, n, out, cap) ? PTY_RESOLVE_OK : PTY_RESOLVE_NOT_FOUND;
        if (has_dir_part(start, n)) return PTY_RESOLVE_RELATIVE;
        return search_dirs(start, n, dirs, pathext, out, cap) ? PTY_RESOLVE_OK : PTY_RESOLVE_NOT_FOUND;
    }

    u32 n = 0;
    while (n < total && !is_blank(p[n])) ++n;
    if (!n) return PTY_RESOLVE_EMPTY;
    if (!is_absolute(p, n)) {
        if (has_dir_part(p, n)) return PTY_RESOLVE_RELATIVE;
        return search_dirs(p, n, dirs, pathext, out, cap) ? PTY_RESOLVE_OK : PTY_RESOLVE_NOT_FOUND;
    }
    // Unquoted absolute path: the program may end at any blank. The longest existing interpretation wins, so a planted
    // `D:\My.exe` can't shadow `D:\My Tools\x.exe`.
    u32 ends[MAX_CANDIDATES];
    u32 count = 0;
    for (u32 end = n; count < MAX_CANDIDATES;) {
        ends[count++] = end;
        u32 next = end;
        while (next < total && is_blank(p[next])) ++next;
        if (next >= total) break;
        while (next < total && !is_blank(p[next])) ++next;
        end = next;
    }
    u32 i = count;
    while (i > 0 && !try_absolute(p, ends[i - 1], out, cap)) --i;
    if (!i) return PTY_RESOLVE_NOT_FOUND;
    if (elevated && i > 1) {
        out[0] = 0;
        return PTY_RESOLVE_UNQUOTED_SPACES;
    }
    return PTY_RESOLVE_OK;
}
