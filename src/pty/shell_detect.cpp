// Detection of the built-in shells (zc/shell.h). Default: trusted sources only (the system directory, the Program
// Files known folder and HKLM, never %ComSpec% / %SystemRoot% / %ProgramFiles%, which per-user environment variables
// override); per-user installs (HKCU, %LocalAppData%, the user's PATH) are still found but reported as such.
// env_locations: the environment-variable sources multi-acc-ade used.
#include "zc/shell.h"
#include "zc/str.h"
#include <windows.h>
#include <shlobj.h>
#include <stdlib.h>
#include <wchar.h>

namespace {
constexpr u32 WPATH_MAX = 1024;
// Known folder ids, defined here so no uuid.lib is needed.
const GUID PROGRAM_FILES = { 0x905E63B6, 0xC1BF, 0x494E, { 0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A } };
const GUID LOCAL_APP_DATA = { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } };
}  // namespace

static bool file_exists_w(const wchar_t* path) {
    const DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static bool known_folder(const GUID& id, wchar_t* out, u32 cap) {
    out[0] = 0;
    PWSTR p = nullptr;
    const bool ok = SUCCEEDED(SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &p)) && p && wcslen(p) < cap;
    if (ok) wcsncpy_s(out, cap, p, _TRUNCATE);
    CoTaskMemFree(p);
    return ok && out[0];
}

static bool system_dir(wchar_t* out, u32 cap) {
    const UINT n = GetSystemDirectoryW(out, cap);
    return n > 0 && n < cap;
}

bool shell_system_exe(const char* name, char* out, u32 cap) {
    if (cap) out[0] = 0;
    wchar_t sys[WPATH_MAX], wname[256], exe[WPATH_MAX];
    if (!system_dir(sys, WPATH_MAX) || !wide_from_utf8(wname, ARRAY_COUNT(wname), name)) return false;
    if (_snwprintf_s(exe, WPATH_MAX, _TRUNCATE, L"%s\\%s", sys, wname) < 0 || !file_exists_w(exe)) return false;
    return utf8_from_wide(out, cap, exe) > 0;
}

// <git>\bin\bash.exe when it exists.
static bool git_bash_in(const wchar_t* git_dir, char* out, u32 cap) {
    if (!git_dir[0]) return false;
    wchar_t bash[WPATH_MAX];
    const size_t n = wcslen(git_dir);
    const wchar_t* sep = n && (git_dir[n - 1] == L'\\' || git_dir[n - 1] == L'/') ? L"" : L"\\";
    if (_snwprintf_s(bash, WPATH_MAX, _TRUNCATE, L"%s%sbin\\bash.exe", git_dir, sep) < 0) return false;
    if (!file_exists_w(bash)) return false;
    return utf8_from_wide(out, cap, bash) > 0;
}

static bool git_bash_from_registry(HKEY root, char* out, u32 cap) {
    wchar_t dir[WPATH_MAX];
    DWORD size = sizeof(dir);
    if (RegGetValueW(root, L"SOFTWARE\\GitForWindows", L"InstallPath", RRF_RT_REG_SZ, nullptr, dir, &size) != ERROR_SUCCESS)
        return false;
    dir[WPATH_MAX - 1] = 0;
    return git_bash_in(dir, out, cap);
}

static bool git_bash_in_known(const GUID& folder, const wchar_t* sub, char* out, u32 cap) {
    wchar_t base[WPATH_MAX], dir[WPATH_MAX];
    if (!known_folder(folder, base, WPATH_MAX)) return false;
    if (_snwprintf_s(dir, WPATH_MAX, _TRUNCATE, L"%s\\%s", base, sub) < 0) return false;
    return git_bash_in(dir, out, cap);
}

// %var%\sub as the Git directory (env_locations).
static bool git_bash_from_env(const wchar_t* var, const wchar_t* sub, char* out, u32 cap) {
    wchar_t base[WPATH_MAX], dir[WPATH_MAX];
    const DWORD n = GetEnvironmentVariableW(var, base, WPATH_MAX);
    if (n == 0 || n >= WPATH_MAX) return false;
    if (_snwprintf_s(dir, WPATH_MAX, _TRUNCATE, L"%s\\%s", base, sub) < 0) return false;
    return git_bash_in(dir, out, cap);
}

bool shell_find_git_bash(char* out, u32 cap, bool* per_user, bool env_locations) {
    if (cap) out[0] = 0;
    if (per_user) *per_user = false;
    if (env_locations) {
        if (git_bash_from_registry(HKEY_LOCAL_MACHINE, out, cap)) return true;
        if (git_bash_from_registry(HKEY_CURRENT_USER, out, cap)) {
            if (per_user) *per_user = true;
            return true;
        }
        if (git_bash_from_env(L"ProgramFiles", L"Git", out, cap) || git_bash_from_env(L"ProgramW6432", L"Git", out, cap))
            return true;
        if (git_bash_from_env(L"LocalAppData", L"Programs\\Git", out, cap)) {
            if (per_user) *per_user = true;
            return true;
        }
        return false;
    }
    if (git_bash_from_registry(HKEY_LOCAL_MACHINE, out, cap) || git_bash_in_known(PROGRAM_FILES, L"Git", out, cap))
        return true;
    if (git_bash_from_registry(HKEY_CURRENT_USER, out, cap) ||
        git_bash_in_known(LOCAL_APP_DATA, L"Programs\\Git", out, cap)) {
        if (per_user) *per_user = true;
        return true;
    }
    return false;
}

// Version directories under <Program Files>\PowerShell: "7", "7-preview", "6". Higher major wins; on a tie a
// release beats a preview.
static i32 pwsh_dir_rank(const wchar_t* name) {
    i32 major = 0, digits = 0;
    for (; *name >= L'0' && *name <= L'9' && digits < 6; ++name, ++digits) major = major * 10 + (*name - L'0');
    if (!digits) return -1;
    return major * 2 + (*name == 0 ? 1 : 0);
}

// Under <Program Files>\PowerShell (the known folder; env_locations: %ProgramFiles%).
static bool pwsh_in_program_files(char* out, u32 cap, bool env_locations) {
    wchar_t base[WPATH_MAX], pattern[WPATH_MAX], best[WPATH_MAX] = {};
    if (env_locations) {
        const DWORD n = GetEnvironmentVariableW(L"ProgramFiles", base, WPATH_MAX);
        if (n == 0 || n >= WPATH_MAX) return false;
    } else if (!known_folder(PROGRAM_FILES, base, WPATH_MAX)) {
        return false;
    }
    if (_snwprintf_s(pattern, WPATH_MAX, _TRUNCATE, L"%s\\PowerShell\\*", base) < 0) return false;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW(pattern, FindExInfoBasic, &fd, FindExSearchLimitToDirectories, nullptr, 0);
    if (h == INVALID_HANDLE_VALUE) return false;
    i32 best_rank = -1;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        const i32 rank = pwsh_dir_rank(fd.cFileName);
        if (rank <= best_rank) continue;
        wchar_t exe[WPATH_MAX];
        if (_snwprintf_s(exe, WPATH_MAX, _TRUNCATE, L"%s\\PowerShell\\%s\\pwsh.exe", base, fd.cFileName) < 0) continue;
        if (!file_exists_w(exe)) continue;
        best_rank = rank;
        wcsncpy_s(best, exe, _TRUNCATE);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return best_rank >= 0 && utf8_from_wide(out, cap, best) > 0;
}

static bool is_absolute_w(const wchar_t* p) {
    const bool sep0 = p[0] == L'\\' || p[0] == L'/';
    if (sep0) return p[1] == L'\\' || p[1] == L'/';
    const bool letter = (p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z');
    return letter && p[1] == L':' && (p[2] == L'\\' || p[2] == L'/');
}

// `path` lies inside `dir` (case-insensitive prefix + separator).
static bool is_under(const wchar_t* path, const wchar_t* dir) {
    const size_t n = wcslen(dir);
    return n && _wcsnicmp(path, dir, n) == 0 && (path[n] == L'\\' || dir[n - 1] == L'\\');
}

bool shell_find_on_path(const char* name, char* out, u32 cap, bool* per_user) {
    if (cap) out[0] = 0;
    if (per_user) *per_user = false;
    wchar_t wname[256];
    if (!wide_from_utf8(wname, ARRAY_COUNT(wname), name)) return false;
    constexpr u32 ENV_MAX = 32767;
    wchar_t* path = (wchar_t*)malloc(ENV_MAX * sizeof(wchar_t));
    if (!path) return false;
    bool ok = false;
    const DWORD n = GetEnvironmentVariableW(L"PATH", path, ENV_MAX);
    if (n > 0 && n < ENV_MAX) {
        for (wchar_t* p = path; *p && !ok;) {
            wchar_t* end = wcschr(p, L';');
            if (end) *end = 0;
            wchar_t* dir = p;
            p = end ? end + 1 : p + wcslen(p);
            size_t len = wcslen(dir);
            if (len >= 2 && dir[0] == L'"' && dir[len - 1] == L'"') {
                dir[len - 1] = 0;
                ++dir;
                len -= 2;
            }
            if (!len || !is_absolute_w(dir)) continue;
            wchar_t exe[WPATH_MAX];
            const wchar_t* sep = dir[len - 1] == L'\\' || dir[len - 1] == L'/' ? L"" : L"\\";
            if (_snwprintf_s(exe, WPATH_MAX, _TRUNCATE, L"%s%s%s", dir, sep, wname) < 0 || !file_exists_w(exe)) continue;
            if (!utf8_from_wide(out, cap, exe)) continue;
            ok = true;
            // Machine-wide when it lives in Program Files or the Windows directory; else (WindowsApps alias, scoop,
            // a user PATH entry) per-user. Compared on the normalized path: a PATH entry such as
            // "C:\Program Files\..\Users\me\bin" must not pass for Program Files.
            wchar_t full[WPATH_MAX], pf[WPATH_MAX], win[WPATH_MAX];
            const DWORD fn = GetFullPathNameW(exe, WPATH_MAX, full, nullptr);
            const UINT wn = GetSystemWindowsDirectoryW(win, WPATH_MAX);
            const bool machine = fn > 0 && fn < WPATH_MAX &&
                                 ((known_folder(PROGRAM_FILES, pf, WPATH_MAX) && is_under(full, pf)) ||
                                  (wn > 0 && wn < WPATH_MAX && is_under(full, win)));
            if (per_user) *per_user = !machine;
        }
    }
    free(path);
    return ok;
}

// SearchPathW over %PATH% (env_locations): only the PATH directories, but relative entries resolve against the current
// directory.
static bool pwsh_search_path(char* out, u32 cap) {
    constexpr u32 ENV_MAX = 32767;
    wchar_t* path = (wchar_t*)malloc(ENV_MAX * sizeof(wchar_t));
    if (!path) return false;
    bool ok = false;
    const DWORD n = GetEnvironmentVariableW(L"PATH", path, ENV_MAX);
    if (n > 0 && n < ENV_MAX) {
        wchar_t found[WPATH_MAX];
        const DWORD m = SearchPathW(path, L"pwsh.exe", nullptr, WPATH_MAX, found, nullptr);
        ok = m > 0 && m < WPATH_MAX && utf8_from_wide(out, cap, found) > 0;
    }
    free(path);
    return ok;
}

bool shell_find_pwsh(char* out, u32 cap, bool* per_user, bool env_locations) {
    if (cap) out[0] = 0;
    if (per_user) *per_user = false;
    if (pwsh_in_program_files(out, cap, env_locations)) return true;
    return env_locations ? pwsh_search_path(out, cap) : shell_find_on_path("pwsh.exe", out, cap, per_user);
}
