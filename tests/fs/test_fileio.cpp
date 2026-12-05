// File helpers (zc/fileio.h): multi-acc-ade's file_io / fsutil tests, sane-win-term's atomic save and set-aside
// tests, long paths.
#include "zc/test.h"
#include "zc/fileio.h"
#include "zc/str.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool write_raw(const char* path8, const void* data, u32 len) {
    wchar_t w[PATH_CAP];
    if (!path_wide_long(path8, w, PATH_CAP)) return false;
    HANDLE f = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    const bool ok = file_write_all(f, data, len);
    CloseHandle(f);
    return ok;
}

static bool content_is(const char* path8, const char* want) {
    u32 len = 0;
    char* t = file_read_all(path8, 1 * MiB, &len);
    const bool ok = t && len == strlen(want) && !strcmp(t, want);
    free(t);
    return ok;
}

// Entries in the folder of `path8` whose names start with its file name + `suffix` ("*" = any); deleted when `remove`.
static u32 count_siblings(const char* path8, const char* suffix, bool remove) {
    char pattern[PATH_CAP], dir[PATH_CAP];
    snprintf(pattern, sizeof(pattern), "%s%s*", path8, suffix);
    path_dir_of(dir, sizeof(dir), path8);
    wchar_t w[PATH_CAP];
    if (!path_wide_long(pattern, w, PATH_CAP)) return 0;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(w, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    u32 n = 0;
    do {
        ++n;
        if (remove) {
            char name[MAX_PATH * 3], full[PATH_CAP];
            utf8_from_wide(name, sizeof(name), fd.cFileName);
            path_join(full, sizeof(full), dir, name);
            file_delete(full);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

TEST(test_file_io, "fs: file helpers (atomic write, torn-line append, path helpers)") {
    char dir[PATH_CAP], f[PATH_CAP];
    test_temp_path8("fileio", dir, sizeof(dir));
    path_join(f, sizeof(f), dir, "deep\\er\\x.txt");
    CHECK(file_write_atomic(f, "abc", 3));
    CHECK(file_write_atomic(f, "hello", 5));
    u32 len = 0;
    char* t = file_read_all(f, 100, &len);
    CHECK(t && len == 5 && !strcmp(t, "hello"));
    free(t);
    CHECK(!file_read_all(f, 4, &len) && len == 0);   // over the limit
    CHECK(file_append_line(f, "line\n", 5, true));  // "hello" had no newline: one is added first
    CHECK(content_is(f, "hello\nline\n"));
    CHECK(file_append_line(f, "more\n", 5, false));
    CHECK(content_is(f, "hello\nline\nmore\n"));
    char head[4];
    CHECK(file_read_head(f, head, sizeof(head)) == 3 && !strcmp(head, "hel"));
    CHECK(file_read_head(f, head, 0) == ~0u);
    u64 ms = 0;
    CHECK(file_mtime_ms(f, &ms) && ms > 1700000000000ull);
    CHECK(file_set_mtime_ms(f, 1600000000123ull) && file_mtime_ms(f, &ms) && ms == 1600000000123ull);
    CHECK(file_delete(f) && !path_is_file(f) && !file_read_all(f, 100, &len));
    CHECK(file_read_head(f, head, sizeof(head)) == ~0u);
    CHECK(!file_delete(f) && !file_mtime_ms(f, &ms));
    // Appending creates the file and its folders.
    path_join(f, sizeof(f), dir, "log\\a.log");
    CHECK(file_append_line(f, "x\n", 2, false) && content_is(f, "x\n"));
    char d2[PATH_CAP];
    path_dir_of(d2, sizeof(d2), "C:\\a\\b.ini");
    CHECK(!strcmp(d2, "C:\\a"));
    path_dir_of(d2, sizeof(d2), "C:\\b.ini");
    CHECK(!strcmp(d2, "C:\\"));
    path_dir_of(d2, sizeof(d2), "C:/a/b.ini");
    CHECK(!strcmp(d2, "C:/a"));
    path_dir_of(d2, sizeof(d2), "b.ini");
    CHECK(!d2[0]);
    char tiny[8];
    CHECK(!path_join(tiny, sizeof(tiny), "C:\\dir", "name") && !tiny[0]);
    CHECK(path_join(tiny, sizeof(tiny), "C:\\", "ab") && !strcmp(tiny, "C:\\ab"));
    CHECK(path_join(tiny, sizeof(tiny), "", "ab") && !strcmp(tiny, "ab"));
    CHECK(!file_read_all("", 10, &len) && !file_read_all(nullptr, 10, nullptr));
    CHECK(!file_write_atomic("", "x", 1));
}

TEST(test_dirs, "fs: dir_create_all / fs_mkdirs") {
    char dir[PATH_CAP], d[PATH_CAP], f[PATH_CAP], err[256];
    test_temp_path8("dirs", dir, sizeof(dir));
    path_join(d, sizeof(d), dir, "a\\b/c\\d");
    CHECK(dir_create_all(d) && path_is_dir(d));
    CHECK(dir_create_all(d));
    path_join(f, sizeof(f), dir, "file");
    CHECK(write_raw(f, "x", 1));
    CHECK(!dir_create_all(f));
    path_join(d, sizeof(d), f, "sub");
    CHECK(!dir_create_all(d));
    // fs_mkdirs: '\' only, absolute paths (fs_wide).
    path_join(d, sizeof(d), dir, "m\\n\\o");
    CHECKF(fs_mkdirs(d, err, sizeof(err)) && path_is_dir(d), "%s", err);
    CHECK(fs_mkdirs(d, err, sizeof(err)));
    err[0] = 0;
    CHECK(!fs_mkdirs(f, err, sizeof(err)) && strstr(err, "exists and is not a directory"));
    path_join(d, sizeof(d), f, "sub");
    err[0] = 0;
    CHECK(!fs_mkdirs(d, err, sizeof(err)) && err[0]);
    CHECK(!dir_create_all("") && !dir_create_all(nullptr));
}

TEST(test_fs_wide, "fs: fs_wide / path_wide_long conversions") {
    wchar_t w[300];
    CHECK(fs_wide("C:\\x", w, 300) && !wcscmp(w, L"\\\\?\\C:\\x"));
    CHECK(fs_wide("\\\\srv\\share\\x", w, 300) && !wcscmp(w, L"\\\\?\\UNC\\srv\\share\\x"));
    CHECK(!fs_wide("C:\\x", w, 15) && !fs_wide("", w, 300) && !fs_wide(nullptr, w, 300));
    CHECK(!fs_wide("C:\\0123456789", w, 16));
    CHECK(path_wide_long("C:/a/../b", w, 300) && !wcscmp(w, L"C:/a/../b"));     // short: as is
    CHECK(!path_wide_long("", w, 300) && !path_wide_long("C:\\x", w, 3) && w[0] == 0);
    CHECK(!path_wide_long("C:\\\xFF", w, 300));         // invalid UTF-8
    char longp[600];
    str_copy(longp, sizeof(longp), "C:/zc-x/");
    for (u32 i = 0; i < 30; ++i) str_append(longp, sizeof(longp), "0123456789/");
    str_append(longp, sizeof(longp), "../file.txt");
    wchar_t lw[700];
    CHECK(path_wide_long(longp, lw, 700));
    CHECK(!wcsncmp(lw, L"\\\\?\\C:\\zc-x\\0123456789\\", 22) && !wcsstr(lw, L"/") && !wcsstr(lw, L".."));
    const size_t ln = wcslen(lw);
    CHECK(!wcscmp(lw + ln - 19, L"0123456789\\file.txt"));
    char unc[600] = "\\\\srv\\share\\";
    for (u32 i = 0; i < 30; ++i) str_append(unc, sizeof(unc), "0123456789\\");
    CHECK(path_wide_long(unc, lw, 700) && !wcsncmp(lw, L"\\\\?\\UNC\\srv\\share\\", 18));
    char dev[600] = "\\\\?\\C:\\";
    for (u32 i = 0; i < 30; ++i) str_append(dev, sizeof(dev), "0123456789\\");
    CHECK(path_wide_long(dev, lw, 700) && !wcsncmp(lw, L"\\\\?\\C:\\0123456789", 17));
    CHECK(!path_wide_long(longp, lw, 100));
}

TEST(test_long_paths, "fs: file helpers work beyond MAX_PATH") {
    char dir[PATH_CAP], deep[PATH_CAP], f[PATH_CAP];
    test_temp_path8("long", dir, sizeof(dir));
    str_copy(deep, sizeof(deep), dir);
    for (u32 i = 0; i < 12; ++i) str_append(deep, sizeof(deep), "\\abcdefghijklmnopqrstuvwxyz");
    CHECK(strlen(deep) > MAX_PATH);
    CHECK(dir_create_all(deep));
    path_join(f, sizeof(f), deep, "x.txt");
    CHECK(file_write_atomic(f, "long", 4) && content_is(f, "long"));
    CHECK(file_write_atomic(f, "longer", 6) && content_is(f, "longer"));
    CHECK(file_append_line(f, "!", 1, true) && content_is(f, "longer\n!"));
    u64 ms;
    CHECK(file_mtime_ms(f, &ms));
    char err[256];
    CHECKF(fs_write_atomic(f, "fs", 2, err, sizeof(err)), "%s", err);
    CHECK(content_is(f, "fs"));
    CHECK(file_delete(f));
}

TEST(test_fs_write_atomic, "fs: fs_write_atomic creates folders, keeps names literal (no Win32 normalization)") {
    char dir[PATH_CAP], f[PATH_CAP], err[256];
    test_temp_path8("fsw", dir, sizeof(dir));
    path_join(f, sizeof(f), dir, "a\\b\\c.txt");
    CHECKF(fs_write_atomic(f, "abc", 3, err, sizeof(err)), "%s", err);
    CHECK(content_is(f, "abc"));
    // "x." is a literal name through fs_wide; the normalizing path sees "x".
    path_join(f, sizeof(f), dir, "trail.");
    CHECKF(fs_write_atomic(f, "dot", 3, err, sizeof(err)), "%s", err);
    wchar_t w[PATH_CAP];
    CHECK(fs_wide(f, w, PATH_CAP) && GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES);
    path_join(f, sizeof(f), dir, "trail");
    CHECK(!path_is_file(f));
    CHECK(DeleteFileW(w));
    // A file in the way of the folder.
    path_join(f, sizeof(f), dir, "a\\b\\c.txt\\d.txt");
    err[0] = 0;
    CHECK(!fs_write_atomic(f, "x", 1, err, sizeof(err)) && strstr(err, "exists and is not a directory"));
}

TEST(test_atomic_flags, "fs: atomic write keeps attributes with ReplaceFileW, overwrite fallback, errors") {
    char dir[PATH_CAP], f[PATH_CAP], err[256];
    test_temp_path8("atomic", dir, sizeof(dir));
    path_join(f, sizeof(f), dir, "t.txt");
    wchar_t w[PATH_CAP];
    CHECK(path_wide_long(f, w, PATH_CAP));
    // ReplaceFileW keeps the target's attributes; a plain rename takes the temp file's.
    // Retry briefly in case a transient AV scanner lock causes ReplaceFileW to fall back to MoveFileExW.
    CHECK(file_write_atomic_ex(f, "one", 3, ATOMIC_DEFAULT, err, sizeof(err)));
    bool kept_hidden = false;
    for (u32 attempt = 0; attempt < 5 && !kept_hidden; ++attempt) {
        if (attempt) Sleep(20 * attempt);
        CHECK(SetFileAttributesW(w, FILE_ATTRIBUTE_HIDDEN));
        CHECKF(file_write_atomic_ex(f, "two", 3, ATOMIC_DEFAULT | ATOMIC_REPLACE_KEEP_ACL, err, sizeof(err)), "%s", err);
        kept_hidden = content_is(f, "two") && (GetFileAttributesW(w) & FILE_ATTRIBUTE_HIDDEN) != 0;
    }
    CHECK(kept_hidden);
    CHECK(file_write_atomic_ex(f, "three", 5, ATOMIC_DEFAULT, err, sizeof(err)));
    CHECK(content_is(f, "three") && !(GetFileAttributesW(w) & FILE_ATTRIBUTE_HIDDEN));
    // KEEP_ACL on a new file: the plain rename.
    char g[PATH_CAP];
    path_join(g, sizeof(g), dir, "new\\g.txt");
    CHECK(file_write_atomic_ex(g, "g", 1, ATOMIC_DEFAULT | ATOMIC_REPLACE_KEEP_ACL, err, sizeof(err)) && content_is(g, "g"));
    // Without ATOMIC_CREATE_DIRS a missing folder is an error with a message.
    path_join(g, sizeof(g), dir, "missing\\g.txt");
    err[0] = 0;
    CHECK(!file_write_atomic_ex(g, "g", 1, ATOMIC_FLUSH, err, sizeof(err)) && strstr(err, "path not found"));
    // Target held open without FILE_SHARE_DELETE: the rename fails; the fallback overwrites in place.
    HANDLE hold = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(hold != INVALID_HANDLE_VALUE);
    err[0] = 0;
    CHECK(!file_write_atomic_ex(f, "four", 4, ATOMIC_DEFAULT, err, sizeof(err)) && err[0]);
    CHECK(content_is(f, "three"));
    CHECKF(file_write_atomic_ex(f, "four", 4, ATOMIC_DEFAULT | ATOMIC_OVERWRITE_FALLBACK, err, sizeof(err)), "%s", err);
    CHECK(content_is(f, "four"));
    CloseHandle(hold);
    CHECK(count_siblings(f, ".*.tmp", false) == 0);      // no temp files left
    // The write loop on a handle.
    HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    char big[100000];
    memset(big, 'z', sizeof(big));
    CHECK(h != INVALID_HANDLE_VALUE && file_write_all(h, big, sizeof(big)) && file_write_all(h, big, 0));
    CloseHandle(h);
    u32 len = 0;
    char* t = file_read_all(f, 1 * MiB, &len);
    CHECK(t && len == sizeof(big));
    free(t);
}

namespace {
struct ReleaseLater {
    HANDLE ready;
    HANDLE hold;
};
}  // namespace

static DWORD WINAPI release_later(void* p) {
    ReleaseLater* rl = (ReleaseLater*)p;
    SetEvent(rl->ready);
    Sleep(30);
    CloseHandle(rl->hold);
    return 0;
}

TEST(test_atomic_held_target, "fs: atomic write waits for a target held for a moment (virus scanner, indexer)") {
    char dir[PATH_CAP], f[PATH_CAP], err[256];
    test_temp_path8("atomic_held", dir, sizeof(dir));
    path_join(f, sizeof(f), dir, "t.txt");
    wchar_t w[PATH_CAP];
    CHECK(path_wide_long(f, w, PATH_CAP));
    CHECK(file_write_atomic_ex(f, "one", 3, ATOMIC_DEFAULT, err, sizeof(err)));
    // Held without FILE_SHARE_DELETE: ATOMIC_NO_RETRY fails at once (well below the ~511 ms retry loop).
    HANDLE hold = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(hold != INVALID_HANDLE_VALUE);
    const u64 t0 = GetTickCount64();
    CHECK(!file_write_atomic_ex(f, "two", 3, ATOMIC_NO_RETRY, err, sizeof(err)) && err[0]);
    CHECK(GetTickCount64() - t0 < 400);
    CHECK(content_is(f, "one"));
    // Released 30 ms later: the retried rename goes through.
    ReleaseLater rl = { CreateEventW(nullptr, TRUE, FALSE, nullptr), hold };
    HANDLE th = CreateThread(nullptr, 0, release_later, &rl, 0, nullptr);
    CHECK(th != nullptr);
    if (th) WaitForSingleObject(rl.ready, 10000);
    else CloseHandle(hold);
    CHECKF(file_write_atomic_ex(f, "two", 3, ATOMIC_DEFAULT, err, sizeof(err)), "%s", err);
    CHECK(content_is(f, "two"));
    if (th) {
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }
    CloseHandle(rl.ready);
    CHECK(count_siblings(f, ".*.tmp", false) == 0);
}

TEST(test_atomic_planted_temp, "fs: atomic write never follows or clobbers a planted temp file") {
    char dir[PATH_CAP], path[PATH_CAP], tmp[PATH_CAP], target[PATH_CAP];
    test_temp_path8("plant", dir, sizeof(dir));
    CHECK(dir_create_all(dir));
    path_join(path, sizeof(path), dir, "app.ini");
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    path_join(target, sizeof(target), dir, "..\\plant-target.txt");
    // The old fixed temp name as a regular file: left alone.
    CHECK(write_raw(tmp, "keep", 4));
    CHECK(file_write_atomic(path, "data", 4) && content_is(path, "data"));
    CHECK(content_is(tmp, "keep"));
    file_delete(tmp);
    wchar_t wtmp[PATH_CAP], wtarget[PATH_CAP];
    CHECK(path_wide_long(tmp, wtmp, PATH_CAP) && path_wide_long(target, wtarget, PATH_CAP));
    CHECK(write_raw(target, "target", 6));
    // ... as a symlink to another file (needs Developer Mode or the privilege; skipped otherwise): not followed.
    if (CreateSymbolicLinkW(wtmp, wtarget, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        CHECK(file_write_atomic(path, "data2", 5) && content_is(path, "data2"));
        CHECK(content_is(target, "target"));
        DeleteFileW(wtmp);
    } else if (g_verbose) {
        printf("    (symlink part skipped: error %lu)\n", GetLastError());
    }
    // ... as a hard link to another file (no privilege needed): the other file isn't truncated.
    CHECKF(CreateHardLinkW(wtmp, wtarget, nullptr), "CreateHardLinkW: error %lu", GetLastError());
    CHECK(file_write_atomic(path, "data3", 5) && content_is(path, "data3"));
    CHECK(content_is(target, "target"));
    DeleteFileW(wtmp);
    CHECK(count_siblings(path, ".*.tmp", false) == 0);
    file_delete(target);
}

TEST(test_fs_error, "fs: fs_error messages") {
    char err[128];
    fs_error(err, sizeof(err), "x.txt", ERROR_ACCESS_DENIED);
    CHECK(!strcmp(err, "x.txt: access denied"));
    fs_error(err, sizeof(err), "x.txt", ERROR_FILE_NOT_FOUND);
    CHECK(!strcmp(err, "x.txt: file not found"));
    fs_error(err, sizeof(err), "x.txt", ERROR_HANDLE_EOF);
    CHECK(!strncmp(err, "x.txt: ", 7) && strlen(err) > 8 && err[strlen(err) - 1] != '.' && err[strlen(err) - 1] != '\n');
    fs_error(err, sizeof(err), "x", 0xE0001234u);
    CHECK(!strcmp(err, "x: error 3758101044"));
    fs_error(nullptr, 0, "x", 5);
}

static bool reject_x(const char* data, u32 len, char* why, u32 cap, void* user) {
    ++*(u32*)user;
    return !(len && data[0] == 'x');
}

TEST(test_set_aside, "fs: an unreadable file is moved aside, never overwritten") {
    char dir[PATH_CAP], path[PATH_CAP];
    test_temp_path8("aside", dir, sizeof(dir));
    CHECK(dir_create_all(dir));
    path_join(path, sizeof(path), dir, "bad.ini");
    FileLoad l;
    // Missing: nothing to do.
    CHECK(file_load_or_set_aside(path, 1 * MiB, file_check_text, nullptr, &l) == FILE_LOAD_MISSING && !l.data);
    char nested[PATH_CAP];
    path_join(nested, sizeof(nested), dir, "nope\\x.ini");
    CHECK(file_load_or_set_aside(nested, 1 * MiB, nullptr, nullptr, &l) == FILE_LOAD_MISSING);
    // A folder: left alone.
    CHECK(file_load_or_set_aside(dir, 1 * MiB, nullptr, nullptr, &l) == FILE_LOAD_NOT_FILE);
    // Readable: the data.
    CHECK(write_raw(path, "[S]\nk=1\n", 8));
    CHECK(file_load_or_set_aside(path, 1 * MiB, file_check_text, nullptr, &l) == FILE_LOAD_OK);
    CHECK(l.data && l.len == 8 && !strcmp(l.data, "[S]\nk=1\n") && !l.reason[0]);
    free(l.data);
    // Oversized: moved to bad.ini.bad-<stamp>.
    wchar_t w[PATH_CAP];
    CHECK(path_wide_long(path, w, PATH_CAP));
    HANDLE f = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(f != INVALID_HANDLE_VALUE);
    LARGE_INTEGER size;
    size.QuadPart = 2 * MiB;
    SetFilePointerEx(f, size, nullptr, FILE_BEGIN);
    SetEndOfFile(f);
    CloseHandle(f);
    CHECK(file_load_or_set_aside(path, 1 * MiB, file_check_text, nullptr, &l) == FILE_LOAD_SET_ASIDE && !l.data);
    CHECK(!strcmp(l.reason, "larger than 1 MiB") && strstr(l.moved_to, "bad.ini.bad-") && path_is_file(l.moved_to));
    CHECK(!path_is_file(path) && count_siblings(path, ".bad-", false) == 1);
    CHECK(write_raw(path, "y", 1));
    CHECK(file_load_or_set_aside(path, 100, nullptr, nullptr, &l) == FILE_LOAD_OK);
    free(l.data);
    CHECK(file_load_or_set_aside(path, 0, nullptr, nullptr, &l) == FILE_LOAD_SET_ASIDE && !strcmp(l.reason, "larger than 0 bytes"));
    // Same second: a "-2" suffix, never replacing the first.
    CHECK(count_siblings(path, ".bad-", true) == 2);
    // UTF-16 (NUL bytes): rejected by the text check.
    const wchar_t utf16[] = L"\xFEFF[General]\r\n";
    CHECK(write_raw(path, utf16, sizeof(utf16) - sizeof(wchar_t)));
    CHECK(file_load_or_set_aside(path, 1 * MiB, file_check_text, nullptr, &l) == FILE_LOAD_SET_ASIDE);
    CHECK(!strcmp(l.reason, "not a UTF-8 text file") && count_siblings(path, ".bad-", true) == 1);
    // A custom check without a reason.
    u32 calls = 0;
    CHECK(write_raw(path, "xx", 2));
    CHECK(file_load_or_set_aside(path, 1 * MiB, reject_x, &calls, &l) == FILE_LOAD_SET_ASIDE && calls == 1 && l.reason[0]);
    CHECK(count_siblings(path, ".bad-", true) == 1);
    // Can't be opened nor moved (held open without sharing): stuck, the file stays as it is.
    CHECK(write_raw(path, "[S]\n", 4));
    HANDLE hold = CreateFileW(w, GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(hold != INVALID_HANDLE_VALUE);
    CHECK(file_load_or_set_aside(path, 1 * MiB, nullptr, nullptr, &l) == FILE_LOAD_STUCK);
    CHECK(!strncmp(l.reason, "error 32 opening it", 19) && !l.moved_to[0]);
    CloseHandle(hold);
    CHECK(content_is(path, "[S]\n") && count_siblings(path, ".bad-", false) == 0);
    // Direct set-aside.
    char moved[PATH_CAP];
    CHECK(file_set_aside(path, moved, sizeof(moved)) && path_is_file(moved) && !path_is_file(path));
    CHECK(!file_set_aside(path, moved, sizeof(moved)) && !moved[0]);
    CHECK(count_siblings(path, ".bad-", true) == 1);
}

TEST(test_fs_mkdirs_deep, "fs: fs_mkdirs creates deeply nested folders without recursion") {
    char dir[PATH_CAP], d[PATH_CAP], err[256];
    test_temp_path8("mkdeep", dir, sizeof(dir));
    str_copy(d, sizeof(d), dir);
    // 400 levels: a recursive version with PATH_CAP + 4096-unit buffers per frame overflows a 1 MiB stack.
    for (u32 i = 0; i < 400 && strlen(d) + 3 < sizeof(d); ++i) str_append(d, sizeof(d), "\\a");
    CHECKF(fs_mkdirs(d, err, sizeof(err)), "%s", err);
    wchar_t w[PATH_CAP + 16];
    const DWORD a = fs_wide(d, w, ARRAY_COUNT(w)) ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
    CHECK(a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY));
    CHECK(fs_mkdirs(d, err, sizeof(err)));
    // An existing file in the middle is named in the error.
    char f[PATH_CAP], sub[PATH_CAP];
    path_join(f, sizeof(f), dir, "file");
    CHECK(write_raw(f, "x", 1));
    path_join(sub, sizeof(sub), f, "b\\c\\d");
    err[0] = 0;
    CHECK(!fs_mkdirs(sub, err, sizeof(err)) && strstr(err, "file: exists and is not a directory"));
    CHECK(!fs_mkdirs("", err, sizeof(err)) && strstr(err, "invalid path"));
}

TEST(test_fs_path_bounds, "fs: path helpers never act on a cut or invalid path") {
    char small[12] = "x";
    path_dir_of(small, sizeof(small), "C:\\abc\\def\\x.ini");     // doesn't fit: no folder, not "C:\abc"
    CHECK(!small[0]);
    path_dir_of(small, sizeof(small), "C:\\a\\b.ini");
    CHECK(!strcmp(small, "C:\\a"));
    wchar_t w[300] = L"x";
    CHECK(!fs_wide("C:\\\xFF" "x", w, 300) && w[0] == 0);     // invalid UTF-8
    CHECK(!fs_wide("C:\\0123456789", w, 16) && w[0] == 0);
}

TEST(test_atomic_fallback_no_follow, "fs: the in-place fallback never writes through a link or into a hidden file") {
    char dir[PATH_CAP], f[PATH_CAP], target[PATH_CAP], lnk[PATH_CAP], err[256];
    test_temp_path8("nofollow", dir, sizeof(dir));
    CHECK(dir_create_all(dir));
    path_join(target, sizeof(target), dir, "target.txt");
    path_join(lnk, sizeof(lnk), dir, "lnk.txt");
    CHECK(write_raw(target, "target", 6));
    wchar_t wlnk[PATH_CAP], wtarget[PATH_CAP];
    CHECK(path_wide_long(lnk, wlnk, PATH_CAP) && path_wide_long(target, wtarget, PATH_CAP));
    // A directory-type symlink to a file: the rename can't replace it; the fallback must not follow it.
    if (CreateSymbolicLinkW(wlnk, wtarget, SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        file_write_atomic_ex(lnk, "evil", 4, ATOMIC_DEFAULT | ATOMIC_OVERWRITE_FALLBACK, err, sizeof(err));
        CHECK(content_is(target, "target"));
        if (!RemoveDirectoryW(wlnk)) DeleteFileW(wlnk);
    } else if (g_verbose) {
        printf("    (symlink part skipped: error %lu)\n", GetLastError());
    }
    // A hidden target held open without FILE_SHARE_DELETE: refused, as CREATE_ALWAYS + FILE_ATTRIBUTE_NORMAL did.
    path_join(f, sizeof(f), dir, "hidden.txt");
    CHECK(write_raw(f, "old", 3));
    wchar_t w[PATH_CAP];
    CHECK(path_wide_long(f, w, PATH_CAP) && SetFileAttributesW(w, FILE_ATTRIBUTE_HIDDEN));
    HANDLE hold = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(hold != INVALID_HANDLE_VALUE);
    err[0] = 0;
    CHECK(!file_write_atomic_ex(f, "new", 3, ATOMIC_DEFAULT | ATOMIC_OVERWRITE_FALLBACK, err, sizeof(err)) && err[0]);
    CloseHandle(hold);
    CHECK(content_is(f, "old"));
    SetFileAttributesW(w, FILE_ATTRIBUTE_NORMAL);
    CHECK(count_siblings(f, ".*.tmp", false) == 0);
    file_delete(f);
    file_delete(target);
}
