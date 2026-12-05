// More fs tests: read-all edge cases (empty, caps, locked / shared files), atomic write (read-only targets, folders in
// the way, long and unicode paths, error texts), mkdir -p forms, path helpers at exact capacities, set-aside,
// path safety corner cases, app folders through parameters only, file trust ACL / Zone.Identifier variants.
#include "zc/test.h"
#include "zc/appdirs.h"
#include "zc/fileio.h"
#include "zc/filetrust.h"
#include "zc/pathsafe.h"
#include "zc/str.h"
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

// Attributes of any path (long ones too), INVALID_FILE_ATTRIBUTES when missing.
DWORD attrs_of(const char* path8) {
    wchar_t w[4096];
    return path_wide_long(path8, w, ARRAY_COUNT(w)) ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
}
bool is_dir(const char* p) {
    const DWORD a = attrs_of(p);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}
bool is_file(const char* p) {
    const DWORD a = attrs_of(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool raw_write(const char* path8, const void* data, u32 len) {
    wchar_t w[4096];
    if (!path_wide_long(path8, w, ARRAY_COUNT(w))) return false;
    HANDLE f = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    const bool ok = file_write_all(f, data, len);
    CloseHandle(f);
    return ok;
}

bool holds(const char* path8, const void* data, u32 len) {
    u32 got = 0;
    char* t = file_read_all(path8, 64 * MiB, &got);
    const bool ok = t && got == len && !memcmp(t, data, len) && t[len] == 0;
    free(t);
    return ok;
}
bool holds_str(const char* path8, const char* s) { return holds(path8, s, (u32)strlen(s)); }

bool set_readonly(const char* path8, bool on) {
    wchar_t w[4096];
    return path_wide_long(path8, w, ARRAY_COUNT(w)) &&
           SetFileAttributesW(w, on ? FILE_ATTRIBUTE_READONLY : FILE_ATTRIBUTE_NORMAL);
}

// Files in `dir8` whose names end in ".tmp" (temp files an atomic write left behind).
u32 count_tmp(const char* dir8) {
    char pat[PATH_CAP];
    snprintf(pat, sizeof(pat), "%s\\*.tmp", dir8);
    wchar_t w[4096];
    if (!path_wide_long(pat, w, ARRAY_COUNT(w))) return 0;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(w, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    u32 n = 0;
    do ++n;
    while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

HANDLE open_w(const char* path8, DWORD access, DWORD share) {
    wchar_t w[4096];
    if (!path_wide_long(path8, w, ARRAY_COUNT(w))) return INVALID_HANDLE_VALUE;
    return CreateFileW(w, access, share, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
}

// "<temp>\<name>", created.
void temp_dir(const char* name, char* out, u32 cap) {
    test_temp_path8(name, out, cap);
    dir_create_all(out);
}

}  // namespace

// ---- reading ----

TEST(test_more_read_all_edges, "fs: read-all: empty, exact cap, over cap, missing, folder, binary, invalid path") {
    char dir[PATH_CAP], f[PATH_CAP], sub[PATH_CAP];
    temp_dir("more-read", dir, sizeof(dir));
    path_join(f, sizeof(f), dir, "r.bin");
    u32 len = 77;

    // Empty file: an empty, NUL-terminated buffer (not null), also with max 0.
    CHECK(raw_write(f, "", 0));
    char* t = file_read_all(f, 10, &len);
    CHECK(t && len == 0 && t[0] == 0);
    free(t);
    t = file_read_all(f, 0, &len);
    CHECK(t && len == 0);
    free(t);
    t = file_read_all(f, 0, nullptr);       // len may be null
    CHECK(t != nullptr);
    free(t);

    // Exactly at the cap: read; one over: null, len 0.
    char data[100];
    for (u32 i = 0; i < sizeof(data); ++i) data[i] = (char)(i * 7);      // binary, with NUL bytes
    CHECK(raw_write(f, data, sizeof(data)));
    len = 1;
    t = file_read_all(f, 100, &len);
    CHECK(t && len == 100 && !memcmp(t, data, 100) && t[100] == 0);
    free(t);
    len = 1;
    CHECK(!file_read_all(f, 99, &len) && len == 0);
    t = file_read_all(f, ~0ull, &len);      // capped at 4 GiB - 16, not wrapped
    CHECK(t && len == 100);
    free(t);

    // Missing, missing folder, a folder, invalid UTF-8, empty: null.
    path_join(sub, sizeof(sub), dir, "nope.bin");
    len = 5;
    CHECK(!file_read_all(sub, 100, &len) && len == 0);
    path_join(sub, sizeof(sub), dir, "nodir\\x.bin");
    CHECK(!file_read_all(sub, 100, &len));
    CHECK(!file_read_all(dir, 100, &len) && len == 0);
    char bad[PATH_CAP];
    snprintf(bad, sizeof(bad), "%s\\\xC3(.bin", dir);
    CHECK(!file_read_all(bad, 100, &len));
    CHECK(!file_read_all("", 100, &len));

    // file_read_head: cap 1 reads nothing; a bigger cap than the file reads all; errors are ~0u.
    char head[256];
    memset(head, 'G', sizeof(head));
    CHECK(file_read_head(f, head, 1) == 0 && head[0] == 0 && head[1] == 'G');
    CHECK(file_read_head(f, head, sizeof(head)) == 100 && !memcmp(head, data, 100) && head[100] == 0);
    memset(head, 'G', sizeof(head));
    CHECK(file_read_head(f, head, 11) == 10 && !memcmp(head, data, 10) && head[10] == 0 && head[11] == 'G');
    CHECK(raw_write(f, "", 0) && file_read_head(f, head, sizeof(head)) == 0 && head[0] == 0);
    CHECK(file_read_head(dir, head, sizeof(head)) == ~0u && head[0] == 0);
    CHECK(file_read_head(sub, head, sizeof(head)) == ~0u);
    CHECK(file_read_head(nullptr, head, sizeof(head)) == ~0u);
    file_delete(f);
}

TEST(test_more_read_shared_locked, "fs: read-all: files held open by others, exclusive and byte-range locks") {
    char dir[PATH_CAP], f[PATH_CAP];
    temp_dir("more-lock", dir, sizeof(dir));
    path_join(f, sizeof(f), dir, "held.txt");
    CHECK(raw_write(f, "held data", 9));

    // Another writer that shares reading (a log being written): readable.
    HANDLE h = open_w(f, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(holds_str(f, "held data"));
    char head[32];
    CHECK(file_read_head(f, head, sizeof(head)) == 9);

    // A whole-file exclusive byte-range lock: every read fails, so the file is unreadable (null), never an empty or
    // partial buffer a caller would parse as the contents.
    OVERLAPPED ov = {};
    CHECK(LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, MAXDWORD, MAXDWORD, &ov));
    u32 len = 99;
    char* t = file_read_all(f, 1 * MiB, &len);
    CHECKF(!t && len == 0, "locked file read as %u bytes", len);
    free(t);
    CHECK(file_read_head(f, head, sizeof(head)) == ~0u);
    // ... and file_load_or_set_aside reports a read error; the holder doesn't share delete: stuck, not moved.
    FileLoad l;
    CHECK(file_load_or_set_aside(f, 1 * MiB, nullptr, nullptr, &l) == FILE_LOAD_STUCK);
    CHECK(!strcmp(l.reason, "read error") && !l.data && !l.moved_to[0] && is_file(f));
    ov = {};
    CHECK(UnlockFileEx(h, 0, MAXDWORD, MAXDWORD, &ov));

    // A shared (read) lock doesn't stop reading.
    ov = {};
    CHECK(LockFileEx(h, LOCKFILE_FAIL_IMMEDIATELY, 0, MAXDWORD, MAXDWORD, &ov));
    CHECK(holds_str(f, "held data"));
    ov = {};
    UnlockFileEx(h, 0, MAXDWORD, MAXDWORD, &ov);
    CloseHandle(h);

    // Held open without any sharing: can't be opened at all.
    h = open_w(f, GENERIC_READ, 0);
    CHECK(h != INVALID_HANDLE_VALUE);
    len = 3;
    CHECK(!file_read_all(f, 1 * MiB, &len) && len == 0);
    CHECK(file_read_head(f, head, sizeof(head)) == ~0u);
    CHECK(!file_write_atomic_ex(f, "x", 1, ATOMIC_DEFAULT, nullptr, 0));
    CloseHandle(h);
    CHECK(holds_str(f, "held data"));

    // A reader that shares delete: the rename may still be refused while it is open (Win32 rename semantics), but
    // then the old file is intact and no temp file is left; the in-place fallback gets through.
    h = open_w(f, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    CHECK(h != INVALID_HANDLE_VALUE);
    char err[256] = "";
    if (!file_write_atomic_ex(f, "new", 3, ATOMIC_DEFAULT, err, sizeof(err))) CHECK(holds_str(f, "held data") && count_tmp(dir) == 0);
    CHECKF(file_write_atomic_ex(f, "new2", 4, ATOMIC_DEFAULT | ATOMIC_OVERWRITE_FALLBACK, err, sizeof(err)), "%s", err);
    CloseHandle(h);
    CHECK(holds_str(f, "new2") && count_tmp(dir) == 0);
}

// ---- atomic write ----

TEST(test_more_atomic_targets, "fs: atomic write: overwrite, empty data, read-only target, folder at the target") {
    char dir[PATH_CAP], f[PATH_CAP], err[256];
    temp_dir("more-atomic", dir, sizeof(dir));
    path_join(f, sizeof(f), dir, "t.txt");

    CHECK(file_write_atomic_ex(f, "a longer first version", 22, 0, err, sizeof(err)) && !err[0]);
    CHECK(file_write_atomic_ex(f, "short", 5, ATOMIC_FLUSH, err, sizeof(err)) && holds_str(f, "short"));
    CHECK(file_write_atomic(f, "", 0) && holds(f, "", 0));
    CHECK(file_write_atomic_ex(f, "x", 1, ATOMIC_WRITE_THROUGH, err, sizeof(err)) && holds_str(f, "x"));

    // A read-only target is not replaced by any strategy, and no temp file is left behind.
    CHECK(set_readonly(f, true));
    const u32 strategies[] = { ATOMIC_DEFAULT, ATOMIC_DEFAULT | ATOMIC_REPLACE_KEEP_ACL,
                               ATOMIC_DEFAULT | ATOMIC_OVERWRITE_FALLBACK,
                               ATOMIC_FLUSH | ATOMIC_REPLACE_KEEP_ACL | ATOMIC_OVERWRITE_FALLBACK | ATOMIC_NO_NORMALIZE };
    for (u32 s : strategies) {
        err[0] = 0;
        CHECKF(!file_write_atomic_ex(f, "evil", 4, s, err, sizeof(err)), "flags %x", s);
        CHECKF(!strncmp(err, f, strlen(f)) && strstr(err, ": access denied"), "flags %x: %s", s, err);
        CHECKF(holds_str(f, "x") && count_tmp(dir) == 0, "flags %x", s);
    }
    CHECK(!file_append_line(f, "y", 1, false) && holds_str(f, "x"));
    CHECK(!file_delete(f) && is_file(f));
    CHECK(set_readonly(f, false));
    CHECK(file_write_atomic(f, "ok", 2) && holds_str(f, "ok"));

    // A folder with the target's name: refused by every strategy, the folder stays a folder.
    char d[PATH_CAP];
    path_join(d, sizeof(d), dir, "folder");
    CHECK(dir_create_all(d));
    for (u32 s : strategies) {
        err[0] = 0;
        CHECKF(!file_write_atomic_ex(d, "x", 1, s, err, sizeof(err)) && err[0], "flags %x", s);
        CHECKF(is_dir(d) && count_tmp(dir) == 0, "flags %x", s);
    }
    CHECK(!file_append_line(d, "x", 1, false) && is_dir(d));
    CHECK(!file_delete(d) && is_dir(d));
}

TEST(test_more_atomic_errors, "fs: atomic write: error texts, bounded err, invalid and too-long paths") {
    char dir[PATH_CAP], f[PATH_CAP];
    temp_dir("more-err", dir, sizeof(dir));
    path_join(f, sizeof(f), dir, "missing\\x.txt");

    // The message is cut to cap (NUL-terminated inside it), never written past it.
    char e[64];
    memset(e, 'G', sizeof(e));
    CHECK(!file_write_atomic_ex(f, "x", 1, ATOMIC_FLUSH, e, 16));
    CHECK(strlen(e) == 15 && !strncmp(e, f, 15) && e[16] == 'G' && e[63] == 'G');
    memset(e, 'G', sizeof(e));
    CHECK(!file_write_atomic_ex(f, "x", 1, ATOMIC_FLUSH, e, 1) && e[0] == 0 && e[1] == 'G');
    CHECK(!file_write_atomic_ex(f, "x", 1, ATOMIC_FLUSH, nullptr, 0));
    CHECK(!file_write_atomic_ex(f, "x", 1, ATOMIC_FLUSH, nullptr, 50));
    char err[256];
    CHECK(!file_write_atomic_ex(f, "x", 1, 0, err, sizeof(err)) && strstr(err, "x.txt: path not found"));

    // Invalid UTF-8, empty and null paths.
    char bad[PATH_CAP];
    snprintf(bad, sizeof(bad), "%s\\a\xFF.txt", dir);
    CHECK(!file_write_atomic_ex(bad, "x", 1, ATOMIC_DEFAULT, err, sizeof(err)) && strstr(err, "invalid or too long path"));
    CHECK(!file_write_atomic_ex(bad, "x", 1, ATOMIC_NO_NORMALIZE, err, sizeof(err)));
    CHECK(!file_write_atomic_ex("", "x", 1, ATOMIC_DEFAULT, err, sizeof(err)) && strstr(err, "invalid or too long path"));
    CHECK(!file_write_atomic_ex(nullptr, "x", 1, ATOMIC_DEFAULT, err, sizeof(err)) && strstr(err, "invalid or too long path"));
    CHECK(count_tmp(dir) == 0);

    // A path whose UTF-16 form doesn't fit 4096 units: refused cleanly by every helper.
    const u32 big = 4300;
    char* lp = (char*)malloc(big + 1);
    CHECK(lp != nullptr);
    if (!lp) return;
    u32 n = (u32)snprintf(lp, big + 1, "%s", dir);
    while (n + 11 < big) n += (u32)snprintf(lp + n, big + 1 - n, "\\abcdefghi");
    CHECK(strlen(lp) > 4096);
    CHECK(!file_write_atomic_ex(lp, "x", 1, ATOMIC_DEFAULT, err, sizeof(err)) && !strncmp(err, lp, 100));
    u32 len = 1;
    CHECK(!file_read_all(lp, 10, &len) && len == 0);
    CHECK(!dir_create_all(lp) && !file_append_line(lp, "x", 1, false) && !file_delete(lp));
    u64 ms = 0;
    CHECK(!file_mtime_ms(lp, &ms) && !file_set_mtime_ms(lp, 1));
    CHECK(!file_set_aside(lp, nullptr, 0));
    FileLoad l;
    CHECK(file_load_or_set_aside(lp, 10, nullptr, nullptr, &l) == FILE_LOAD_MISSING);
    CHECK(!fs_write_atomic(lp, "x", 1, err, sizeof(err)) && !strncmp(err, lp, 100));
    CHECK(!fs_mkdirs(lp, err, sizeof(err)) && !strncmp(err, lp, 100));
    free(lp);
}

TEST(test_more_atomic_long_unicode, "fs: atomic write: \\\\?\\ and > MAX_PATH paths, unicode names, mixed separators") {
    char dir[PATH_CAP], deep[PATH_CAP], f[PATH_CAP], err[256];
    temp_dir("more-long", dir, sizeof(dir));
    str_copy(deep, sizeof(deep), dir);
    for (u32 i = 0; i < 14; ++i) str_append(deep, sizeof(deep), i & 1 ? "\\0123456789abcdefghijklm" : "/\xC3\xA4\xE6\x97\xA5-long-component");
    path_join(f, sizeof(f), deep, "\xF0\x9F\x98\x80.txt");      // an emoji: a surrogate pair in UTF-16
    CHECK(strlen(f) > 300);
    const u32 deep_flags[] = { ATOMIC_DEFAULT, ATOMIC_CREATE_DIRS | ATOMIC_REPLACE_KEEP_ACL };
    for (u32 flags : deep_flags) {
        CHECKF(file_write_atomic_ex(f, "deep", 4, flags, err, sizeof(err)), "%s", err);
        CHECK(holds_str(f, "deep"));
    }
    // The same file through an explicit "\\?\" path (backslashes only there: no normalization).
    char pre[PATH_CAP], norm[PATH_CAP];
    str_copy(norm, sizeof(norm), f);
    for (char* p = norm; *p; ++p)
        if (*p == '/') *p = '\\';
    snprintf(pre, sizeof(pre), "\\\\?\\%s", norm);
    CHECK(holds_str(pre, "deep"));
    CHECKF(file_write_atomic_ex(pre, "pre", 3, ATOMIC_DEFAULT, err, sizeof(err)), "%s", err);
    CHECK(holds_str(f, "pre"));
    CHECKF(file_write_atomic_ex(norm, "nn", 2, ATOMIC_NO_NORMALIZE | ATOMIC_REPLACE_KEEP_ACL, err, sizeof(err)), "%s", err);
    CHECK(holds_str(pre, "nn"));
    CHECKF(fs_write_atomic(norm, "fs", 2, err, sizeof(err)), "%s", err);
    CHECK(holds_str(f, "fs"));
    u64 ms = 0;
    CHECK(file_set_mtime_ms(pre, 1500000000000ull) && file_mtime_ms(f, &ms) && ms == 1500000000000ull);
    CHECK(file_append_line(pre, "+", 1, false) && holds_str(f, "fs\n+"));
    char moved[PATH_CAP];
    CHECK(file_set_aside(f, moved, sizeof(moved)) && is_file(moved) && !is_file(f));
    CHECK(file_delete(moved) && !is_file(moved));
    char dirpart[PATH_CAP];
    path_dir_of(dirpart, sizeof(dirpart), norm);
    CHECK(count_tmp(dirpart) == 0);

    // Unicode file names land on disk exactly as given (NFC and NFD stay two files).
    const char* names[] = { "\xC3\xA9.txt", "e\xCC\x81.txt", "\xD0\x96\xD1\x83\xD0\xBA.txt", "\xE6\x97\xA5\xE6\x9C\xAC.ini",
                            "\xF0\x9F\x98\x80\xF0\x9F\x8E\x89", "sp ace & %PATH% ~1.txt", ("a\xE2\x80\x8B" "b.txt") };
    for (u32 i = 0; i < ARRAY_COUNT(names); ++i) {
        path_join(f, sizeof(f), dir, names[i]);
        char body[16];
        snprintf(body, sizeof(body), "n%u", i);
        CHECKF(file_write_atomic_ex(f, body, (u32)strlen(body), ATOMIC_DEFAULT, err, sizeof(err)), "%s", err);
    }
    for (u32 i = 0; i < ARRAY_COUNT(names); ++i) {
        path_join(f, sizeof(f), dir, names[i]);
        char body[16];
        snprintf(body, sizeof(body), "n%u", i);
        CHECKF(holds_str(f, body), "name %u", i);
        wchar_t w[PATH_CAP], want[64];
        WIN32_FIND_DATAW fd;
        CHECK(path_wide_long(f, w, PATH_CAP) && wide_from_utf8(want, 64, names[i]));
        HANDLE h = FindFirstFileW(w, &fd);
        CHECK(h != INVALID_HANDLE_VALUE && !wcscmp(fd.cFileName, want));
        if (h != INVALID_HANDLE_VALUE) FindClose(h);
    }

    // Mixed separators and repeated ones in the folder part.
    snprintf(f, sizeof(f), "%s/mixed\\\\sep//x.txt", dir);
    CHECKF(file_write_atomic_ex(f, "m", 1, ATOMIC_DEFAULT, err, sizeof(err)), "%s", err);
    path_join(norm, sizeof(norm), dir, "mixed\\sep\\x.txt");
    CHECK(holds_str(norm, "m"));
    CHECK(count_tmp(dir) == 0);
}

// ---- folders ----

TEST(test_more_dir_create_forms, "fs: mkdir -p: existing, file in the way, trailing separators, \\\\?\\, relative") {
    char dir[PATH_CAP], d[PATH_CAP], f[PATH_CAP], err[256];
    temp_dir("more-dirs", dir, sizeof(dir));
    CHECK(dir_create_all(dir));         // existing

    snprintf(d, sizeof(d), "%s\\t1\\", dir);
    CHECK(dir_create_all(d) && is_dir(d));
    snprintf(d, sizeof(d), "%s/t2//t3//", dir);
    CHECK(dir_create_all(d));
    path_join(f, sizeof(f), dir, "t2\\t3");
    CHECK(is_dir(f));
    snprintf(d, sizeof(d), "%s\\\\t4\\\\\\t5", dir);
    CHECK(dir_create_all(d));
    path_join(f, sizeof(f), dir, "t4\\t5");
    CHECK(is_dir(f));

    // A file anywhere on the way: false, the file is kept.
    path_join(f, sizeof(f), dir, "file");
    CHECK(raw_write(f, "keep", 4));
    CHECK(!dir_create_all(f));
    snprintf(d, sizeof(d), "%s\\x\\y\\", f);
    CHECK(!dir_create_all(d) && holds_str(f, "keep"));
    CHECK(!fs_mkdirs(f, err, sizeof(err)) && strstr(err, "exists and is not a directory"));
    CHECK(!fs_mkdirs(f, nullptr, 0));

    // "\\?\" form (string not normalized; '\' only).
    snprintf(d, sizeof(d), "\\\\?\\%s\\q\\r", dir);
    CHECK(dir_create_all(d));
    path_join(f, sizeof(f), dir, "q\\r");
    CHECK(is_dir(f));

    // Unicode, long (> MAX_PATH, '/' separators), and the root of a drive.
    path_join(d, sizeof(d), dir, "\xE6\x97\xA5\xE6\x9C\xAC\\\xF0\x9F\x98\x80");
    CHECK(dir_create_all(d) && is_dir(d));
    str_copy(d, sizeof(d), dir);
    for (u32 i = 0; i < 12; ++i) str_append(d, sizeof(d), "/abcdefghijklmnopqrstuvwxyz");
    CHECK(strlen(d) > MAX_PATH && dir_create_all(d) && is_dir(d));
    char root[4] = { dir[0], ':', '\\', 0 };
    CHECK(dir_create_all(root));
    char bad[PATH_CAP];
    snprintf(bad, sizeof(bad), "%s\\\xE6\x97", dir);
    CHECK(!dir_create_all(bad));

    // Relative paths resolve against the current folder.
    wchar_t old[MAX_PATH + 1], wdir[PATH_CAP];
    const DWORD on = GetCurrentDirectoryW(ARRAY_COUNT(old), old);
    CHECK(on > 0 && on < ARRAY_COUNT(old) && wide_from_utf8(wdir, PATH_CAP, dir));
    if (on > 0 && on < ARRAY_COUNT(old) && SetCurrentDirectoryW(wdir)) {
        CHECK(dir_create_all("rel\\a/b"));
        CHECK(dir_create_all(".\\dot\\c"));
        CHECK(dir_create_all("rel\\..\\rel2\\d\\"));
        CHECK(file_write_atomic("rel\\a\\b\\f.txt", "rel", 3));
        CHECK(holds_str("rel/a/b/f.txt", "rel"));
        SetCurrentDirectoryW(old);
        const char* made[] = { "rel\\a\\b", "dot\\c", "rel2\\d" };
        for (const char* m : made) {
            path_join(f, sizeof(f), dir, m);
            CHECKF(is_dir(f), "%s", m);
        }
        path_join(f, sizeof(f), dir, "rel\\a\\b\\f.txt");
        CHECK(holds_str(f, "rel"));
    }

    // fs_mkdirs: trailing '\', existing root, nested unicode, empty / null.
    snprintf(d, sizeof(d), "%s\\fm\\x\\", dir);
    CHECKF(fs_mkdirs(d, err, sizeof(err)), "%s", err);
    path_join(f, sizeof(f), dir, "fm\\x");
    CHECK(is_dir(f));
    CHECK(fs_mkdirs(root, err, sizeof(err)));
    path_join(d, sizeof(d), dir, "fm\\\xC3\xA4\\\xF0\x9F\x98\x80");
    CHECKF(fs_mkdirs(d, err, sizeof(err)) && is_dir(d), "%s", err);
    CHECK(!fs_mkdirs(nullptr, err, sizeof(err)) && strstr(err, "invalid path"));
    CHECK(!fs_mkdirs("", nullptr, 0));
}

// ---- path helpers ----

TEST(test_more_path_helpers, "fs: path_join / path_dir_of / path_wide_long / fs_wide at exact capacities") {
    char out[64];
    // path_join: exactly fits / one short.
    memset(out, 'G', sizeof(out));
    CHECK(path_join(out, 10, "C:\\dir", "ab") && !strcmp(out, "C:\\dir\\ab") && out[10] == 'G');
    memset(out, 'G', sizeof(out));
    CHECK(!path_join(out, 9, "C:\\dir", "ab") && out[0] == 0 && out[9] == 'G');
    memset(out, 'G', sizeof(out));
    CHECK(!path_join(out, 0, "C:\\dir", "ab") && out[0] == 'G');
    CHECK(path_join(out, sizeof(out), "C:/dir/", "x") && !strcmp(out, "C:/dir/x"));
    CHECK(path_join(out, sizeof(out), "C:\\dir", "") && !strcmp(out, "C:\\dir\\"));
    CHECK(path_join(out, sizeof(out), "", "") && !out[0]);
    CHECK(path_join(out, 1, "", "") && !out[0]);
    str_copy(out, sizeof(out), "C:\\d");
    CHECK(path_join(out, sizeof(out), out, "n") && !strcmp(out, "C:\\d\\n"));     // in place

    // path_dir_of: the folder part, or "" (no separator, doesn't fit).
    struct { const char* in; const char* want; } dirs[] = {
        { "\\\\srv\\share\\x.ini", "\\\\srv\\share" }, { "C:\\", "C:\\" }, { "C:/", "C:/" }, { "C:", "" },
        { "a/b\\c", "a/b" }, { "dir\\", "dir" }, { "a\\b\\", "a\\b" }, { "x", "" }, { "", "" },
        { "C:\\a\\\xC3\xA4.txt", "C:\\a" }, { "\\\\?\\C:\\a\\b", "\\\\?\\C:\\a" },
    };
    for (const auto& c : dirs) {
        memset(out, 'G', sizeof(out));
        path_dir_of(out, sizeof(out), c.in);
        CHECKF(!strcmp(out, c.want), "%s -> %s", c.in, out);
    }
    memset(out, 'G', sizeof(out));
    path_dir_of(out, 7, "C:\\a\\b");        // 6 bytes + NUL: fits exactly
    CHECK(!strcmp(out, "C:\\a") && out[7] == 'G');
    memset(out, 'G', sizeof(out));
    path_dir_of(out, 6, "C:\\a\\b");        // doesn't fit: "", not a cut path's folder
    CHECK(out[0] == 0 && out[6] == 'G');
    memset(out, 'G', sizeof(out));
    path_dir_of(out, 0, "C:\\a\\b");
    CHECK(out[0] == 'G');
    path_dir_of(out, sizeof(out), nullptr);
    CHECK(out[0] == 0);

    // path_wide_long: short paths as they are, exact capacity, invalid input.
    wchar_t w[600];
    wmemset(w, L'G', ARRAY_COUNT(w));
    CHECK(path_wide_long("abc", w, 4) && !wcscmp(w, L"abc") && w[4] == L'G');
    wmemset(w, L'G', ARRAY_COUNT(w));
    CHECK(!path_wide_long("abc", w, 3) && w[0] == 0 && w[3] == L'G');
    wmemset(w, L'G', ARRAY_COUNT(w));
    CHECK(!path_wide_long("abc", w, 0) && w[0] == L'G');
    CHECK(!path_wide_long(nullptr, w, 10) && w[0] == 0);
    CHECK(path_wide_long("\xF0\x9F\x98\x80", w, 3) && w[0] == 0xD83D && w[1] == 0xDE00 && w[2] == 0);
    CHECK(!path_wide_long("\xF0\x9F\x98\x80", w, 2));
    CHECK(!path_wide_long("a\xED\xA0\x80" "b", w, 10));         // an encoded surrogate: not UTF-8
    CHECK(!path_wide_long("a\xC0\xAF", w, 10));                 // overlong '/'
    // Long ones: relative -> absolute under the current folder; "." / ".." resolved; "\\.\" and "\??\" kept.
    char rel[600] = "";
    for (u32 i = 0; i < 30; ++i) str_append(rel, sizeof(rel), "0123456789\\");
    str_append(rel, sizeof(rel), ".\\x\\..\\y.txt");
    wchar_t cwd[MAX_PATH + 1];
    const DWORD cn = GetCurrentDirectoryW(ARRAY_COUNT(cwd), cwd);
    CHECK(cn > 0 && cn < ARRAY_COUNT(cwd));
    CHECK(path_wide_long(rel, w, ARRAY_COUNT(w)) && !wcsncmp(w, L"\\\\?\\", 4) && !wcsncmp(w + 4, cwd, cn));
    CHECK(!wcsstr(w, L"\\.\\") && !wcsstr(w, L"..") && !wcscmp(w + wcslen(w) - 16, L"0123456789\\y.txt"));
    char dev[600] = "\\\\.\\";
    for (u32 i = 0; i < 30; ++i) str_append(dev, sizeof(dev), "0123456789\\");
    CHECK(path_wide_long(dev, w, ARRAY_COUNT(w)) && !wcsncmp(w, L"\\\\.\\0123456789\\", 15));
    char nt[600] = "\\??\\C:\\";
    for (u32 i = 0; i < 30; ++i) str_append(nt, sizeof(nt), "0123456789\\");
    CHECK(path_wide_long(nt, w, ARRAY_COUNT(w)) && !wcsncmp(w, L"\\??\\C:\\0123", 11));
    // A long UNC path whose server name starts with '?' or '.' is still UNC (regression: it was left unprefixed).
    const char* odd_servers[] = { "\\\\?0\\share\\", "\\\\.x\\share\\", "//?a/share/" };
    const wchar_t* odd_want[] = { L"\\\\?\\UNC\\?0\\share\\0123", L"\\\\?\\UNC\\.x\\share\\0123", L"\\\\?\\UNC\\?a\\share\\0123" };
    for (u32 i = 0; i < ARRAY_COUNT(odd_servers); ++i) {
        char unc[600];
        str_copy(unc, sizeof(unc), odd_servers[i]);
        for (u32 k = 0; k < 30; ++k) str_append(unc, sizeof(unc), "0123456789\\");
        CHECKF(path_wide_long(unc, w, ARRAY_COUNT(w)) && !wcsncmp(w, odd_want[i], wcslen(odd_want[i])), "%s", odd_servers[i]);
    }

    // fs_wide: always prefixed, never normalized.
    CHECK(fs_wide("C:/a/../b.", w, 64) && !wcscmp(w, L"\\\\?\\C:/a/../b."));
    CHECK(fs_wide("rel", w, 64) && !wcscmp(w, L"\\\\?\\rel"));
    CHECK(fs_wide("\\\\srv\\s\\\xC3\xA4", w, 64) && !wcscmp(w, L"\\\\?\\UNC\\srv\\s\\\x00E4"));
    wmemset(w, L'G', ARRAY_COUNT(w));
    CHECK(!fs_wide("C:\\x", w, 0) && w[0] == L'G');
    for (u32 cap = 1; cap < 40; ++cap) {        // never past cap; "" when it fails
        wmemset(w, L'G', ARRAY_COUNT(w));
        const bool ok = fs_wide("C:\\0123456789", w, cap);
        CHECKF(w[cap] == L'G', "cap %u", cap);
        CHECKF(ok ? !wcscmp(w, L"\\\\?\\C:\\0123456789") : w[0] == 0, "cap %u", cap);
        if (cap >= 32) CHECKF(ok, "cap %u", cap);
    }
}

// ---- append / mtime / delete ----

TEST(test_more_append_mtime, "fs: append (CRLF, empty data, folders), mtime round trips, delete") {
    char dir[PATH_CAP], f[PATH_CAP];
    temp_dir("more-append", dir, sizeof(dir));
    path_join(f, sizeof(f), dir, "a\\b\\log.txt");
    CHECK(file_append_line(f, "", 0, false) && holds(f, "", 0));         // created empty, folders too
    CHECK(file_append_line(f, "one\r\n", 5, true) && holds_str(f, "one\r\n"));
    CHECK(file_append_line(f, "two", 3, false) && holds_str(f, "one\r\ntwo"));
    CHECK(file_append_line(f, "", 0, false) && holds_str(f, "one\r\ntwo\n"));    // the torn line is closed
    CHECK(file_append_line(f, "\n", 1, false) && holds_str(f, "one\r\ntwo\n\n"));
    char big[70000];
    memset(big, 'b', sizeof(big));
    CHECK(file_append_line(f, big, sizeof(big), false));
    u32 len = 0;
    char* t = file_read_all(f, 1 * MiB, &len);
    CHECK(t && len == 10 + sizeof(big) && t[10] == 'b' && t[len - 1] == 'b');
    free(t);
    char bad[PATH_CAP];
    snprintf(bad, sizeof(bad), "%s\\\xFF.log", dir);
    CHECK(!file_append_line(bad, "x", 1, false) && !file_append_line("", "x", 1, false));

    u64 ms = 1;
    const u64 stamps[] = { 0, 1, 999, 1000, 1600000000123ull, 4102444800000ull /* 2100-01-01 */ };
    for (u64 s : stamps) CHECKF(file_set_mtime_ms(f, s) && file_mtime_ms(f, &ms) && ms == s, "%llu -> %llu", s, ms);
    CHECK(file_mtime_ms(dir, &ms) && ms > 0);       // folders have one too
    char missing[PATH_CAP];
    path_join(missing, sizeof(missing), dir, "missing");
    ms = 5;
    CHECK(!file_mtime_ms(missing, &ms) && ms == 5 && !file_set_mtime_ms(missing, 1));
    CHECK(!file_delete(missing) && !file_delete(nullptr) && !file_delete(""));
    CHECK(file_delete(f) && !is_file(f));
}

// ---- set-aside / load ----

TEST(test_more_set_aside, "fs: set-aside: -2..-9 suffixes, all taken, load reasons and checks") {
    char dir[PATH_CAP], f[PATH_CAP], moved[PATH_CAP];
    temp_dir("more-aside", dir, sizeof(dir));
    path_join(f, sizeof(f), dir, "s.ini");

    // Every name of this second taken: nothing is replaced, the file stays. Retried if the second changes meanwhile.
    bool checked = false;
    for (u32 attempt = 0; attempt < 5 && !checked; ++attempt) {
        CHECK(raw_write(f, "orig", 4));
        SYSTEMTIME t0, t1;
        GetLocalTime(&t0);
        char names[9][PATH_CAP];
        for (u32 i = 1; i <= 9; ++i) {
            if (i == 1)
                snprintf(names[i - 1], PATH_CAP, "%s.bad-%04u%02u%02u-%02u%02u%02u", f, t0.wYear, t0.wMonth, t0.wDay,
                         t0.wHour, t0.wMinute, t0.wSecond);
            else
                snprintf(names[i - 1], PATH_CAP, "%s.bad-%04u%02u%02u-%02u%02u%02u-%u", f, t0.wYear, t0.wMonth, t0.wDay,
                         t0.wHour, t0.wMinute, t0.wSecond, i);
            raw_write(names[i - 1], "planted", 7);
        }
        const bool r = file_set_aside(f, moved, sizeof(moved));
        GetLocalTime(&t1);
        if (t1.wSecond == t0.wSecond && t1.wMinute == t0.wMinute) {
            CHECK(!r && !moved[0] && holds_str(f, "orig"));
            for (u32 i = 0; i < 9; ++i) CHECKF(holds_str(names[i], "planted"), "%u", i);
            checked = true;
        }
        for (u32 i = 0; i < 9; ++i) file_delete(names[i]);
        if (r) file_delete(moved);
    }
    CHECK(checked);

    // Without moved_to; a missing file.
    CHECK(raw_write(f, "x", 1));
    CHECK(file_set_aside(f, nullptr, 0) && !is_file(f));
    memset(moved, 'G', sizeof(moved));
    CHECK(!file_set_aside(f, moved, sizeof(moved)) && moved[0] == 0);
    CHECK(!file_set_aside(nullptr, moved, sizeof(moved)) && !file_set_aside("", moved, sizeof(moved)));

    // Load: an empty file is OK (data "", not null); size reasons in MiB / bytes; a check's own reason and `user`.
    FileLoad l;
    CHECK(raw_write(f, "", 0));
    CHECK(file_load_or_set_aside(f, 0, file_check_text, nullptr, &l) == FILE_LOAD_OK && l.data && l.len == 0 && !l.data[0]);
    free(l.data);
    CHECK(raw_write(f, "0123456789", 10));
    CHECK(file_load_or_set_aside(f, 9, nullptr, nullptr, &l) == FILE_LOAD_SET_ASIDE && !strcmp(l.reason, "larger than 9 bytes"));
    CHECK(is_file(l.moved_to) && holds_str(l.moved_to, "0123456789") && !is_file(f));
    file_delete(l.moved_to);
    CHECK(raw_write(f, "0123456789", 10));
    CHECK(file_load_or_set_aside(f, 10, nullptr, nullptr, &l) == FILE_LOAD_OK && l.len == 10);
    free(l.data);
    CHECK(file_load_or_set_aside(f, ~0ull, nullptr, nullptr, &l) == FILE_LOAD_OK && l.len == 10);
    free(l.data);
    struct Ctx { u32 calls; const char* seen; } ctx = { 0, nullptr };
    auto check = [](const char* data, u32 len, char* why, u32 cap, void* user) -> bool {
        Ctx* c = (Ctx*)user;
        ++c->calls;
        c->seen = data;
        if (len < 20) return true;
        str_copy(why, cap, "too many digits");
        return false;
    };
    CHECK(file_load_or_set_aside(f, 1 * MiB, check, &ctx, &l) == FILE_LOAD_OK && ctx.calls == 1 && ctx.seen == l.data);
    free(l.data);
    char twenty[21] = "01234567890123456789";
    CHECK(raw_write(f, twenty, 20));
    CHECK(file_load_or_set_aside(f, 2 * MiB, check, &ctx, &l) == FILE_LOAD_SET_ASIDE && ctx.calls == 2);
    CHECK(!strcmp(l.reason, "too many digits") && !l.data && holds_str(l.moved_to, twenty));
    file_delete(l.moved_to);
    CHECK(raw_write(f, twenty, 20));
    CHECK(file_load_or_set_aside(f, 3, nullptr, nullptr, &l) == FILE_LOAD_SET_ASIDE && !strcmp(l.reason, "larger than 3 bytes"));
    file_delete(l.moved_to);
    char bad[PATH_CAP];
    snprintf(bad, sizeof(bad), "%s\\\xFF", dir);
    CHECK(file_load_or_set_aside(bad, 10, nullptr, nullptr, &l) == FILE_LOAD_MISSING);
    CHECK(file_load_or_set_aside("", 10, nullptr, nullptr, &l) == FILE_LOAD_MISSING);

    // file_check_text directly: NUL anywhere rejects; why may be null.
    char why[8];
    CHECK(file_check_text("abc", 3, why, sizeof(why), nullptr));
    CHECK(file_check_text("", 0, nullptr, 0, nullptr));
    CHECK(!file_check_text("ab\0c", 4, why, sizeof(why), nullptr) && !strcmp(why, "not a U"));     // cut to cap
    CHECK(!file_check_text("\0", 1, nullptr, 0, nullptr));
    CHECK(file_check_text("ab\0c", 2, nullptr, 0, nullptr));       // only len bytes are looked at
}

TEST(test_more_fs_error, "fs: fs_error: every named code, cut to cap") {
    struct { u32 code; const char* text; } codes[] = {
        { ERROR_FILE_NOT_FOUND, "file not found" }, { ERROR_PATH_NOT_FOUND, "path not found" },
        { ERROR_ACCESS_DENIED, "access denied" }, { ERROR_SHARING_VIOLATION, "the file is in use by another process" },
        { ERROR_LOCK_VIOLATION, "the file is in use by another process" }, { ERROR_DISK_FULL, "disk full" },
        { ERROR_FILENAME_EXCED_RANGE, "path too long" }, { ERROR_INVALID_NAME, "invalid file name" },
        { ERROR_DIRECTORY, "not a directory" },
    };
    char err[128], want[128];
    for (const auto& c : codes) {
        fs_error(err, sizeof(err), "p", c.code);
        snprintf(want, sizeof(want), "p: %s", c.text);
        CHECKF(!strcmp(err, want), "%u: %s", c.code, err);
    }
    char e[16];
    memset(e, 'G', sizeof(e));
    fs_error(e, 8, "C:\\some\\path", ERROR_ACCESS_DENIED);
    CHECK(!strcmp(e, "C:\\some") && e[8] == 'G');
    memset(e, 'G', sizeof(e));
    fs_error(e, 8, "x", ERROR_NOT_ENOUGH_MEMORY);      // system message, cut
    CHECK(strlen(e) == 7 && e[8] == 'G');
    memset(e, 'G', sizeof(e));
    fs_error(e, 0, "x", ERROR_ACCESS_DENIED);
    CHECK(e[0] == 'G');
    fs_error(err, sizeof(err), "", ERROR_DISK_FULL);
    CHECK(!strcmp(err, ": disk full"));
}

// ---- path safety ----

TEST(test_more_rel_safe, "fs: pathsafe relative paths: streams, devices, trailing dots, .git forms, unicode, long") {
    const char* good[] = { "\xE6\x97\xA5\xE6\x9C\xAC/\xC3\xA4.txt", "\xF0\x9F\x98\x80", "a/b/c/", "a b/ c", "%TEMP%/x", "~",
                           "~1", "git~", "git~a", "x.git", "a.git/b", ".gitattributes", " lead", "a..b/c", "...a",
                           "COM10.txt", "LPT", "conx", "nul_", "con_.txt", "a$/b", "AUX1", "console.log" };
    for (const char* p : good) CHECKF(path_rel_safe(p), "should accept %s", p);
    const char* bad[] = { "a//", "./a", "a/.", "a/..", "a/./", "../", "dir//x", "/", "//x", ":", "a:", "x:y",
                          "::$DATA", "a/b::$INDEX_ALLOCATION", "C:", "c:/x", "COM1.tar.gz", "lpt1:", "con ", "nul.txt/x",
                          "x/Aux", "prn.", "CONIN$.txt", "conout$:x", "LPT\xC2\xB2", "com\xC2\xB3.x", "GIT~1",
                          "git~9/x", ".git.", ".git ", ".Git", "a/.GiT/b", "a.", "a. ", "a/b ", "b /c", ".",
                          "..", "...", "x\x7F", "x\x1F", "\\\\?\\C:\\x", "\\\\.\\x", "a/b\\c" };
    for (const char* p : bad) CHECKF(!path_rel_safe(p), "should refuse %s", p);
    // A very long name and a deep path are only strings: accepted, no length rule, no crash.
    const u32 n = 100000;
    char* big = (char*)malloc(n + 1);
    CHECK(big != nullptr);
    if (!big) return;
    memset(big, 'a', n);
    big[n] = 0;
    CHECK(path_rel_safe(big));
    for (u32 i = 1; i < n; i += 2) big[i] = '/';
    big[n - 1] = 'a';
    CHECK(path_rel_safe(big));
    big[n - 1] = '.';
    CHECK(!path_rel_safe(big));
    free(big);
}

TEST(test_more_abs_safe, "fs: pathsafe absolute paths: mixed separators, streams, devices, prefixes") {
    const char* good[] = { "C:/a\\b/c", "c:\\", "z:\\x\\", "C:\\a\\ lead", "C:\\a\\..b", "C:\\\xE6\x97\xA5\\\xF0\x9F\x98\x80",
                           "C:\\repo\\.git\\config", "\\\\srv\\share", "//srv/share/x", "\\/srv\\share",
                           "C:\\a\\%PATH%", "C:\\PROGRA~1\\x", "C:\\a\\\\\\b" };
    for (const char* p : good) CHECKF(path_abs_safe(p), "should accept %s", p);
    const char* bad[] = { "C:", "C:x", "C:..\\x", "1:\\x", "\\\\.\\C:\\x", "//?/C:/x", "//./pipe/x", "\\\\", "//",
                          "\\\\srv\\share\\con.txt", "C:\\a\\COM1.log", "C:\\a\\x.txt:Zone.Identifier", "C:\\a\\b.",
                          "C:\\a\\b ", "C:\\a\\...\\", "C:\\a\\..", "C:/a/./b", "C:\\a\\conin$", "C:\\a\\lpt\xC2\xB9",
                          "C:\\a\\x*", "C:\\a\\x?", "C:\\a\\<", "C:\\a\\\"", "C:\\a\\\t", "\\\\srv\\sh:are" };
    for (const char* p : bad) CHECKF(!path_abs_safe(p), "should refuse %s", p);
}

TEST(test_more_device_names, "fs: pathsafe device names: spans, suffixes, spaces, superscripts") {
    struct { const char* s; u32 n; bool dev; } cases[] = {
        { "con.txt", 3, true },  { "console", 3, true },  { "console", 7, false }, { "con", 0, false },
        { "COM1", 3, false },    { "com9", 4, true },     { "LPT0", 4, true },     { "com0.x", 6, true },
        { "con  ", 5, true },    { "con . txt", 9, true }, { " con", 4, false },   { "con.", 4, true },
        { "CONIN$.txt", 10, true }, { "conin$ ", 7, true }, { "conin", 5, false }, { "conout", 6, false },
        { "aux:", 4, true },     { "AuX", 3, true },      { "pRn.x.y", 7, true },  { "nul\xC2\xB9", 5, false },
        { "lpt\xC2\xB9", 5, true }, { "LPT\xC2\xB2.x", 7, true }, { "com\xC2\xB9" "1", 6, false },
        { "com\xC2", 4, false }, { "com1x", 5, false },   { "nulnul", 6, false },  { ".con", 4, false },
        { "con:x:y", 7, true },
    };
    for (const auto& c : cases) CHECKF(path_is_device_name(c.s, c.n) == c.dev, "%.*s (%u)", (int)c.n, c.s, c.n);
}

TEST(test_more_opens_program_urls, "fs: pathsafe program types and URLs at the edges") {
    const char* runs[] = { "a.exe", "C:\\r\\a.b.EXE", "C:\\r.d\\noext", "C:\\r\\a.exe:stream", "C:\\r\\a.Ps1", "x.appref-ms",
                           "C:\\r\\a.WSF", "C:\\r\\.", "C:/r/", "C:\\r\\x.0123456789012345678901234567890123456789012345678901234567890123",
                           "C:\\r\\a.txt::$DATA", "C:\\r\\a.{}" };
    for (const char* p : runs) CHECKF(path_opens_as_program(p), "should count as a program: %s", p);
    const char* opens[] = { "a.txt", "C:/r/a.PNG", "C:\\r.exe\\a.md", "C:\\r\\archive.tar.gz", "C:\\r\\a.json" };
    for (const char* p : opens) CHECKF(!path_opens_as_program(p), "should open: %s", p);

    CHECK(url_web_safe("http://a") && url_web_safe("https://a.com/%20?q=1&r=2#f") && url_web_safe("https://[::1]:8080/"));
    const char* bad[] = { "http://", "http://:80", "https://.x", "http://a\x7F", "http://a\x80", "https:// a", "HTTP:/a",
                          "https:\\\\a.com", "httpx://a" };
    for (const char* u : bad) CHECKF(!url_web_safe(u), "should refuse %s", u);
    char* big = (char*)malloc(8200);
    CHECK(big != nullptr);
    if (!big) return;
    memcpy(big, "https://a.com/", 14);
    memset(big + 14, 'x', 8200 - 14);
    big[8191] = 0;          // 8191 bytes: accepted
    CHECK(url_web_safe(big));
    big[8191] = 'x';
    big[8192] = 0;          // 8192: refused
    CHECK(!url_web_safe(big));
    free(big);
}

TEST(test_more_check_local_posix, "fs: pathcheck exact capacities, segments, invalid UTF-8 forms") {
    char out[64];
    struct { const char* in; const char* want; } ok[] = {
        { "c:\\\\\\a", "C:\\a" }, { "C:/a/b/", "C:\\a\\b" }, { "C:\\a\\.", "C:\\a" }, { "C:\\.\\.", "C:\\" },
        { "C:\\ lead\\x", "C:\\ lead\\x" }, { "C:\\a\\b\\..\\..", "C:\\" }, { "z:/\xE6\x97\xA5", "Z:\\\xE6\x97\xA5" },
        { "C:\\a\\..b", "C:\\a\\..b" }, { "C:\\a\\..\\b\\.\\c\\", "C:\\b\\c" }, { "C:\\~1", "C:\\~1" },
    };
    for (const auto& c : ok) {
        memset(out, 'G', sizeof(out));
        CHECKF(path_check_local(c.in, out, sizeof(out)) && !strcmp(out, c.want), "%s -> %s", c.in, out);
    }
    const char* bad[] = { "C:\\a\\..\\..", "C:\\a\xED\xA0\x80", "C:\\a\xC0\xAF", "C:\\a\xF5\x80\x80\x80", "C:\\a\xE2\x82",
                          "C:\\\xEF\xBB\xBF", "C:\\a\xE2\x80\x8B", "C:\\a:b", "C:\\x\\aux.c\\y", "C:\\a\\x@SSL", "C:/a/b ",
                          "C:\\a\\..\\con", "C:\\con\\..", "C:\\a\\.. " };
    for (const char* p : bad) {
        memset(out, 'G', sizeof(out));
        CHECKF(!path_check_local(p, out, sizeof(out)) && out[0] == 0, "should refuse %s", p);
    }
    memset(out, 'G', sizeof(out));
    CHECK(!path_check_local(nullptr, out, sizeof(out)) && out[0] == 0);
    // Exact capacity: "C:\ab" needs 6 bytes.
    memset(out, 'G', sizeof(out));
    CHECK(path_check_local("C:\\ab", out, 6) && !strcmp(out, "C:\\ab") && out[6] == 'G');
    memset(out, 'G', sizeof(out));
    CHECK(!path_check_local("C:\\ab", out, 5) && out[0] == 0 && out[5] == 'G');
    memset(out, 'G', sizeof(out));
    CHECK(path_check_local("C:\\", out, 4) && !strcmp(out, "C:\\") && out[4] == 'G');
    memset(out, 'G', sizeof(out));
    CHECK(!path_check_local("C:\\", out, 3) && out[0] == 0 && out[3] == 'G');
    memset(out, 'G', sizeof(out));
    CHECK(!path_check_local("C:\\", out, 0) && out[0] == 'G');

    struct { const char* in; const char* want; } pok[] = {
        { "/a/../..", "/" }, { "/./", "/" }, { "/a//b/", "/a/b" }, { "/a:b/c*d", "/a:b/c*d" }, { "/ x /y.", "/ x /y." },
        { "/\xE6\x97\xA5", "/\xE6\x97\xA5" }, { "/a/b/../../c", "/c" },
    };
    for (const auto& c : pok) {
        memset(out, 'G', sizeof(out));
        CHECKF(path_check_posix(c.in, out, sizeof(out)) && !strcmp(out, c.want), "%s -> %s", c.in, out);
    }
    const char* pbad[] = { "", "a", "//", "/a\\b", "/a%b", "/a\"b", "/a\xFF", "/a\xE2\x81\xA6", "/a\x01" };
    for (const char* p : pbad) {
        memset(out, 'G', sizeof(out));
        CHECKF(!path_check_posix(p, out, sizeof(out)) && out[0] == 0, "should refuse %s", p);
    }
    memset(out, 'G', sizeof(out));
    CHECK(path_check_posix("/ab", out, 4) && !strcmp(out, "/ab") && out[4] == 'G');
    memset(out, 'G', sizeof(out));
    CHECK(!path_check_posix("/ab", out, 3) && out[0] == 0 && out[3] == 'G');
    CHECK(!path_check_posix("/", out, 1) && !path_check_posix("/", out, 0) && !path_check_posix(nullptr, out, 8));
    CHECK(path_check_posix("/", out, 2) && !strcmp(out, "/"));
}

TEST(test_more_network_forms, "fs: pathcheck network forms, remote / local drives without probing servers") {
    const char* net[] = { "\\\\x", "//x", "\\/x", "/\\x", "\\\\?\\C:\\x", "\\\\.\\C:", "\\??\\x", "/?" "?/x", "\\?" "?/x",
                          "/??\\x", "\\\\" };
    for (const char* p : net) {
        CHECKF(path_is_network_form(p), "network form %s", p);
        CHECKF(path_may_be_remote(p), "remote %s", p);
    }
    const char* not_net[] = { "\\", "/", "\\x", "/x", "\\??", "\\?\?x", "\\?\\x", "C:\\x", "x", "C:", "?\\x" };
    for (const char* p : not_net) CHECKF(!path_is_network_form(p), "not a network form %s", p);
    CHECK(!path_is_network_form(nullptr) && !path_may_be_remote(nullptr));
    CHECK(!path_dir_ok_nonblocking(nullptr));

    // Relative paths resolve against the (local) current folder; very long ones are "can't tell".
    CHECK(!path_may_be_remote("relative\\x") && !path_may_be_remote("."));
    char* lp = (char*)malloc(1100);
    CHECK(lp != nullptr);
    if (lp) {
        memcpy(lp, "C:\\", 3);
        memset(lp + 3, 'a', 1096);
        lp[1099] = 0;
        CHECK(path_may_be_remote(lp));
        free(lp);
    }

    // A drive letter without a volume is not local; the temp folder (a file and a folder) is.
    const DWORD drives = GetLogicalDrives();
    for (int i = 25; i >= 3; --i) {
        if (drives & (1u << i)) continue;
        const char p[] = { (char)('A' + i), ':', '\\', 'x', 0 };
        CHECKF(!path_drive_is_local(p), "%s", p);
        break;
    }
    CHECK(!path_drive_is_local(nullptr) && !path_drive_is_local("") && !path_drive_is_local("1:\\") &&
          !path_drive_is_local("\\\\x\\y"));
    char dir[PATH_CAP], checked[PATH_CAP], f[PATH_CAP];
    temp_dir("more-net", dir, sizeof(dir));
    CHECK(path_check_local(dir, checked, sizeof(checked)) && path_drive_is_local(checked));
    CHECK(path_dir_ok_nonblocking(dir));
    path_join(f, sizeof(f), dir, "file.txt");
    CHECK(raw_write(f, "x", 1));
    CHECK(!path_dir_ok_nonblocking(f));
}

// ---- app folders (parameters only: nothing is created outside the temp folder) ----

TEST(test_more_appdirs, "fs: exe / known folders at exact capacities, app_data_dir without creating, portable ini") {
    char p[PATH_CAP];
    CHECK(exe_path(p, sizeof(p)));
    const u32 n = (u32)strlen(p);
    char* exact = (char*)malloc(n + 2);
    CHECK(exact != nullptr);
    if (!exact) return;
    memset(exact, 'G', n + 2);
    CHECK(exe_path(exact, n + 1) && !strcmp(exact, p) && exact[n + 1] == 'G');
    memset(exact, 'G', n + 2);
    CHECK(!exe_path(exact, n) && exact[0] == 0 && exact[n] == 'G');
    memset(exact, 'G', n + 2);
    CHECK(!exe_path(exact, 0) && exact[0] == 'G');
    free(exact);
    char d[PATH_CAP];
    CHECK(exe_dir(d, sizeof(d)) && !strchr(d + 3, '/') && d[strlen(d) - 1] != '\\');

    for (u8 k = 0; k < KNOWN_FOLDER_COUNT; ++k) {
        if (!known_folder(k, p, sizeof(p))) continue;       // e.g. a folder this machine doesn't have
        CHECKF(((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && p[2] == '\\', "%u: %s", k, p);
        CHECKF(strlen(p) == 3 || p[strlen(p) - 1] != '\\', "%u: %s", k, p);
    }
    CHECK(known_folder(KNOWN_ROAMING_APP_DATA, p, sizeof(p)));
    const u32 rn = (u32)strlen(p);
    char small[8] = "GGGGGGG";
    CHECK(!known_folder(KNOWN_ROAMING_APP_DATA, small, 0) && small[0] == 'G');
    CHECK(!known_folder(255, small, sizeof(small)) && !small[0]);

    // app_data_dir: joined, never created here (create = false); doesn't fit / no app name: "".
    char want[PATH_CAP];
    path_join(want, sizeof(want), p, "zc-test-app\xC3\xA4");
    CHECK(app_data_dir(KNOWN_ROAMING_APP_DATA, "zc-test-app\xC3\xA4", false, d, sizeof(d)) && !strcmp(d, want));
    CHECK(!is_dir(d));
    char* buf = (char*)malloc(rn + 64);
    CHECK(buf != nullptr);
    if (!buf) return;
    memset(buf, 'G', rn + 64);
    CHECK(app_data_dir(KNOWN_ROAMING_APP_DATA, "app", false, buf, rn + 5) && buf[rn + 5] == 'G');     // "\app" + NUL
    memset(buf, 'G', rn + 64);
    CHECK(!app_data_dir(KNOWN_ROAMING_APP_DATA, "app", false, buf, rn + 4) && buf[0] == 0 && buf[rn + 4] == 'G');
    CHECK(!app_data_dir(KNOWN_ROAMING_APP_DATA, nullptr, false, d, sizeof(d)) && !d[0]);
    CHECK(!app_data_dir(KNOWN_FOLDER_COUNT, "app", false, d, sizeof(d)) && !d[0]);
    memset(buf, 'G', rn + 64);
    CHECK(!app_data_dir(KNOWN_ROAMING_APP_DATA, "app", false, buf, 0) && buf[0] == 'G');
    free(buf);
}

namespace {
u32 g_check_calls;
bool check_with_why(const char* path8, char* why, u32 cap, void* user) {
    ++g_check_calls;
    if (user) {
        str_copy(why, cap, "leftover");        // a why written by a check that accepts is cleared
        return true;
    }
    return false;                               // refuses without a reason
}
}  // namespace

TEST(test_more_app_ini, "fs: portable ini: trailing separators, long / unicode folders, check results, overflow") {
    char dir[PATH_CAP], ini[PATH_CAP], base[PATH_CAP], roaming[PATH_CAP];
    temp_dir("more-ini \xC3\xA4", dir, sizeof(dir));
    CHECK(known_folder(KNOWN_ROAMING_APP_DATA, base, sizeof(base)));
    snprintf(roaming, sizeof(roaming), "%s\\zc-test-app\\zc.ini", base);
    path_join(ini, sizeof(ini), dir, "zc.ini");
    CHECK(raw_write(ini, "[x]\n", 4));
    AppIni r;
    // The folder with a trailing separator: still the same file.
    char slashed[PATH_CAP];
    snprintf(slashed, sizeof(slashed), "%s\\", dir);
    CHECK(app_ini_path_at(slashed, "zc-test-app", "zc.ini", 0, nullptr, nullptr, &r) && r.portable && !strcmp(r.path, ini));
    // A check that accepts and leaves text in why: why is cleared; one that refuses silently gets the default reason.
    g_check_calls = 0;
    CHECK(app_ini_path_at(dir, "zc-test-app", "zc.ini", 0, check_with_why, (void*)1, &r) && r.portable && !r.why[0]);
    CHECK(app_ini_path_at(dir, "zc-test-app", "zc.ini", 0, check_with_why, nullptr, &r) && !r.portable && r.rejected);
    CHECK(!strcmp(r.why, "refused by the check") && !strcmp(r.path, roaming) && g_check_calls == 2);
    // A missing ini: the check is not called.
    CHECK(app_ini_path_at(dir, "zc-test-app", "other.ini", 0, check_with_why, nullptr, &r) && !r.portable && !r.rejected);
    CHECK(g_check_calls == 2);
    // "" portable folder = none.
    CHECK(app_ini_path_at("", "zc-test-app", "zc.ini", APPINI_PORTABLE_ANY, nullptr, nullptr, &r) && !r.portable);
    // A portable folder beyond MAX_PATH.
    char deep[PATH_CAP], deep_ini[PATH_CAP];
    str_copy(deep, sizeof(deep), dir);
    for (u32 i = 0; i < 10; ++i) str_append(deep, sizeof(deep), "\\abcdefghijklmnopqrstuvwxyz");
    CHECK(dir_create_all(deep));
    path_join(deep_ini, sizeof(deep_ini), deep, "zc.ini");
    CHECK(raw_write(deep_ini, "[x]\n", 4));
    CHECK(app_ini_path_at(deep, "zc-test-app", "zc.ini", 0, nullptr, nullptr, &r) && r.portable && !strcmp(r.path, deep_ini));
    // Names that don't fit in AppIni::path: portable skipped, and no per-user path either -> false, path "".
    char huge[PATH_CAP + 16];
    memset(huge, 'n', sizeof(huge) - 1);
    huge[sizeof(huge) - 1] = 0;
    CHECK(!app_ini_path_at(dir, "zc-test-app", huge, APPINI_PORTABLE_ANY, nullptr, nullptr, &r) && !r.path[0] && !r.portable);
    CHECK(app_ini_path_at(dir, huge, "zc.ini", 0, nullptr, nullptr, &r) && r.portable && !strcmp(r.path, ini));
    file_delete(deep_ini);
}

// ---- file trust (what can run unelevated) ----

namespace {
// A folder with a protected DACL: SYSTEM, Administrators, the current user (inherited by files) plus `extra` SDDL ACEs.
bool make_private_dir(const char* dir8, const wchar_t* extra) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    union {
        TOKEN_USER user;
        u8 buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } u;
    DWORD size = 0;
    const bool got = GetTokenInformation(token, TokenUser, u.buf, sizeof(u.buf), &size) != 0;
    CloseHandle(token);
    LPWSTR sid = nullptr;
    if (!got || !ConvertSidToStringSidW(u.user.User.Sid, &sid)) return false;
    wchar_t sddl[1024];
    swprintf(sddl, ARRAY_COUNT(sddl), L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)%s", sid, extra);
    LocalFree(sid);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, FALSE };
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr))
        return false;
    wchar_t w[4096];
    const bool ok = path_wide_long(dir8, w, ARRAY_COUNT(w)) && CreateDirectoryW(w, &sa) != 0;
    LocalFree(sa.lpSecurityDescriptor);
    return ok;
}

bool write_zone(const char* path8, const void* text, u32 len) {
    char ads[PATH_CAP];
    snprintf(ads, sizeof(ads), "%s:Zone.Identifier", path8);
    for (u32 attempt = 0; attempt < 16; ++attempt) {
        if (raw_write(ads, text, len)) return true;
        const DWORD e = GetLastError();
        if (e != ERROR_SHARING_VIOLATION && e != ERROR_LOCK_VIOLATION) return false;
        Sleep(20);
    }
    return false;
}
bool write_zone_str(const char* path8, const char* text) { return write_zone(path8, text, (u32)strlen(text)); }
}  // namespace

TEST(test_more_trust_zone, "fs: file trust: Zone.Identifier parsing (zones, case, line starts, size, NULs)") {
    char dir[PATH_CAP], ini[PATH_CAP], why[256];
    test_temp_path8("more-zone", dir, sizeof(dir));
    CHECK(make_private_dir(dir, L""));
    path_join(ini, sizeof(ini), dir, "z\xC3\xA4.ini");
    CHECK(raw_write(ini, "[x]\n", 4));
    CHECKF(file_trust_ok(ini, FILETRUST_ZONE, why, sizeof(why)), "%s", why);

    struct { const char* zone; bool ok; } zones[] = {
        { "[ZoneTransfer]\r\nZoneId=0\r\n", true },  { "[ZoneTransfer]\nzoneid=1\n", true },
        { "ZoneId=01", true },                       { "ZoneId=1", true },
        { "[ZoneTransfer]\r\nZoneId=2\r\n", false }, { "ZoneId=4", false },
        { "ZoneId=", false },                        { "ZoneId=x", false },
        { "ZoneId=1000", false },                    { "ZoneId=-1", false },
        { "xZoneId=1", false },                      { " ZoneId=1", false },
        { "", false },                               { "ZoneId=3\r\nZoneId=1\r\n", false },
        { "HostUrl=x\nZoneId=0\n", true },
    };
    for (const auto& z : zones) {
        CHECK(write_zone_str(ini, z.zone));
        why[0] = 0;
        const bool ok = file_trust_ok(ini, FILETRUST_ZONE, why, sizeof(why));
        CHECKF(ok == z.ok, "zone \"%s\": %d (%s)", z.zone, ok, why);
        if (!z.ok) CHECK(strstr(why, "Mark of the Web") != nullptr);
    }
    // A NUL before the ZoneId ends the text (not trusted); a ZoneId past the first 4095 bytes is not seen.
    CHECK(write_zone(ini, "x\0\nZoneId=0\n", 12));
    CHECK(!file_trust_ok(ini, FILETRUST_ZONE, why, sizeof(why)));
    char* big = (char*)malloc(6000);
    CHECK(big != nullptr);
    if (big) {
        memset(big, 'a', 6000);
        big[0] = '[';
        big[4999] = '\n';
        memcpy(big + 5000, "ZoneId=0\n", 9);
        CHECK(write_zone(ini, big, 5009));
        CHECK(!file_trust_ok(ini, FILETRUST_ZONE, why, sizeof(why)));
        free(big);
    }
    // why: null, or cut to cap.
    CHECK(write_zone_str(ini, "ZoneId=3"));
    CHECK(!file_trust_ok(ini, FILETRUST_ALL, nullptr, 0));
    char tiny[8];
    memset(tiny, 'G', sizeof(tiny));
    CHECK(!file_trust_ok(ini, FILETRUST_ZONE, tiny, 4) && !strcmp(tiny, "it ") && tiny[4] == 'G');
    // Zone only: a missing file has no mark (the ACL checks are what catch it).
    char missing[PATH_CAP];
    path_join(missing, sizeof(missing), dir, "missing.ini");
    CHECK(file_trust_ok(missing, FILETRUST_ZONE, why, sizeof(why)));
    CHECK(!file_trust_ok(missing, FILETRUST_FILE_ACL, why, sizeof(why)) && strstr(why, "can't be read (error 2)"));
    // Stream / trimmed names are refused with ZONE only, and not with the ACL checks alone.
    char odd[PATH_CAP];
    snprintf(odd, sizeof(odd), "%s:s", ini);
    CHECK(!file_trust_ok(odd, FILETRUST_ZONE, why, sizeof(why)) && !strcmp(why, "the path is not a plain file name"));
    snprintf(odd, sizeof(odd), "%s/ ", dir);
    CHECK(!file_trust_ok(odd, FILETRUST_ZONE, why, sizeof(why)) && !strcmp(why, "the path is not a plain file name"));
}

TEST(test_more_trust_acl, "fs: file trust: deny / inherit-only ACEs, write-DAC / owner / delete-child, domain groups, long") {
    char dir[PATH_CAP], ini[PATH_CAP], why[256];
    struct { const wchar_t* extra; bool file_ok; bool folder_ok; } cases[] = {
        { L"(A;OICI;FR;;;WD)", true, true },                            // read for everyone: fine
        { L"(A;OICIIO;FA;;;WD)", false, true },                         // inherit-only: not the folder, but the file
        { L"(D;;0x2;;;WD)(A;;0x2;;;WD)", true, false },                 // deny ACEs are not credited
        { L"(A;;WD;;;BU)", true, false },                               // WRITE_DAC on the folder
        { L"(A;;WO;;;AU)", true, false },                               // WRITE_OWNER
        { L"(A;;0x40;;;IU)", true, false },                             // FILE_DELETE_CHILD
        { L"(A;;0x4;;;WD)", true, false },                              // FILE_ADD_SUBDIRECTORY
        { L"(A;;GA;;;WD)", true, false },                               // GENERIC_ALL
        { L"(A;;0x2;;;S-1-5-21-1-2-3-513)", true, false },              // Domain Users
        { L"(A;;0x2;;;S-1-5-21-1-2-3-515)", true, false },              // Domain Computers
        { L"(A;;0x2;;;AN)", true, false },                              // Anonymous
        { L"(A;;0x2;;;S-1-15-2-1)", true, false },                      // ALL APPLICATION PACKAGES
        { L"(A;CI;0x2;;;WD)", true, false },                            // container-inherit applies to the folder
        { L"(A;OI;WD;;;WD)", false, false },                            // object-inherit: the file gets WRITE_DAC
    };
    for (u32 i = 0; i < ARRAY_COUNT(cases); ++i) {
        char name[32];
        snprintf(name, sizeof(name), "more-acl%u", i);
        test_temp_path8(name, dir, sizeof(dir));
        CHECKF(make_private_dir(dir, cases[i].extra), "acl %u", i);
        path_join(ini, sizeof(ini), dir, "app.ini");
        CHECK(raw_write(ini, "[x]\n", 4));
        why[0] = 0;
        CHECKF(file_trust_ok(ini, FILETRUST_FILE_ACL, why, sizeof(why)) == cases[i].file_ok, "acl %u file: %s", i, why);
        why[0] = 0;
        CHECKF(file_trust_ok(ini, FILETRUST_FOLDER_ACL, why, sizeof(why)) == cases[i].folder_ok, "acl %u folder: %s", i, why);
        if (!cases[i].folder_ok) CHECKF(!strcmp(why, "other users can change its folder"), "acl %u: %s", i, why);
        CHECK(file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)) == (cases[i].file_ok && cases[i].folder_ok));
        CHECK(filetrust_portable_check(ini, why, sizeof(why), nullptr) == (cases[i].file_ok && cases[i].folder_ok));
        file_delete(ini);
    }

    // A trusted folder deeper than MAX_PATH, a unicode name, '/' separators; app_ini_path_at with the trust check.
    test_temp_path8("more-acl-deep", dir, sizeof(dir));
    CHECK(make_private_dir(dir, L""));
    char deep[PATH_CAP];
    str_copy(deep, sizeof(deep), dir);
    for (u32 i = 0; i < 10; ++i) str_append(deep, sizeof(deep), "/abcdefghijklmnopqrstuvwxyz");
    CHECK(dir_create_all(deep));
    path_join(ini, sizeof(ini), deep, "\xE6\x97\xA5.ini");
    CHECK(raw_write(ini, "[x]\n", 4));
    CHECKF(file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)), "%s", why);
    AppIni r;
    CHECK(app_ini_path_at(deep, "zc-test-app", "\xE6\x97\xA5.ini", 0, filetrust_portable_check, nullptr, &r) && r.portable);
    CHECK(write_zone_str(ini, "[ZoneTransfer]\r\nZoneId=3\r\n"));
    CHECK(app_ini_path_at(deep, "zc-test-app", "\xE6\x97\xA5.ini", 0, filetrust_portable_check, nullptr, &r));
    CHECK(!r.portable && r.rejected && strstr(r.why, "Mark of the Web"));
    CHECK(!file_trust_ok("C:", FILETRUST_FOLDER_ACL, why, sizeof(why)) && !strcmp(why, "the path has no folder"));
}
