// Test runner: runs every registered test (in registration order) whose label matches a filter.
#include "zc/test.h"
#include "zc/str.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

std::atomic<u32> g_checks, g_failures;
bool g_verbose;

static TestReg* s_head;
static TestReg* s_tail;
static TestEarlyReg* s_early;
static const char* s_current = "";
static char s_name[64] = "zc-tests";
static wchar_t s_temp_dir[MAX_PATH];
static SRWLOCK s_print_lock = SRWLOCK_INIT;

void test_register(TestReg* r) {
    r->next = nullptr;
    if (s_tail) s_tail->next = r;
    else s_head = r;
    s_tail = r;
}

void test_register_early(TestEarlyReg* r) {
    r->next = s_early;
    s_early = r;
}

void test_set_name(const char* name) { str_copy(s_name, sizeof(s_name), name); }
const char* test_current() { return s_current; }

void check_failed(const char* file, int line, const char* fmt, ...) {
    ++g_failures;
    const char* base = strrchr(file, '\\');
    if (!base) base = strrchr(file, '/');
    base = base ? base + 1 : file;
    AcquireSRWLockExclusive(&s_print_lock);     // tests may check from worker threads
    fprintf(stderr, "FAIL [%s] %s:%d: ", s_current, base, line);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    ReleaseSRWLockExclusive(&s_print_lock);
}

// Deletes the folder tree in `path` (a "\\?\" path, `len` chars, buffer of `cap`; long paths fine). Best effort;
// links are removed, never followed. `path` is restored on return.
static void remove_tree_at(wchar_t* path, size_t len, size_t cap) {
    if (len + 3 >= cap) return;
    wcscpy_s(path + len, cap - len, L"\\*");
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(path, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            const size_t n = wcslen(fd.cFileName);
            if (len + 1 + n + 3 >= cap) continue;
            path[len] = L'\\';
            wcscpy_s(path + len + 1, cap - len - 1, fd.cFileName);
            SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
            const bool dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            const bool link = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            if (dir && !link) remove_tree_at(path, len + 1 + n, cap);
            else if (dir) RemoveDirectoryW(path);
            else DeleteFileW(path);
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    path[len] = 0;
    RemoveDirectoryW(path);
}

static void remove_tree(const wchar_t* dir) {
    // A link in place of the folder itself is removed, never followed (enumerating it would delete the target's files).
    const DWORD attrs = GetFileAttributesW(dir);
    if (attrs == INVALID_FILE_ATTRIBUTES) return;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(dir);
        else DeleteFileW(dir);
        return;
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) return;
    constexpr size_t CAP = 32768;
    wchar_t* path = (wchar_t*)malloc(CAP * sizeof(wchar_t));
    if (!path) return;
    if (swprintf(path, CAP, L"\\\\?\\%s", dir) > 0) remove_tree_at(path, wcslen(path), CAP);
    free(path);
}

const wchar_t* test_temp_path(const wchar_t* name, wchar_t* buf, u32 cap) {
    if (!s_temp_dir[0]) {
        wchar_t tmp[MAX_PATH + 1], wname[64];
        const DWORD n = GetTempPathW(ARRAY_COUNT(tmp), tmp);
        // Never fall back to a cut or empty name: the folder is deleted recursively below and at the end of the run.
        if (n == 0 || n >= ARRAY_COUNT(tmp) || (!wide_from_utf8(wname, ARRAY_COUNT(wname), s_name) && s_name[0]) ||
            swprintf(s_temp_dir, MAX_PATH, L"%s%s-%lu", tmp, wname, GetCurrentProcessId()) <= 0) {
            s_temp_dir[0] = 0;
            fprintf(stderr, "test harness: no usable temp folder\n");
            ExitProcess(2);
        }
        // A folder of an earlier run whose process had the same id (ids are reused) must not leak into this run.
        remove_tree(s_temp_dir);
        CreateDirectoryW(s_temp_dir, nullptr);
    }
    if (!buf || !cap) return buf;
    if (swprintf(buf, cap, L"%s\\%s", s_temp_dir, name ? name : L"") <= 0) buf[0] = 0;     // never a cut path
    return buf;
}

const char* test_temp_path8(const char* name, char* buf, u32 cap) {
    wchar_t wname[MAX_PATH], wpath[MAX_PATH];
    if (!buf || !cap) return buf;
    buf[0] = 0;
    // A name that doesn't convert must not turn into "" (the temp folder itself).
    if (!wide_from_utf8(wname, MAX_PATH, name) && name && name[0]) return buf;
    test_temp_path(wname, wpath, MAX_PATH);
    if (wpath[0]) utf8_from_wide(buf, cap, wpath);
    return buf;
}

const wchar_t* test_self_exe() {
    static wchar_t exe[MAX_PATH];
    if (!exe[0]) GetModuleFileNameW(nullptr, exe, MAX_PATH);
    return exe;
}

char* test_read_file(const char* path8, u32* len) {
    wchar_t w[MAX_PATH];
    if (!wide_from_utf8(w, MAX_PATH, path8)) return nullptr;
    HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return nullptr;
    LARGE_INTEGER size;
    char* buf = nullptr;
    DWORD got = 0;
    if (GetFileSizeEx(h, &size) && size.QuadPart < 256 * 1024 * 1024 &&
        (buf = (char*)malloc((size_t)size.QuadPart + 1)) &&
        ReadFile(h, buf, (DWORD)size.QuadPart, &got, nullptr) && got == (DWORD)size.QuadPart) {
        buf[got] = 0;
        if (len) *len = got;
    } else {
        free(buf);
        buf = nullptr;
    }
    CloseHandle(h);
    return buf;
}

static bool contains_ci(const char* s, const char* sub) {
    const size_t n = strlen(sub);
    for (; *s; ++s)
        if (_strnicmp(s, sub, n) == 0) return true;
    return n == 0;
}

int test_main(int argc, wchar_t** argv) {
    for (TestEarlyReg* e = s_early; e; e = e->next) {
        const int rc = e->fn(argc, argv);
        if (rc >= 0) return rc;
    }
    SetConsoleOutputCP(CP_UTF8);
    static char filters[16][256];
    u32 nfilters = 0;
    bool list = false, keep = false;
    for (int i = 1; i < argc; ++i) {
        if (!wcscmp(argv[i], L"-v")) g_verbose = true;
        else if (!wcscmp(argv[i], L"-l")) list = true;
        else if (!wcscmp(argv[i], L"-k")) keep = true;
        else if (nfilters < ARRAY_COUNT(filters)) utf8_from_wide_trunc(filters[nfilters++], sizeof(filters[0]), argv[i]);
    }
    u32 run = 0, failed_tests = 0;
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    for (TestReg* r = s_head; r; r = r->next) {
        bool match = nfilters == 0;
        for (u32 i = 0; i < nfilters && !match; ++i) match = contains_ci(r->name, filters[i]);
        if (!match) continue;
        if (list) { printf("%s\n", r->name); continue; }
        s_current = r->name;
        const u32 before = g_failures;
        QueryPerformanceCounter(&t0);
        r->fn();
        QueryPerformanceCounter(&t1);
        ++run;
        const bool ok = g_failures == before;
        if (!ok) ++failed_tests;
        if (g_verbose || !ok)
            printf("%s %-56s %7.1f ms\n", ok ? "ok  " : "FAIL", r->name,
                   (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)f.QuadPart);
    }
    if (list) return 0;
    printf("%u tests, %u checks, %u failures (%u tests failed)\n", run, (u32)g_checks, (u32)g_failures, failed_tests);
    if (!g_failures && !keep && s_temp_dir[0]) remove_tree(s_temp_dir);       // kept after a failure for a look
    else if (s_temp_dir[0]) wprintf(L"temp folder kept: %s\n", s_temp_dir);
    return g_failures ? 1 : 0;
}
