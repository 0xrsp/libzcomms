// Fuzz tests of the fs area: path-safety checks on random / mutated path strings (inputs and outputs placed against a
// no-access page, so any read or write past them faults), with invariants checked against Win32's own path parser
// (GetFullPathNameW, string-only); path conversion / join helpers at random capacities; file read / write round
// trips of random sizes in the temp folder. Fuzzed names are only created under the temp folder.
#include "fuzz.h"
#include "zc/fileio.h"
#include "zc/pathsafe.h"
#include "zc/str.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

namespace {

// A buffer whose end touches a PAGE_NOACCESS page: data placed at its end can't be over-read or overrun silently.
struct GuardBuf {
    u8* base = nullptr;
    u32 size = 0;
    explicit GuardBuf(u32 usable) {
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        const u32 page = si.dwPageSize;
        size = (usable + page - 1) / page * page;
        base = (u8*)VirtualAlloc(nullptr, (SIZE_T)size + page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        DWORD old;
        if (base) VirtualProtect(base + size, page, PAGE_NOACCESS, &old);
    }
    ~GuardBuf() {
        if (base) VirtualFree(base, 0, MEM_RELEASE);
    }
    GuardBuf(const GuardBuf&) = delete;
    GuardBuf& operator=(const GuardBuf&) = delete;
    // `len` bytes + NUL, the NUL being the last readable byte.
    char* str(const void* s, u32 len) {
        char* p = (char*)base + size - (len + 1);
        memcpy(p, s, len);
        p[len] = 0;
        return p;
    }
    // `len` bytes, not terminated: the byte after them faults.
    char* span(const void* s, u32 len) {
        char* p = (char*)base + size - len;
        memcpy(p, s, len);
        return p;
    }
    char* out(u32 cap) {
        char* p = (char*)base + size - cap;
        memset(p, 0xCD, cap);
        return p;
    }
    wchar_t* wout(u32 cap) {
        wchar_t* p = (wchar_t*)(base + size) - cap;
        wmemset(p, 0xCDCD, cap);
        return p;
    }
};

const char* const k_path_dict[] = {
    "..", ".", "\\", "/", ":", "CON", "nul", "com1", "LPT\xC2\xB9", "CONIN$", "aux.txt", "prn ", "\\\\?\\", "\\\\.\\",
    ("\\?" "?\\"), "//", "C:", "c:\\", "C:/", "%", "%TEMP%", "~1", "PROGRA~1", "git~1", ".git", "\xC3\xA4", "\xE6\x97\xA5",
    "\xF0\x9F\x98\x80", "\xE2\x80\xAE", "\xEF\xBC\x8E", "\xC0\xAE", "\xED\xA0\x80", "\xC2\xA0", " ", ". ", "...", "::$DATA",
    ":Zone.Identifier", "*", "?", "\"", "<", ">", "|", "\t", "\x7F", "UNC\\", "@SSL", "DavWWWRoot", "a", "dir", "file.txt",
    "\\\\srv\\share", "x.exe", ".{3050F4D8-98B5-11CF-BB82-00AA00BDCE0B}",
};
const char* const k_seeds[] = {
    "a/b/c.txt", "dir/", "C:\\Users\\me\\x.ini", "c:/a/../b", "\\\\srv\\share\\x", "\\\\?\\C:\\x", "\\\\.\\pipe\\x",
    "/home/me/./x/../y", "C:\\a\\.\\b\\..\\c\\", "con.txt", "a/../../x", "x:y", "C:\\a:b", "\\??\\C:\\x", "C:foo",
    "C:\\PROGRA~1\\Git", "/mnt/c/Users", "\xC3\xA4/\xE6\x97\xA5.md", "C:\\x\\nul .txt", ".git/config",
};

// A path-like string in buf (not NUL-terminated); returns its length. Built from seeds / tokens, then mutated.
u32 gen_path(FuzzRng* r, u8* buf, u32 cap, const char* prefix) {
    u32 len = 0;
    const auto put = [&](const char* s) {
        const u32 n = (u32)strlen(s);
        if (len + n <= cap) {
            memcpy(buf + len, s, n);
            len += n;
        }
    };
    if (prefix && !fuzz_chance(r, 5)) put(prefix);
    if (fuzz_chance(r, 4)) {
        put(k_seeds[fuzz_below(r, ARRAY_COUNT(k_seeds))]);
    } else {
        const u32 n = fuzz_range(r, 1, 12);
        for (u32 i = 0; i < n; ++i) {
            if (fuzz_chance(r, 2)) {
                put(k_path_dict[fuzz_below(r, ARRAY_COUNT(k_path_dict))]);
            } else {
                char name[12];
                const u32 k = fuzz_range(r, 1, 10);
                fuzz_bytes_from(r, name, k, "abcdefghijklmnopqrstuvwxyzABCXYZ0123456789-_.~ ");
                name[k] = 0;
                put(name);
            }
            if (fuzz_chance(r, 2)) put(fuzz_chance(r, 3) ? "/" : "\\");
        }
    }
    if (fuzz_chance(r, 2)) len = fuzz_mutate(r, buf, len, cap, k_path_dict, ARRAY_COUNT(k_path_dict), 4);
    return len;
}

u32 cstr_len(const u8* buf, u32 len) {
    const void* z = memchr(buf, 0, len);
    return z ? (u32)((const u8*)z - buf) : len;
}

// UTF-8 -> UTF-16 like the A->W conversion of a careless caller (invalid bytes become U+FFFD); false when too long.
bool widen_lossy(const char* s, wchar_t* out, u32 cap) {
    if (!*s) {
        out[0] = 0;
        return cap > 0;
    }
    const int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, out, (int)cap);
    return n > 0;
}

bool valid_utf8(const char* s) { return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, nullptr, 0) > 0; }

bool full_path(const wchar_t* in, wchar_t* out, u32 cap) {
    const DWORD n = GetFullPathNameW(in, cap, out, nullptr);
    return n > 0 && n < cap;
}

// Separators unified to '\', repeated ones collapsed (the leading "\\" of a UNC path kept), trailing ones dropped,
// drive letter upper-cased: two paths naming the same place compare equal.
void canon(const wchar_t* s, wchar_t* out) {
    u32 n = 0, i = 0;
    const auto sep = [](wchar_t c) { return c == L'\\' || c == L'/'; };
    if (sep(s[0]) && sep(s[1])) {
        out[n++] = L'\\';
        out[n++] = L'\\';
        i = 2;
    }
    for (; s[i]; ++i) {
        const wchar_t c = sep(s[i]) ? L'\\' : s[i];
        if (c == L'\\' && n && out[n - 1] == L'\\' && n > 2) continue;
        out[n++] = c;
    }
    while (n > 2 && out[n - 1] == L'\\') --n;
    out[n] = 0;
    if (n >= 2 && out[1] == L':') out[0] = (wchar_t)towupper(out[0]);
}

}  // namespace

// ---- pathsafe ----

TEST(test_fuzz_rel_safe, "fuzz: pathsafe path_rel_safe: accepted names stay under the base") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: pathsafe path_rel_safe");
    GuardBuf in(4096);
    static const wchar_t base[] = L"C:\\zc-fuzz-base";
    char real_base[PATH_CAP];
    test_temp_path8("fuzz-rel", real_base, sizeof(real_base));
    CHECK(dir_create_all(real_base));
    wchar_t real_base_w[PATH_CAP], real_final[PATH_CAP];
    CHECK(wide_from_utf8(real_base_w, PATH_CAP, real_base));
    HANDLE bh = CreateFileW(real_base_w, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    const DWORD rfn = bh != INVALID_HANDLE_VALUE ? GetFinalPathNameByHandleW(bh, real_final, PATH_CAP, 0) : 0;
    if (bh != INVALID_HANDLE_VALUE) CloseHandle(bh);
    CHECK(rfn > 0 && rfn < PATH_CAP);
    u32 accepted = 0, created = 0;
    u8 buf[1024];
    for (u32 it = 0, n = fuzz_iters(4000); it < n; ++it) {
        u32 len = gen_path(&r, buf, sizeof(buf), nullptr);
        len = cstr_len(buf, len);
        const char* s = in.str(buf, len);
        if (!path_rel_safe(s)) continue;
        ++accepted;
        FUZZ_CHECK(len && !strchr(s, '\\') && !strchr(s, ':') && s[0] != '/', it, buf, len);
        // Joined under the base and resolved by Win32: exactly base\<the components>, nothing resolved away.
        wchar_t ws[1100], joined[1200], full[1300];
        if (!widen_lossy(s, ws, ARRAY_COUNT(ws))) continue;
        for (wchar_t* p = ws; *p; ++p)
            if (*p == L'/') *p = L'\\';
        swprintf(joined, ARRAY_COUNT(joined), L"%s\\%s", base, ws);
        const bool resolved = full_path(joined, full, ARRAY_COUNT(full));
        FUZZ_CHECK(resolved && !wcscmp(full, joined), it, buf, len);
        // Some of them for real, under the temp folder: the file opened is inside it.
        const size_t sl = strlen(s);
        if (created < 150 && sl < 120 && s[sl - 1] != '/' && valid_utf8(s) && fuzz_chance(&r, 4)) {
            char path[PATH_CAP];
            snprintf(path, sizeof(path), "%s\\%s", real_base, s);
            if (!file_write_atomic_ex(path, "x", 1, ATOMIC_CREATE_DIRS, nullptr, 0)) continue;
            ++created;
            wchar_t wp[PATH_CAP], fin[PATH_CAP];
            HANDLE h = path_wide_long(path, wp, PATH_CAP)
                           ? CreateFileW(wp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr)
                           : INVALID_HANDLE_VALUE;
            FUZZ_CHECK(h != INVALID_HANDLE_VALUE, it, buf, len);
            if (h == INVALID_HANDLE_VALUE) continue;
            const DWORD fn = GetFinalPathNameByHandleW(h, fin, PATH_CAP, 0);
            CloseHandle(h);
            FUZZ_CHECK(fn > rfn && !_wcsnicmp(fin, real_final, rfn) && fin[rfn] == L'\\', it, buf, len);
        }
    }
    CHECKF(accepted > fuzz_iters(4000) / 50, "only %u accepted", accepted);
    if (g_verbose) printf("    %u accepted, %u created\n", accepted, created);
}

TEST(test_fuzz_abs_safe, "fuzz: pathsafe path_abs_safe: accepted paths mean the same to Win32") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: pathsafe path_abs_safe");
    GuardBuf in(4096);
    static const char* const prefixes[] = { "C:\\", "d:/", "\\\\srv\\share\\", "//srv/", "C:", "\\" };
    u32 accepted = 0;
    u8 buf[1024];
    for (u32 it = 0, n = fuzz_iters(4000); it < n; ++it) {
        u32 len = gen_path(&r, buf, sizeof(buf), prefixes[fuzz_below(&r, ARRAY_COUNT(prefixes))]);
        len = cstr_len(buf, len);
        const char* s = in.str(buf, len);
        path_opens_as_program(s);       // no crash / over-read on anything
        if (!path_abs_safe(s)) continue;
        ++accepted;
        wchar_t ws[1100], full[1300], a[1300], b[1300];
        if (!widen_lossy(s, ws, ARRAY_COUNT(ws))) continue;
        const bool resolved = full_path(ws, full, ARRAY_COUNT(full));
        FUZZ_CHECK(resolved, it, buf, len);
        if (!resolved) continue;
        canon(ws, a);
        canon(full, b);
        FUZZ_CHECK(!wcscmp(a, b), it, buf, len);
        FUZZ_CHECK(wcsncmp(full, L"\\\\.\\", 4) && wcsncmp(full, L"\\\\?\\", 4), it, buf, len);
    }
    CHECKF(accepted > fuzz_iters(4000) / 50, "only %u accepted", accepted);
    if (g_verbose) printf("    %u accepted\n", accepted);
}

TEST(test_fuzz_check_local, "fuzz: pathsafe path_check_local: bounds, idempotent, canonical, agrees with Win32") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: pathsafe path_check_local");
    GuardBuf in(4096), out(4096);
    static const char* const prefixes[] = { "C:\\", "c:/", "Z:\\\\", "C:", "\\\\", "/" };
    u32 accepted = 0;
    u8 buf[1024];
    char ref[1100], again[1100];
    for (u32 it = 0, n = fuzz_iters(4000); it < n; ++it) {
        u32 len = gen_path(&r, buf, sizeof(buf), prefixes[fuzz_below(&r, ARRAY_COUNT(prefixes))]);
        len = cstr_len(buf, len);
        const char* s = in.str(buf, len);
        const bool ok = path_check_local(s, ref, sizeof(ref));
        FUZZ_CHECK(ok || !ref[0], it, buf, len);
        // Any capacity: never past it; "" on failure; success only with the full answer.
        const u32 rl = ok ? (u32)strlen(ref) : 0;
        const u32 cap = fuzz_below(&r, (ok ? rl : 64) + 8);
        char* o = out.out(cap);
        const bool ok2 = path_check_local(s, o, cap);
        FUZZ_CHECK(!ok2 || (ok && !strcmp(o, ref)), it, buf, len);
        FUZZ_CHECK(ok2 || !cap || o[0] == 0, it, buf, len);
        FUZZ_CHECK(!ok2 || cap > rl, it, buf, len);
        if (!ok) continue;
        ++accepted;
        // Canonical: "X:\" + segments, '\' only, no empty / "." / ".." segment, no trailing '\' but on the root.
        bool form = ref[0] >= 'A' && ref[0] <= 'Z' && ref[1] == ':' && ref[2] == '\\' && !strchr(ref, '/') &&
                    !strstr(ref, "\\\\") && (rl == 3 || ref[rl - 1] != '\\');
        for (const char* p = ref + 2; *p && form; ++p)
            if (*p == '\\' && p[1] == '.' && (p[2] == '\\' || !p[2] || (p[2] == '.' && (p[3] == '\\' || !p[3])))) form = false;
        FUZZ_CHECK(form, it, buf, len);
        FUZZ_CHECK(path_check_local(ref, again, sizeof(again)) && !strcmp(again, ref), it, buf, len);
        FUZZ_CHECK(path_abs_safe(ref) && !path_is_network_form(ref), it, buf, len);
        // Win32 resolves the input to the same path, and leaves the output as it is.
        wchar_t ws[1100], wref[1100], full[1300], a[1300], b[1300];
        FUZZ_CHECK(wide_from_utf8(ws, ARRAY_COUNT(ws), s) && wide_from_utf8(wref, ARRAY_COUNT(wref), ref), it, buf, len);
        FUZZ_CHECK(full_path(wref, full, ARRAY_COUNT(full)) && !wcscmp(full, wref), it, buf, len);
        FUZZ_CHECK(full_path(ws, full, ARRAY_COUNT(full)), it, buf, len);
        canon(full, a);
        canon(wref, b);
        FUZZ_CHECK(!wcscmp(a, b), it, buf, len);
    }
    CHECKF(accepted > fuzz_iters(4000) / 50, "only %u accepted", accepted);
    if (g_verbose) printf("    %u accepted\n", accepted);
}

TEST(test_fuzz_check_posix, "fuzz: pathsafe path_check_posix: bounds, idempotent, canonical") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: pathsafe path_check_posix");
    GuardBuf in(4096), out(4096);
    u32 accepted = 0;
    u8 buf[1024];
    char ref[1100], again[1100];
    for (u32 it = 0, n = fuzz_iters(3000); it < n; ++it) {
        u32 len = gen_path(&r, buf, sizeof(buf), "/");
        len = cstr_len(buf, len);
        const char* s = in.str(buf, len);
        const bool ok = path_check_posix(s, ref, sizeof(ref));
        FUZZ_CHECK(ok || !ref[0], it, buf, len);
        const u32 rl = ok ? (u32)strlen(ref) : 0;
        const u32 cap = fuzz_below(&r, (ok ? rl : 64) + 8);
        char* o = out.out(cap);
        const bool ok2 = path_check_posix(s, o, cap);
        FUZZ_CHECK(!ok2 || (ok && !strcmp(o, ref)), it, buf, len);
        FUZZ_CHECK(ok2 || !cap || o[0] == 0, it, buf, len);
        FUZZ_CHECK(!ok2 || cap > rl, it, buf, len);
        if (!ok) continue;
        ++accepted;
        bool form = ref[0] == '/' && !strchr(ref, '\\') && !strstr(ref, "//") && (rl == 1 || ref[rl - 1] != '/') &&
                    rl <= len;
        for (const char* p = ref; *p && form; ++p)
            if (*p == '/' && p[1] == '.' && (p[2] == '/' || !p[2] || (p[2] == '.' && (p[3] == '/' || !p[3])))) form = false;
        FUZZ_CHECK(form, it, buf, len);
        FUZZ_CHECK(path_check_posix(ref, again, sizeof(again)) && !strcmp(again, ref), it, buf, len);
    }
    CHECKF(accepted > fuzz_iters(3000) / 50, "only %u accepted", accepted);
    if (g_verbose) printf("    %u accepted\n", accepted);
}

TEST(test_fuzz_device_names, "fuzz: pathsafe path_is_device_name: exact spans, agrees with Win32's device mapping") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: pathsafe path_is_device_name");
    GuardBuf in(4096);
    static const char* const devs[] = { "con", "PRN", "aux", "Nul", "com1", "COM9", "lpt0", "LPT3", "conin$", "CONOUT$",
                                        "com\xC2\xB9", "lpt\xC2\xB2", "COM\xC2\xB3" };
    static const char* const tails[] = { "", " ", "  ", ".", ".txt", " .txt", ":", ":x", "..", ". .", "\t", "x", "0",
                                         "\xC2\xA0", "$", ".tar.gz", " :x" };
    u32 win32_devices = 0;
    u8 buf[256];
    for (u32 it = 0, n = fuzz_iters(4000); it < n; ++it) {
        u32 len = 0;
        if (fuzz_chance(&r, 4)) {
            len = gen_path(&r, buf, sizeof(buf), nullptr);
        } else {
            char t[64];
            snprintf(t, sizeof(t), "%s%s", devs[fuzz_below(&r, ARRAY_COUNT(devs))], tails[fuzz_below(&r, ARRAY_COUNT(tails))]);
            len = (u32)strlen(t);
            memcpy(buf, t, len);
            if (fuzz_chance(&r, 2)) len = fuzz_mutate(&r, buf, len, sizeof(buf), k_path_dict, ARRAY_COUNT(k_path_dict), 2);
        }
        len = cstr_len(buf, len);
        const bool dev = path_is_device_name(in.span(buf, len), len);       // exactly len bytes: no terminator
        // Every prefix span is judged without reading past it either.
        const u32 cut = fuzz_below(&r, len + 1);
        path_is_device_name(in.span(buf, cut), cut);
        // Win32's own mapping (a bare name, string-only): whatever it turns into "\\.\<device>" must be refused here.
        if (!len || memchr(buf, '\\', len) || memchr(buf, '/', len) || (len >= 2 && buf[1] == ':')) continue;
        wchar_t ws[300], full[600];
        if (!widen_lossy(in.str(buf, len), ws, ARRAY_COUNT(ws)) || !full_path(ws, full, ARRAY_COUNT(full))) continue;
        if (wcsncmp(full, L"\\\\.\\", 4)) continue;
        ++win32_devices;
        FUZZ_CHECK(dev, it, buf, len);
    }
    CHECKF(win32_devices > 0, "Win32 mapped no name to a device");
    if (g_verbose) printf("    %u names Win32 maps to devices\n", win32_devices);
}

TEST(test_fuzz_program_url_network, "fuzz: pathsafe program types, web URLs, network forms") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: pathsafe program url network");
    GuardBuf in(16384);
    static const char* const url_dict[] = { "https://", "http://", "HTTPS://", "@", ":", "/", "?", "#", "%", "%22", "[",
                                            "]", "{", "}", "|", "^", "`", "\\", "\"", "<", ">", " ", "\t", "\x7F", "\xC3\xA4",
                                            "..", "-", ".", "a.com", "example.invalid", ":8080", "javascript:", "file:///" };
    u8 buf[1024];
    for (u32 it = 0, n = fuzz_iters(4000); it < n; ++it) {
        u32 len = gen_path(&r, buf, sizeof(buf) - 16, nullptr);
        len = cstr_len(buf, len);
        // Program types: a dangerous extension, a trailing '.' / separator always count.
        const char* s = in.str(buf, len);
        path_opens_as_program(s);
        static const char* const suffix[] = { ".exe", ".BAT", ".lnk", ".", "\\", "/", " ", ".{x}" };
        const char* sfx = suffix[fuzz_below(&r, ARRAY_COUNT(suffix))];
        u8 tmp[1040];
        memcpy(tmp, buf, len);
        memcpy(tmp + len, sfx, strlen(sfx));
        const u32 tl = len + (u32)strlen(sfx);
        FUZZ_CHECK(path_opens_as_program(in.str(tmp, tl)), it, tmp, tl);
        // Network forms are never probed: may-be-remote without touching anything.
        s = in.str(buf, len);
        if (path_is_network_form(s)) {
            FUZZ_CHECK(path_may_be_remote(s) && path_dir_ok_nonblocking(s), it, buf, len);
            FUZZ_CHECK(!path_abs_safe(s) || (s[2] != '?' && s[2] != '.'), it, buf, len);
        }
        FUZZ_CHECK(!path_check_local(s, (char*)tmp, sizeof(tmp)) || !path_is_network_form(s), it, buf, len);
        // URLs.
        u32 ul = 0;
        if (fuzz_chance(&r, 4)) {
            ul = len;
            memcpy(tmp, buf, len);
        } else {
            const char* pre = fuzz_chance(&r, 2) ? "https://" : "http://";
            ul = (u32)strlen(pre);
            memcpy(tmp, pre, ul);
            const u32 k = fuzz_range(&r, 0, 6);
            for (u32 i = 0; i < k; ++i) {
                const char* t = fuzz_chance(&r, 2) ? url_dict[fuzz_below(&r, ARRAY_COUNT(url_dict))] : "abc";
                const u32 tn = (u32)strlen(t);
                if (ul + tn < sizeof(tmp)) {
                    memcpy(tmp + ul, t, tn);
                    ul += tn;
                }
            }
            ul = fuzz_mutate(&r, tmp, ul, sizeof(tmp) - 1, url_dict, ARRAY_COUNT(url_dict), 2);
        }
        ul = cstr_len(tmp, ul);
        const char* u = in.str(tmp, ul);
        if (url_web_safe(u)) {
            bool clean = ul < 8192 && (!_strnicmp(u, "https://", 8) || !_strnicmp(u, "http://", 7));
            for (u32 i = 0; i < ul && clean; ++i) {
                const u8 c = (u8)u[i];
                clean = c > 0x20 && c < 0x7F && !strchr("\"<>\\^`{|}", c);
            }
            FUZZ_CHECK(clean, it, tmp, ul);
        }
    }
    // Long URLs around the 8192-byte limit.
    static const u32 url_lens[] = { 8190, 8191, 8192, 8193, 16000 };
    for (u32 len : url_lens) {
        char* big = (char*)malloc(len + 1);
        if (!big) continue;
        memcpy(big, "https://a/", 10);
        memset(big + 10, 'x', len - 10);
        big[len] = 0;
        CHECKF(url_web_safe(in.str(big, len)) == (len < 8192), "len %u", len);
        free(big);
    }
}

// ---- path conversion / join helpers ----

TEST(test_fuzz_path_helpers, "fuzz: fs path_wide_long / fs_wide / path_join / path_dir_of at random capacities") {
    FuzzWatchdog wd(30);
    FuzzRng r = fuzz_rng("fuzz: fs path helpers");
    GuardBuf in(8192), in2(8192), out(65536);
    u8 buf[2048], buf2[1024];
    for (u32 it = 0, n = fuzz_iters(3000); it < n; ++it) {
        u32 len = gen_path(&r, buf, 1024, fuzz_chance(&r, 2) ? "C:\\" : nullptr);
        if (fuzz_chance(&r, 6)) {       // long: past the classic MAX_PATH
            const u32 reps = fuzz_range(&r, 1, 4);
            for (u32 k = 0; k < reps && len * 2 <= sizeof(buf); ++k) {
                memcpy(buf + len, buf, len);
                len *= 2;
            }
        }
        len = cstr_len(buf, len);
        const char* s = in.str(buf, len);
        const int wn = len ? MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, nullptr, 0) : 0;      // incl. NUL
        wchar_t ref[4200];
        if (wn > 0 && wn <= (int)ARRAY_COUNT(ref)) MultiByteToWideChar(CP_UTF8, 0, s, -1, ref, ARRAY_COUNT(ref));

        // path_wide_long
        u32 cap = fuzz_chance(&r, 2) ? fuzz_below(&r, (u32)(wn > 0 ? wn : 8) + 8) : 4096;
        wchar_t* w = out.wout(cap);
        bool ok = path_wide_long(s, w, cap);
        FUZZ_CHECK(ok || !cap || w[0] == 0, it, buf, len);
        FUZZ_CHECK(!ok || (wn > 0 && wcslen(w) < cap), it, buf, len);
        if (wn > 0 && wn - 1 < (int)MAX_PATH - 12) {
            FUZZ_CHECK(ok == ((int)cap >= wn), it, buf, len);
            FUZZ_CHECK(!ok || !wcscmp(w, ref), it, buf, len);
        } else if (ok && wn > 0) {      // long: prefixed and absolute (or a device / NT path kept)
            const auto sepw = [](wchar_t c) { return c == L'\\' || c == L'/'; };
            const bool device = sepw(w[0]) && sepw(w[1]) && (w[2] == L'?' || w[2] == L'.') && sepw(w[3]);
            FUZZ_CHECK(device || !wcsncmp(w, L"\\??\\", 4), it, buf, len);
        }

        // fs_wide
        cap = fuzz_below(&r, (u32)(wn > 0 ? wn : 8) + 16);
        w = out.wout(cap);
        ok = fs_wide(s, w, cap);
        FUZZ_CHECK(ok || !cap || w[0] == 0, it, buf, len);
        const bool unc = len >= 2 && s[0] == '\\' && s[1] == '\\';
        if (ok) {
            FUZZ_CHECK(wn > 0 && wcslen(w) < cap, it, buf, len);
            if (wn > 0 && wn <= (int)ARRAY_COUNT(ref))
                FUZZ_CHECK(unc ? !wcsncmp(w, L"\\\\?\\UNC\\", 8) && !wcscmp(w + 8, ref + 2) : !wcsncmp(w, L"\\\\?\\", 4) && !wcscmp(w + 4, ref),
                           it, buf, len);
        } else if (wn > 1 && cap >= 16 && (int)cap >= wn + 10 && !(unc && len == 2)) {
            FUZZ_CHECK(false, it, buf, len);        // fits but refused
        }

        // path_join: two strings, random capacity.
        u32 len2 = cstr_len(buf2, gen_path(&r, buf2, sizeof(buf2), nullptr));
        const char* d = in.str(buf, len);
        const char* nm = in2.str(buf2, len2);
        const bool sep = len && buf[len - 1] != '\\' && buf[len - 1] != '/';
        const u32 want = len + (sep ? 1 : 0) + len2;
        cap = fuzz_chance(&r, 2) ? want + fuzz_below(&r, 2) : fuzz_below(&r, want + 2);
        char* o = out.out(cap);
        ok = path_join(o, cap, d, nm);
        FUZZ_CHECK(ok == (cap > want), it, buf, len);
        if (ok)
            FUZZ_CHECK(!memcmp(o, d, len) && (!sep || o[len] == '\\') && !memcmp(o + len + (sep ? 1 : 0), nm, len2) && !o[want],
                       it, buf, len);
        else
            FUZZ_CHECK(!cap || !o[0], it, buf, len);

        // path_dir_of against a model.
        cap = fuzz_below(&r, len + 4);
        o = out.out(cap);
        path_dir_of(o, cap, d);
        if (cap) {
            u32 cut = ~0u;
            for (u32 i = 0; i < len; ++i)
                if (buf[i] == '\\' || buf[i] == '/') cut = i;
            if (len >= cap || cut == ~0u) {
                FUZZ_CHECK(!o[0], it, buf, len);
            } else {
                const u32 keep = cut > 0 && buf[cut - 1] == ':' ? cut + 1 : cut;
                FUZZ_CHECK(strlen(o) == keep && !memcmp(o, buf, keep), it, buf, len);
            }
        }
    }
}

// ---- files ----

namespace {
void fill_random(FuzzRng* r, u8* p, u32 n) {
    u32 i = 0;
    for (; i + 8 <= n; i += 8) {
        const u64 v = fuzz_next(r);
        memcpy(p + i, &v, 8);
    }
    for (; i < n; ++i) p[i] = (u8)fuzz_next(r);
}

u32 pick_size(FuzzRng* r) {
    static const u32 edges[] = { 0, 1, 2, 4095, 4096, 4097, 65535, 65536, 65537, 1u << 20 };
    switch (fuzz_below(r, 8)) {
    case 0: case 1: case 2: return edges[fuzz_below(r, ARRAY_COUNT(edges))];
    case 3: return fuzz_range(r, 1u << 20, 3u << 20);      // a few MB
    case 4: return fuzz_below(r, 256);
    default: return fuzz_below(r, 70000);
    }
}

u32 tmp_files(const char* dir8) {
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
}  // namespace

TEST(test_fuzz_file_round_trips, "fuzz: fs read / write / append / load round trips of random sizes") {
    FuzzWatchdog wd(60);
    FuzzRng r = fuzz_rng("fuzz: fs round trips");
    char dir[PATH_CAP], deep[PATH_CAP];
    test_temp_path8("fuzz-files", dir, sizeof(dir));
    str_copy(deep, sizeof(deep), dir);
    for (u32 i = 0; i < 10; ++i) str_append(deep, sizeof(deep), "\\abcdefghijklmnopqrstuvwxyz");
    const char* names[] = { "a.bin", "\xC3\xA4\xE6\x97\xA5\xF0\x9F\x98\x80.bin", "sub\\deep\\x.bin", nullptr };
    char paths[4][PATH_CAP];
    for (u32 i = 0; i < 3; ++i) path_join(paths[i], PATH_CAP, dir, names[i]);
    path_join(paths[3], PATH_CAP, deep, "long.bin");
    char dirs[4][PATH_CAP];
    for (u32 i = 0; i < 4; ++i) path_dir_of(dirs[i], PATH_CAP, paths[i]);
    const u32 max_size = (3u << 20) + 70000;
    u8* data = (u8*)malloc(max_size);
    u8* model = (u8*)malloc(max_size);
    u32 model_len[4] = {};
    bool exists[4] = {};
    CHECK(data && model);
    if (!data || !model) {
        free(data);
        free(model);
        return;
    }
    char err[512], head[512];
    for (u32 it = 0, n = fuzz_iters(60); it < n; ++it) {
        const u32 k = fuzz_below(&r, 4);
        const char* p = paths[k];
        const u32 size = pick_size(&r);
        fill_random(&r, data, size);
        if (fuzz_chance(&r, 3))     // sometimes text (for the load check), sometimes with a NUL
            for (u32 i = 0; i < size; ++i) data[i] = (u8)('a' + data[i] % 26);
        u32 flags = ATOMIC_CREATE_DIRS;
        if (fuzz_chance(&r, 8)) flags |= ATOMIC_FLUSH;
        if (fuzz_chance(&r, 2)) flags |= ATOMIC_WRITE_THROUGH;
        if (fuzz_chance(&r, 3)) flags |= ATOMIC_REPLACE_KEEP_ACL;
        if (fuzz_chance(&r, 3)) flags |= ATOMIC_OVERWRITE_FALLBACK;
        if (exists[k] && fuzz_chance(&r, 3)) flags = (flags & ~ATOMIC_CREATE_DIRS) | ATOMIC_NO_NORMALIZE;
        err[0] = 0;
        const bool wrote = file_write_atomic_ex(p, data, size, flags, err, sizeof(err));
        CHECKF(wrote, "iter %u: write %u bytes, flags %x: %s", it, size, flags, err);
        if (!wrote) continue;
        exists[k] = true;
        memcpy(model, data, size);
        model_len[k] = size;

        // Read back: at the exact cap, one under it, the head.
        u32 len = 0;
        char* t = file_read_all(p, size + fuzz_below(&r, 3), &len);
        CHECKF(t && len == size && !memcmp(t, data, size) && t[size] == 0, "iter %u: read %u bytes", it, size);
        free(t);
        if (size) {
            len = 1;
            t = file_read_all(p, size - 1, &len);
            CHECKF(!t && len == 0, "iter %u: read under the cap", it);
            free(t);
        }
        const u32 hc = fuzz_range(&r, 1, sizeof(head));
        const u32 hn = file_read_head(p, head, hc);
        const u32 hw = size < hc - 1 ? size : hc - 1;
        CHECKF(hn == hw && !memcmp(head, data, hw) && head[hw] == 0, "iter %u: head %u of %u", it, hc, size);

        // Append a few chunks against the model ('\n' first after a torn line).
        if (fuzz_chance(&r, 3)) {
            u32 ml = size;
            for (u32 a = 0, na = fuzz_range(&r, 1, 4); a < na; ++a) {
                u8 chunk[300];
                const u32 cn = fuzz_below(&r, sizeof(chunk));
                fill_random(&r, chunk, cn);
                CHECK(file_append_line(p, chunk, cn, fuzz_chance(&r, 8)));
                if (ml && model[ml - 1] != '\n') model[ml++] = '\n';
                memcpy(model + ml, chunk, cn);
                ml += cn;
            }
            model_len[k] = ml;
            t = file_read_all(p, max_size, &len);
            CHECKF(t && len == ml && !memcmp(t, model, ml), "iter %u: append", it);
            free(t);
        }

        // Load with the text check: OK for text, set aside (with the bytes intact) otherwise.
        if (fuzz_chance(&r, 3)) {
            const u32 ml = model_len[k];
            const bool text = !memchr(model, 0, ml);
            const u64 max = fuzz_chance(&r, 4) && ml ? ml - 1 : ml + fuzz_below(&r, 10);
            FileLoad l;
            u8 st = file_load_or_set_aside(p, max, file_check_text, nullptr, &l);
            for (u32 attempt = 0; attempt < 10 && st == FILE_LOAD_STUCK; ++attempt) {
                Sleep(20);
                st = file_load_or_set_aside(p, max, file_check_text, nullptr, &l);
            }
            if (text && max >= ml) {
                CHECKF(st == FILE_LOAD_OK && l.len == ml && !memcmp(l.data, model, ml), "iter %u: load", it);
                free(l.data);
            } else {
                CHECKF(st == FILE_LOAD_SET_ASIDE && !l.data && l.reason[0], "iter %u: load status %u", it, st);
                t = file_read_all(l.moved_to, max_size, &len);
                CHECKF(t && len == ml && !memcmp(t, model, ml), "iter %u: set aside intact", it);
                free(t);
                file_delete(l.moved_to);
                exists[k] = false;
            }
        }

        // mtime round trip.
        if (exists[k] && fuzz_chance(&r, 4)) {
            const u64 ms = fuzz_below(&r, 0x7FFFFFFF) * 1000ull + fuzz_below(&r, 1000);
            u64 got = 0;
            CHECKF(file_set_mtime_ms(p, ms) && file_mtime_ms(p, &got) && got == ms, "iter %u: mtime", it);
        }
    }
    for (u32 i = 0; i < 4; ++i) CHECKF(tmp_files(dirs[i]) == 0, "temp files left in %s", dirs[i]);
    free(data);
    free(model);
}
