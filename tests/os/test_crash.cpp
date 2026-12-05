// Crash reporter (zc/crash.h). The crashing cases run in helper children (this exe with --zc-os-crash KIND DIR):
// real segfaults, null calls, stack overflows, abort and (Debug) CRT asserts, with the dialog off and the report in
// the test temp folder; the parent checks the exit code, the .txt / latest.txt report and the minidump.
#include "zc/crash.h"
#include "zc/proc.h"
#include "zc/str.h"
#include "zc/test.h"
#include <windows.h>
#ifdef _DEBUG
#include <crtdbg.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
HANDLE s_companion_ready;
HANDLE s_companion_stop;
}  // namespace

static DWORD WINAPI companion_thread_fn(void*) {
    crash_thread_init(L"crash-test-companion");
    SetEvent(s_companion_ready);
    WaitForSingleObject(s_companion_stop, INFINITE);
    return 0;
}

__declspec(noinline) static int trigger_segfault_near_null(volatile int* p) {
    return *(volatile int*)((const u8*)p + 0x28);
}

// Not CFG-instrumented: with /guard:cf a call through a null pointer is a fail-fast (0xC0000409) that no exception
// filter sees.
__declspec(noinline) __declspec(guard(nocf)) static void trigger_null_call() {
    typedef void (*VoidFn)();
    volatile VoidFn fn = nullptr;
    fn();
}

static volatile u64 s_so_limit = ~0ull;

__declspec(noinline) static u64 trigger_stack_overflow(u64 depth) {
    volatile u8 pad[2048];
    pad[depth & 2047] = (u8)depth;
    if (depth >= s_so_limit) return pad[0];
    return pad[0] + trigger_stack_overflow(depth + 1);
}

__declspec(noinline) static void trigger_abort() {
    abort();
}

#ifdef _DEBUG
__declspec(noinline) static void trigger_crt_assert() {
    _CrtDbgReportW(_CRT_ASSERT, L"tests/os/test_crash.cpp", 46, L"crash-selftest", L"intentional debug assert for crash report test");
}
#endif

// Stand-in disassembler hook: one "byte" instruction per byte.
static u32 test_disasm(const u8* bytes, u32 len, u64 addr, char* out, u32 cap) {
    (void)addr;
    if (!len) return 0;
    snprintf(out, cap, "zc-db 0x%02X", bytes[0]);
    return 1;
}

static void test_header_extra(char* out, u32 cap) { snprintf(out, cap, "Extra:          zc-hook-line\n"); }

TEST_EARLY(os_crash_helper) {
    if (argc < 4 || wcscmp(argv[1], L"--zc-os-crash")) return -1;
    char kind[32];
    utf8_from_wide(kind, sizeof(kind), argv[2]);
    CrashConfig cfg = {};
    cfg.dir = argv[3];
    cfg.app_name = "crash-selftest";
    cfg.report_title = "ZC TEST CRASH REPORT";
    cfg.show_dialog = false;
    cfg.write_minidump = !strcmp(kind, "segfault");
    cfg.disasm = !strcmp(kind, "segfault") ? test_disasm : nullptr;
    cfg.header_extra = test_header_extra;
    crash_init(&cfg);
    crash_thread_init(L"selftest-main");

    crash_context_set_always("test_file", "sample_crash.bin");
    crash_breadcrumb_always("crash-test", "trigger=%s", kind);

    if (!strcmp(kind, "segfault")) {
        s_companion_ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        s_companion_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE th = CreateThread(nullptr, 0, companion_thread_fn, nullptr, 0, nullptr);
        if (th) {
            WaitForSingleObject(s_companion_ready, 15000);
            CloseHandle(th);
        }
        crash_breadcrumb_always("crash-test", "about to deref null+0x%x", 0x28);
        volatile int v = trigger_segfault_near_null(nullptr);
        return v;
    }
    if (!strcmp(kind, "nullcall")) {
        trigger_null_call();
        return 0;
    }
    if (!strcmp(kind, "stackoverflow")) return (int)trigger_stack_overflow(1);
    if (!strcmp(kind, "abort")) {
        trigger_abort();
        return 0;
    }
#ifdef _DEBUG
    if (!strcmp(kind, "assert")) {
        trigger_crt_assert();
        return 0;
    }
#endif
    return 2;
}

// Runs the child; returns its exit code and the latest.txt text (free()).
static char* crash_child(const char* kind, const char* subdir, u32* code, char* dir, u32 dir_cap) {
    test_temp_path8(subdir, dir, dir_cap);
    char exe[PATH_CAP];
    utf8_from_wide(exe, sizeof(exe), test_self_exe());
    const char* args[] = { "--zc-os-crash", kind, dir };
    ProcOpts o = {};
    o.exe = exe;
    o.args = args;
    o.arg_count = 3;
    o.timeout_ms = 60000;
    ProcResult r;
    proc_run(&o, &r);
    *code = r.started && !r.timed_out ? r.exit_code : 0xFFFFFFFFu;
    proc_result_free(&r);
    char latest[PATH_CAP];
    snprintf(latest, sizeof(latest), "%s\\latest.txt", dir);
    return test_read_file(latest, nullptr);
}

static bool dir_has_ext(const char* dir, const char* ext, u64* size) {
    char pat[PATH_CAP];
    snprintf(pat, sizeof(pat), "%s\\*%s", dir, ext);
    wchar_t w[PATH_CAP];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), pat)) return false;
    WIN32_FIND_DATAW fd = {};
    HANDLE h = FindFirstFileW(w, &fd);
    if (h == INVALID_HANDLE_VALUE) return false;
    if (size) *size = ((u64)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
    FindClose(h);
    return true;
}

// First file in `dir` matching `*<ext>` (UTF-8 full path).
static bool dir_find(const char* dir, const char* ext, char* out, u32 cap) {
    char pat[PATH_CAP];
    snprintf(pat, sizeof(pat), "%s\\*%s", dir, ext);
    wchar_t w[PATH_CAP];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), pat)) return false;
    WIN32_FIND_DATAW fd = {};
    HANDLE h = FindFirstFileW(w, &fd);
    if (h == INVALID_HANDLE_VALUE) return false;
    FindClose(h);
    char name[PATH_CAP];
    return utf8_from_wide(name, sizeof(name), fd.cFileName) && snprintf(out, cap, "%s\\%s", dir, name) < (int)cap;
}

// True when the file's DACL is protected and grants access only to this user, SYSTEM and Administrators.
static bool file_is_private(const char* path8) {
    wchar_t w[PATH_CAP];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path8)) return false;
    HANDLE token = nullptr;
    alignas(8) u8 user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD n = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    const bool have_user = GetTokenInformation(token, TokenUser, user, sizeof(user), &n) != 0;
    CloseHandle(token);
    u8 system[SECURITY_MAX_SID_SIZE], admins[SECURITY_MAX_SID_SIZE];
    DWORD sn = sizeof(system), an = sizeof(admins);
    if (!have_user || !CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &sn) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &an))
        return false;
    DWORD need = 0;
    GetFileSecurityW(w, DACL_SECURITY_INFORMATION, nullptr, 0, &need);
    if (!need) return false;
    void* sd = malloc(need);
    BOOL present = FALSE, defaulted = FALSE;
    ACL* dacl = nullptr;
    SECURITY_DESCRIPTOR_CONTROL ctl = 0;
    DWORD rev = 0;
    bool ok = sd && GetFileSecurityW(w, DACL_SECURITY_INFORMATION, sd, need, &need) &&
              GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl &&
              GetSecurityDescriptorControl(sd, &ctl, &rev) && (ctl & SE_DACL_PROTECTED) && dacl->AceCount > 0;
    for (DWORD i = 0; ok && i < dacl->AceCount; ++i) {
        void* ace = nullptr;
        ok = GetAce(dacl, i, &ace) && ((ACE_HEADER*)ace)->AceType == ACCESS_ALLOWED_ACE_TYPE;
        if (!ok) break;
        PSID sid = (PSID)&((ACCESS_ALLOWED_ACE*)ace)->SidStart;
        ok = EqualSid(sid, ((TOKEN_USER*)user)->User.Sid) || EqualSid(sid, system) || EqualSid(sid, admins);
    }
    free(sd);
    return ok;
}

TEST(test_os_crash_report, "os/crash: reports from crashing children") {
    if (IsDebuggerPresent()) return;     // unhandled exceptions would break into the debugger
    char exe_name[PATH_CAP];
    utf8_from_wide(exe_name, sizeof(exe_name), wcsrchr(test_self_exe(), L'\\') + 1);
    char dir[PATH_CAP];
    u32 code = 0;

    // 1. Segfault: near-NULL read, companion thread, breadcrumbs, context, hooks, minidump.
    char* text = crash_child("segfault", "crash-seg", &code, dir, sizeof(dir));
    CHECKF(code == EXCEPTION_ACCESS_VIOLATION, "expected 0xC0000005, got 0x%08X", code);
    CHECK(text != nullptr && strlen(text) > 200);
    if (text) {
        CHECK(strstr(text, "ZC TEST CRASH REPORT") != nullptr);
        CHECK(strstr(text, "App:            crash-selftest") != nullptr);
        CHECK(strstr(text, "Extra:          zc-hook-line") != nullptr);
        CHECK(strstr(text, "EXCEPTION_ACCESS_VIOLATION") != nullptr);
        CHECK(strstr(text, "READ at 0x0000000000000028") != nullptr);
        CHECK(strstr(text, "near-NULL dereference: offset +0x28") != nullptr);
        CHECK(strstr(text, "test_file") != nullptr && strstr(text, "sample_crash.bin") != nullptr);
        CHECK(strstr(text, "about to deref null+0x28") != nullptr);
        CHECK(strstr(text, "--- CRASHING THREAD STACK ---") != nullptr);
        CHECK(strstr(text, "#00 ") != nullptr);
        CHECK(strstr(text, "--- DISASSEMBLY AT RIP ---") != nullptr);
        CHECK(strstr(text, "=> 0x") != nullptr && strstr(text, "zc-db 0x") != nullptr);
        CHECK(strstr(text, "--- REGISTERS ---") != nullptr);
        CHECK(strstr(text, "--- ALL OTHER THREADS ---") != nullptr);
        CHECK(strstr(text, "crash-test-companion") != nullptr);
        CHECK(strstr(text, "--- LOADED MODULES ---") != nullptr);
        CHECK(strstr(text, exe_name) != nullptr);
        CHECK(strstr(text, "Minidump:") != nullptr);
#ifdef _DEBUG
        CHECK(strstr(text, "trigger_segfault_near_null") != nullptr);
        CHECK(strstr(text, "test_crash.cpp:") != nullptr);
#endif
        free(text);
    }
    u64 dmp_size = 0;
    CHECK(dir_has_ext(dir, ".dmp", &dmp_size) && dmp_size > 1024);
    CHECK(dir_has_ext(dir, "-crash-selftest-pid*.txt", nullptr));
    // Report files are private (memory contents, command line): not readable through a shared folder's ACL.
    char file[PATH_CAP];
    CHECK(dir_find(dir, "-crash-selftest-pid*.txt", file, sizeof(file)) && file_is_private(file));
    CHECK(dir_find(dir, ".dmp", file, sizeof(file)) && file_is_private(file));
    CHECK(dir_find(dir, "latest.txt", file, sizeof(file)) && file_is_private(file));

    // 2. NULL function-pointer call (frame 0 = 0x0, frame 1 recovered from RSP); no disassembler hook.
    text = crash_child("nullcall", "crash-nullcall", &code, dir, sizeof(dir));
    CHECKF(code == EXCEPTION_ACCESS_VIOLATION, "expected 0xC0000005, got 0x%08X", code);
    CHECK(text != nullptr);
    if (text) {
        CHECK(strstr(text, "0x0000000000000000") != nullptr);
        CHECK(strstr(text, "#01 ") != nullptr);
        CHECK(strstr(text, "EXECUTE (DEP) at 0x0000000000000000") != nullptr);
#ifdef _DEBUG
        CHECK(strstr(text, "trigger_null_call") != nullptr);
#endif
        free(text);
    }
    CHECK(!dir_has_ext(dir, ".dmp", nullptr));

    // 3. Stack overflow (clean-stack writer thread + omitted-frame summary).
    text = crash_child("stackoverflow", "crash-so", &code, dir, sizeof(dir));
    CHECKF(code == EXCEPTION_STACK_OVERFLOW, "expected 0xC00000FD, got 0x%08X", code);
    CHECK(text != nullptr);
    if (text) {
        CHECK(strstr(text, "EXCEPTION_STACK_OVERFLOW") != nullptr);
        CHECK(strstr(text, "frames omitted") != nullptr);
#ifdef _DEBUG
        CHECK(strstr(text, "trigger_stack_overflow") != nullptr);
#endif
        free(text);
    }

    // 4. abort() (SIGABRT handler).
    text = crash_child("abort", "crash-abort", &code, dir, sizeof(dir));
    CHECKF(code == 0x40000015u, "expected 0x40000015, got 0x%08X", code);
    CHECK(text != nullptr);
    if (text) {
        CHECK(strstr(text, "SIGABRT") != nullptr);
        free(text);
    }

#ifdef _DEBUG
    // 5. Debug CRT assert (report hook, no interactive dialog).
    text = crash_child("assert", "crash-assert", &code, dir, sizeof(dir));
    CHECKF(code == 0xC0000420u, "expected 0xC0000420, got 0x%08X", code);
    CHECK(text != nullptr);
    if (text) {
        CHECK(strstr(text, "STATUS_ASSERTION_FAILURE") != nullptr);
        CHECK(strstr(text, "intentional debug assert for crash report test") != nullptr);
        free(text);
    }
#endif
}

TEST(test_os_crash_config, "os/crash: init / shutdown, directory resolution, thread names") {
    if (IsDebuggerPresent()) return;
    wchar_t dir[PATH_CAP];
    test_temp_path(L"crash-cfg", dir, ARRAY_COUNT(dir));
    CrashConfig cfg = {};
    cfg.dir = dir;
    cfg.app_name = "zc-cfg";
    crash_init(&cfg);
    CHECK(!wcscmp(crash_dir(), dir));
    CHECK(path_is_dir(nullptr) == false);
    char dir8[PATH_CAP];
    utf8_from_wide(dir8, sizeof(dir8), dir);
    CHECK(path_is_dir(dir8));
    CHECK(crash_last_report()[0] == 0);
    crash_breadcrumb_always("tag", "value %d", 1);
    crash_context_set_always("key", "v");
    crash_context_set_always("key", nullptr);       // removes
    crash_shutdown();

    // The directory from an environment variable named by the config.
    wchar_t env_dir[PATH_CAP];
    test_temp_path(L"crash-env", env_dir, ARRAY_COUNT(env_dir));
    SetEnvironmentVariableW(L"ZC_TEST_CRASH_DIR", env_dir);
    cfg = {};
    cfg.dir_env_var = L"ZC_TEST_CRASH_DIR";
    crash_init(&cfg);
    CHECK(!wcscmp(crash_dir(), env_dir));
    crash_shutdown();
    SetEnvironmentVariableW(L"ZC_TEST_CRASH_DIR", nullptr);

    // crash_thread_init names the thread.
    crash_thread_init(L"zc-crash-named");
    PWSTR desc = nullptr;
    CHECK(SUCCEEDED(GetThreadDescription(GetCurrentThread(), &desc)) && desc && !wcscmp(desc, L"zc-crash-named"));
    LocalFree(desc);
}
