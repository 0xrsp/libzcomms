#pragma once
// Minimal test harness: self-registering tests and CHECK macros that count and report failures (target zc_test).
//     TEST(test_json_basic, "json: basic") { CHECK(...); CHECKF(a == b, "got %u", a); }
// A test exe is its test files + zc_test; main is `int wmain(int argc, wchar_t** argv) { return test_main(argc, argv); }`
// (or link zc_test_main, which provides exactly that). Command line: [filter...] [-v] [-l] [-k]
//   filter  case-insensitive substring of the label (several: any matches)
//   -v      print every test with its time      -l  list labels and exit      -k  keep the temp folder
// Rules: tests never touch the user's settings / accounts (use test_temp_path) and start only non-elevated processes.
#include "zc/types.h"
#include <atomic>

extern std::atomic<u32> g_checks, g_failures;
extern bool g_verbose;

void check_failed(const char* file, int line, const char* fmt, ...) PRINTF_FMT(3, 4);

#define CHECK(cond)                                                     \
    do {                                                                \
        ++g_checks;                                                     \
        if (!(cond)) check_failed(__FILE__, __LINE__, "%s", #cond);     \
    } while (0)

#define CHECKF(cond, ...)                                               \
    do {                                                                \
        ++g_checks;                                                     \
        if (!(cond)) check_failed(__FILE__, __LINE__, __VA_ARGS__);     \
    } while (0)

struct TestReg {
    const char* name;
    void (*fn)();
    TestReg* next;
};
void test_register(TestReg* r);
struct TestAutoReg {
    TestAutoReg(TestReg* r) { test_register(r); }
};
#define TEST(fn_name, label)                                            \
    static void fn_name();                                              \
    static TestReg fn_name##_reg = { label, fn_name, nullptr };         \
    static TestAutoReg fn_name##_auto(&fn_name##_reg);                  \
    static void fn_name()

// Early hook: runs before any test with the raw command line. Returns -1 to continue, otherwise the exit code (a
// test exe doubling as a helper child, e.g. `--pty-broker`, answers here and never runs tests).
typedef int (*TestEarlyFn)(int argc, wchar_t** argv);
struct TestEarlyReg {
    TestEarlyFn fn;
    TestEarlyReg* next;
};
void test_register_early(TestEarlyReg* r);
struct TestEarlyAutoReg {
    TestEarlyAutoReg(TestEarlyReg* r) { test_register_early(r); }
};
#define TEST_EARLY(fn_name)                                             \
    static int fn_name(int argc, wchar_t** argv);                       \
    static TestEarlyReg fn_name##_early = { fn_name, nullptr };         \
    static TestEarlyAutoReg fn_name##_early_auto(&fn_name##_early);     \
    static int fn_name(int argc, wchar_t** argv)

// Runs the registered tests; returns the process exit code (0 = all passed).
int test_main(int argc, wchar_t** argv);
// Name used for the scratch folder (%TEMP%\<name>-<pid>); default "zc-tests". Call before the first temp path.
void test_set_name(const char* name);
const char* test_current();       // label of the running test

// Scratch directory for files a test writes (created on demand, unique per run, removed when every test passed
// unless -k). Returns `name` joined to it.
const wchar_t* test_temp_path(const wchar_t* name, wchar_t* buf, u32 cap);
const char* test_temp_path8(const char* name, char* buf, u32 cap);
// Path of this test exe (for tests that start it again with a helper flag).
const wchar_t* test_self_exe();
// Reads a whole file into a malloc'ed NUL-terminated buffer (free with free()); null when missing or > 256 MiB.
char* test_read_file(const char* path8, u32* len);
