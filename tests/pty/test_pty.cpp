// Live ConPTY sessions: local cmd.exe children and the broker started without UAC (pty_test_broker_without_uac).
// Every wait is bounded so a broken session fails the test instead of hanging the runner.
#include "zc/pty.h"
#include "zc/str.h"
#include "zc/test.h"
#include "zc/vec.h"
#include "pty_test_names.h"
#include <windows.h>
#include <tlhelp32.h>
#include <atomic>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Test broker names in every run of this exe (the tests and the broker children they start), and the broker entry:
// `<this exe> --zc-test-pty-broker ...` never runs tests.
TEST_EARLY(pty_test_early) {
    const PtyHostConfig cfg = { PTY_TEST_PIPE_PREFIX, "zc-pty-tests.exe", PTY_TEST_FLAG };
    if (!pty_configure(&cfg)) return 90;
    if (argc >= 2 && argv[1] && !wcscmp(argv[1], pty_broker_flag())) return pty_broker_main(argc, argv);
    return -1;
}

namespace {
struct Capture {
    CRITICAL_SECTION cs;
    Vec<char> text;                     // all output, NUL-terminated
    HANDLE exited;                      // manual-reset
    std::atomic<u32> exit_calls;
    std::atomic<u32> late_calls;        // callbacks after pty_close returned
    std::atomic<bool> closed;
    std::atomic<bool> after_exit;       // output after on_exit
    u32 exit_code;
    char error[256];
    // Reentrancy check: pty_write from inside on_output once `trigger` shows up.
    std::atomic<Pty*> self;
    const char* trigger;
    const char* reply;
    bool replied;
};
}  // namespace

static void cap_init(Capture* c) {
    InitializeCriticalSection(&c->cs);
    c->text = {};
    c->exited = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    c->exit_calls = 0;
    c->late_calls = 0;
    c->closed = false;
    c->after_exit = false;
    c->exit_code = 0;
    c->error[0] = 0;
    c->self = nullptr;
    c->trigger = c->reply = nullptr;
    c->replied = false;
}

static void cap_free(Capture* c) {
    DeleteCriticalSection(&c->cs);
    vec_free(&c->text);
    CloseHandle(c->exited);
}

static void cap_output(void* user, const u8* data, u32 len) {
    Capture* c = (Capture*)user;
    if (c->closed) ++c->late_calls;
    if (c->exit_calls) c->after_exit = true;
    EnterCriticalSection(&c->cs);
    if (c->text.count) --c->text.count;    // drop the NUL
    vec_append(&c->text, (const char*)data, len);
    vec_push(&c->text, '\0');
    const bool fire = c->trigger && !c->replied && c->self && strstr(c->text.data, c->trigger);
    if (fire) c->replied = true;
    LeaveCriticalSection(&c->cs);
    if (fire) pty_write(c->self, c->reply, (u32)strlen(c->reply));
}

static void cap_exit(void* user, u32 code, const char* error) {
    Capture* c = (Capture*)user;
    if (c->closed) ++c->late_calls;
    c->exit_code = code;
    str_copy(c->error, sizeof(c->error), error ? error : "");
    ++c->exit_calls;
    SetEvent(c->exited);
}

static bool cap_contains(Capture* c, const char* needle) {
    EnterCriticalSection(&c->cs);
    const bool found = c->text.count && strstr(c->text.data, needle);
    LeaveCriticalSection(&c->cs);
    return found;
}

static bool wait_text(Capture* c, const char* needle, DWORD ms = 10000) {
    const ULONGLONG end = GetTickCount64() + ms;
    while (!cap_contains(c, needle)) {
        if (GetTickCount64() >= end) return false;
        Sleep(10);
    }
    return true;
}

static bool wait_exit(Capture* c, DWORD ms = 10000) { return WaitForSingleObject(c->exited, ms) == WAIT_OBJECT_0; }

static Pty* spawn(Capture* c, const char* cmdline, const char* cwd = nullptr, const char* env = nullptr, bool elevated = false) {
    PtySpawn spec = { cmdline, cwd, env, 100, 30, elevated };
    char err[512] = "";
    Pty* p = pty_spawn(&spec, cap_output, cap_exit, c, err, sizeof(err));
    CHECKF(p != nullptr, "pty_spawn(%s) failed: %s", cmdline, err);
    if (p) c->self = p;
    return p;
}

// Closes and checks the callback contract: on_exit exactly once, nothing after pty_close.
static void close_checked(Pty* p, Capture* c) {
    if (!p) return;
    pty_close(p);
    c->closed = true;
    Sleep(20);
    CHECKF(c->exit_calls == 1, "on_exit ran %u times", (u32)c->exit_calls);
    CHECK(c->late_calls == 0);
    CHECK(!c->after_exit);
}

TEST(test_pty_echo, "pty: cmd /c echo -> output + exit 0") {
    Capture c;
    cap_init(&c);
    Pty* p = spawn(&c, "cmd.exe /c echo hello");
    CHECK(p && pty_pid(p) != 0 && !pty_is_elevated(p) == !pty_process_elevated());
    CHECKF(wait_text(&c, "hello"), "no 'hello' in output");
    CHECK(wait_exit(&c));
    CHECKF(c.exit_code == 0 && !c.error[0], "exit %u '%s'", c.exit_code, c.error);
    CHECK(p && !pty_write(p, "x", 1));     // the session ended
    close_checked(p, &c);
    cap_free(&c);
}

TEST(test_pty_exit_code, "pty: exit code") {
    Capture c;
    cap_init(&c);
    Pty* p = spawn(&c, "cmd.exe /c exit 7");
    CHECK(wait_exit(&c));
    CHECKF(c.exit_code == 7, "exit code %u", c.exit_code);
    close_checked(p, &c);
    cap_free(&c);
}

TEST(test_pty_interactive, "pty: interactive input, write from on_output") {
    Capture c;
    cap_init(&c);
    c.trigger = "trigger-x";
    c.reply = "echo from-callback\r";
    Pty* p = spawn(&c, "cmd.exe /q /k");
    CHECK(pty_write(p, "echo abc-123\r", 13));
    CHECKF(wait_text(&c, "abc-123"), "no echo output");
    CHECK(pty_write(p, "echo trigger-x\r", 15));
    CHECKF(wait_text(&c, "from-callback"), "pty_write from inside on_output didn't arrive");
    pty_resize(p, 0, 5000);    // clamped
    pty_resize(p, 80, 24);
    CHECK(pty_write(p, "exit\r", 5));
    CHECK(wait_exit(&c));
    CHECKF(c.exit_code == 0, "exit code %u", c.exit_code);
    close_checked(p, &c);
    cap_free(&c);
}

TEST(test_pty_env, "pty: environment extras") {
    Capture c;
    cap_init(&c);
    Pty* p = spawn(&c, "cmd.exe /c echo [%ST_TEST_VAR%] [%ST_OTHER%]", nullptr, "ST_TEST_VAR=xyz-42\nst_other=two\n");
    CHECKF(wait_text(&c, "[xyz-42] [two]"), "env extras missing");
    CHECK(wait_exit(&c));
    close_checked(p, &c);
    cap_free(&c);
}

TEST(test_pty_cwd, "pty: start directory + pty_query_cwd") {
    wchar_t dirw[MAX_PATH];
    test_temp_path(L"cwd \u00e9t\u00e9", dirw, MAX_PATH);
    CreateDirectoryW(dirw, nullptr);
    char dir[MAX_PATH * 3];
    utf8_from_wide(dir, sizeof(dir), dirw);
    Capture c;
    cap_init(&c);
    Pty* p = spawn(&c, "cmd.exe /q /k", dir);
    CHECK(pty_write(p, "echo ready-1\r", 13));
    CHECK(wait_text(&c, "ready-1"));
    char got[1024] = "";
    CHECKF(pty_query_cwd(p, got, sizeof(got)), "pty_query_cwd failed");
    wchar_t gotw[1024];
    wide_from_utf8(gotw, 1024, got);
    CHECKF(CompareStringOrdinal(gotw, -1, dirw, -1, TRUE) == CSTR_EQUAL, "cwd '%s' != '%s'", got, dir);
    char tiny[4];
    CHECK(!pty_query_cwd(p, tiny, sizeof(tiny)));
    // cd to a drive root keeps its backslash.
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "cd /d %c:\\\recho ready-2\r", (char)sys[0]);
    CHECK(pty_write(p, cmd, (u32)strlen(cmd)));
    CHECK(wait_text(&c, "ready-2"));
    char root[4] = { (char)sys[0], ':', '\\', 0 };
    CHECKF(pty_query_cwd(p, got, sizeof(got)) && str_ieq(got, root), "root cwd '%s'", got);
    close_checked(p, &c);
    cap_free(&c);
    RemoveDirectoryW(dirw);
}

TEST(test_pty_close_running, "pty: close a running shell") {
    Capture c;
    cap_init(&c);
    Pty* p = spawn(&c, "cmd.exe /k");
    CHECK(wait_text(&c, ">"));
    for (u32 i = 0; i < 20; ++i) pty_resize(p, 40 + i * 3, 10 + i);
    const ULONGLONG t0 = GetTickCount64();
    close_checked(p, &c);
    const ULONGLONG ms = GetTickCount64() - t0;
    CHECKF(ms < 3000, "pty_close took %llu ms", ms);
    cap_free(&c);
}

TEST(test_pty_write_nonblocking, "pty: big write to a child that doesn't read") {
    Capture c;
    cap_init(&c);
    Pty* p = spawn(&c, "ping.exe -n 30 127.0.0.1");
    const u32 n = 1u << 20;
    char* big = (char*)malloc(n);
    memset(big, 'a', n);
    const ULONGLONG t0 = GetTickCount64();
    bool ok = true;
    for (u32 i = 0; i < 4; ++i) ok &= pty_write(p, big, n);
    const ULONGLONG ms = GetTickCount64() - t0;
    CHECK(ok);
    CHECKF(ms < 500, "pty_write blocked for %llu ms", ms);
    free(big);
    const ULONGLONG t1 = GetTickCount64();
    close_checked(p, &c);
    CHECKF(GetTickCount64() - t1 < 5000, "close took too long");
    cap_free(&c);
}

TEST(test_pty_tail_output, "pty: last output of a quickly exiting child arrives") {
    for (u32 round = 0; round < 5; ++round) {
        Capture c;
        cap_init(&c);
        Pty* p = spawn(&c, "cmd.exe /c for /L %i in (1,1,1500) do @echo line-%i");
        CHECK(wait_exit(&c));
        CHECKF(cap_contains(&c, "line-1500"), "round %u: tail of the output lost", round);
        close_checked(p, &c);
        cap_free(&c);
    }
}

TEST(test_pty_bad_cmdline, "pty: bad command line fails synchronously") {
    Capture c;
    cap_init(&c);
    PtySpawn spec = { "Z:\\no\\such\\program-xyz.exe -q", nullptr, nullptr, 80, 25, false };
    char err[512] = "";
    Pty* p = pty_spawn(&spec, cap_output, cap_exit, &c, err, sizeof(err));
    CHECK(p == nullptr);
    CHECKF(err[0] && strstr(err, "program-xyz"), "error '%s'", err);
    spec.cmdline = "";
    CHECK(!pty_spawn(&spec, cap_output, cap_exit, &c, err, sizeof(err)) && err[0]);
    spec.cmdline = "cmd.exe /c echo x";
    spec.cwd = "Z:\\no\\such\\dir-xyz";
    CHECK(!pty_spawn(&spec, cap_output, cap_exit, &c, err, sizeof(err)) && err[0]);
    CHECK(c.exit_calls == 0);
    cap_free(&c);
}

TEST(test_pty_many, "pty: several sessions at once") {
    Capture c[4];
    Pty* p[4];
    for (u32 i = 0; i < 4; ++i) {
        cap_init(&c[i]);
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "cmd.exe /c echo many-%u & exit %u", i, i + 1);
        p[i] = spawn(&c[i], cmd);
    }
    for (u32 i = 0; i < 4; ++i) {
        char want[16];
        snprintf(want, sizeof(want), "many-%u", i);
        CHECK(wait_text(&c[i], want));
        CHECK(wait_exit(&c[i]) && c[i].exit_code == i + 1);
        close_checked(p[i], &c[i]);
        cap_free(&c[i]);
    }
}

// ---- broker (non-elevated, started with CreateProcess) -----------------------------------------------------------

static u64 my_creation_time() {
    FILETIME c, e, k, u;
    GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u);
    return ((u64)c.dwHighDateTime << 32) | c.dwLowDateTime;
}

// Starts this test exe with <args> (a broker that is not elevated).
static bool start_gui_exe(const wchar_t* args, PROCESS_INFORMATION* pi) {
    wchar_t cmd[512];
    swprintf(cmd, 512, L"\"%s\" %s", test_self_exe(), args);
    STARTUPINFOW si = { sizeof(si) };
    *pi = {};
    return CreateProcessW(test_self_exe(), cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, pi) != 0;
}

// Waits for a process started by start_gui_exe and closes it; returns its exit code (0xFFFFFFFF: didn't end).
static DWORD finish_gui_exe(PROCESS_INFORMATION* pi, DWORD ms = 10000) {
    DWORD code = 0xFFFFFFFF;
    if (WaitForSingleObject(pi->hProcess, ms) == WAIT_OBJECT_0) GetExitCodeProcess(pi->hProcess, &code);
    else TerminateProcess(pi->hProcess, 1);
    CloseHandle(pi->hProcess);
    CloseHandle(pi->hThread);
    return code;
}

TEST(test_pty_broker_args, "pty: broker rejects bad arguments") {
    const DWORD me = GetCurrentProcessId();
    wchar_t pipe[96], old_format[256], wrong_time[256], extra[256], no_pipe[256];
    swprintf(pipe, 96, PTY_TEST_PIPE_PREFIX_W L"%lu-0123456789abcdef0123456789abcdef", me);
    swprintf(old_format, 256, PTY_TEST_FLAG_W L" %s %lu", pipe, me);
    swprintf(wrong_time, 256, PTY_TEST_FLAG_W L" %s %lu %016llx", pipe, me, (unsigned long long)(my_creation_time() ^ 1));
    swprintf(extra, 256, PTY_TEST_FLAG_W L" %s %lu %016llx x", pipe, me, (unsigned long long)my_creation_time());
    swprintf(no_pipe, 256, PTY_TEST_FLAG_W L" %s %lu %016llx", pipe, me, (unsigned long long)my_creation_time());
    struct Case {
        const wchar_t* args;
        DWORD code;     // 2 bad arguments, 3 not the GUI it names, 4 no pipe
    } cases[] = {
        { PTY_TEST_FLAG_W L"", 2 },
        { PTY_TEST_FLAG_W L" \\\\.\\pipe\\other-name 4 0000000000000001", 2 },
        { PTY_TEST_FLAG_W L" " PTY_TEST_PIPE_PREFIX_W L"1-00 notanumber 0000000000000001", 2 },
        { old_format, 2 },
        { extra, 2 },
        { wrong_time, 3 },
        { PTY_TEST_FLAG_W L" " PTY_TEST_PIPE_PREFIX_W L"4-0123456789abcdef0123456789abcdef 4 0000000000000001", 3 },        { no_pipe, 4 },
    };
    for (const Case& k : cases) {
        PROCESS_INFORMATION pi;
        CHECK(start_gui_exe(k.args, &pi));
        if (!pi.hProcess) continue;
        const DWORD code = finish_gui_exe(&pi);
        CHECKF(code == k.code, "broker '%ls' exited %lu, want %lu", k.args, code, k.code);
    }
}

TEST(test_pty_broker_gui_check, "pty: broker connects only to the GUI with the right creation time") {
    const DWORD me = GetCurrentProcessId();
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    wchar_t name[96];
    swprintf(name, 96, PTY_TEST_PIPE_PREFIX_W L"%lu-%016llx%08lx%08lx", me, (unsigned long long)qpc.QuadPart,
             (unsigned long)GetTickCount(), (unsigned long)(me * 2654435761u));
    HANDLE pipe = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, nullptr);
    CHECK(pipe != INVALID_HANDLE_VALUE);
    if (pipe == INVALID_HANDLE_VALUE) return;
    OVERLAPPED ov = {};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const bool pending = !ConnectNamedPipe(pipe, &ov) && GetLastError() == ERROR_IO_PENDING;
    CHECK(pending);

    wchar_t args[256];
    PROCESS_INFORMATION pi;
    swprintf(args, 256, PTY_TEST_FLAG_W L" %s %lu %016llx", name, me, (unsigned long long)(my_creation_time() ^ 0x10));
    CHECK(start_gui_exe(args, &pi));
    if (pi.hProcess) CHECK(finish_gui_exe(&pi) == 3);
    CHECKF(WaitForSingleObject(ov.hEvent, 0) == WAIT_TIMEOUT, "a broker with the wrong creation time connected");

    swprintf(args, 256, PTY_TEST_FLAG_W L" %s %lu %016llx", name, me, (unsigned long long)my_creation_time());
    CHECK(start_gui_exe(args, &pi));
    bool connected = false;
    if (pi.hProcess) {
        connected = pending && WaitForSingleObject(ov.hEvent, 10000) == WAIT_OBJECT_0;
        CHECKF(connected, "the broker didn't connect");
        ULONG client = 0;
        CHECK(connected && GetNamedPipeClientProcessId(pipe, &client) && client == pi.dwProcessId);
    }
    if (pending && !connected) {
        DWORD done = 0;
        CancelIoEx(pipe, &ov);
        GetOverlappedResult(pipe, &ov, &done, TRUE);
    }
    CloseHandle(pipe);      // the broker sees the pipe break and exits
    if (pi.hProcess) CHECK(finish_gui_exe(&pi) == (connected ? 0u : 4u));
    CloseHandle(ov.hEvent);
}

TEST(test_pty_broker_fail, "pty: broker that can't start -> on_exit error") {
    if (pty_process_elevated()) return;     // elevated spawns are local then
    pty_test_broker_without_uac(L"Z:\\no\\such\\broker-xyz.exe");
    Capture c;
    cap_init(&c);
    Pty* p = spawn(&c, "cmd.exe /c echo never", nullptr, nullptr, true);
    CHECK(p && pty_is_elevated(p));
    CHECK(wait_exit(&c));
    CHECKF(c.exit_code == 0xFFFFFFFF && c.error[0], "exit %u '%s'", c.exit_code, c.error);
    CHECK(p && !pty_write(p, "x", 1) && pty_pid(p) == 0);
    close_checked(p, &c);
    cap_free(&c);
}

TEST(test_pty_broker, "pty: elevated sessions through the broker (no UAC)") {
    if (pty_process_elevated()) return;
    pty_test_broker_without_uac(test_self_exe());
    {
        // Closed while the broker is still starting: on_exit still runs exactly once.
        Capture z;
        cap_init(&z);
        Pty* pz = spawn(&z, "cmd.exe /k", nullptr, nullptr, true);
        close_checked(pz, &z);
        cap_free(&z);
    }
    Capture a, b;
    cap_init(&a);
    cap_init(&b);
    Pty* pa = spawn(&a, "cmd.exe /c echo broker-ok", nullptr, "ST_BROKER_VAR=via-broker", true);
    Pty* pb = spawn(&b, "cmd.exe /q /k", nullptr, "ST_BROKER_VAR=via-broker", true);
    CHECK(pa && pb && pty_is_elevated(pa));
    CHECK(pty_write(pb, "echo typed-early\r", 17));    // may be queued before the broker is up
    CHECKF(wait_text(&a, "broker-ok"), "no output through the broker");
    CHECK(wait_exit(&a));
    CHECKF(a.exit_code == 0 && !a.error[0], "exit %u '%s'", a.exit_code, a.error);
    close_checked(pa, &a);

    CHECKF(wait_text(&b, "typed-early"), "early input lost");
    CHECK(pty_pid(pb) != 0);
    char cwd[512];
    CHECK(!pty_query_cwd(pb, cwd, sizeof(cwd)));
    pty_resize(pb, 50, 20);
    CHECK(pty_write(pb, "echo [%ST_BROKER_VAR%]\r", 23));
    CHECK(wait_text(&b, "[via-broker]"));
    CHECK(pty_write(pb, "mode con\r", 9));
    CHECKF(wait_text(&b, "50"), "resize not applied");
    // Second concurrent session while b runs, with a reply written from on_output.
    Capture d;
    cap_init(&d);
    d.trigger = "second-x";
    d.reply = "echo second-reply\r";
    Pty* pd = spawn(&d, "cmd.exe /q /k", nullptr, nullptr, true);
    CHECK(pty_write(pd, "echo second-x\r", 14));
    CHECK(wait_text(&d, "second-reply"));
    CHECK(pty_write(pd, "exit 3\r", 7));
    CHECK(wait_exit(&d) && d.exit_code == 3);
    close_checked(pd, &d);
    cap_free(&d);

    const ULONGLONG t0 = GetTickCount64();
    close_checked(pb, &b);     // running: closed through the broker
    CHECKF(GetTickCount64() - t0 < 5000, "broker close took too long");
    cap_free(&a);
    cap_free(&b);

    // Closed right after the SPAWN went out.
    Capture y;
    cap_init(&y);
    Pty* py = spawn(&y, "cmd.exe /k", nullptr, nullptr, true);
    close_checked(py, &y);
    cap_free(&y);

    // Every session ended, so the broker went away: the next one starts a new broker.
    Capture e;
    cap_init(&e);
    Pty* pe = spawn(&e, "cmd.exe /c exit 5", nullptr, nullptr, true);
    CHECK(wait_exit(&e) && e.exit_code == 5);
    close_checked(pe, &e);
    cap_free(&e);
    // A failing spawn reports its error through on_exit.
    Capture f;
    cap_init(&f);
    Pty* pf = spawn(&f, "Z:\\no\\such\\program-xyz.exe", nullptr, nullptr, true);
    CHECK(wait_exit(&f));
    CHECKF(f.exit_code == 0xFFFFFFFF && strstr(f.error, "program-xyz"), "error '%s'", f.error);
    close_checked(pf, &f);
    cap_free(&f);
}

// Brokers this process started that still run (children running this test exe). Returns how many; the first in *pid.
static const wchar_t* self_name() {
    const wchar_t* exe = test_self_exe();
    const wchar_t* slash = wcsrchr(exe, L'\\');
    return slash ? slash + 1 : exe;
}

static u32 live_brokers(u32* pid) {
    *pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W e = { sizeof(e) };
    u32 n = 0;
    for (BOOL ok = Process32FirstW(snap, &e); ok; ok = Process32NextW(snap, &e)) {
        if (e.th32ParentProcessID != GetCurrentProcessId() || _wcsicmp(e.szExeFile, self_name())) continue;
        HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, e.th32ProcessID);
        const bool alive = h && WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
        if (h) CloseHandle(h);
        if (!alive) continue;
        if (!n++) *pid = e.th32ProcessID;
    }
    CloseHandle(snap);
    return n;
}

// The one running broker, 0 if none (or more than one).
static u32 find_broker_pid() {
    u32 pid = 0;
    return live_brokers(&pid) == 1 ? pid : 0;
}

static bool wait_no_broker(DWORD ms = 10000) {
    const ULONGLONG end = GetTickCount64() + ms;
    u32 pid = 0;
    while (live_brokers(&pid)) {
        if (GetTickCount64() >= end) return false;
        Sleep(20);
    }
    return true;
}

TEST(test_pty_broker_dies, "pty: broker dies -> sessions end with an error, next spawn restarts it") {
    if (pty_process_elevated()) return;
    pty_test_broker_without_uac(test_self_exe());
    CHECKF(wait_no_broker(), "a broker of an earlier test still runs");
    Capture a;
    cap_init(&a);
    Pty* pa = spawn(&a, "cmd.exe /q /k", nullptr, nullptr, true);
    CHECK(pty_write(pa, "echo alive-1\r", 13));
    CHECK(wait_text(&a, "alive-1"));
    const u32 child = pty_pid(pa);
    const u32 broker = find_broker_pid();
    CHECK(broker != 0 && child != 0);
    HANDLE hb = broker ? OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, broker) : nullptr;
    HANDLE hc = child ? OpenProcess(SYNCHRONIZE, FALSE, child) : nullptr;
    CHECK(hb && TerminateProcess(hb, 9));
    CHECK(wait_exit(&a));
    CHECKF(a.exit_code == 0xFFFFFFFF && a.error[0], "exit %u '%s'", a.exit_code, a.error);
    CHECK(!pty_write(pa, "x", 1));
    CHECKF(!hc || WaitForSingleObject(hc, 10000) == WAIT_OBJECT_0, "the broker's child survived it");
    if (hb) CloseHandle(hb);
    if (hc) CloseHandle(hc);
    close_checked(pa, &a);
    cap_free(&a);

    Capture b;
    cap_init(&b);
    Pty* pb = spawn(&b, "cmd.exe /c echo restarted-ok", nullptr, nullptr, true);
    CHECK(wait_text(&b, "restarted-ok"));
    CHECK(wait_exit(&b) && b.exit_code == 0);
    close_checked(pb, &b);
    cap_free(&b);
    CHECKF(wait_no_broker(), "the broker outlived its sessions");
}

TEST(test_pty_broker_lifetime, "pty: broker exits with the last admin session; the next spawn starts a new one") {
    if (pty_process_elevated()) return;
    pty_test_broker_without_uac(test_self_exe());
    CHECKF(wait_no_broker(), "a broker of an earlier test still runs");
    // The last admin session is closed: the broker exits.
    Capture a;
    cap_init(&a);
    Pty* pa = spawn(&a, "cmd.exe /q /k", nullptr, nullptr, true);
    CHECK(pty_write(pa, "echo life-1\r", 12));
    CHECK(wait_text(&a, "life-1"));
    const u32 b1 = find_broker_pid();
    HANDLE h1 = b1 ? OpenProcess(SYNCHRONIZE, FALSE, b1) : nullptr;
    CHECK(h1 != nullptr);
    close_checked(pa, &a);
    cap_free(&a);
    CHECKF(h1 && WaitForSingleObject(h1, 10000) == WAIT_OBJECT_0, "the broker outlived the last closed admin session");

    // A new broker for the next session; it exits as soon as the child exits, while the tab still holds the Pty.
    Capture b;
    cap_init(&b);
    Pty* pb = spawn(&b, "cmd.exe /q /k", nullptr, nullptr, true);
    CHECK(pty_write(pb, "echo life-2\r", 12));
    CHECKF(wait_text(&b, "life-2"), "no second broker");
    const u32 b2 = find_broker_pid();
    HANDLE h2 = b2 ? OpenProcess(SYNCHRONIZE, FALSE, b2) : nullptr;
    CHECK(h2 != nullptr && h2 != h1);
    CHECK(pty_write(pb, "exit 2\r", 7));
    CHECK(wait_exit(&b) && b.exit_code == 2 && !b.error[0]);
    CHECKF(h2 && WaitForSingleObject(h2, 10000) == WAIT_OBJECT_0, "the broker outlived the last exited admin session");
    close_checked(pb, &b);
    cap_free(&b);
    if (h1) CloseHandle(h1);
    if (h2) CloseHandle(h2);

    // Spawns racing with the teardown: each one starts as the previous broker goes down.
    constexpr u32 N = 6;
    Capture c[N];
    Pty* pc[N] = {};
    for (u32 i = 0; i < N; ++i) {
        cap_init(&c[i]);
        pc[i] = spawn(&c[i], "cmd.exe /c exit 6", nullptr, nullptr, true);
        CHECKF(wait_exit(&c[i]) && c[i].exit_code == 6 && !c[i].error[0], "round %u: exit %u '%s'", i, c[i].exit_code,
               c[i].error);
        if (i) close_checked(pc[i - 1], &c[i - 1]);
    }
    close_checked(pc[N - 1], &c[N - 1]);
    for (u32 i = 0; i < N; ++i) cap_free(&c[i]);
    CHECKF(wait_no_broker(), "a broker outlived its sessions");
}

static void run_short_elevated(u32 round) {
    Capture c;
    cap_init(&c);
    Pty* p = spawn(&c, "cmd.exe /c exit 4", nullptr, nullptr, true);
    CHECKF(wait_exit(&c) && c.exit_code == 4 && !c.error[0], "round %u: exit %u '%s'", round, c.exit_code, c.error);
    close_checked(p, &c);
    cap_free(&c);
}

TEST(test_pty_broker_reap, "pty: broker frees sessions whose child exited") {
    if (pty_process_elevated()) return;
    pty_test_broker_without_uac(test_self_exe());
    CHECKF(wait_no_broker(), "a broker of an earlier test still runs");
    // A running session keeps the broker up while many short ones come and go.
    Capture anchor;
    cap_init(&anchor);
    Pty* pa = spawn(&anchor, "cmd.exe /q /k", nullptr, nullptr, true);
    CHECK(pty_write(pa, "echo anchor-up\r", 15));
    CHECK(wait_text(&anchor, "anchor-up"));
    const u32 broker = find_broker_pid();
    HANDLE hb = broker ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, broker) : nullptr;
    CHECK(hb != nullptr);
    for (u32 i = 0; i < 5; ++i) run_short_elevated(i);
    Sleep(300);
    DWORD base = 0, now = 0;
    CHECK(hb && GetProcessHandleCount(hb, &base));
    // Each leaked session would keep ~8 handles (process, pipes, event, threads) in the broker.
    constexpr u32 ROUNDS = 20;
    for (u32 i = 0; i < ROUNDS; ++i) run_short_elevated(5 + i);
    const ULONGLONG end = GetTickCount64() + 5000;
    do {
        Sleep(50);
        if (!hb || !GetProcessHandleCount(hb, &now)) break;
    } while (now > base + 40 && GetTickCount64() < end);
    CHECKF(now <= base + 40, "broker handles grew from %lu to %lu over %u exited sessions", base, now, ROUNDS);
    CHECKF(find_broker_pid() == broker, "the broker was restarted while a session ran");
    CHECK(pty_write(pa, "echo anchor-still\r", 18));
    CHECK(wait_text(&anchor, "anchor-still"));
    close_checked(pa, &anchor);
    cap_free(&anchor);
    CHECKF(hb && WaitForSingleObject(hb, 10000) == WAIT_OBJECT_0, "the broker outlived its sessions");
    if (hb) CloseHandle(hb);
}

// ---- what children get: start directory, environment, program path --------------------------------------------

static void user_profile(char* out, u32 cap) {
    wchar_t w[MAX_PATH] = L"";
    GetEnvironmentVariableW(L"USERPROFILE", w, MAX_PATH);
    utf8_from_wide(out, cap, w);
}

TEST(test_pty_default_dir, "pty: no start directory -> %USERPROFILE%, not this process's directory") {
    char profile[MAX_PATH * 3];
    user_profile(profile, sizeof(profile));
    wchar_t old_cwd[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, old_cwd);
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    SetCurrentDirectoryW(sys);      // somewhere that is not the profile
    SetEnvironmentVariableW(L"NODE_OPTIONS", L"--from-base");
    Capture c;
    cap_init(&c);
    Pty* p = spawn(&c, "cmd.exe /c echo [%NODE_OPTIONS%] & cd");
    SetCurrentDirectoryW(old_cwd);
    SetEnvironmentVariableW(L"NODE_OPTIONS", nullptr);
    CHECK(wait_exit(&c));
    CHECKF(cap_contains(&c, profile), "child didn't start in '%s'", profile);
    // Not elevated: the environment is left alone.
    if (!pty_process_elevated()) CHECK(cap_contains(&c, "[--from-base]"));
    close_checked(p, &c);
    cap_free(&c);
}

TEST(test_pty_cwd_program, "pty: a program in the current directory is not run by its bare name") {
    wchar_t dir[MAX_PATH], exe[MAX_PATH], cmd_exe[MAX_PATH], old_cwd[MAX_PATH];
    test_temp_path(L"cwdprog", dir, MAX_PATH);
    CreateDirectoryW(dir, nullptr);
    swprintf(exe, MAX_PATH, L"%s\\st-cwd-planted.exe", dir);
    GetSystemDirectoryW(cmd_exe, MAX_PATH);
    wcscat_s(cmd_exe, L"\\cmd.exe");
    CHECK(CopyFileW(cmd_exe, exe, FALSE));
    GetCurrentDirectoryW(MAX_PATH, old_cwd);
    SetCurrentDirectoryW(dir);
    Capture c;
    cap_init(&c);
    PtySpawn spec = { "st-cwd-planted.exe /c echo planted-ran", nullptr, nullptr, 80, 25, false };
    char err[512] = "";
    Pty* p = pty_spawn(&spec, cap_output, cap_exit, &c, err, sizeof(err));
    SetCurrentDirectoryW(old_cwd);
    CHECKF(!p && strstr(err, "st-cwd-planted"), "ran from the current directory (err '%s')", err);
    if (p) close_checked(p, &c);
    // The same program by its absolute path runs.
    char exe8[MAX_PATH * 3], cmdline[MAX_PATH * 3 + 64];
    utf8_from_wide(exe8, sizeof(exe8), exe);
    snprintf(cmdline, sizeof(cmdline), "\"%s\" /c echo planted-ran", exe8);
    Capture d;
    cap_init(&d);
    Pty* q = spawn(&d, cmdline);
    CHECK(wait_text(&d, "planted-ran"));
    CHECK(wait_exit(&d));
    close_checked(q, &d);
    cap_free(&c);
    cap_free(&d);
    DeleteFileW(exe);
    RemoveDirectoryW(dir);
}

TEST(test_pty_broker_env, "pty: admin sessions: hardened environment, profile directory, quoted program path") {
    if (pty_process_elevated()) return;
    pty_test_broker_without_uac(test_self_exe());
    char profile[MAX_PATH * 3];
    user_profile(profile, sizeof(profile));
    // The test-mode broker inherits this environment, like the real one inherits HKCU\Environment.
    SetEnvironmentVariableW(L"NODE_OPTIONS", L"--from-base");
    SetEnvironmentVariableW(L"ST_KEEP_BASE", L"kept");
    Capture a;
    cap_init(&a);
    Pty* pa = spawn(&a,
                    "cmd.exe /c echo [%NODE_OPTIONS%][%ST_KEEP_BASE%] & echo [%BASH_ENV%][%Cor_Profiler_Path%][%ST_KEEP_EXTRA%]"
                    " & echo [%NoDefaultCurrentDirectoryInExePath%] & cd",
                    nullptr, "BASH_ENV=x\ncor_profiler_path=y\nST_KEEP_EXTRA=ok\n", true);
    CHECK(wait_exit(&a) && a.exit_code == 0);
    SetEnvironmentVariableW(L"NODE_OPTIONS", nullptr);
    SetEnvironmentVariableW(L"ST_KEEP_BASE", nullptr);
    CHECKF(cap_contains(&a, "[%NODE_OPTIONS%][kept]"), "NODE_OPTIONS reached an admin session");
    CHECKF(cap_contains(&a, "[%BASH_ENV%][%Cor_Profiler_Path%][ok]"), "env extras not filtered");
    CHECKF(cap_contains(&a, "[1]"), "NoDefaultCurrentDirectoryInExePath not set");
    CHECKF(cap_contains(&a, profile), "admin session didn't start in '%s'", profile);
    close_checked(pa, &a);
    cap_free(&a);

    // A program path with spaces must be quoted for an admin session; a normal one takes the longest match.
    wchar_t dir[MAX_PATH], exe[MAX_PATH], cmd_exe[MAX_PATH];
    test_temp_path(L"sp dir", dir, MAX_PATH);
    CreateDirectoryW(dir, nullptr);
    swprintf(exe, MAX_PATH, L"%s\\st-cmd.exe", dir);
    GetSystemDirectoryW(cmd_exe, MAX_PATH);
    wcscat_s(cmd_exe, L"\\cmd.exe");
    CHECK(CopyFileW(cmd_exe, exe, FALSE));
    char exe8[MAX_PATH * 3], cmdline[MAX_PATH * 3 + 64];
    utf8_from_wide(exe8, sizeof(exe8), exe);
    snprintf(cmdline, sizeof(cmdline), "%s /c echo spaced-ran", exe8);
    Capture b;
    cap_init(&b);
    Pty* pb = spawn(&b, cmdline, nullptr, nullptr, true);
    CHECK(wait_exit(&b));
    CHECKF(b.exit_code == 0xFFFFFFFF && strstr(b.error, "quote the program path"), "error '%s'", b.error);
    close_checked(pb, &b);
    cap_free(&b);
    Capture d;
    cap_init(&d);
    Pty* pd = spawn(&d, cmdline);
    CHECK(wait_text(&d, "spaced-ran") && wait_exit(&d));
    close_checked(pd, &d);
    cap_free(&d);
    snprintf(cmdline, sizeof(cmdline), "\"%s\" /c echo quoted-ran", exe8);
    Capture e;
    cap_init(&e);
    Pty* pe = spawn(&e, cmdline, nullptr, nullptr, true);
    CHECK(wait_text(&e, "quoted-ran") && wait_exit(&e) && e.exit_code == 0);
    close_checked(pe, &e);
    cap_free(&e);
    DeleteFileW(exe);
    RemoveDirectoryW(dir);
    CHECKF(wait_no_broker(), "the broker outlived its sessions");
}

// ---- compatibility switches and host configuration --------------------------------------------------------------

TEST(test_pty_legacy_search, "pty: legacy_search = CreateProcessW's own search + this process's directory") {
    wchar_t dir[MAX_PATH], exe[MAX_PATH], cmd_exe[MAX_PATH], old_cwd[MAX_PATH];
    test_temp_path(L"legacy", dir, MAX_PATH);
    CreateDirectoryW(dir, nullptr);
    swprintf(exe, MAX_PATH, L"%s\\st-legacy-planted.exe", dir);
    GetSystemDirectoryW(cmd_exe, MAX_PATH);
    wcscat_s(cmd_exe, L"\\cmd.exe");
    CHECK(CopyFileW(cmd_exe, exe, FALSE));
    GetCurrentDirectoryW(MAX_PATH, old_cwd);
    SetCurrentDirectoryW(dir);
    // CreateProcessW skips the current directory when this is set (some hosts set it for their children).
    wchar_t no_cwd[16] = L"";
    const DWORD had_no_cwd = GetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", no_cwd, ARRAY_COUNT(no_cwd));
    SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", nullptr);
    Capture c;
    cap_init(&c);
    PtySpawn spec = { "st-legacy-planted.exe /c echo legacy-ran & cd", nullptr, nullptr, 250, 25 };
    spec.legacy_search = true;
    char err[512] = "";
    Pty* p = pty_spawn(&spec, cap_output, cap_exit, &c, err, sizeof(err));
    SetCurrentDirectoryW(old_cwd);
    if (had_no_cwd && had_no_cwd < ARRAY_COUNT(no_cwd)) SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", no_cwd);
    CHECKF(p != nullptr, "legacy spawn failed: %s", err);
    if (p) {
        c.self = p;
        CHECK(wait_text(&c, "legacy-ran") && wait_exit(&c) && c.exit_code == 0);
        char dir8[MAX_PATH * 3];
        utf8_from_wide(dir8, sizeof(dir8), dir);
        CHECKF(cap_contains(&c, dir8), "child didn't start in '%s'", dir8);
        close_checked(p, &c);
    }
    cap_free(&c);
    // Not found: the error names the command line, like the default search.
    spec.cmdline = "Z:\\no\\such\\program-xyz.exe -q";
    Capture d;
    cap_init(&d);
    CHECK(!pty_spawn(&spec, cap_output, cap_exit, &d, err, sizeof(err)) && strstr(err, "program-xyz"));
    cap_free(&d);
    DeleteFileW(exe);
    RemoveDirectoryW(dir);
}

TEST(test_pty_plain_env, "pty: plain_env keeps injection variables when this process is elevated") {
    if (!pty_process_elevated()) return;    // only elevated processes harden local sessions
    SetEnvironmentVariableW(L"NODE_OPTIONS", L"--from-base");
    Capture c;
    cap_init(&c);
    PtySpawn spec = { "cmd.exe /c echo [%NODE_OPTIONS%]", nullptr, nullptr, 100, 30 };
    spec.plain_env = true;
    char err[512] = "";
    Pty* p = pty_spawn(&spec, cap_output, cap_exit, &c, err, sizeof(err));
    SetEnvironmentVariableW(L"NODE_OPTIONS", nullptr);
    CHECKF(p != nullptr, "%s", err);
    if (p) {
        CHECK(wait_exit(&c) && cap_contains(&c, "[--from-base]"));
        close_checked(p, &c);
    }
    cap_free(&c);
}

TEST(test_pty_configure, "pty: pty_configure rejects bad names and keeps the old ones") {
    const PtyHostConfig bad[] = {
        { "\\\\.\\pipe\\" },
        { "\\\\.\\pipe\\a b-" },
        { "\\\\.\\pipe\\a\\b-" },
        { "\\\\?\\pipe\\x-" },
        { "\\\\.\\PIPE\\x-" },
        { "x-" },
        { "\\\\.\\pipe\\0123456789012345678901234567890123456789012345678" },     // 49 characters
        { nullptr, "", nullptr },
        { nullptr, nullptr, "" },
        { nullptr, nullptr, "--has space" },
        { nullptr, nullptr, "--\"quoted\"" },
        { nullptr, nullptr, "--\xC3\xA9" },
        { nullptr, nullptr, "--0123456789012345678901234567890" },             // 33 characters
        { PTY_TEST_PIPE_PREFIX, "ok", "bad flag" },                             // all or nothing
    };
    for (const PtyHostConfig& b : bad) CHECKF(!pty_configure(&b), "accepted '%s' '%s'", b.pipe_prefix, b.broker_flag);
    CHECK(!pty_configure(nullptr));
    CHECK(!wcscmp(pty_broker_flag(), PTY_TEST_FLAG_W));
    const PtyHostConfig none = {};
    CHECK(pty_configure(&none) && !wcscmp(pty_broker_flag(), PTY_TEST_FLAG_W));
    const PtyHostConfig max = { "\\\\.\\pipe\\012345678901234567890123456789012345678901234567", nullptr,
                                "--012345678901234567890123456789" };
    CHECK(pty_configure(&max) && !wcscmp(pty_broker_flag(), L"--012345678901234567890123456789"));
    const PtyHostConfig restore = { PTY_TEST_PIPE_PREFIX, "zc-pty-tests.exe", PTY_TEST_FLAG };
    CHECK(pty_configure(&restore) && !wcscmp(pty_broker_flag(), PTY_TEST_FLAG_W));
}
