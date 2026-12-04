// Local ConPTY sessions (zc/pty.h). Three threads per session:
//   reader  ReadFile(output) -> on_output until EOF; then waits for the waiter and calls on_exit (the last callback).
//   waiter  waits for the child (or pty_close), then ClosePseudoConsole while the reader keeps draining; conhost
//           exits, which breaks the output pipe and ends the reader.
//   writer  sends the queued input, so pty_write never blocks on a child that doesn't read.
#include "pty_internal.h"
#include "zc/str.h"
#include <stdlib.h>
#include <string.h>

struct LocalPty {
    HPCON hpc;                      // null once closed (lock)
    HANDLE input;                   // our end of the child's input pipe
    HANDLE output;                  // our end of the child's output pipe
    HANDLE process;
    u32 pid;
    HANDLE close_event;             // pty_close: end the child
    HANDLE reader, waiter, writer;
    PtyOutputFn on_output;
    PtyExitFn on_exit;
    void* user;
    u32 exit_code;                  // written by the waiter before it ends
    SRWLOCK lock;                   // hpc, queue, writer_stop, input_closed
    CONDITION_VARIABLE wake;        // writer: queue not empty / stop
    Vec<u8> queue;                  // input not yet handed to the writer
    bool writer_stop;
    bool input_closed;              // the child ended or the input pipe broke: pty_write fails
    std::atomic<bool> reader_stop;  // pty_close fallback when the output pipe never reaches EOF
};

constexpr DWORD CLOSE_GRACE_MS = 2000;      // after ClosePseudoConsole, before TerminateProcess

// Takes the pseudo console out of the struct under the lock, closes it outside (it may wait for the reader).
static void close_console(LocalPty* p) {
    AcquireSRWLockExclusive(&p->lock);
    HPCON hpc = p->hpc;
    p->hpc = nullptr;
    ReleaseSRWLockExclusive(&p->lock);
    if (hpc) ClosePseudoConsole(hpc);
}

static DWORD WINAPI reader_main(void* arg) {
    LocalPty* p = (LocalPty*)arg;
    u8 buf[16384];
    while (!p->reader_stop) {
        DWORD got = 0;
        if (!ReadFile(p->output, buf, sizeof(buf), &got, nullptr)) break;
        if (got) p->on_output(p->user, buf, got);
    }
    WaitForSingleObject(p->waiter, INFINITE);
    p->on_exit(p->user, p->exit_code, nullptr);
    return 0;
}

static DWORD WINAPI waiter_main(void* arg) {
    LocalPty* p = (LocalPty*)arg;
    const HANDLE waits[2] = { p->process, p->close_event };
    const DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
    close_console(p);   // on pty_close this ends the attached processes
    if (w != WAIT_OBJECT_0 && WaitForSingleObject(p->process, CLOSE_GRACE_MS) == WAIT_TIMEOUT) {
        TerminateProcess(p->process, 1);
        WaitForSingleObject(p->process, CLOSE_GRACE_MS);
    }
    DWORD code = 0xFFFFFFFF;
    if (!GetExitCodeProcess(p->process, &code)) code = 0xFFFFFFFF;
    p->exit_code = code;
    AcquireSRWLockExclusive(&p->lock);
    p->input_closed = true;
    p->writer_stop = true;
    ReleaseSRWLockExclusive(&p->lock);
    WakeAllConditionVariable(&p->wake);
    return 0;
}

static DWORD WINAPI writer_main(void* arg) {
    LocalPty* p = (LocalPty*)arg;
    Vec<u8> sending = {};
    for (;;) {
        AcquireSRWLockExclusive(&p->lock);
        while (!p->queue.count && !p->writer_stop) SleepConditionVariableSRW(&p->wake, &p->lock, INFINITE, 0);
        if (p->writer_stop) {
            ReleaseSRWLockExclusive(&p->lock);
            break;
        }
        const Vec<u8> t = sending;
        sending = p->queue;
        p->queue = t;
        ReleaseSRWLockExclusive(&p->lock);

        bool ok = true;
        for (u32 off = 0; ok && off < sending.count;) {
            DWORD done = 0;
            ok = WriteFile(p->input, sending.data + off, sending.count - off, &done, nullptr) && done > 0;
            off += done;
        }
        sending.count = 0;
        if (!ok) {
            AcquireSRWLockExclusive(&p->lock);
            p->input_closed = true;
            p->queue.count = 0;
            ReleaseSRWLockExclusive(&p->lock);
            break;
        }
    }
    vec_free(&sending);
    return 0;
}

// Start directory when none is given: the user's profile (Windows' own default for a new console), so a child never
// runs in, and an elevated cmd.exe never searches, whatever directory this process was started from.
static void default_dir(wchar_t* out, u32 cap) {
    const DWORD n = GetEnvironmentVariableW(L"USERPROFILE", out, cap);
    if (n && n < cap) {
        const DWORD a = GetFileAttributesW(out);
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) && out[0] && out[1] == L':') return;
    }
    const UINT s = GetSystemDirectoryW(out, cap);
    if (!s || s >= cap) out[0] = 0;
}

static void start_error(const char* cmdline, PtyResolveResult r, char* err, u32 err_cap) {
    char what[300] = "Could not start ";
    str_append(what, sizeof(what), cmdline);
    if (r == PTY_RESOLVE_NOT_FOUND || r == PTY_RESOLVE_EMPTY) return pty_error_text(what, ERROR_FILE_NOT_FOUND, err, err_cap);
    str_copy(err, err_cap, what);
    str_append(err, err_cap, r == PTY_RESOLVE_RELATIVE ? ": use an absolute program path or a program name found on PATH"
                                                   : ": quote the program path (it contains spaces)");
}

static void free_session(LocalPty* p) {
    if (p->hpc) ClosePseudoConsole(p->hpc);
    const HANDLE hs[] = { p->input, p->output, p->process, p->close_event, p->reader, p->waiter, p->writer };
    for (HANDLE h : hs)
        if (h) CloseHandle(h);
    vec_free(&p->queue);
    free(p);
}

LocalPty* pty_local_spawn(const PtySpawn* spec, PtyOutputFn on_output, PtyExitFn on_exit, void* user, char* err, u32 err_cap) {
    constexpr u32 CMD_CAP = 32768;
    wchar_t* cmd = (wchar_t*)malloc(CMD_CAP * sizeof(wchar_t));
    wchar_t* cwd = (wchar_t*)malloc(CMD_CAP * sizeof(wchar_t));
    wchar_t* app = (wchar_t*)malloc(CMD_CAP * sizeof(wchar_t));
    LocalPty* p = (LocalPty*)calloc(1, sizeof(LocalPty));
    const bool elevated = spec->elevated || pty_process_elevated();
    Vec<wchar_t> env = {};
    HANDLE in_read = nullptr, out_write = nullptr;
    void* attrs = nullptr;
    bool ok = false;
    if (!cmd || !cwd || !app || !p) {
        str_copy(err, err_cap, "Out of memory");
        goto done;
    }
    InitializeSRWLock(&p->lock);
    InitializeConditionVariable(&p->wake);
    p->on_output = on_output;
    p->on_exit = on_exit;
    p->user = user;
    cwd[0] = 0;
    if (!wide_from_utf8(cmd, CMD_CAP, spec->cmdline) || strlen(spec->cmdline) >= CMD_CAP) {
        str_copy(err, err_cap, "The command line is empty or too long");
        goto done;
    }
    if (spec->cwd && *spec->cwd && (strlen(spec->cwd) >= CMD_CAP || !wide_from_utf8(cwd, CMD_CAP, spec->cwd))) {
        str_copy(err, err_cap, "The start directory is too long");
        goto done;
    }
    app[0] = 0;
    if (spec->legacy_search) {
        // CreateProcessW(nullptr, cmd) does its own search; no cwd = this process's current directory.
    } else {
        if (!cwd[0]) default_dir(cwd, CMD_CAP);
        wchar_t* dirs = pty_resolve_search_dirs();
        wchar_t pathext[64];
        pty_resolve_pathext(pathext, ARRAY_COUNT(pathext));
        const PtyResolveResult r =
            dirs ? pty_resolve_program(cmd, dirs, pathext, elevated, app, CMD_CAP) : PTY_RESOLVE_NOT_FOUND;
        free(dirs);
        if (r != PTY_RESOLVE_OK) {
            start_error(spec->cmdline, r, err, err_cap);
            goto done;
        }
    }
    {
        wchar_t* base = GetEnvironmentStringsW();
        const bool env_ok = pty_env_block(base, spec->env, elevated && !spec->plain_env, &env);
        if (base) FreeEnvironmentStringsW(base);
        if (!env_ok) {
            str_copy(err, err_cap, "Could not build the environment (too large)");
            goto done;
        }
    }
    p->close_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!p->close_event || !CreatePipe(&in_read, &p->input, nullptr, 0) || !CreatePipe(&p->output, &out_write, nullptr, 0)) {
        pty_error_text("Could not create the console pipes", GetLastError(), err, err_cap);
        goto done;
    }
    {
        const COORD size = { (SHORT)pty_clamp_size(spec->cols), (SHORT)pty_clamp_size(spec->rows) };
        const HRESULT hr = CreatePseudoConsole(size, in_read, out_write, 0, &p->hpc);
        if (FAILED(hr)) {
            p->hpc = nullptr;
            pty_error_text("Could not create the pseudo console", (u32)hr, err, err_cap);
            goto done;
        }
    }
    {
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        attrs = malloc(bytes);
        LPPROC_THREAD_ATTRIBUTE_LIST list = (LPPROC_THREAD_ATTRIBUTE_LIST)attrs;
        if (!attrs || !InitializeProcThreadAttributeList(list, 1, 0, &bytes)) {
            free(attrs);
            attrs = nullptr;
            pty_error_text("Could not start the process", GetLastError(), err, err_cap);
            goto done;
        }
        if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, p->hpc, sizeof(p->hpc), nullptr, nullptr)) {
            pty_error_text("Could not start the process", GetLastError(), err, err_cap);
            goto done;
        }
        STARTUPINFOEXW si = {};
        si.StartupInfo.cb = sizeof(si);
        // Explicitly no std handles: otherwise a parent with redirected stdio can leak its handles into the child
        // instead of the pseudo console's.
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = si.StartupInfo.hStdOutput = si.StartupInfo.hStdError = INVALID_HANDLE_VALUE;
        si.lpAttributeList = list;
        PROCESS_INFORMATION pi = {};
        if (!CreateProcessW(app[0] ? app : nullptr, cmd, nullptr, nullptr, FALSE, EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                            env.data, cwd[0] ? cwd : nullptr, &si.StartupInfo, &pi)) {
            const DWORD e = GetLastError();
            char what[300] = "Could not start ";
            str_append(what, sizeof(what), spec->cmdline);
            pty_error_text(what, e, err, err_cap);
            goto done;
        }
        CloseHandle(pi.hThread);
        p->process = pi.hProcess;
        p->pid = pi.dwProcessId;
    }
    // conhost holds its own copies of the pseudo console's pipe ends.
    CloseHandle(in_read);
    CloseHandle(out_write);
    in_read = out_write = nullptr;

    p->waiter = pty_start_thread(waiter_main, p, true);
    p->writer = pty_start_thread(writer_main, p, true);
    p->reader = pty_start_thread(reader_main, p, true);
    if (!p->waiter || !p->writer || !p->reader) {
        pty_error_text("Could not start the session threads", GetLastError(), err, err_cap);
        // The threads never ran: nothing else references p.
        const HANDLE ts[] = { p->waiter, p->writer, p->reader };
        for (HANDLE t : ts)
            if (t) TerminateThread(t, 0);
        TerminateProcess(p->process, 1);
        goto done;
    }
    ResumeThread(p->waiter);
    ResumeThread(p->writer);
    ResumeThread(p->reader);
    ok = true;

done:
    if (attrs) {
        DeleteProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)attrs);
        free(attrs);
    }
    if (in_read) CloseHandle(in_read);
    if (out_write) CloseHandle(out_write);
    vec_free(&env);
    free(cmd);
    free(cwd);
    free(app);
    if (!ok && p) {
        free_session(p);
        p = nullptr;
    }
    return p;
}

bool pty_local_write(LocalPty* p, const void* data, u32 len) {
    AcquireSRWLockExclusive(&p->lock);
    bool ok = !p->input_closed && !p->writer_stop;
    if (ok && len) {
        ok = len <= PTY_MAX_QUEUED_INPUT - p->queue.count && vec_append(&p->queue, (const u8*)data, len);
        if (ok) WakeConditionVariable(&p->wake);
    }
    ReleaseSRWLockExclusive(&p->lock);
    return ok;
}

void pty_local_resize(LocalPty* p, u32 cols, u32 rows) {
    const COORD size = { (SHORT)pty_clamp_size(cols), (SHORT)pty_clamp_size(rows) };
    AcquireSRWLockShared(&p->lock);
    if (p->hpc) ResizePseudoConsole(p->hpc, size);
    ReleaseSRWLockShared(&p->lock);
}

void pty_local_close(LocalPty* p) {
    if (!p) return;
    SetEvent(p->close_event);
    WaitForSingleObject(p->waiter, INFINITE);       // console closed, child gone (bounded by CLOSE_GRACE_MS)
    AcquireSRWLockExclusive(&p->lock);
    p->writer_stop = true;
    ReleaseSRWLockExclusive(&p->lock);
    WakeAllConditionVariable(&p->wake);
    pty_join_thread(p->writer, 2000, nullptr);
    pty_join_thread(p->reader, 3000, &p->reader_stop);  // EOF arrives once conhost is gone; on_exit runs here
    free_session(p);
}

u32 pty_local_pid(const LocalPty* p) { return p->pid; }

bool pty_local_query_cwd(const LocalPty* p, char* out, u32 cap) { return process_query_cwd(p->process, out, cap); }
