// Child processes (proc.h): spawn with pipes into a kill-on-close job, reader threads, proc_run on top, detached
// spawns.
#include "proc_internal.h"
#include "zc/str.h"
#include "zc/err.h"
#include "zc/timer.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
constexpr u32 PIPE_SIZE = 64 * 1024;
constexpr u32 READ_CHUNK = 16 * 1024;
constexpr u32 DEFAULT_READER_STACK = 64 * 1024;
}  // namespace

// ---- readers ----------------------------------------------------------------------------------------

static DWORD WINAPI reader_main(void* arg) {
    ProcStream* s = (ProcStream*)arg;
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(s->pipe, s->buf, READ_CHUNK, &got, nullptr) || !got) break;
        if (s->capture) {
            AcquireSRWLockExclusive((SRWLOCK*)&s->lock);
            outcap_add(&s->cap, s->buf, got);
            ReleaseSRWLockExclusive((SRWLOCK*)&s->lock);
        }
        if (s->fn) s->fn(s->user, s->buf, got);
    }
    return 0;
}

static bool start_reader(ProcStream* s, HANDLE pipe, bool capture, const ProcOpts* o, ProcOutputFn fn) {
    s->pipe = pipe;
    s->lock = nullptr;      // SRWLOCK_INIT
    s->capture = capture;
    s->fn = fn;
    s->user = o->user;
    s->buf = (char*)malloc(READ_CHUNK);
    if (!s->buf || (capture && !outcap_init(&s->cap, o->head_cap, o->tail_cap))) return false;
    const u32 stack = o->reader_stack ? o->reader_stack : DEFAULT_READER_STACK;
    s->thread = CreateThread(nullptr, stack, reader_main, s, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
    return s->thread != nullptr;
}

// Returns false when the thread is still running (its stream memory must then stay allocated).
static bool join_reader(ProcStream* s) {
    if (!s->thread) return true;
    if (WaitForSingleObject(s->thread, 2000) == WAIT_TIMEOUT) {
        CancelSynchronousIo(s->thread);
        if (WaitForSingleObject(s->thread, 2000) == WAIT_TIMEOUT) return false;
    }
    CloseHandle(s->thread);
    s->thread = nullptr;
    return true;
}

static void close_stream(ProcStream* s) {
    if (!join_reader(s)) return;    // leak rather than free memory a stuck thread may still touch
    if (s->pipe) CloseHandle(s->pipe);
    s->pipe = nullptr;
    outcap_free(&s->cap);
    free(s->buf);
    s->buf = nullptr;
}

// ---- spawn ------------------------------------------------------------------------------------------

static bool make_pipe(HANDLE* read_end, HANDLE* write_end, bool child_reads) {
    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, TRUE };
    HANDLE r, w;
    if (!CreatePipe(&r, &w, &sa, PIPE_SIZE)) return false;
    SetHandleInformation(child_reads ? w : r, HANDLE_FLAG_INHERIT, 0);   // the parent's end isn't inherited
    *read_end = r;
    *write_end = w;
    return true;
}

static void spawn_failed(DWORD e, char* err, u32 cap) {
    char msg[256];
    win32_error_text(e, msg, sizeof(msg));
    u32 l = (u32)strlen(msg);
    while (l && msg[l - 1] == '.') msg[--l] = 0;
    snprintf(err, cap, "can't start process: %s (%lu)", msg, e);
}

// Program, command line, cwd and environment for CreateProcessW.
namespace {
struct Launch {
    wchar_t app[PATH_CAP];
    Vec<wchar_t> cmd, env;
    wchar_t* cwd;
    bool has_env;
};
}  // namespace

// `detached`: a program that outlives us (an editor): its environment is left as the caller set it.
static bool launch_prepare(Launch* l, const ProcOpts* o, bool detached, char* err, u32 cap) {
    *l = {};
    if (!proc_resolve_program(o, l->app, ARRAY_COUNT(l->app), err, cap)) return false;
    if (!proc_build_cmdline(o, l->app, ARRAY_COUNT(l->app), &l->cmd, err, cap)) return false;
    if (o->cwd && o->cwd[0] && !(l->cwd = wide_dup(o->cwd))) {
        snprintf(err, cap, "bad working directory");
        return false;
    }
    const int e = proc_build_env(o, !detached && !(o->flags & PROC_CWD_EXE_SEARCH), &l->env);
    if (e < 0) {
        snprintf(err, cap, "out of memory");
        return false;
    }
    l->has_env = e > 0;
    return true;
}

static void launch_free(Launch* l) {
    vec_free(&l->cmd);
    vec_free(&l->env);
    free(l->cwd);
    l->cwd = nullptr;
}

static bool create_job(Proc* p, const ProcOpts* o, char* err, u32 cap) {
    p->job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = {};
    li.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | ((o->flags & PROC_BREAKAWAY_OK) ? JOB_OBJECT_LIMIT_BREAKAWAY_OK : 0);
    if (p->job && SetInformationJobObject(p->job, JobObjectExtendedLimitInformation, &li, sizeof(li))) return true;
    const DWORD e = GetLastError();
    if (p->job) CloseHandle(p->job);
    p->job = nullptr;
    if (o->flags & PROC_JOB_OPTIONAL) return true;
    snprintf(err, cap, "job object setup failed (%lu)", e);
    return false;
}

bool proc_spawn(Proc* p, const ProcOpts* o, char* err, u32 cap) {
    *p = {};
    if (cap) err[0] = 0;
    Launch l;
    HANDLE in_r = nullptr, in_w = nullptr, out_r = nullptr, out_w = nullptr, err_r = nullptr, err_w = nullptr;
    PROCESS_INFORMATION pi = {};
    LPPROC_THREAD_ATTRIBUTE_LIST attrs = nullptr;
    HANDLE inherit[3] = {};     // the attribute list points here until CreateProcessW: must outlive it
    bool ok = false;
    const bool console = o->new_console;
    const bool capture = !(o->flags & PROC_NO_CAPTURE);
    const bool use_job = !(o->flags & PROC_NO_JOB);
    do {
        if (!launch_prepare(&l, o, false, err, cap)) break;
        STARTUPINFOEXW si = {};
        si.StartupInfo.cb = sizeof(si);
        if (!console) {
            if (o->flags & PROC_STDIN_PIPE) {
                if (!make_pipe(&in_r, &in_w, true)) { snprintf(err, cap, "CreatePipe failed (%lu)", GetLastError()); break; }
            } else {
                SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, TRUE };
                in_r = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
                if (in_r == INVALID_HANDLE_VALUE) { in_r = nullptr; snprintf(err, cap, "can't open NUL"); break; }
            }
            if (!make_pipe(&out_r, &out_w, false) || ((o->flags & PROC_STDERR_SEPARATE) && !make_pipe(&err_r, &err_w, false))) {
                snprintf(err, cap, "CreatePipe failed (%lu)", GetLastError());
                break;
            }
            // Only the child's ends are inheritable, and only they are passed (handle list): concurrent children
            // never inherit each other's pipes, which would keep a pipe open past its process and hang the reader.
            inherit[0] = in_r;
            inherit[1] = out_w;
            inherit[2] = err_w;
            const u32 ninherit = err_w ? 3 : 2;
            SIZE_T size = 0;
            InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
            attrs = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(size);
            if (!attrs || !InitializeProcThreadAttributeList(attrs, 1, 0, &size)) {
                free(attrs);
                attrs = nullptr;
                snprintf(err, cap, "process attribute setup failed");
                break;
            }
            if (!UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit, ninherit * sizeof(HANDLE),
                                           nullptr, nullptr)) {
                snprintf(err, cap, "process attribute setup failed");
                break;
            }
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = in_r;
            si.StartupInfo.hStdOutput = out_w;
            si.StartupInfo.hStdError = err_w ? err_w : out_w;
            si.lpAttributeList = attrs;
        }
        if (use_job && !create_job(p, o, err, cap)) break;
        const DWORD flags = CREATE_UNICODE_ENVIRONMENT | (p->job ? CREATE_SUSPENDED : 0) |
                            (console ? CREATE_NEW_CONSOLE : CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT);
        if (!CreateProcessW(l.app[0] ? l.app : nullptr, l.cmd.data, nullptr, nullptr, console ? FALSE : TRUE, flags,
                            l.has_env ? l.env.data : nullptr, l.cwd, &si.StartupInfo, &pi)) {
            spawn_failed(GetLastError(), err, cap);
            break;
        }
        if (p->job && !AssignProcessToJobObject(p->job, pi.hProcess)) {
            const DWORD e = GetLastError();
            CloseHandle(p->job);
            p->job = nullptr;
            if (!(o->flags & PROC_JOB_OPTIONAL)) {
                snprintf(err, cap, "can't assign the process to a job (%lu)", e);
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                pi = {};
                break;
            }
        }
        if (flags & CREATE_SUSPENDED) ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);
        p->process = pi.hProcess;
        p->pid = pi.dwProcessId;
        p->in = in_w;
        in_w = nullptr;
        if (!console) {
            // The streams own their pipes from here on (closed by proc_close).
            const bool out_ok = start_reader(&p->out, out_r, capture, o, o->on_out);
            out_r = nullptr;
            if (!out_ok) { snprintf(err, cap, "reader thread failed"); break; }
            if (err_r) {
                const bool err_ok = start_reader(&p->err, err_r, capture, o, o->on_err);
                err_r = nullptr;
                if (!err_ok) { snprintf(err, cap, "reader thread failed"); break; }
            }
        }
        ok = true;
    } while (false);

    // The child's ends are closed in the parent so EOF arrives when the child side goes away.
    if (in_r) CloseHandle(in_r);
    if (out_w) CloseHandle(out_w);
    if (err_w) CloseHandle(err_w);
    if (in_w) CloseHandle(in_w);
    if (out_r) CloseHandle(out_r);
    if (err_r) CloseHandle(err_r);
    if (attrs) {
        DeleteProcThreadAttributeList(attrs);
        free(attrs);
    }
    launch_free(&l);
    if (!ok) proc_close(p);
    return ok;
}

bool proc_wait(Proc* p, u32 ms, i32* exit_code) {
    if (!p->process) return true;
    if (WaitForSingleObject(p->process, ms) != WAIT_OBJECT_0) return false;
    DWORD code = 0;
    GetExitCodeProcess(p->process, &code);
    if (exit_code) *exit_code = (i32)code;
    return true;
}

bool proc_wait_output(Proc* p, u32 ms) {
    HANDLE hs[2];
    DWORD n = 0;
    if (p->out.thread) hs[n++] = p->out.thread;
    if (p->err.thread) hs[n++] = p->err.thread;
    return !n || WaitForMultipleObjects(n, hs, TRUE, ms) == WAIT_OBJECT_0;
}

void proc_take(Proc* p, Vec<char>* out, bool err_stream) {
    ProcStream* s = err_stream ? &p->err : &p->out;
    if (!s->capture || !s->cap.head) return;
    AcquireSRWLockExclusive((SRWLOCK*)&s->lock);
    outcap_take(&s->cap, out);
    ReleaseSRWLockExclusive((SRWLOCK*)&s->lock);
}

bool proc_write(Proc* p, const void* data, u32 len) {
    if (!p->in) return false;
    const u8* b = (const u8*)data;
    while (len) {
        DWORD put = 0;
        if (!WriteFile(p->in, b, len, &put, nullptr) || !put) return false;
        b += put;
        len -= put;
    }
    return true;
}

void proc_close_stdin(Proc* p) {
    if (p->in) CloseHandle(p->in);
    p->in = nullptr;
}

void proc_kill(Proc* p) {
    if (p->job) TerminateJobObject(p->job, 1);
    else if (p->process) TerminateProcess(p->process, 1);
}

bool proc_job_runs_any(const Proc* p, const char* const* exe_names, u32 n) {
    if (!p || !p->job || !exe_names) return false;
    struct {
        JOBOBJECT_BASIC_PROCESS_ID_LIST head;
        ULONG_PTR more[255];
    } list = {};
    // ERROR_MORE_DATA still fills what fits.
    if (!QueryInformationJobObject(p->job, JobObjectBasicProcessIdList, &list, sizeof(list), nullptr) &&
        GetLastError() != ERROR_MORE_DATA)
        return false;
    const DWORD count = list.head.NumberOfProcessIdsInList < 256 ? list.head.NumberOfProcessIdsInList : 256;
    for (DWORD i = 0; i < count; ++i) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)list.head.ProcessIdList[i]);
        if (!h) continue;
        wchar_t path[PATH_CAP];
        DWORD len = PATH_CAP;
        const bool got = QueryFullProcessImageNameW(h, 0, path, &len);
        CloseHandle(h);
        if (!got) continue;
        const wchar_t* base = wcsrchr(path, L'\\');
        char name[260];
        if (!utf8_from_wide(name, sizeof(name), base ? base + 1 : path)) continue;
        for (u32 k = 0; k < n; ++k)
            if (exe_names[k] && str_ieq(name, exe_names[k])) return true;
    }
    return false;
}

void proc_close(Proc* p) {
    proc_close_stdin(p);
    proc_kill(p);
    close_stream(&p->out);
    close_stream(&p->err);
    if (p->process) CloseHandle(p->process);
    if (p->job) CloseHandle(p->job);
    p->process = p->job = nullptr;
}

// ---- proc_run ---------------------------------------------------------------------------------------

namespace {
struct RunCtx {
    const ProcOpts* o;
    ProcResult* r;
    std::atomic<bool> over;     // stdout passed max_stdout / out of memory: missing output must not look complete
    bool out_cut, err_cut;
    u64 out_total;              // stdout bytes read (out holds fewer with stdout_keep)
};
struct StdinWriter {
    HANDLE pipe;
    const u8* data;
    u64 size;
};
}  // namespace

static void keep_bytes(Vec<char>* b, bool* cut, const char* s, u32 n, u32 keep, bool head_only) {
    if (head_only) proc_append_head(b, s, n, keep);
    else proc_append_capped(b, cut, s, n, keep);
}

static void run_on_out(void* user, const char* s, u32 n) {
    RunCtx* c = (RunCtx*)user;
    const ProcOpts* o = c->o;
    if (c->over.load(std::memory_order_relaxed)) return;
    if (o->stdout_keep) {
        keep_bytes(&c->r->out, &c->out_cut, s, n, o->stdout_keep, (o->flags & PROC_KEEP_HEAD) != 0);
    } else if (!proc_buf_add(&c->r->out, s, n)) {
        c->over.store(true);
        return;
    }
    if (o->on_out) o->on_out(o->user, s, n);
    c->out_total += n;
    if (o->max_stdout && c->out_total > o->max_stdout) c->over.store(true);       // the caller kills the tree
}

static void run_on_err(void* user, const char* s, u32 n) {
    RunCtx* c = (RunCtx*)user;
    const ProcOpts* o = c->o;
    // stderr is messages and progress: a server streaming "remote:" lines forever must not grow it without bound.
    keep_bytes(&c->r->err, &c->err_cut, s, n, o->stderr_keep ? o->stderr_keep : PROC_STDERR_KEEP,
               (o->flags & PROC_KEEP_HEAD) != 0);
    if (o->on_err) o->on_err(o->user, s, n);
}

static DWORD WINAPI stdin_writer_main(void* p) {
    StdinWriter* w = (StdinWriter*)p;
    u64 off = 0;
    while (off < w->size) {
        const DWORD n = (DWORD)(w->size - off > (1u << 20) ? (1u << 20) : w->size - off);
        DWORD put = 0;
        if (!WriteFile(w->pipe, w->data + off, n, &put, nullptr) || !put) break;    // child closed stdin early
        off += put;
    }
    CloseHandle(w->pipe);
    return 0;
}

bool proc_run(const ProcOpts* o, ProcResult* r) {
    *r = {};
    proc_buf_terminate(&r->out);
    proc_buf_terminate(&r->err);

    RunCtx ctx = {};
    ctx.o = o;
    ctx.r = r;
    ProcOpts so = *o;
    so.flags = (o->flags & ~(u32)(PROC_STDERR_SEPARATE | PROC_STDIN_PIPE)) | PROC_NO_CAPTURE;
    if (!o->new_console) {
        so.flags |= PROC_STDIN_PIPE;
        if (!(o->flags & PROC_STDERR_MERGED)) so.flags |= PROC_STDERR_SEPARATE;
    }
    so.on_out = run_on_out;
    so.on_err = run_on_err;
    so.user = &ctx;
    Proc p;
    if (!proc_spawn(&p, &so, r->error, sizeof(r->error))) return false;
    r->started = true;

    StdinWriter wi = { (HANDLE)p.in, o->stdin_data, o->stdin_data ? o->stdin_size : 0 };
    HANDLE threads[3] = {};
    u32 nthreads = 0;
    if (p.out.thread) threads[nthreads++] = p.out.thread;
    if (p.err.thread) threads[nthreads++] = p.err.thread;
    HANDLE writer = nullptr;
    if (wi.pipe && wi.size) {
        p.in = nullptr;     // the writer owns and closes it
        writer = CreateThread(nullptr, 64 * 1024, stdin_writer_main, &wi, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
        if (writer) threads[nthreads++] = writer;
        else CloseHandle(wi.pipe);
    } else {
        proc_close_stdin(&p);
    }

    const f64 start = timer_now();
    for (;;) {
        if (WaitForSingleObject(p.process, 20) == WAIT_OBJECT_0) break;
        if (o->cancel && o->cancel->load(std::memory_order_relaxed)) {
            r->cancelled = true;
            snprintf(r->error, sizeof(r->error), "cancelled");
            break;
        }
        if (o->timeout_ms && (timer_now() - start) * 1000.0 > o->timeout_ms) {
            r->timed_out = true;
            snprintf(r->error, sizeof(r->error), "timed out after %u ms", o->timeout_ms);
            break;
        }
        if (ctx.over.load()) break;
    }
    auto set_limited = [&]() {
        r->out_limited = true;
        if (o->max_stdout) snprintf(r->error, sizeof(r->error), "output larger than %llu bytes", (unsigned long long)o->max_stdout);
        else snprintf(r->error, sizeof(r->error), "output too large (out of memory)");
    };
    if (ctx.over.load()) set_limited();     // also when the child exited on its own after output was dropped
    if (r->cancelled || r->timed_out || r->out_limited) {
        proc_kill(&p);
        WaitForSingleObject(p.process, 5000);
    }
    // Pipes close when the last process holding them exits. A grandchild that outlives the child (and didn't break
    // away) still holds them: give it a moment, then end the tree.
    if (nthreads && WaitForMultipleObjects(nthreads, threads, TRUE, 3000) == WAIT_TIMEOUT) {
        proc_kill(&p);
        WaitForMultipleObjects(nthreads, threads, TRUE, 5000);
    }
    // Still blocked: a process outside the job (one that broke away) holds the pipe. Cancel the pending I/O and wait
    // until every helper thread is gone - they use ctx / wi on this stack and r's buffers. Cancel again on each
    // round in case a thread was between calls.
    for (;;) {
        bool alive = false;
        for (u32 i = 0; i < nthreads; ++i) {
            if (WaitForSingleObject(threads[i], 0) != WAIT_TIMEOUT) continue;
            alive = true;
            CancelSynchronousIo(threads[i]);
        }
        if (!alive) break;
        WaitForMultipleObjects(nthreads, threads, TRUE, 200);
    }
    if (writer) CloseHandle(writer);    // the readers are closed by proc_close
    DWORD code = 1;
    GetExitCodeProcess(p.process, &code);
    r->exit_code = code;
    proc_close(&p);
    proc_buf_terminate(&r->out);
    proc_buf_terminate(&r->err);
    if (!r->out_limited && ctx.over.load()) set_limited();      // output dropped after the poll loop ended
    return !r->cancelled && !r->timed_out && !r->out_limited && code == 0;
}

void proc_result_free(ProcResult* r) {
    vec_free(&r->out);
    vec_free(&r->err);
    *r = {};
}

// ---- detached ---------------------------------------------------------------------------------------

bool proc_spawn_detached(const ProcOpts* o, char* err, u32 cap) {
    if (cap) err[0] = 0;
    Launch l;
    if (!launch_prepare(&l, o, true, err, cap)) {
        launch_free(&l);
        return false;
    }
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    const DWORD flags = CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP | (o->new_console ? CREATE_NEW_CONSOLE : CREATE_NO_WINDOW);
    const BOOL ok = CreateProcessW(l.app[0] ? l.app : nullptr, l.cmd.data, nullptr, nullptr, FALSE, flags,
                                   l.has_env ? l.env.data : nullptr, l.cwd, &si, &pi);
    if (!ok) {
        spawn_failed(GetLastError(), err, cap);
    } else {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    launch_free(&l);
    return ok != FALSE;
}
