// Fork / join jobs and thread_start (jobs.h).
#include "zc/jobs.h"
#include "zc/str.h"
#include <windows.h>
#include <atomic>

// Workers are kept once started: a job is handed to an idle one (or a new one when all are busy, e.g. jobs that start
// jobs), so short parallel passes don't pay thread creation and the loader's per-thread attach / detach.
namespace {
struct JobWorker {
    HANDLE go, done;                    // auto-reset: a job was handed over / the job finished
    Job* job;
    JobWorker* next_idle;
};
}  // namespace

static SRWLOCK s_lock = SRWLOCK_INIT;
static JobWorker* s_idle;
static std::atomic<u32> s_active_jobs{0};
static JobsConfig s_cfg;
static std::atomic<int> s_enabled{-1};     // -1 = not read yet

void jobs_configure(const JobsConfig* cfg) {
    s_cfg = cfg ? *cfg : JobsConfig{};
    s_enabled.store(-1);
}

static DWORD WINAPI worker_main(void* p) {
    if (s_cfg.thread_init) s_cfg.thread_init(s_cfg.worker_name ? s_cfg.worker_name : L"job-worker");
    JobWorker* w = (JobWorker*)p;
    for (;;) {
        WaitForSingleObject(w->go, INFINITE);
        Job* j = w->job;
        j->fn(j->arg);
        s_active_jobs.fetch_sub(1, std::memory_order_release);
        SetEvent(w->done);
    }
}

static JobWorker* new_worker() {
    JobWorker* w = (JobWorker*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(JobWorker));
    if (!w) return nullptr;
    w->go = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    w->done = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    HANDLE t = w->go && w->done ? CreateThread(nullptr, 0, worker_main, w, 0, nullptr) : nullptr;
    if (!t) {
        if (w->go) CloseHandle(w->go);
        if (w->done) CloseHandle(w->done);
        HeapFree(GetProcessHeap(), 0, w);
        return nullptr;
    }
    CloseHandle(t);                     // the worker lives until the process ends
    return w;
}

static bool jobs_enabled() {
    int e = s_enabled.load(std::memory_order_relaxed);
    if (e < 0) {
        e = !(s_cfg.disable_env_var && s_cfg.disable_env_var[0] && GetEnvironmentVariableA(s_cfg.disable_env_var, nullptr, 0));
        s_enabled.store(e, std::memory_order_relaxed);
    }
    return e != 0;
}

static u32 concurrency_limit() { return s_cfg.concurrency_limit ? s_cfg.concurrency_limit() : 0u; }

static void job_start_impl(Job* j, void (*fn)(void* arg), void* arg, bool honor_limit) {
    j->fn = fn;
    j->arg = arg;
    j->thread = nullptr;
    if (!jobs_enabled()) { fn(arg); return; }
    const u32 budget = honor_limit ? concurrency_limit() : 0u;
    if (budget == 1) { fn(arg); return; }
    if (budget > 1) {
        u32 cur = s_active_jobs.load(std::memory_order_relaxed);
        for (;;) {
            if (cur >= budget - 1) { fn(arg); return; }
            if (s_active_jobs.compare_exchange_weak(cur, cur + 1, std::memory_order_acquire, std::memory_order_relaxed))
                break;
        }
    } else {
        s_active_jobs.fetch_add(1, std::memory_order_relaxed);
    }
    AcquireSRWLockExclusive(&s_lock);
    JobWorker* w = s_idle;
    if (w) s_idle = w->next_idle;
    ReleaseSRWLockExclusive(&s_lock);
    if (!w) w = new_worker();
    if (!w) {
        s_active_jobs.fetch_sub(1, std::memory_order_relaxed);
        fn(arg);
        return;
    }
    w->job = j;
    j->thread = w;
    SetEvent(w->go);
}

void job_start(Job* j, void (*fn)(void* arg), void* arg) { job_start_impl(j, fn, arg, true); }
void job_start_raw(Job* j, void (*fn)(void* arg), void* arg) { job_start_impl(j, fn, arg, false); }

u32 job_threads_raw(u32 cap) {
    if (!jobs_enabled()) return 1;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    u32 n = si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
    if (cap < n) n = cap;
    return n;
}

u32 job_threads(u32 cap) {
    u32 n = job_threads_raw(cap);
    if (n <= 1) return n;
    const u32 budget = concurrency_limit();
    if (budget && budget < n) n = budget;
    return n;
}

void job_wait(Job* j) {
    if (!j->thread) return;
    JobWorker* w = (JobWorker*)j->thread;
    WaitForSingleObject(w->done, INFINITE);
    j->thread = nullptr;
    AcquireSRWLockExclusive(&s_lock);
    w->next_idle = s_idle;
    s_idle = w;
    ReleaseSRWLockExclusive(&s_lock);
}

namespace {
struct ForWork {
    void (*fn)(void* arg, u32 lo, u32 hi);
    void* arg;
    u32 n, block, blocks;
    volatile LONG next;
};
}  // namespace

static void for_worker(void* p) {
    ForWork* w = (ForWork*)p;
    for (u32 b; (b = (u32)InterlockedIncrement(&w->next) - 1) < w->blocks;) {
        const u32 lo = b * w->block;
        w->fn(w->arg, lo, w->n - lo < w->block ? w->n : lo + w->block);
    }
}

void job_for(u32 n, u32 block, u32 cap, void (*fn)(void* arg, u32 lo, u32 hi), void* arg) {
    if (!n) return;
    if (!block) block = 1;
    ForWork w = { fn, arg, n, block, (u32)(((u64)n + block - 1) / block), 0 };
    constexpr u32 MAX_JOBS = 64;
    u32 t = job_threads(cap < MAX_JOBS ? cap : MAX_JOBS);
    if (t > w.blocks) t = w.blocks;
    Job jobs[MAX_JOBS];
    for (u32 i = 1; i < t; ++i) job_start(&jobs[i], for_worker, &w);
    for_worker(&w);
    for (u32 i = 1; i < t; ++i) job_wait(&jobs[i]);
}

// ---- threads ----

namespace {
typedef HRESULT(WINAPI* SetThreadDescFn)(HANDLE, PCWSTR);
struct ThreadStart {
    void (*fn)(void* arg);
    void* arg;
};
}  // namespace

static void set_thread_name(HANDLE h, const char* name) {
    if (!name || !name[0]) return;
    static const SetThreadDescFn set_desc =
        (SetThreadDescFn)(void*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetThreadDescription");
    if (!set_desc) return;
    wchar_t w[128];
    if (wide_from_utf8_trunc(w, ARRAY_COUNT(w), name)) set_desc(h, w);
}

void thread_set_name(const char* name) { set_thread_name(GetCurrentThread(), name); }

static DWORD WINAPI thread_trampoline(void* p) {
    ThreadStart s = *(ThreadStart*)p;
    HeapFree(GetProcessHeap(), 0, p);
    s.fn(s.arg);
    return 0;
}

void* thread_start(void (*fn)(void* arg), void* arg, const char* name, u32 stack_size) {
    if (!fn) return nullptr;
    ThreadStart* s = (ThreadStart*)HeapAlloc(GetProcessHeap(), 0, sizeof(ThreadStart));
    if (!s) return nullptr;
    s->fn = fn;
    s->arg = arg;
    // Suspended so the name is in place before the thread's first instruction (crash reports, debuggers).
    HANDLE h = CreateThread(nullptr, stack_size, thread_trampoline, s,
                            CREATE_SUSPENDED | (stack_size ? STACK_SIZE_PARAM_IS_A_RESERVATION : 0), nullptr);
    if (!h) {
        HeapFree(GetProcessHeap(), 0, s);
        return nullptr;
    }
    set_thread_name(h, name);
    ResumeThread(h);
    return h;
}

bool thread_join(void* thread, u32 ms) {
    if (!thread) return true;
    if (WaitForSingleObject(thread, ms == ~0u ? INFINITE : ms) != WAIT_OBJECT_0) return false;
    CloseHandle(thread);
    return true;
}
