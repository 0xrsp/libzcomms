#pragma once
// Minimal fork / join for independent passes (area os): each job runs on a worker thread of its own, started and
// joined explicitly (workers are reused, so thread_local state outlives a job). A job only touches data no other
// running code writes; arenas are not shared between jobs. Every started job must be waited for.
// Plus thread_start: one named thread with a chosen stack size.
#include "zc/types.h"

struct Job {
    void (*fn)(void* arg);
    void* arg;
    void* thread;           // its worker; null when the job ran inline (no thread could be started or jobs are off)
};

// Process-wide hooks (call once at startup, before the first job). Every field is optional; a zeroed config (the
// default) means: no concurrency limit, nothing run on new workers, jobs always on.
struct JobsConfig {
    // Upper bound on concurrently running threads for job_start / job_threads, evaluated on every call (e.g. a
    // memory budget): 0 = no limit, 1 = run everything inline. job_start_raw / job_threads_raw ignore it.
    u32 (*concurrency_limit)();
    // Runs first on every new worker thread with `worker_name` (e.g. a crash reporter's crash_thread_init).
    void (*thread_init)(const wchar_t* name);
    const wchar_t* worker_name;         // null = L"job-worker"
    // Jobs run inline when this environment variable is set (null = never), read once at the first job.
    const char* disable_env_var;
};
void jobs_configure(const JobsConfig* cfg);

// Starts `fn(arg)` on a worker (inline when none can be started, the limit is reached or jobs are off).
void job_start(Job* j, void (*fn)(void* arg), void* arg);
// Same, ignoring JobsConfig.concurrency_limit (for near-zero-memory scans).
void job_start_raw(Job* j, void (*fn)(void* arg), void* arg);
// Waits for the job to finish (no-op for an inline job).
void job_wait(Job* j);
// Threads worth splitting data-parallel work over (logical processors, at most `cap`, at most the concurrency
// limit; 1 when jobs are off).
u32 job_threads(u32 cap);
// Same, ignoring the concurrency limit.
u32 job_threads_raw(u32 cap);

// Data-parallel loop: fn(arg, lo, hi) over [0, n) in blocks of `block` items, on up to job_threads(cap) workers (the
// caller's thread is one of them). Blocks go out in order; fn must only write what its own range owns.
void job_for(u32 n, u32 block, u32 cap, void (*fn)(void* arg, u32 lo, u32 hi), void* arg);
template <class F> void job_for(u32 n, u32 block, u32 cap, const F& f) {
    job_for(n, block, cap, [](void* p, u32 lo, u32 hi) { (*(const F*)p)(lo, hi); }, (void*)&f);
}

// Starts fn(arg) on a new thread named `name` (UTF-8, may be null; shows in debuggers and crash reports) with a
// `stack_size` byte stack reservation (0 = the exe's default). Returns the thread handle (join with thread_join),
// or null when no thread could be started.
void* thread_start(void (*fn)(void* arg), void* arg, const char* name, u32 stack_size);
// Waits up to `ms` (~0u = forever) for the thread; true when it ended. Closes the handle when it did.
bool thread_join(void* thread, u32 ms);
// Names the calling thread (SetThreadDescription; UTF-8).
void thread_set_name(const char* name);
