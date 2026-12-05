// Jobs and threads (zc/jobs.h): fork / join, job_for, the config hooks, thread_start.
#include "zc/jobs.h"
#include "zc/test.h"
#include <windows.h>
#include <atomic>
#include <string.h>

static void add_one(void* p) { ((std::atomic<u32>*)p)->fetch_add(1); }

TEST(test_os_jobs_basic, "os/jobs: start / wait, job_for") {
    jobs_configure(nullptr);
    std::atomic<u32> n{ 0 };
    Job jobs[16];
    for (Job& j : jobs) job_start(&j, add_one, &n);
    for (Job& j : jobs) job_wait(&j);
    CHECK(n.load() == 16);
    for (Job& j : jobs) CHECK(j.thread == nullptr);

    // Every index exactly once, whatever the block size.
    static u8 hits[100000];
    static const u32 blocks[] = { 1, 7, 1000, 200000 };
    for (u32 block : blocks) {
        memset(hits, 0, sizeof(hits));
        job_for(ARRAY_COUNT(hits), block, 32, [&](u32 lo, u32 hi) {
            for (u32 i = lo; i < hi; ++i) ++hits[i];
        });
        bool all_once = true;
        for (u8 h : hits) all_once = all_once && h == 1;
        CHECKF(all_once, "block %u", block);
    }
    job_for(0, 1, 8, [&](u32, u32) { CHECK(false); });
    CHECK(job_threads(1) == 1 && job_threads(1000) >= 1 && job_threads_raw(1000) == job_threads(1000));
}

static std::atomic<u32> s_limit{ 0 };
static u32 test_limit() { return s_limit.load(); }
static SRWLOCK s_init_lock = SRWLOCK_INIT;
static std::atomic<u32> s_inits{ 0 };
static wchar_t s_init_name[64];
static void test_thread_init(const wchar_t* name) {
    AcquireSRWLockExclusive(&s_init_lock);
    wcsncpy_s(s_init_name, name, _TRUNCATE);
    ReleaseSRWLockExclusive(&s_init_lock);
    s_inits.fetch_add(1, std::memory_order_release);
}

namespace {
struct Blocker {
    HANDLE go;
    std::atomic<u32> ran;
};
}  // namespace

static void wait_go(void* p) {
    Blocker* b = (Blocker*)p;
    WaitForSingleObject(b->go, 10000);
    b->ran.fetch_add(1);
}

TEST(test_os_jobs_hooks, "os/jobs: concurrency limit, thread init and disable hooks") {
    JobsConfig cfg = {};
    cfg.concurrency_limit = test_limit;
    cfg.thread_init = test_thread_init;
    cfg.worker_name = L"zc-test-worker";
    jobs_configure(&cfg);

    // Limit 1: inline. Limit 3: at most 2 workers besides the caller (the rest inline).
    s_limit.store(1);
    std::atomic<u32> n{ 0 };
    Job j;
    job_start(&j, add_one, &n);
    CHECK(j.thread == nullptr && n.load() == 1);
    CHECK(job_threads(64) == 1);
    s_limit.store(3);
    CHECK(job_threads(64) <= 3);
    Blocker b = {};
    b.go = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    Job held[4];
    u32 on_workers = 0;
    for (u32 i = 0; i < 2; ++i) {
        job_start(&held[i], wait_go, &b);
        if (held[i].thread) ++on_workers;
    }
    CHECK(on_workers == 2);
    job_start(&held[2], add_one, &n);       // limit reached: inline
    CHECK(held[2].thread == nullptr && n.load() == 2);
    // job_start_raw ignores the limit.
    job_start_raw(&held[3], add_one, &n);
    SetEvent(b.go);
    for (Job& h : held) job_wait(&h);
    CHECK(b.ran.load() == 2 && n.load() == 3);

    // Enough blocked raw jobs that new workers must start: thread_init runs on them with the worker name.
    s_limit.store(0);
    ResetEvent(b.go);
    b.ran.store(0);
    static Job many[80];
    for (Job& m : many) job_start_raw(&m, wait_go, &b);
    SetEvent(b.go);
    for (Job& m : many) job_wait(&m);
    CHECK(b.ran.load() == 80);
    wchar_t got_name[64];
    AcquireSRWLockShared(&s_init_lock);
    wcsncpy_s(got_name, s_init_name, _TRUNCATE);
    ReleaseSRWLockShared(&s_init_lock);
    CHECK(s_inits.load(std::memory_order_acquire) > 0 && !wcscmp(got_name, L"zc-test-worker"));
    CloseHandle(b.go);

    // Disable variable: everything inline.
    SetEnvironmentVariableW(L"ZC_TEST_NO_JOBS", L"1");
    cfg = {};
    cfg.disable_env_var = "ZC_TEST_NO_JOBS";
    jobs_configure(&cfg);
    job_start(&j, add_one, &n);
    CHECK(j.thread == nullptr && n.load() == 4 && job_threads(64) == 1 && job_threads_raw(64) == 1);
    SetEnvironmentVariableW(L"ZC_TEST_NO_JOBS", nullptr);
    jobs_configure(nullptr);
}

namespace {
struct ThreadCheck {
    wchar_t name[64];
    u64 stack_size;
    std::atomic<bool> done;
};
}  // namespace

static void thread_body(void* p) {
    ThreadCheck* c = (ThreadCheck*)p;
    PWSTR desc = nullptr;
    if (SUCCEEDED(GetThreadDescription(GetCurrentThread(), &desc)) && desc) {
        wcsncpy_s(c->name, desc, _TRUNCATE);
        LocalFree(desc);
    }
    ULONG_PTR lo = 0, hi = 0;
    GetCurrentThreadStackLimits(&lo, &hi);
    c->stack_size = hi - lo;
    c->done.store(true);
}

TEST(test_os_thread_start, "os/jobs: thread_start names the thread and sets its stack") {
    ThreadCheck c = {};
    void* t = thread_start(thread_body, &c, "zc-test-thread \xC3\xA9", 4u << 20);
    CHECK(t != nullptr);
    CHECK(thread_join(t, 10000));
    CHECK(c.done.load());
    CHECK(!wcscmp(c.name, L"zc-test-thread é"));
    CHECK(c.stack_size >= (4u << 20));
    CHECK(thread_start(nullptr, nullptr, "x", 0) == nullptr);
    CHECK(thread_join(nullptr, 0));
    thread_set_name("zc-test-main");
    PWSTR desc = nullptr;
    CHECK(SUCCEEDED(GetThreadDescription(GetCurrentThread(), &desc)) && desc && !wcscmp(desc, L"zc-test-main"));
    LocalFree(desc);
    thread_set_name("");        // no-op
}
