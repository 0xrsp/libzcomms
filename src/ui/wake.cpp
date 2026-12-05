// Frame-loop wake-ups (zc/wake.h).
#include "zc/wake.h"
#include "zc/timer.h"
#include <windows.h>
#include <math.h>
#include <atomic>

static std::atomic<HWND> s_hwnd;
static u32 s_msg = WM_APP_WAKE;
static std::atomic<bool> s_posted;
static f64 s_wake_at;           // 0 = none

void wake_init(void* hwnd, u32 msg) {
    s_msg = msg;
    s_posted = false;
    s_hwnd = (HWND)hwnd;
}

u32 wake_message() { return s_msg; }

void app_wake() {
    const HWND h = s_hwnd.load();
    if (h && !s_posted.exchange(true)) PostMessageW(h, s_msg, 0, 0);
}

void app_wake_in(f64 seconds) {
    if (!(seconds >= 0.0)) seconds = 0.0;      // also NaN
    const f64 at = timer_now() + seconds;
    if (s_wake_at == 0.0 || at < s_wake_at) s_wake_at = at;
}

void wake_reset_posted() { s_posted = false; }
f64 wake_deadline() { return s_wake_at; }
bool wake_due(f64 now) { return s_wake_at != 0.0 && now >= s_wake_at; }

void wake_clear_due(f64 now) {
    if (wake_due(now)) s_wake_at = 0.0;
}

f64 wake_earliest(f64 a, f64 b) { return a == 0.0 ? b : b == 0.0 ? a : (a < b ? a : b); }

u32 wake_timeout_ms(f64 deadline, f64 now) {
    if (deadline == 0.0) return INFINITE;
    if (!(deadline > now)) return 0;       // also NaN (never converted to an integer)
    const f64 ms = ceil((deadline - now) * 1000.0);
    return ms >= 4294967294.0 ? INFINITE - 1 : (u32)ms;
}
