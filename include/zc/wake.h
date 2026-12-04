#pragma once
// Waking an idle frame loop: the loop sleeps in MsgWaitForMultipleObjectsEx while nothing happens. app_wake (any
// thread) posts one coalesced WM_APP_WAKE to the main window; app_wake_in (UI thread) sets a redraw deadline the
// loop waits for. One main window per process.
//
//     wake_init(hwnd);
//     loop: while (PeekMessage) { if (msg == WM_APP_WAKE && hwnd matches) { woke = true; continue; } ... }
//           wake_reset_posted();                  // later app_wake calls post again
//           const bool due = wake_due(now); ... if (sleeping) MsgWait(wake_timeout_ms(wake_earliest(wake_deadline(), other), now))
//           drawing a frame: wake_clear_due(now);
#include "zc/types.h"

constexpr u32 WM_APP_WAKE = 0x8000 + 1;      // WM_APP + 1

// The window app_wake posts to (null: app_wake does nothing) and the message it posts.
void wake_init(void* hwnd, u32 msg = WM_APP_WAKE);
u32 wake_message();
// Any thread: one redraw soon. Coalesced: at most one message is in the queue until wake_reset_posted.
void app_wake();
// UI thread: a redraw no later than `seconds` from now (negative = now). Keeps the earliest pending deadline.
void app_wake_in(f64 seconds);
// After draining the message queue: app_wake calls from now on post a new message.
void wake_reset_posted();
f64 wake_deadline();                    // timer_now() seconds of the pending deadline, 0 = none
bool wake_due(f64 now);                 // a deadline is pending and has passed
void wake_clear_due(f64 now);           // drops the deadline when it has passed (a frame is being drawn / nothing to show)

// Deadline helpers (0 = none): the earlier of two, and the MsgWaitForMultipleObjectsEx timeout until one
// (INFINITE = 0xFFFFFFFF when none, 0 when already passed, rounded up to whole ms).
f64 wake_earliest(f64 a, f64 b);
u32 wake_timeout_ms(f64 deadline, f64 now);
