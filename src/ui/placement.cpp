// Window placement (zc/placement.h).
#include "zc/placement.h"
#include <windows.h>
#include <stddef.h>

static_assert(sizeof(WinRect) == sizeof(RECT) && offsetof(WinRect, bottom) == offsetof(RECT, bottom), "WinRect = RECT");

bool save_placement(void* hwnd, WinPlacement* out) {
    WINDOWPLACEMENT wp = { sizeof(wp) };
    if (!hwnd || !IsWindow((HWND)hwnd) || !GetWindowPlacement((HWND)hwnd, &wp)) return false;
    const RECT& r = wp.rcNormalPosition;
    out->valid = true;
    out->x = r.left;
    out->y = r.top;
    out->w = r.right - r.left;
    out->h = r.bottom - r.top;
    out->maximized = wp.showCmd == SW_SHOWMAXIMIZED || IsZoomed((HWND)hwnd);
    return true;
}

// Far beyond any virtual screen; keeps x + w / y + h inside i32 for corrupt settings.
constexpr i32 SAVED_COORD_MAX = 1 << 24;

static bool saved_usable(const WinPlacement* s, const PlacementOptions* o) {
    return s && s->valid && s->w > 0 && s->h > 0 && s->w >= o->min_saved_w && s->h >= o->min_saved_h &&
           s->w < 65536 && s->h < 65536 && s->x > -SAVED_COORD_MAX && s->x < SAVED_COORD_MAX && s->y > -SAVED_COORD_MAX &&
           s->y < SAVED_COORD_MAX;
}

bool placement_compute(const WinPlacement* saved, bool saved_on_monitor, const PlacementOptions* o_, f32 dpi_scale,
                       const WinRect* work, WinRect* r, bool* maximized) {
    const PlacementOptions defaults;
    const PlacementOptions* o = o_ ? o_ : &defaults;
    *maximized = false;
    if (saved_usable(saved, o) && saved_on_monitor) {
        *r = { saved->x, saved->y, saved->x + saved->w, saved->y + saved->h };
        *maximized = saved->maximized;
        return true;
    }
    if (!(dpi_scale > 0.0f) || dpi_scale > 16.0f) dpi_scale = 1.0f;     // also NaN
    const i32 ww = work->right - work->left, wh = work->bottom - work->top;
    const i32 pct = o->max_work_percent > 0 && o->max_work_percent <= 100 ? o->max_work_percent : 100;
    const i32 max_w = (i32)((i64)ww * pct / 100), max_h = (i32)((i64)wh * pct / 100);
    // Clamped in float: a huge default size × scale must not overflow the conversion to i32.
    const f32 fw = (f32)o->default_w * dpi_scale, fh = (f32)o->default_h * dpi_scale;
    const i32 w = !(fw < (f32)max_w) ? max_w : fw > 0.0f ? (i32)fw : 0;
    const i32 h = !(fh < (f32)max_h) ? max_h : fh > 0.0f ? (i32)fh : 0;
    r->left = work->left + (ww - w) / 2;
    r->top = work->top + (wh - h) / 2;
    r->right = r->left + w;
    r->bottom = r->top + h;
    return false;
}

bool initial_rect(const WinPlacement* saved, const PlacementOptions* o_, f32 dpi_scale, WinRect* r, bool* maximized) {
    const PlacementOptions defaults;
    const PlacementOptions* o = o_ ? o_ : &defaults;
    bool on_monitor = false;
    if (saved_usable(saved, o)) {
        const RECT s = { saved->x, saved->y, saved->x + saved->w, saved->y + saved->h };
        on_monitor = MonitorFromRect(&s, MONITOR_DEFAULTTONULL) != nullptr;
    }
    RECT work = {};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    const WinRect wr = { work.left, work.top, work.right, work.bottom };
    return placement_compute(saved, on_monitor, o, dpi_scale, &wr, r, maximized);
}

void show_maximized_inactive(void* hwnd_) {
    const HWND hwnd = (HWND)hwnd_;
    MONITORINFO mi = { sizeof(mi) };
    if (!GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mi)) return;
    const UINT dpi = GetDpiForWindow(hwnd);
    const int f = GetSystemMetricsForDpi(SM_CXFRAME, dpi) + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
    const RECT& w = mi.rcWork;
    SetWindowLongPtrW(hwnd, GWL_STYLE, GetWindowLongPtrW(hwnd, GWL_STYLE) | WS_MAXIMIZE);
    SetWindowPos(hwnd, nullptr, w.left - f, w.top - f, w.right - w.left + 2 * f, w.bottom - w.top + 2 * f,
                 SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
}

void placement_show(void* hwnd_, const WinRect* rect, bool maximized, u8 how) {
    const HWND hwnd = (HWND)hwnd_;
    if (how == PLACEMENT_SHOW_BOTTOM) {
        if (rect) {
            WINDOWPLACEMENT wp = { sizeof(wp) };
            GetWindowPlacement(hwnd, &wp);
            wp.rcNormalPosition = { rect->left, rect->top, rect->right, rect->bottom };
            wp.showCmd = SW_HIDE;
            SetWindowPlacement(hwnd, &wp);
        }
        SetWindowPos(hwnd, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
    } else if (how == PLACEMENT_SHOW_NOACTIVATE && maximized) {
        ShowWindow(hwnd, SW_SHOWNOACTIVATE);        // the normal rect is the one the window was created with
        show_maximized_inactive(hwnd);
    } else if (rect || maximized) {
        WINDOWPLACEMENT wp = { sizeof(wp) };
        GetWindowPlacement(hwnd, &wp);
        if (rect) wp.rcNormalPosition = { rect->left, rect->top, rect->right, rect->bottom };
        wp.showCmd = how == PLACEMENT_SHOW_NOACTIVATE ? SW_SHOWNOACTIVATE : maximized ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL;
        SetWindowPlacement(hwnd, &wp);
    } else {
        ShowWindow(hwnd, how == PLACEMENT_SHOW_NOACTIVATE ? SW_SHOWNOACTIVATE : SW_SHOWDEFAULT);
    }
    if (how == PLACEMENT_SHOW_NORMAL && !IsIconic(hwnd)) SetForegroundWindow(hwnd);
    UpdateWindow(hwnd);
}
