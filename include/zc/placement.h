#pragma once
// Main window placement: the saved normal rectangle + maximized state (the app stores WinPlacement in its own
// settings), the start rectangle (saved one if still on a monitor, else a default size centred on the primary work
// area, at most 90 % of it), and showing the window the first time (normal, without activation, or behind every
// other window for scripted runs).
//
//     WinPlacement saved = <from settings>;
//     PlacementOptions o = {}; o.default_w = 1200; o.default_h = 750;
//     WinRect r; bool max; const bool use = initial_rect(&saved, &o, dpi_scale, &r, &max);
//     hwnd = CreateWindowW(..., r.left, r.top, r.right - r.left, r.bottom - r.top, ...);
//     placement_show(hwnd, use ? &r : nullptr, max, scripted ? PLACEMENT_SHOW_NOACTIVATE : PLACEMENT_SHOW_NORMAL);
//     WM_CLOSE / exit: save_placement(hwnd, &saved);
#include "zc/types.h"

struct WinPlacement {
    bool valid;             // false: nothing saved yet
    i32 x, y, w, h;         // normal (restored) rectangle, screen pixels
    bool maximized;
};

struct WinRect {            // same layout as RECT
    i32 left, top, right, bottom;
};

struct PlacementOptions {
    i32 default_w = 1280, default_h = 800;     // logical px (× DPI scale) when nothing usable is saved
    // A saved rectangle smaller than this is ignored (0 = any size). Default: sane-win-term's 200 x 150.
    i32 min_saved_w = 200, min_saved_h = 150;
    i32 max_work_percent = 90;                 // the default size is clamped to this share of the work area
};

// Reads the window's normal rectangle + maximized state. False (out unchanged) when hwnd is gone.
bool save_placement(void* hwnd, WinPlacement* out);

// Start rectangle: `saved` (may be null) when it is valid, large enough and on a monitor (*maximized = its state;
// returns true), else the default size × dpi_scale centred on the primary work area (returns false). `o` null =
// defaults.
bool initial_rect(const WinPlacement* saved, const PlacementOptions* o, f32 dpi_scale, WinRect* r, bool* maximized);

// The pure part of initial_rect for a given work area and "saved rect is on a monitor" answer (tests).
bool placement_compute(const WinPlacement* saved, bool saved_on_monitor, const PlacementOptions* o, f32 dpi_scale,
                       const WinRect* work, WinRect* r, bool* maximized);

enum PlacementShow : u8 {
    PLACEMENT_SHOW_NORMAL,      // shown (maximized if asked), activated, brought to the foreground
    PLACEMENT_SHOW_NOACTIVATE,  // scripted runs: shown without taking the focus (maximized: same geometry, inactive)
    PLACEMENT_SHOW_BOTTOM,      // scripted runs: shown behind every other window, never activated (lw-github-gui)
};
// First show. `rect` non-null: applied as the normal rectangle in the same SetWindowPlacement call that shows the
// window (a separate hidden SetWindowPlacement would consume the startup activation). Then UpdateWindow.
void placement_show(void* hwnd, const WinRect* rect, bool maximized, u8 how = PLACEMENT_SHOW_NORMAL);
// The maximized state without activating the window (SW_SHOWMAXIMIZED would): the work area grown by the frame.
void show_maximized_inactive(void* hwnd);
