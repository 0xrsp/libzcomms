#pragma once
// Optional all-in-one app shell for new apps: Win32 window + D3D11 + Dear ImGui with the frame loop every app's
// main_gui.cpp shares (built from zc/gfx.h, win_style.h, placement.h, wake.h, capture.h, dialogs.h):
//   - frames at vsync while there is input and for `active_seconds` after it; otherwise one frame per wake-up
//     (zc_app_wake from any thread, zc_app_wake_in deadlines) and sleep in MsgWaitForMultipleObjectsEx in between;
//   - no frames while minimized / occluded (Present(0, DXGI_PRESENT_TEST)), polled every 250 ms;
//   - DPI changes (hardened WM_DPICHANGED, per-DPI icons), light / dark changes and zc_app_restyle() rebuild the
//     style between frames; ResizeBuffers between frames; stuck-modifier fix; focus loss clears ImGui's keys;
//     wheel position fix; Alt / F10 don't enter a menu bar; Ctrl+wheel → on_zoom; dropped files → on_drop;
//   - opt-in dev flags: --shot <png> [--after <ms>, default 1000] --exit-after <ms>. Such a "scripted" run doesn't
//     take the focus, ignores real input and never stops on an error dialog.
//
//     static void draw(void*) { ImGui::ShowMetricsWindow(); }
//     int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
//         ZcAppDesc d; d.title = L"Hello"; d.draw = draw; d.dev_args = true;
//         return zc_app_run(&d);
//     }
#include "zc/types.h"
#include "zc/placement.h"

struct ID3D11Device;
struct ID3D11DeviceContext;

// Window colours: DWM title bar, class background brush, and the clear colour behind ImGui.
struct ZcAppColors {
    bool dark = true;
    f32 bg[3] = { 0.10f, 0.10f, 0.11f };
    f32 text[3] = { 0.90f, 0.90f, 0.90f };
    bool caption = true;        // false: leave the caption / text colour to the system (dark mode only)
};

struct ZcAppDesc {
    const wchar_t* class_name = L"zc-app";
    const wchar_t* title = L"zc app";
    i32 width = 1280, height = 800;             // default size, logical px (× DPI), at most 90 % of the work area
    i32 min_width = 0, min_height = 0;          // WM_GETMINMAXINFO minimum, logical px (0 = none)
    WinPlacement* placement = nullptr;          // in: saved placement (may be !valid); out: updated on close
    void* icon_module = nullptr;                // icon resource for the class / per-DPI window icons
    const wchar_t* icon_name = nullptr;         // MAKEINTRESOURCEW(id) or a name; null = no icon
    u32 d3d_flags = 0;                          // extra D3D11_CREATE_DEVICE_* flags (0x20 = BGRA support)
    bool dev_args = false;                      // handle --shot / --after / --exit-after from the command line
    f64 active_seconds = 1.0;                   // keep drawing at vsync this long after the last input
    void* user = nullptr;

    // Callbacks (all optional). UI thread.
    bool (*init)(void* user) = nullptr;         // window, device and ImGui backends ready: load fonts here; false = exit 1
    void (*colors)(void* user, ZcAppColors* out) = nullptr;     // on start and before each restyle
    void (*style)(void* user, f32 dpi_scale) = nullptr;         // build the ImGui style (default: dark, scaled)
    void (*poll)(void* user) = nullptr;         // every loop pass after the message queue, also when idle
    void (*draw)(void* user) = nullptr;         // inside the ImGui frame
    void (*shutdown)(void* user) = nullptr;     // before the ImGui backends and the device go away
    // First look at every window message (before ImGui); true = handled, *result is returned.
    bool (*wndproc_pre)(void* user, void* hwnd, u32 msg, uintptr_t wp, intptr_t lp, intptr_t* result) = nullptr;
    // Every queued message (a MSG*) before TranslateMessage / DispatchMessage; true = consumed.
    bool (*msg_filter)(void* user, const void* msg) = nullptr;
    void (*on_dpi)(void* user, f32 dpi_scale) = nullptr;        // after WM_DPICHANGED (the restyle follows)
    void (*on_theme)(void* user) = nullptr;     // WM_SETTINGCHANGE "ImmersiveColorSet" (call zc_app_restyle if needed)
    void (*on_drop)(void* user, const char* const* paths, u32 count) = nullptr;   // set: the window accepts files
    void (*on_zoom)(void* user, i32 steps) = nullptr;           // set: Ctrl+wheel calls it (+1 / -1) instead of scrolling
};

// Runs the app until the window closes or zc_app_quit. Returns the process exit code (1 when the window, the
// device or init failed). One app per process.
int zc_app_run(const ZcAppDesc* desc);

void* zc_app_hwnd();
f32 zc_app_dpi_scale();
bool zc_app_window_active();            // the window is the foreground window
bool zc_app_scripted();                 // --shot / --exit-after run
void zc_app_wake();                     // any thread: draw a frame soon
void zc_app_wake_in(f64 seconds);       // UI thread: draw a frame no later than this
void zc_app_restyle();                  // UI thread: colors + style rebuilt before the next frame
void zc_app_quit(int exit_code = 0);    // UI thread: leave the loop after this pass
ID3D11Device* zc_app_device();
ID3D11DeviceContext* zc_app_context();
