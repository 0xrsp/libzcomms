#pragma once
// Win32 window helpers shared by the ImGui apps' main_gui.cpp: DWM title bar colours, the class background brush,
// per-DPI app icons, input classification, ImGui input fixes (stuck modifiers, focus loss, wheel position),
// WM_DPICHANGED / WM_SETTINGCHANGE / WM_SYSCOMMAND / WM_DROPFILES / WM_GETMINMAXINFO helpers, and quiet_errors for
// scripted runs. HWND / HMODULE / HICON are passed as void*; WPARAM / LPARAM as uintptr_t / intptr_t. UI thread.
#include "zc/types.h"

// ---- colours / DWM -------------------------------------------------------------------------------------

// RGB 0..1 → COLORREF (0x00BBGGRR), rounded; values outside 0..1 saturate, NaN is 0.
u32 to_colorref(const f32 c[3]);
// Title bar matching the app: DWMWA_USE_IMMERSIVE_DARK_MODE = dark, and when given, DWMWA_CAPTION_COLOR = caption,
// DWMWA_TEXT_COLOR = text (Windows 11; ignored elsewhere). Null colours leave the system's (custom caption apps).
void style_title_bar(void* hwnd, bool dark, const f32 caption_rgb[3], const f32 text_rgb[3]);
// Replaces the window class background brush (fills the window before the first frame / while resizing); the
// old brush is deleted. Affects every window of the class.
void set_class_background(void* hwnd, const f32 rgb[3]);

// Windows "Choose your app mode" (Settings > Personalization > Colors) is Dark. Missing value = light.
bool system_prefers_dark();

// ---- icons ---------------------------------------------------------------------------------------------

// Icon resource `name` (MAKEINTRESOURCEW(id) or a string) of `module` (null = the exe) at the size of system
// metric `metric` (SM_CXICON / SM_CXSMICON) for `dpi`; dpi 0 = the system metric without DPI scaling (what the
// window class gets at start). Null when missing. The caller owns the icon (DestroyIcon).
void* load_app_icon(void* module, const wchar_t* name, i32 metric, u32 dpi = 0);
// The window's big + small icons at its current DPI (call after creation and on WM_DPICHANGED); replaces the
// class icons, picks the .ico image of the exact size (no blurry rescaling). `icons` keeps the HICONs alive.
struct WindowIcons {
    void* big_icon;
    void* small_icon;
};
void update_window_icons(void* hwnd, WindowIcons* icons, void* module, const wchar_t* name);
void window_icons_free(WindowIcons* icons);     // after the window is destroyed

// ---- input ---------------------------------------------------------------------------------------------

// Mouse / keyboard / focus / input-language messages: what scripted runs ignore and what keeps frames coming.
// `window_changes`: also WM_NCMOUSELEAVE, WM_NCLBUTTONDOWN / UP, WM_SIZE, WM_ACTIVATE, WM_DPICHANGED,
// WM_SETTINGCHANGE (multi-acc-ade's frame-pacing set).
bool is_user_input(u32 msg, bool window_changes = false);
// Releases every modifier ImGui still holds while Win32 reports it physically up (a missed WM_KEYUP from a global
// hotkey or modal loop would leave Ctrl / Shift stuck). Before ImGui::NewFrame; not in runs that ignore real input.
void sync_modifier_keys();
// WM_KILLFOCUS: clears ImGui's queued events, held keys and buttons right away (focus bounces around modal OS
// dialogs otherwise leave Ctrl stuck). No-op without an ImGui context.
void win_clear_imgui_input();
// WM_MOUSEWHEEL / WM_MOUSEHWHEEL (before ImGui's handler): queues the wheel's own screen position as the mouse
// position, so the wheel scrolls what is under it even when no WM_MOUSEMOVE preceded it.
void win_wheel_mouse_pos(void* hwnd, u32 msg, intptr_t lp);
// WM_SETFOCUS: queues the cursor position when it is over the window (peregrine).
void win_focus_mouse_pos(void* hwnd);
// Ctrl+wheel: the zoom step (+1 / -1) of a WM_MOUSEWHEEL with MK_CONTROL, else 0.
i32 win_ctrl_wheel_steps(u32 msg, uintptr_t wp);

// ---- messages ------------------------------------------------------------------------------------------

enum DpiChangeFlags : u32 {
    DPI_TRUST_PARAMS = 1,       // use wp / lp as given (no sanity checks, no foreign-sender check) — pre-hardening;
                                // an lp that isn't readable memory is still never dereferenced (no move then)
};
// WM_DPICHANGED: moves / resizes the window and returns the new scale (dpi / 96). Hardened by default: a copy sent
// from another thread or process is answered from the window's real DPI and rect, never from wp / lp; a DPI outside
// 48..960 or a suggested rect that is empty, huge or on no monitor is replaced (current rect scaled by new / old;
// a maximized window is left to Windows). An lp that isn't readable memory (a forged post dispatched by a modal
// loop) is never dereferenced. The caller updates icons / style.
f32 win_dpi_changed(void* hwnd, uintptr_t wp, intptr_t lp, f32 old_scale, u32 flags = 0);
// WM_SETTINGCHANGE with "ImmersiveColorSet": the light / dark app mode may have changed.
bool win_is_theme_change(u32 msg, intptr_t lp);
// WM_SYSCOMMAND SC_KEYMENU (Alt / F10 entering the nonexistent menu bar): true = return 0. `keep_alt_space` lets
// Alt+Space still open the window menu.
bool win_suppress_keymenu(uintptr_t wp, intptr_t lp, bool keep_alt_space = true);
// WM_GETMINMAXINFO: minimum track size min_w x min_h logical px × scale (0 = leave that axis).
void win_min_track_size(intptr_t lp, i32 min_w, i32 min_h, f32 scale);
// WM_DROPFILES: the dropped paths (UTF-8; paths that don't convert / exceed the internal buffer are skipped, at most
// `max_files`) go to `cb` in one call; DragFinish is called. Returns the count delivered. Any process on the desktop
// can post WM_DROPFILES: a handle that isn't a well-formed DROPFILES block (header, list ended inside the block) is
// neither read nor freed (returns 0).
u32 win_drop_files(uintptr_t hdrop, void (*cb)(void* user, const char* const* paths, u32 count), void* user,
                   u32 max_files = 64);
// True for WM_DPICHANGED / other messages a loop should drop when they arrive *posted* (only the system sends
// WM_DPICHANGED; a posted copy is forged).
bool win_is_forged_post(u32 msg);

// ---- scripted runs -------------------------------------------------------------------------------------

enum QuietFlags : u32 {
    QUIET_ABORT = 1,            // _set_error_mode(_OUT_TO_STDERR), abort() without message / WER report
    QUIET_CRT_REPORT = 2,       // CRT asserts / errors (_CrtSetReportMode) → stderr + debugger, no dialog
    QUIET_SYSTEM = 4,           // SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX): no crash dialog
    QUIET_ALL = 7,
};
// Scripted runs (--shot / --exit-after / test scripts) must never stop on a modal error dialog.
void quiet_errors(u32 flags = QUIET_ALL);
