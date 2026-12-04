// All-in-one app shell (zc/app.h): the frame loop shared by the apps' main_gui.cpp, composed from the zc_ui pieces.
#include "zc/app.h"
#include "zc/capture.h"
#include "zc/dialogs.h"
#include "zc/fonts.h"
#include "zc/gfx.h"
#include "zc/timer.h"
#include "zc/wake.h"
#include "zc/win_style.h"
#include "imgui.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"
#include <windows.h>
#include <shellapi.h>
#include <objbase.h>
#include <stdlib.h>
#include <wchar.h>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

namespace {
struct DevRun {
    bool scripted;              // --shot / --exit-after: no focus taken, real input ignored
    wchar_t shot_path[PATH_CAP];
    f64 shot_at, exit_at;       // timer_now() deadlines, 0 = none
};

struct AppState {
    const ZcAppDesc* d;
    HWND hwnd;
    Gfx gfx;
    WindowIcons icons;
    ZcAppColors colors;
    f32 dpi_scale = 1.0f;
    bool dpi_changed;
    bool restyle;
    bool quit;
    int exit_code;
    DevRun dev;
};
}  // namespace

static AppState s_app;

// ---- services -----------------------------------------------------------------------------------------

void* zc_app_hwnd() { return s_app.hwnd; }
f32 zc_app_dpi_scale() { return s_app.dpi_scale; }
bool zc_app_window_active() { return s_app.hwnd && GetForegroundWindow() == s_app.hwnd; }
bool zc_app_scripted() { return s_app.dev.scripted; }
void zc_app_wake() { app_wake(); }
void zc_app_wake_in(f64 seconds) { app_wake_in(seconds); }
void zc_app_restyle() { s_app.restyle = true; }
ID3D11Device* zc_app_device() { return s_app.gfx.device; }
ID3D11DeviceContext* zc_app_context() { return s_app.gfx.ctx; }

void zc_app_quit(int exit_code) {
    s_app.quit = true;
    s_app.exit_code = exit_code;
    app_wake();
}

// ---- style --------------------------------------------------------------------------------------------

static void default_style(f32 scale) {
    ImGuiStyle& s = ImGui::GetStyle();
    const f32 font_scale_main = s.FontScaleMain;
    s = ImGuiStyle();
    ImGui::StyleColorsDark(&s);
    s.ScaleAllSizes(scale);
    s.FontScaleDpi = scale;
    s.FontScaleMain = font_scale_main;
    s.FontSizeBase = snap_font_size(15.0f, scale);
}

static void apply_style() {
    const ZcAppDesc* d = s_app.d;
    s_app.colors = ZcAppColors();
    if (d->colors) d->colors(d->user, &s_app.colors);
    if (d->style) d->style(d->user, s_app.dpi_scale);
    else default_style(s_app.dpi_scale);
    const ZcAppColors& c = s_app.colors;
    style_title_bar(s_app.hwnd, c.dark, c.caption ? c.bg : nullptr, c.caption ? c.text : nullptr);
    set_class_background(s_app.hwnd, c.bg);
}

// ---- window -------------------------------------------------------------------------------------------

static LRESULT WINAPI wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    const ZcAppDesc* d = s_app.d;
    if (s_app.dev.scripted && is_user_input(msg)) return DefWindowProcW(hwnd, msg, wp, lp);
    if (d->wndproc_pre) {
        intptr_t r = 0;
        if (d->wndproc_pre(d->user, hwnd, msg, wp, lp, &r)) return r;
    }
    if (d->on_zoom) {
        if (const i32 steps = win_ctrl_wheel_steps(msg, wp)) {
            d->on_zoom(d->user, steps);
            return 0;
        }
    }
    if (msg == WM_KILLFOCUS) win_clear_imgui_input();
    win_wheel_mouse_pos(hwnd, msg, lp);
    if (ImGui_ImplWin32_WndProcHandler(hwnd, msg, wp, lp)) return true;
    if (msg == wake_message()) return 0;
    switch (msg) {
        case WM_SIZE:
            gfx_on_size(&s_app.gfx, wp, lp);
            return 0;
        case WM_GETMINMAXINFO:
            if (d->min_width > 0 || d->min_height > 0) {
                win_min_track_size(lp, d->min_width, d->min_height, s_app.dpi_scale);
                return 0;
            }
            break;
        case WM_DPICHANGED:
            s_app.dpi_scale = win_dpi_changed(hwnd, wp, lp, s_app.dpi_scale);
            s_app.dpi_changed = true;
            if (d->icon_name) update_window_icons(hwnd, &s_app.icons, d->icon_module, d->icon_name);
            if (d->on_dpi) d->on_dpi(d->user, s_app.dpi_scale);
            return 0;
        case WM_SETTINGCHANGE:
            if (win_is_theme_change(msg, lp) && d->on_theme) d->on_theme(d->user);
            break;
        case WM_DROPFILES:
            if (d->on_drop) {
                win_drop_files(wp, d->on_drop, d->user);
                return 0;
            }
            break;
        case WM_SYSCOMMAND:
            if (win_suppress_keymenu(wp, lp)) return 0;
            break;
        case WM_CLOSE:
            if (d->placement) save_placement(hwnd, d->placement);
            s_app.quit = true;
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// ---- dev flags ----------------------------------------------------------------------------------------

// --shot <png> [--after <ms>] --exit-after <ms>. False with a message when a path is unusable.
static bool parse_dev_args(const wchar_t** error) {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return true;
    auto ms_arg = [](const wchar_t* s) { return _wtoi(s) > 0 ? _wtoi(s) / 1000.0 : 0.0; };
    f64 after = 1.0, exit_after = 0.0;
    bool shot = false, ok = true;
    for (int i = 1; i < argc; ++i) {
        const wchar_t* a = argv[i];
        const bool has_value = i + 1 < argc;
        if (!wcscmp(a, L"--shot") && has_value) {
            const DWORD n = GetFullPathNameW(argv[++i], PATH_CAP, s_app.dev.shot_path, nullptr);
            if (n == 0 || n >= PATH_CAP) {
                *error = L"--shot: invalid or too long path.";
                ok = false;
            }
            shot = true;
        } else if (!wcscmp(a, L"--after") && has_value) {
            after = ms_arg(argv[++i]);
        } else if (!wcscmp(a, L"--exit-after") && has_value) {
            exit_after = ms_arg(argv[++i]);
            if (exit_after == 0.0) exit_after = 0.001;
        }
    }
    LocalFree(argv);
    const f64 t0 = timer_now();
    if (shot && ok) s_app.dev.shot_at = t0 + after;
    if (exit_after > 0.0) s_app.dev.exit_at = t0 + exit_after;
    s_app.dev.scripted = shot || exit_after > 0.0;
    return ok;
}

// Start-up failure: a message box, or in scripted runs a line on the parent's console (no hanging dialog).
static int fail_start(const wchar_t* text) {
    if (s_app.dev.scripted) {
        if (AttachConsole(ATTACH_PARENT_PROCESS)) {
            DWORD n = 0;
            HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
            WriteConsoleW(err, text, (DWORD)wcslen(text), &n, nullptr);
            WriteConsoleW(err, L"\r\n", 2, &n, nullptr);
        }
    } else {
        MessageBoxW(nullptr, text, s_app.d->title ? s_app.d->title : L"Error", MB_ICONERROR);
    }
    return 1;
}

// ---- frame loop ---------------------------------------------------------------------------------------

static void frame() {
    const ZcAppDesc* d = s_app.d;
    s_app.gfx.occluded = false;
    if (s_app.dpi_changed || s_app.restyle) {
        apply_style();
        s_app.dpi_changed = s_app.restyle = false;
    }
    gfx_apply_resize(&s_app.gfx);
    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    if (!s_app.dev.scripted) sync_modifier_keys();
    ImGui::NewFrame();
    if (d->draw) d->draw(d->user);
    folder_pick_dispatch();     // callback-form dialog results, at the end of the frame
    ImGui::Render();
    const f32 clear[4] = { s_app.colors.bg[0], s_app.colors.bg[1], s_app.colors.bg[2], 1.0f };
    gfx_clear(&s_app.gfx, clear);
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
    gfx_present(&s_app.gfx, 1);
    if (s_app.dev.shot_at != 0.0 && timer_now() >= s_app.dev.shot_at) {
        capture_window_png(s_app.hwnd, s_app.dev.shot_path);
        s_app.dev.shot_at = 0.0;
    }
}

static void run_loop() {
    const ZcAppDesc* d = s_app.d;
    const f64 active = d->active_seconds >= 0.0 ? d->active_seconds : 1.0;
    f64 last_input = timer_now();
    while (!s_app.quit) {
        bool woke = false;
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) {
                s_app.quit = true;
                break;
            }
            if (msg.message == wake_message() && msg.hwnd == s_app.hwnd) {
                woke = true;
                continue;
            }
            if (win_is_forged_post(msg.message)) continue;      // only ever sent by the system
            if (!d->msg_filter || !d->msg_filter(d->user, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if (is_user_input(msg.message, true)) last_input = timer_now();     // timers / posted work don't keep frames going
        }
        wake_reset_posted();        // work finished after this point posts a new wake-up
        if (s_app.quit) break;
        if (d->poll) d->poll(d->user);
        if (s_app.quit) break;
        const bool minimized = IsIconic(s_app.hwnd) != 0;
        const bool occluded = minimized || gfx_occluded(&s_app.gfx);
        const f64 now = timer_now();
        const DevRun& dev = s_app.dev;
        if (dev.exit_at != 0.0 && now >= dev.exit_at && (dev.shot_at == 0.0 || dev.shot_at > now || occluded)) break;
        if (occluded) wake_clear_due(now);      // nothing to show
        const bool redraw_due = wake_due(now) || (dev.shot_at != 0.0 && now >= dev.shot_at);
        if (occluded || (!woke && !redraw_due && !s_app.restyle && now - last_input > active)) {
            f64 deadline = dev.exit_at;
            if (!occluded) deadline = wake_earliest(deadline, wake_earliest(wake_deadline(), dev.shot_at));
            DWORD timeout = wake_timeout_ms(deadline, now);
            if (occluded && !minimized && timeout > 250) timeout = 250;     // un-occlusion sends no message
            MsgWaitForMultipleObjectsEx(0, nullptr, timeout, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
            continue;
        }
        wake_clear_due(now);
        frame();
    }
}

int zc_app_run(const ZcAppDesc* desc) {
    static const ZcAppDesc defaults;
    s_app = AppState();
    s_app.d = desc ? desc : &defaults;
    const ZcAppDesc* d = s_app.d;
    const HINSTANCE inst = GetModuleHandleW(nullptr);

    ImGui_ImplWin32_EnableDpiAwareness();
    const HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const wchar_t* arg_error = nullptr;
    const bool args_ok = !d->dev_args || parse_dev_args(&arg_error);
    if (s_app.dev.scripted) quiet_errors();
    if (!args_ok) {
        const int r = fail_start(arg_error);
        if (SUCCEEDED(co)) CoUninitialize();
        return r;
    }

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.LogFilename = nullptr;

    s_app.dpi_scale = ImGui_ImplWin32_GetDpiScaleForMonitor(MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY));
    if (d->colors) d->colors(d->user, &s_app.colors);
    WNDCLASSEXW wc = { sizeof(wc), CS_CLASSDC, wnd_proc, 0, 0, inst, nullptr, LoadCursorW(nullptr, IDC_ARROW),
                       CreateSolidBrush(to_colorref(s_app.colors.bg)), nullptr, d->class_name, nullptr };
    if (d->icon_name) {
        const UINT class_dpi = (UINT)(s_app.dpi_scale * 96.0f + 0.5f);
        wc.hIcon = (HICON)load_app_icon(d->icon_module, d->icon_name, SM_CXICON, class_dpi);
        wc.hIconSm = (HICON)load_app_icon(d->icon_module, d->icon_name, SM_CXSMICON, class_dpi);
    }
    RegisterClassExW(&wc);

    PlacementOptions po;
    po.default_w = d->width > 0 ? d->width : 1280;
    po.default_h = d->height > 0 ? d->height : 800;
    WinRect rect;
    bool maximized = false;
    const bool use_placement = initial_rect(d->placement, &po, s_app.dpi_scale, &rect, &maximized);
    s_app.hwnd = CreateWindowW(wc.lpszClassName, d->title, WS_OVERLAPPEDWINDOW, rect.left, rect.top, rect.right - rect.left,
                               rect.bottom - rect.top, nullptr, nullptr, inst, nullptr);
    int result = 0;
    bool win32_ok = false, dx11_ok = false;
    if (!s_app.hwnd || !create_device(&s_app.gfx, s_app.hwnd, d->d3d_flags)) {
        result = fail_start(L"Failed to create a Direct3D 11 device.");
    } else {
        wake_init(s_app.hwnd);
        folder_pick_set_owner(s_app.hwnd);
        if (d->icon_name) update_window_icons(s_app.hwnd, &s_app.icons, d->icon_module, d->icon_name);
        const ZcAppColors& c = s_app.colors;
        style_title_bar(s_app.hwnd, c.dark, c.caption ? c.bg : nullptr, c.caption ? c.text : nullptr);
        if (d->on_drop) DragAcceptFiles(s_app.hwnd, TRUE);
        placement_show(s_app.hwnd, use_placement ? &rect : nullptr, maximized,
                       s_app.dev.scripted ? PLACEMENT_SHOW_NOACTIVATE : PLACEMENT_SHOW_NORMAL);
        s_app.dpi_scale = ImGui_ImplWin32_GetDpiScaleForHwnd(s_app.hwnd);
        s_app.dpi_changed = false;
        apply_style();
        // The DX11 backend compiles its shaders in CreateDeviceObjects (D3DCompile): without them every frame fails.
        win32_ok = ImGui_ImplWin32_Init(s_app.hwnd);
        dx11_ok = win32_ok && ImGui_ImplDX11_Init(s_app.gfx.device, s_app.gfx.ctx);
        if (!dx11_ok || !ImGui_ImplDX11_CreateDeviceObjects()) {
            ShowWindow(s_app.hwnd, SW_HIDE);
            result = fail_start(L"Direct3D 11 initialization failed (shader compiler d3dcompiler_47.dll).");
        } else if (d->init && !d->init(d->user)) {
            result = 1;
        } else {
            run_loop();
            result = s_app.exit_code;
            if (IsWindow(s_app.hwnd)) {
                if (d->placement) save_placement(s_app.hwnd, d->placement);
                ShowWindow(s_app.hwnd, SW_HIDE);
            }
            if (d->shutdown) d->shutdown(d->user);
        }
    }

    wake_init(nullptr);
    folder_pick_set_owner(nullptr);
    if (dx11_ok) ImGui_ImplDX11_Shutdown();
    if (win32_ok) ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    destroy_device(&s_app.gfx);
    HBRUSH brush = s_app.hwnd ? (HBRUSH)GetClassLongPtrW(s_app.hwnd, GCLP_HBRBACKGROUND) : wc.hbrBackground;
    if (s_app.hwnd && IsWindow(s_app.hwnd)) DestroyWindow(s_app.hwnd);
    s_app.hwnd = nullptr;
    window_icons_free(&s_app.icons);
    UnregisterClassW(wc.lpszClassName, inst);
    if (brush) DeleteObject(brush);
    if (wc.hIcon) DestroyIcon(wc.hIcon);
    if (wc.hIconSm) DestroyIcon(wc.hIconSm);
    if (SUCCEEDED(co)) CoUninitialize();
    return result;
}
