// Win32 window helpers (zc/win_style.h).
#include "zc/win_style.h"
#include "zc/str.h"
#include "imgui.h"
#include <windows.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <shlobj.h>
#include <crtdbg.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "advapi32")     // RegGetValueW (system_prefers_dark)

// ---- colours / DWM -------------------------------------------------------------------------------------

// 0..1 → 0..255; out-of-range values (colours from settings files) saturate, NaN is 0.
static int color_channel(f32 v) {
    if (!(v > 0.0f)) return 0;
    if (v >= 1.0f) return 255;
    return (int)(v * 255 + 0.5f);
}

u32 to_colorref(const f32 c[3]) {
    return RGB(color_channel(c[0]), color_channel(c[1]), color_channel(c[2]));
}

void style_title_bar(void* hwnd, bool dark, const f32 caption_rgb[3], const f32 text_rgb[3]) {
    const HWND h = (HWND)hwnd;
    const BOOL d = dark;
    DwmSetWindowAttribute(h, DWMWA_USE_IMMERSIVE_DARK_MODE, &d, sizeof(d));
    if (caption_rgb) {
        const COLORREF caption = to_colorref(caption_rgb);
        DwmSetWindowAttribute(h, DWMWA_CAPTION_COLOR, &caption, sizeof(caption));
    }
    if (text_rgb) {
        const COLORREF text = to_colorref(text_rgb);
        DwmSetWindowAttribute(h, DWMWA_TEXT_COLOR, &text, sizeof(text));
    }
}

void set_class_background(void* hwnd, const f32 rgb[3]) {
    if (HBRUSH brush = CreateSolidBrush(to_colorref(rgb))) {
        HBRUSH old = (HBRUSH)SetClassLongPtrW((HWND)hwnd, GCLP_HBRBACKGROUND, (LONG_PTR)brush);
        if (old) DeleteObject(old);
    }
}

bool system_prefers_dark() {
    DWORD light = 1, size = sizeof(light);
    RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", L"AppsUseLightTheme",
                 RRF_RT_REG_DWORD, nullptr, &light, &size);
    return light == 0;
}

// ---- icons ---------------------------------------------------------------------------------------------

void* load_app_icon(void* module, const wchar_t* name, i32 metric, u32 dpi) {
    const int px = dpi ? GetSystemMetricsForDpi(metric, dpi) : GetSystemMetrics(metric);
    return LoadImageW(module ? (HMODULE)module : GetModuleHandleW(nullptr), name, IMAGE_ICON, px, px, 0);
}

void update_window_icons(void* hwnd, WindowIcons* icons, void* module, const wchar_t* name) {
    const int metrics[2] = { SM_CXICON, SM_CXSMICON };
    const WPARAM kinds[2] = { ICON_BIG, ICON_SMALL };
    void** slots[2] = { &icons->big_icon, &icons->small_icon };
    const UINT dpi = GetDpiForWindow((HWND)hwnd);
    for (int i = 0; i < 2; i++) {
        HICON icon = (HICON)load_app_icon(module, name, metrics[i], dpi ? dpi : 96);
        if (!icon) continue;
        SendMessageW((HWND)hwnd, WM_SETICON, kinds[i], (LPARAM)icon);
        if (*slots[i]) DestroyIcon((HICON)*slots[i]);
        *slots[i] = icon;
    }
}

void window_icons_free(WindowIcons* icons) {
    if (icons->big_icon) DestroyIcon((HICON)icons->big_icon);
    if (icons->small_icon) DestroyIcon((HICON)icons->small_icon);
    *icons = {};
}

// ---- input ---------------------------------------------------------------------------------------------

bool is_user_input(u32 msg, bool window_changes) {
    if ((msg >= WM_MOUSEFIRST && msg <= WM_MOUSELAST) || (msg >= WM_KEYFIRST && msg <= WM_KEYLAST) || msg == WM_MOUSELEAVE ||
        msg == WM_NCMOUSEMOVE || msg == WM_SETFOCUS || msg == WM_KILLFOCUS || msg == WM_INPUTLANGCHANGE)
        return true;
    return window_changes && (msg == WM_NCMOUSELEAVE || msg == WM_NCLBUTTONDOWN || msg == WM_NCLBUTTONUP || msg == WM_SIZE ||
                              msg == WM_ACTIVATE || msg == WM_DPICHANGED || msg == WM_SETTINGCHANGE);
}

void sync_modifier_keys() {
    if (!ImGui::GetCurrentContext()) return;
    ImGuiIO& io = ImGui::GetIO();
    auto down = [](int vk) { return (GetAsyncKeyState(vk) & 0x8000) != 0; };
    const bool lctrl = down(VK_LCONTROL), rctrl = down(VK_RCONTROL), ctrl = lctrl || rctrl || down(VK_CONTROL);
    const bool lshift = down(VK_LSHIFT), rshift = down(VK_RSHIFT), shift = lshift || rshift || down(VK_SHIFT);
    const bool lalt = down(VK_LMENU), ralt = down(VK_RMENU), alt = lalt || ralt || down(VK_MENU);
    const bool lwin = down(VK_LWIN), rwin = down(VK_RWIN), super = lwin || rwin;
    if (ImGui::IsKeyDown(ImGuiKey_LeftCtrl) && !lctrl) io.AddKeyEvent(ImGuiKey_LeftCtrl, false);
    if (ImGui::IsKeyDown(ImGuiKey_RightCtrl) && !rctrl) io.AddKeyEvent(ImGuiKey_RightCtrl, false);
    if (ImGui::IsKeyDown(ImGuiKey_LeftShift) && !lshift) io.AddKeyEvent(ImGuiKey_LeftShift, false);
    if (ImGui::IsKeyDown(ImGuiKey_RightShift) && !rshift) io.AddKeyEvent(ImGuiKey_RightShift, false);
    if (ImGui::IsKeyDown(ImGuiKey_LeftAlt) && !lalt) io.AddKeyEvent(ImGuiKey_LeftAlt, false);
    if (ImGui::IsKeyDown(ImGuiKey_RightAlt) && !ralt) io.AddKeyEvent(ImGuiKey_RightAlt, false);
    if (ImGui::IsKeyDown(ImGuiKey_LeftSuper) && !lwin) io.AddKeyEvent(ImGuiKey_LeftSuper, false);
    if (ImGui::IsKeyDown(ImGuiKey_RightSuper) && !rwin) io.AddKeyEvent(ImGuiKey_RightSuper, false);
    if (io.KeyCtrl && !ctrl) io.AddKeyEvent(ImGuiMod_Ctrl, false);
    if (io.KeyShift && !shift) io.AddKeyEvent(ImGuiMod_Shift, false);
    if (io.KeyAlt && !alt) io.AddKeyEvent(ImGuiMod_Alt, false);
    if (io.KeySuper && !super) io.AddKeyEvent(ImGuiMod_Super, false);
}

void win_clear_imgui_input() {
    if (!ImGui::GetCurrentContext()) return;
    ImGuiIO& io = ImGui::GetIO();
    io.ClearEventsQueue();
    io.ClearInputKeys();
    io.ClearInputMouse();
}

void win_wheel_mouse_pos(void* hwnd, u32 msg, intptr_t lp) {
    if ((msg != WM_MOUSEWHEEL && msg != WM_MOUSEHWHEEL) || !ImGui::GetCurrentContext()) return;
    POINT pt = { (int)(short)LOWORD(lp), (int)(short)HIWORD(lp) };
    ScreenToClient((HWND)hwnd, &pt);
    ImGui::GetIO().AddMousePosEvent((f32)pt.x, (f32)pt.y);
}

void win_focus_mouse_pos(void* hwnd) {
    if (!ImGui::GetCurrentContext()) return;
    POINT pt;
    if (GetCursorPos(&pt) && WindowFromPoint(pt) == (HWND)hwnd) {
        ScreenToClient((HWND)hwnd, &pt);
        ImGui::GetIO().AddMousePosEvent((f32)pt.x, (f32)pt.y);
    }
}

i32 win_ctrl_wheel_steps(u32 msg, uintptr_t wp) {
    if (msg != WM_MOUSEWHEEL || !(GET_KEYSTATE_WPARAM(wp) & MK_CONTROL)) return 0;
    return GET_WHEEL_DELTA_WPARAM(wp) > 0 ? 1 : -1;
}

// ---- messages ------------------------------------------------------------------------------------------

// WM_DPICHANGED's lp as a RECT when it points at readable memory of this process. The system's is always readable;
// a copy posted by another process (dispatched by a modal loop the app's forged-post filter never sees: a menu,
// a move / size loop, a dialog) carries any value.
static const RECT* readable_rect(LPARAM lp) {
    if (!lp || (lp & 3)) return nullptr;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery((const void*)lp, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
        return nullptr;
    constexpr DWORD READABLE = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                               PAGE_EXECUTE_WRITECOPY;
    if (!(mbi.Protect & READABLE)) return nullptr;
    const uintptr_t end = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    if ((uintptr_t)lp + sizeof(RECT) > end) return nullptr;
    return (const RECT*)lp;
}

// WM_DPICHANGED's suggested rect when it looks sane (lp 0: not to be trusted), else the current rect scaled; null
// when maximized (Windows places it).
static const RECT* dpi_suggested_rect(HWND hwnd, LPARAM lp, f32 old_scale, f32 new_scale, RECT* own) {
    if (const RECT* r = readable_rect(lp)) {
        const i64 w = (i64)r->right - r->left, h = (i64)r->bottom - r->top;     // any bytes: no signed overflow
        if (w > 0 && h > 0 && w < 65536 && h < 65536 && MonitorFromRect(r, MONITOR_DEFAULTTONULL)) return r;
    }
    if (IsZoomed(hwnd) || !GetWindowRect(hwnd, own) || old_scale <= 0.0f) return nullptr;
    const f32 k = new_scale / old_scale;
    own->right = own->left + (LONG)((f32)(own->right - own->left) * k + 0.5f);
    own->bottom = own->top + (LONG)((f32)(own->bottom - own->top) * k + 0.5f);
    return own;
}

f32 win_dpi_changed(void* hwnd, uintptr_t wp, intptr_t lp, f32 old_scale, u32 flags) {
    const HWND h = (HWND)hwnd;
    if (flags & DPI_TRUST_PARAMS) {
        const f32 scale = HIWORD(wp) / 96.0f;
        if (const RECT* r = readable_rect(lp))
            SetWindowPos(h, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
        return scale;
    }
    const bool foreign = (InSendMessageEx(nullptr) & ISMEX_SEND) != 0;
    UINT dpi = foreign ? 0 : HIWORD(wp);
    if (dpi < 48 || dpi > 960) dpi = GetDpiForWindow(h);
    if (!dpi) dpi = 96;
    const f32 scale = dpi / 96.0f;
    RECT own;
    if (const RECT* r = dpi_suggested_rect(h, foreign ? 0 : lp, old_scale, scale, &own))
        SetWindowPos(h, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
    return scale;
}

bool win_is_theme_change(u32 msg, intptr_t lp) {
    return msg == WM_SETTINGCHANGE && lp && wcscmp((const wchar_t*)lp, L"ImmersiveColorSet") == 0;
}

bool win_suppress_keymenu(uintptr_t wp, intptr_t lp, bool keep_alt_space) {
    if ((wp & 0xfff0) != SC_KEYMENU) return false;
    return !(keep_alt_space && lp == L' ');
}

void win_min_track_size(intptr_t lp, i32 min_w, i32 min_h, f32 scale) {
    MINMAXINFO* mmi = (MINMAXINFO*)lp;
    if (min_w > 0) mmi->ptMinTrackSize.x = (LONG)(min_w * scale);
    if (min_h > 0) mmi->ptMinTrackSize.y = (LONG)(min_h * scale);
}

// WM_DROPFILES can be posted by any process on the desktop, with a handle of its choosing or one it had the system
// allocate here (WM_COPYGLOBALDATA) holding bytes of its choosing, and DragQueryFileW walks the block unchecked.
// Checked first: a whole DROPFILES header, the file list inside the block and ended by an empty name.
static bool drop_block_valid(HDROP drop) {
    const SIZE_T size = GlobalSize((HGLOBAL)drop);
    if (size < sizeof(DROPFILES) || size > 0x7FFFFFFF) return false;
    const u8* p = (const u8*)GlobalLock((HGLOBAL)drop);
    if (!p) return false;
    DROPFILES df;
    memcpy(&df, p, sizeof(df));
    bool ok = false;
    if (df.pFiles >= sizeof(DROPFILES) && df.pFiles < size) {
        const size_t unit = df.fWide ? sizeof(wchar_t) : 1;
        const size_t n = (size - df.pFiles) / unit;
        bool name_start = true;
        for (size_t i = 0; i < n && !ok; ++i) {
            u16 c = 0;
            memcpy(&c, p + df.pFiles + i * unit, unit);
            if (!c) {
                ok = name_start;        // an empty name ends the list
                name_start = true;
            } else {
                name_start = false;
            }
        }
    }
    GlobalUnlock((HGLOBAL)drop);
    return ok;
}

u32 win_drop_files(uintptr_t hdrop, void (*cb)(void* user, const char* const* paths, u32 count), void* user, u32 max_files) {
    const HDROP drop = (HDROP)hdrop;
    if (!drop_block_valid(drop)) return 0;     // neither read nor freed: a forged handle may be another live block
    const UINT n = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
    // One heap block: max_files UTF-8 paths of up to PATH_CAP bytes each.
    constexpr u32 WIDE_CAP = PATH_CAP;
    char* store = max_files ? (char*)malloc((size_t)max_files * PATH_CAP) : nullptr;
    const char** list = max_files ? (const char**)malloc((size_t)max_files * sizeof(char*)) : nullptr;
    u32 count = 0;
    for (UINT i = 0; i < n && store && list && count < max_files; ++i) {
        const UINT need = DragQueryFileW(drop, i, nullptr, 0);
        if (!need || need >= WIDE_CAP) continue;    // too long: never a truncated path
        wchar_t path[WIDE_CAP];
        if (DragQueryFileW(drop, i, path, WIDE_CAP) != need) continue;
        char* out = store + (size_t)count * PATH_CAP;
        if (!utf8_from_wide(out, PATH_CAP, path)) continue;
        list[count++] = out;
    }
    DragFinish(drop);
    if (count && cb) cb(user, list, count);
    free(list);
    free(store);
    return count;
}

bool win_is_forged_post(u32 msg) { return msg == WM_DPICHANGED; }

// ---- scripted runs -------------------------------------------------------------------------------------

void quiet_errors(u32 flags) {
    if (flags & QUIET_ABORT) {
        _set_error_mode(_OUT_TO_STDERR);
        _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    }
    if (flags & QUIET_CRT_REPORT) {
        _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_DEBUG | _CRTDBG_MODE_FILE);
        _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
        _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_DEBUG | _CRTDBG_MODE_FILE);
        _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
    }
    if (flags & QUIET_SYSTEM) SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
}
