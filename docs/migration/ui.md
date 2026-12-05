# zc_ui migration notes

`zc_ui` (static library, links `zc_core` + `imgui` + d3d11 dxgi dwmapi windowscodecs comdlg32 shell32 ole32 uuid)
replaces the shared half of each app's `src/app/main_gui.cpp` and the generic parts of `theme.cpp`, `hotkeys.cpp`,
`term_view.cpp`, `folder_pick.cpp` and `box_glyphs.*`. It is layered: every header below is usable alone, so an app
can adopt one piece at a time and keep its own frame loop. `zc/app.h` is an optional all-in-one shell for new apps.

| Header | Replaces |
|---|---|
| `zc/gfx.h` | `Gfx`, `create_device`, `create_rtv`, `release_rtv`, `destroy_device`; the resize / occlusion / clear / present lines of the loop |
| `zc/win_style.h` | `to_colorref`, `style_title_bar`, `style_window` (SWT), `load_app_icon` / `update_window_icons` (SWT), `is_user_input`, `sync_modifier_keys`, `quiet_errors` (ADE) / LW's inline CRT calls, `dpi_suggested_rect` + WM_DPICHANGED handling, `system_prefers_dark`, and the WndProc snippets (WM_KILLFOCUS clear, wheel position, Ctrl+wheel, SC_KEYMENU, ImmersiveColorSet, WM_DROPFILES, WM_GETMINMAXINFO) |
| `zc/capture.h` | `capture_window_png` |
| `zc/placement.h` | `save_placement`, `initial_rect`, the first-show block of `wWinMain`, `show_maximized_inactive` (SWT) |
| `zc/wake.h` | `app_wake`, `app_wake_in`, `WM_APP_WAKE`, `s_wake_posted` / `s_wake_at`, `earliest` |
| `zc/clipboard.h` | `open_clipboard`, `clipboard_set`, `clipboard_get` (ADE / SWT `term_view.cpp`) |
| `zc/dialogs.h` | ADE `folder_pick.{h,cpp}`; peregrine `pick_folder` / `run_file_dialog` / `run_open_dialog`; LW `run_os_dialog`; SWT `pick_folder` |
| `zc/fonts.h` | `sharp_config`, `MappedFont` / `map_font`, `add_file_font`, `add_embedded_font` / `add_embedded_inter` / `load_embedded_font` / `load_resource_font` / `load_system_font`, SWT `FALLBACKS` + `add_fallbacks`, `FontSizeBase` rounding and `theme_font_size` |
| `zc/colors.h` | `rgb`, `mix` / `theme_mix`, `alpha`, `luminance`, `contrast`, `to_rgb`, peregrine's `on()` lambda (`contrast_pick`) |
| `zc/chord.h` | peregrine / LW `key_name`, `chord_name`, `chord_parse` |
| `zc/box_glyphs.h` | ADE / SWT `box_glyphs.{h,cpp}` (byte-identical code) |
| `zc/app.h` | the whole shell, for new apps (see the end) |

What stays in the apps: palettes / `ThemeDef` tables, `theme_apply_style`, theme mode state (`theme_set`,
`theme_take_change`, ...), widgets (`theme_segmented`, `theme_group_*`, `theme_table_headers`, `theme_tool_*`,
...), command / hotkey tables and dispatch (`cmd_keys`, `hotkeys_dispatch`, SWT's VK-based `hotkey_name`),
custom captions (SWT `titlebar.cpp`, ADE `WM_NCCALCSIZE` / `shell_hit_test`), SWT's input-trust layer and key
routing, dev-flag parsing beyond `--shot` / `--exit-after`, ADE's DirectWrite fallback font source, settings I/O.

## Dear ImGui build: IMGUI_USE_WCHAR32

peregrine-decomp and lw-github-gui build ImGui **without** `IMGUI_USE_WCHAR32`; multi-acc-ade and sane-win-term
build it **with** it. Nothing in zc_ui depends on the choice (code points are `u32`, `ImWchar` only appears in
`sharp_config`'s exclude ranges). An app that already defines an `imgui` target before `add_subdirectory(libzcomms)`
keeps it (its defines win; zc_ui compiles against it). Otherwise the library builds the vendored copy (1.93.1-docking,
byte-identical to the apps') with `IMGUI_USE_WCHAR32` controlled by `ZCOMMS_IMGUI_WCHAR32` (default ON): peregrine /
LW set it OFF if they switch to the lib's target, ADE / SWT leave it ON.

## Conventions of the pieces

- HWND / HMODULE / HICON are `void*`, WPARAM / LPARAM are `uintptr_t` / `intptr_t` (no `<windows.h>` in the headers).
- Functions the apps had as `static` with an implicit global keep their names and gain the state as a parameter:
  `create_device(&s_gfx, hwnd, flags)`, `style_title_bar(hwnd, dark, bg, text)`, `clipboard_get(owner, ...)`.
  Delete the app's copy before including the header (same-name statics would clash).
- Paths are converted exactly (never truncated): `utf8_from_wide` / `wide_from_utf8` fail instead of cutting a path.

## Behaviour differences and the setting that keeps each app's current behaviour

### gfx.h

| Difference | Default (newest) | Keep old behaviour |
|---|---|---|
| ADE creates the device with `D3D11_CREATE_DEVICE_BGRA_SUPPORT` (CEF shared textures) | flags = what you pass | ADE: `create_device(&g, hwnd, D3D11_CREATE_DEVICE_BGRA_SUPPORT)`; others pass 0 |
| SWT checks `GetBuffer`'s result in `create_rtv`; the others dereference a null back buffer on failure (crash) | checked: `rtv` stays null, `gfx_clear` skips | none needed (only a crash becomes "nothing drawn") |
| `create_device` failure | `*g` emptied | none needed |

Loop lines: `s_gfx.occluded && Present(0, TEST) == OCCLUDED` → `gfx_occluded(&g)`; the resize block →
`gfx_apply_resize(&g)`; OMSetRenderTargets + Clear → `gfx_clear(&g, clear)`; `s_gfx.occluded = Present(1, 0) ==
OCCLUDED` → `gfx_present(&g)`; WM_SIZE → `gfx_on_size(&g, wp, lp)`. ADE's `app_d3d_device` / LW's `gui_d3d_device`
return `g.device`.

### win_style.h

| Difference | Default | Keep old behaviour |
|---|---|---|
| `style_title_bar`: peregrine / LW / ADE set dark mode + caption + text colour; SWT `style_window` sets dark mode + class brush (own caption) | explicit arguments | peregrine / LW / ADE: `style_title_bar(hwnd, theme_is_dark(), bg, fg)`. SWT: `style_title_bar(hwnd, dark, nullptr, nullptr); set_class_background(hwnd, bg);` |
| `is_user_input`: ADE's set adds WM_NCMOUSELEAVE, WM_NCLBUTTONDOWN/UP, WM_SIZE, WM_ACTIVATE, WM_DPICHANGED, WM_SETTINGCHANGE | common set | ADE: `is_user_input(msg, true)` |
| `sync_modifier_keys` returned early in scripted runs (peregrine, SWT) | no scripted check inside | call site: `if (!s_scripted) sync_modifier_keys();` |
| WM_DPICHANGED: SWT is hardened (foreign senders answered from the real DPI / rect, DPI outside 48..960 or a bad rect replaced, maximized windows left to Windows); the others trust wp / lp | hardened | peregrine / LW / ADE: `s_dpi_scale = win_dpi_changed(hwnd, wp, lp, s_dpi_scale, DPI_TRUST_PARAMS)`. SWT: `win_dpi_changed(hwnd, wp, lp, s_dpi_scale)` then `update_window_icons(...)`. SWT's loop also drops posted copies: `if (win_is_forged_post(msg.message)) continue;` |
| SC_KEYMENU: SWT keeps Alt+Space (window menu); the others suppress every SC_KEYMENU | Alt+Space kept | peregrine / LW / ADE: `if (win_suppress_keymenu(wp, lp, false)) return 0;` |
| Per-DPI icons: SWT loads resource 1 at the window's DPI (`update_window_icons`) and the class icons at the start DPI; peregrine / LW load class icons at `GetSystemMetrics` size; ADE loads "ADE_ICON" from its dll | `load_app_icon(module, name, metric, dpi)` | SWT: `load_app_icon(nullptr, MAKEINTRESOURCEW(1), SM_CXICON, class_dpi)` + `update_window_icons(hwnd, &s_icons, nullptr, MAKEINTRESOURCEW(1))`. peregrine / LW: `load_app_icon(inst, MAKEINTRESOURCEW(1), SM_CXICON)` (dpi 0 = system metric). ADE: `load_app_icon(app_module(), L"ADE_ICON", SM_CXICON)` (it used SM_CYICON for the height: same value) |
| `quiet_errors`: ADE also routes CRT asserts / errors to stderr and sets `SEM_NOGPFAULTERRORBOX`; LW only `_set_error_mode` + `_set_abort_behavior` | `QUIET_ALL` | ADE: `quiet_errors()`. LW: `quiet_errors(QUIET_ABORT)` |
| WM_DROPFILES: peregrine queues up to 16 wide paths (1024 units, truncating), LW up to 32 | UTF-8 paths, at most `max_files` (default 64); paths longer than PATH_CAP are skipped, never truncated | peregrine: `win_drop_files(wp, cb, user, 16)`, LW: `..., 32)`; convert to wide in the callback if the app keeps wide paths |
| WM_DROPFILES can be posted by any process on the desktop with a handle of its choosing (or one it had the system allocate here through WM_COPYGLOBALDATA, with its own bytes); every app handed it straight to `DragQueryFileW` / `DragFinish` | the block is checked first (whole `DROPFILES` header, file list inside the block and ended by an empty name); a malformed one is neither read nor freed (0 files) | none needed: the shell's blocks always pass |
| WM_DPICHANGED `lp` was dereferenced as given (a forged post reaching the window procedure through a modal loop, which the loop's `win_is_forged_post` filter never sees, crashed the app) | an `lp` that isn't readable memory of the process is never read: hardened mode falls back to the scaled current rect, `DPI_TRUST_PARAMS` skips the move | none needed: the system's rect is always readable |
| `to_colorref` wrapped out-of-range channels (1.2 → 0x32) and converted NaN / huge values with undefined behaviour | saturates to 0..255, NaN = 0 | none needed: values in 0..1 give the same COLORREF |
| WM_GETMINMAXINFO: LW 760 x 480 × DPI, SWT 360 x 200 × (DPI × interface zoom) | — | LW: `win_min_track_size(lp, 760, 480, s_dpi_scale)`; SWT: `win_min_track_size(lp, 360, 200, chrome_scale())` |
| WM_SETFOCUS mouse position (peregrine only) | — | peregrine: `win_focus_mouse_pos(hwnd)` |

Unchanged one-liners: WM_KILLFOCUS → `win_clear_imgui_input()`; wheel fix → `win_wheel_mouse_pos(hwnd, msg, lp)`;
Ctrl+wheel → `if (i32 s = win_ctrl_wheel_steps(msg, wp)) { views_zoom(s); return 0; }`; ImmersiveColorSet →
`if (win_is_theme_change(msg, lp)) theme_system_changed();`; `system_prefers_dark()` is the same registry read
as every app's `theme.cpp`.

### capture.h

`capture_window_png(hwnd, path)` is the ADE / SWT / peregrine version. LW forced alpha after `SetPixelFormat` and
ignored its result (it wrote BGRA bytes even if the encoder had changed the format). WIC's PNG encoder always accepts
32bppBGRA, so the strict check writes the same file: no option needed. New: rejects an empty path and client areas
over 16384 px a side (the pixel byte count must fit a UINT). Needs COM on the calling thread (all apps call it from
the UI thread after `CoInitializeEx`).

### placement.h

`WinPlacement { valid, x, y, w, h, maximized }` maps to the apps' settings fields (`has_placement` / `win_x`... in
SWT's `Config`, `has_placement` / `x`... in peregrine / LW `g_settings`).

| Difference | Default | Keep old behaviour |
|---|---|---|
| Default size: peregrine 1500 x 950, LW 1200 x 750, SWT 1100 x 700 (ADE: no placement, CW_USEDEFAULT 1400 x 880) | 1280 x 800 | set `PlacementOptions::default_w / default_h` per app; ADE keeps its CreateWindow call |
| SWT ignores a saved rect smaller than 200 x 150; peregrine / LW accept any | 200 x 150 | peregrine / LW: `o.min_saved_w = o.min_saved_h = 0` |
| A saved rect with w or h <= 0 or >= 65536 was used by peregrine / LW if `MonitorFromRect` found a monitor | ignored | none (only corrupt settings are affected) |
| A saved x / y outside ±2^24 (where `x + w` overflowed `i32`) | ignored | none (only corrupt settings are affected) |
| Default size × DPI scale over the work area was converted to `i32` before clamping (overflow for huge sizes); a negative default size gave a negative rect | clamped before the conversion; negative = 0 | none needed (apps pass positive sizes) |
| `save_placement`: SWT checks `IsWindow` first | checked | none needed |
| LW `--size WxH` skips the saved placement | — | LW: pass `saved = nullptr` and the size as `default_w / default_h` |
| First show: peregrine / SWT scripted runs `SW_SHOWNOACTIVATE`; LW scripted runs go behind every window (`SW_HIDE` placement + `SetWindowPos(HWND_BOTTOM, SWP_SHOWWINDOW)`); SWT `--maximized` in a scripted run uses `show_maximized_inactive` | `PLACEMENT_SHOW_NORMAL` | peregrine / SWT: `placement_show(hwnd, use ? &r : nullptr, maximized, scripted ? PLACEMENT_SHOW_NOACTIVATE : PLACEMENT_SHOW_NORMAL)`; LW: `... scripted ? PLACEMENT_SHOW_BOTTOM : PLACEMENT_SHOW_NORMAL` (LW keeps its own `WS_EX_NOACTIVATE` at CreateWindowEx). `placement_show` ends with `SetForegroundWindow` (normal only) and `UpdateWindow` like all three |

### wake.h

ADE / SWT: call `wake_init(s_hwnd)` after CreateWindow; `WM_APP_WAKE` keeps its value (WM_APP + 1). In the loop:
`s_wake_posted = false` → `wake_reset_posted()`; `s_wake_at != 0 && now >= s_wake_at` → `wake_due(now)`;
`if (...) s_wake_at = 0` → `wake_clear_due(now)`; `s_wake_at` in deadline maths → `wake_deadline()`; `earliest` →
`wake_earliest`; the `ceil` timeout → `wake_timeout_ms(deadline, now)`. The apps' `app_wake` / `app_wake_in` are
the library's (delete them from `main_gui.cpp`; `app.h` declarations can stay or include `zc/wake.h`).
Difference: ADE's `app_wake_in` didn't clamp negative delays (SWT did); a negative delay was already due at once,
so the clamp changes nothing visible. peregrine / LW don't use wake-ups (they poll `busy` every 100 ms).

### clipboard.h

| Difference | Default | Keep old behaviour |
|---|---|---|
| Owner window was the implicit `app_hwnd()` | explicit `owner` | `clipboard_set(app_hwnd(), s, len)` |
| SWT refuses text over `kPasteMax` (1 MiB) with `too_large`; ADE converts up to 64 Mi UTF-16 units, cutting the rest | `max_len` argument | SWT: `clipboard_get(app_hwnd(), &len, kPasteMax, &too_large)`; ADE: `clipboard_get(app_hwnd(), &len)` (max_len 0) |
| `clipboard_set` returned void | returns bool | ignore the result |

### dialogs.h

`PickKind` keeps ADE's values (`PICK_FOLDER` 0, `PICK_EXE` 1, `PICK_FILES` 2) and adds `PICK_FILE`, `PICK_SAVE`;
`PickResult` is unchanged.

| App | Old | New |
|---|---|---|
| ADE | `folder_pick_start / poll / busy`, `folder_pick` (+ APP_HOOK delivering callbacks; owner `app_hwnd()`) | same names. Call `folder_pick_set_owner(hwnd)` after CreateWindow, and `folder_pick_dispatch()` once per frame (e.g. from the existing `APP_HOOK(folder_pick_frame, HOOK_FRAME)`) |
| SWT | `pick_folder(title, initial, out, cap)` (sync, `s_hwnd` owner) via `app_pick_folder` → `run_folder_pick` | `PickOptions o; o.kind = PICK_FOLDER; o.title = ...; o.initial_dir = ...; o.owner = s_hwnd; pick_run(&o, path8, sizeof(path8))` (UTF-8 in and out, so the wide round trip goes away). Or switch to the async `folder_pick` |
| peregrine | `pick_folder(title, out, cap)`; `run_file_dialog` (OFN: filter double-NUL string, default ext, initial dir + file name split from `views_file_dialog_initial`, save → overwrite prompt); `run_open_dialog` (OFN multi-select: directory + names) | folder: `PICK_FOLDER`. File: `PICK_SAVE` / `PICK_FILE` with `filters` (split the `"Name\0spec\0..."` string into `PickFilter`s, `all_files = false` when the string already has an "All files" row), `default_ext = spec->ext`, `initial_dir` = the directory part, `file_name` = the base name it already computes. Open: `PICK_FILES` with `views_open_dialog_filter()` as `filters`; the result is full paths joined by `'\n'` (no directory + names list): split on `'\n'` and pass the list to `views_open_many` (one path = `views_open`) |
| LW | `run_os_dialog(UiOsDialog*)` (folder or one file, one filter + "All files", initial path / file) | `PICK_FOLDER` or `PICK_FILE`, `filters = { name, spec }`, `all_files = true`, `initial_dir = d->initial` (an existing file already means its folder, '/' already accepted), `owner = s_hwnd`; `ui_os_dialog_done(ok ? path : nullptr)` (UTF-8 now) |

Behaviour differences, all apps:
- Every dialog sets `FOS_NOCHANGEDIR` (the working directory never changes; peregrine's OFN dialogs already had
  `OFN_NOCHANGEDIR`, SWT keeps a safe working directory on purpose). No option: no app relies on the change.
- LW's start-folder rules (`'/'` → `'\'`, an existing file → its folder) apply to every app; with a plain folder
  (what the others pass) nothing changes.
- Results are converted exactly: a path that doesn't fit the caller's buffer is dropped (PICK_NONE / left out of a
  multi-select list) instead of being truncated (ADE's old `utf8_from_wide` truncated).
- peregrine: OFN → common item dialog. With `OFN_EXPLORER` and no hook / template, Windows already showed the same
  dialog; multi-select is no longer limited to 64 files x 1024 units (32768 UTF-16 units total).
- Titles and filter names are display text (truncated if very long); filter specs and paths are exact.

### fonts.h

| Difference | Default | Keep old behaviour |
|---|---|---|
| ADE's `sharp_config` adds `GlyphExcludeRanges = fallback_main_exclude_ranges()` to non-merged fonts | `exclude_ranges` argument | ADE: `sharp_config(merge, (const ImWchar*)fallback_main_exclude_ranges())` passed as `cfg` |
| ADE adds fonts at `FONT_REF_SIZE` (100) except merged ones (0); SWT / peregrine / LW at 0 | `size` argument (0) | ADE: `add_file_font(file, merge, merge ? 0.0f : FONT_REF_SIZE, &cfg)`, `add_embedded_font(app_module(), L"ADE_FONT_INTER", FONT_REF_SIZE, &cfg)`; icons: `add_first_file_font({SegoeIcons, segmdl2}, true, FONT_REF_SIZE, &icon_cfg)` with its ranges / ExtraSizeScale / GlyphOffset |
| `map_font` read `GetWindowsDirectoryW` (a per-user, writable folder for an exe that isn't terminal-server aware) | `GetSystemWindowsDirectoryW` | none needed: the same folder for every TS-aware exe (lld's default) |
| `map_font` had a fixed per-app list of file names (`s_files[]`) | any bare file name, cached (64 entries), names with path separators / `:` / `..` refused, case-insensitive, thread-safe | none needed |
| peregrine / LW `load_system_font` used `AddFontFromFileTTF` (heap copy owned by the atlas) | read-only mapping, not owned by the atlas | none needed (same glyphs; less private memory) |
| peregrine's Inter is zstd-compressed (`embedded_data_load` → `DecBuf`) | `add_embedded_font(..., decompress, user)`: the callback returns bytes that live as long as the atlas | peregrine: a callback that decompresses into its static `DecBuf` (`s_font_regular` / `s_font_medium`) and returns `buf->data / size` (the callback gets the raw resource bytes; pass the name through `user` for `embedded_known_size` + `zstd_decode_exact`). Simpler equivalent: keep `embedded_data_load(name, &buf)` and call `add_memory_font(buf.data, buf.size, false)` |
| LW `load_resource_font(101)` (exe, RT_RCDATA id) / SWT `add_embedded_inter` (exe, "ST_FONT_INTER") | — | `add_embedded_font(nullptr, MAKEINTRESOURCEW(101))`, `add_embedded_font(nullptr, L"ST_FONT_INTER")` |
| SWT fallbacks (seguisym, msgothic, msyh, malgun, seguiemj) | `default_fallback_fonts(&n)` + `add_fallback_fonts(list, n)` | SWT: exactly that. ADE keeps its DirectWrite fallback source |
| Mono: Cascadia Mono → Consolas (all four) | `add_mono_font(size, cfg)` | then `if (!mono) mono = regular;` as before |
| `s.FontSizeBase = roundf(15 * scale) / scale` (all four, 14 in SWT / LW body), `theme_font_size(mult)` (peregrine / LW) | `snap_font_size(size, scale)` | `s.FontSizeBase = snap_font_size(15.0f, scale)`; `theme_font_size(m) { return snap_font_size(ImGui::GetStyle().FontSizeBase * m, s_scale); }` |

### colors.h

Header-only (`constexpr` / `inline`), so no link-time names: delete the apps' `static rgb / mix / alpha /
luminance / contrast` and include `zc/colors.h`. `theme_mix` stays in the apps' theme API as `return mix(a, b, t);`.
`to_rgb(hex, out)` → `rgb3(hex, out)`. peregrine's `on(fill)` lambda → `contrast_pick(fill, p.card, p.on_surface)`;
ADE's on_primary fix-up → `contrast_pick(p.primary, p.surface, p.on_surface)`. Same formulas, same results.

### chord.h

`key_name` (now public, takes `int`), `chord_name`, `chord_parse`.

| Difference | Default | Keep old behaviour |
|---|---|---|
| Friendly names were per app: peregrine had `;`, `Num*`, `PageUp` / `PageDown`; LW had `/`, `` ` `` | union of both tables | none needed for bound keys: peregrine binds no Slash / GraveAccent, LW no Semicolon / KeypadMultiply (PageUp / PageDown equal ImGui's own names). Unbound keys now print the friendly name |
| `chord_parse` matched only the friendly names | also accepts ImGui's names ("Slash", "KeypadAdd", "Escape") after the friendly ones | none needed: every string that parsed before parses to the same chord (dev `--keys` scripts keep working) |
| `chord_name` with cap 0 / null text in `chord_parse` | safe | — |

`cmd_keys` / `hotkeys_dispatch` / the tables stay in the apps. SWT's VK-based `key_name(vk, buf, cap)` /
`hotkey_name` are not replaced (different key space).

### box_glyphs.h

Identical code. ADE / SWT: delete `src/app/box_glyphs.{h,cpp}`, include `zc/box_glyphs.h`. Works with and without
`IMGUI_USE_WCHAR32` (code points are `u32`).

## Per-app checklist

**peregrine-decomp** (`main_gui.cpp`, `theme.cpp`, `hotkeys.cpp`): gfx.h (flags 0); win_style.h
(`style_title_bar(hwnd, dark, bg, fg)`, `is_user_input`, `sync_modifier_keys` guarded by `s_scripted`,
`win_dpi_changed(..., DPI_TRUST_PARAMS)`, `win_suppress_keymenu(wp, lp, false)`, `win_focus_mouse_pos`,
`win_drop_files(..., 16)`, icons `load_app_icon(inst, MAKEINTRESOURCEW(1), metric)`); capture.h; placement.h
(1500 x 950, min_saved 0 x 0, NOACTIVATE for scripted runs); dialogs.h sync (`pick_run`, see the table);
fonts.h (zstd callback, `add_file_font(L"segoeui.ttf")` etc., `snap_font_size`); colors.h; chord.h. Its loop
(`ui_db_lock`, busy polling at 100 ms, no wake-ups) stays its own.

**lw-github-gui** (`main_gui.cpp`, `theme.cpp`, `hotkeys.cpp`): as peregrine, plus `quiet_errors(QUIET_ABORT)`,
`PLACEMENT_SHOW_BOTTOM` for scripted runs, `win_min_track_size(lp, 760, 480, s_dpi_scale)`, `win_drop_files(..., 32)`,
placement 1200 x 750 (or `--size`), resource fonts 101 / 102, `run_os_dialog` → `pick_run`. No WM_SETFOCUS fix,
no ImGui wheel fix today: adding `win_wheel_mouse_pos` would be a (harmless) change, so leave it out to keep behaviour.

**multi-acc-ade** (`main_gui.cpp`, `theme.cpp`, `term_view.cpp`, `folder_pick.*`, `box_glyphs.*`): gfx.h with
`D3D11_CREATE_DEVICE_BGRA_SUPPORT`; `style_title_bar(hwnd, dark, bg, fg)`; `is_user_input(msg, true)`;
`win_dpi_changed(..., DPI_TRUST_PARAMS)`; `win_suppress_keymenu(wp, lp, false)`; `quiet_errors()`; wake.h; capture.h;
clipboard.h (max_len 0); dialogs.h async with the same names (+ `folder_pick_set_owner`, `folder_pick_dispatch`);
fonts.h (`FONT_REF_SIZE`, exclude ranges, icons via `add_first_file_font`); colors.h; box_glyphs.h. No placement
(keeps CW_USEDEFAULT), no WM_KILLFOCUS / wheel / modifier fixes today (adopting them is a behaviour change: do it
deliberately). Its custom caption (`WM_NCCALCSIZE` / `shell_hit_test`) stays.

**sane-win-term** (`main_gui.cpp`, `theme.cpp`, `term_view.cpp`, `box_glyphs.*`): everything at the defaults
(it is the newest): `create_device(&g, hwnd, 0)`; `style_title_bar(hwnd, dark, nullptr, nullptr)` +
`set_class_background`; per-DPI icons; hardened `win_dpi_changed` + `win_is_forged_post`; `win_suppress_keymenu(wp,
lp)`; `win_min_track_size(lp, 360, 200, chrome_scale())`; wake.h; capture.h; placement.h (1100 x 700, default min
saved size, `show_maximized_inactive` via `PLACEMENT_SHOW_NOACTIVATE` + maximized); clipboard.h (`kPasteMax`);
`pick_run` for the folder picker; fonts.h (`default_fallback_fonts`, `add_mono_font`, icons via
`add_first_file_font({SegoeIcons, segmdl2}, false)`); colors.h; box_glyphs.h. `titlebar.cpp`, the input-trust layer
and key routing stay.

## zc/app.h (new apps)

`zc_app_run(const ZcAppDesc*)` reproduces the ADE / SWT loop: drain the queue (WM_APP_WAKE marks a wake-up, posted
WM_DPICHANGED is dropped, `msg_filter` may consume, `is_user_input(msg, true)` updates the last-input time), reset the
wake coalescing, `poll`, minimized / occluded test, `--exit-after` (after a due `--shot` unless occluded), sleep in
MsgWaitForMultipleObjectsEx until the earliest deadline (250 ms cap while occluded) when nothing is due and the last
input is older than `active_seconds`, otherwise: restyle if DPI changed / `zc_app_restyle()` (`colors` + `style`
callbacks, title bar, class brush), ResizeBuffers, NewFrame x 3 with `sync_modifier_keys` (not in scripted runs),
`draw`, `folder_pick_dispatch`, Render, clear with the colours' background, Present(1, 0), `--shot` capture.
WndProc: scripted runs drop user input; `wndproc_pre`; Ctrl+wheel → `on_zoom`; WM_KILLFOCUS clear; wheel position;
ImGui's handler; WM_SIZE, WM_GETMINMAXINFO (`min_width` / `min_height`), hardened WM_DPICHANGED (+ icons, `on_dpi`),
ImmersiveColorSet → `on_theme`, WM_DROPFILES → `on_drop`, SC_KEYMENU (Alt+Space kept), WM_CLOSE saves `placement`
and quits. Startup: DPI awareness, COM STA, dev args (`--shot <png> [--after <ms>] --exit-after <ms>` when
`dev_args`; scripted runs call `quiet_errors()`), ImGui context (no ini / log file), class (brush + per-DPI icons),
`initial_rect`, CreateWindow, device (`d3d_flags`), first show (no activation in scripted runs), style, backends
(including `ImGui_ImplDX11_CreateDeviceObjects`, checked), `init`. Failures show a message box (scripted runs: a line
on the parent console) and return 1. See `examples/hello.cpp`.
