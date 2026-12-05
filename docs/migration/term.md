# Migrating to zc_term

`zc_term` is the pure VT terminal emulator (screen + scrollback, VT parser, selection text, keyboard / paste / mouse
encoding, `char_width`). Base: sane-win-term's `src/term` (the newer, security-hardened copy); multi-acc-ade's older
copy keeps its exact behaviour through `TermOptions`. No `<windows.h>`; depends on `zc_core` only.

## Files

| app file | replaced by |
|---|---|
| `src/term/term.h` | `zc/term.h` |
| `src/term/input.h` | `zc/term_input.h` |
| `src/term/{term,screen,select,vt_parse,vt_csi,vt_osc,input,charwidth}.cpp`, `term_internal.h`, `charwidth_table.inc` | `src/term/*` in `zc_term` (private) |
| `src/term/charwidth_gen.py` | `src/term/charwidth_gen.py` (the generator of `charwidth_table.inc`) |
| `tests/test_term_{util.h,screen,stress,select,vt,rep}.cpp`, `tests/test_input.cpp` | `tests/term/*` (`zc-term-tests`) |

Both apps: delete `src/term/`, delete those tests, link `zc_term` (or `zcomms`), and change includes:

- `#include "term/term.h"` -> `#include "zc/term.h"`
- `#include "term/input.h"` -> `#include "zc/term_input.h"`
- `#include "core/str.h"` -> `#include "zc/str.h"` (and the other `core/*` headers, see [core.md](core.md))

Every type, constant and function keeps its name and signature: `Term`, `Cell`, `TermPos`, `TermPen`, `TermCursor`,
`VtParser`, `CellAttr`/`ATTR_*`, `TermMode`/`MODE_*`, `COLOR_*`, `color_index/rgb/tag`, `CELL_WIDE_TAIL`,
`LINE_WRAPPED`, `CursorShape`, `TERM_TITLE_MAX/CWD_MAX/HOST_MAX`, `term_init/free/feed/resize/clear/reset/line_count/
first_abs/line/take_reply/text/word_at/line_at`, `char_width`, `KeyMods`/`KMOD_*`, `InputVk`/`IVK_*`,
`input_key/char/paste/mouse/focus`.

## API additions

- `struct TermOptions` + `void term_set_options(Term*, const TermOptions*)` (null = defaults). `term_init` starts
  with the defaults; call `term_set_options` right after it. Options survive `term_reset` / `term_resize`.
- `Term.opts` (the active options; `opts.host` is always null after the call: the name lives in `Term.host`).
- `TERM_MOUSE_X10_MAX` (93, default) and `TERM_MOUSE_X10_LIMIT` (222, the largest value accepted).

| field | default (= sane-win-term) | non-default (= multi-acc-ade today) |
|---|---|---|
| `cwd_permissive` | `false`: OSC 7 / 9;9 store only local absolute paths (`X:\...` or POSIX `/...`, never `//`); UNC, WebDAV, device (`\\?\`, `\\.\`, `\??\`), rooted `\x`, drive-relative `X:x`, C0 / DEL / C1 rejected; OSC 7 host must be empty, `localhost` or `Term.host`; drive paths normalized (`C:/a/` -> `C:\a`) in both OSC 7 and 9;9 | `true`: any non-empty path without C0 / DEL is stored (UNC / relative / C1 included), any OSC 7 host, `file:///C:x` becomes `C:x`, OSC 9;9 stored verbatim (only surrounding quotes removed) |
| `copy_concealed` | `false`: concealed (SGR 8) cells copy as spaces in `term_text` (trimmed like blanks; a wide one = two spaces) | `true`: their characters are copied |
| `paste_legacy` | `false`: one filter for both modes: TAB / CR / LF kept (CRLF / LF -> CR), every other C0, ESC, DEL, C1 and malformed UTF-8 dropped | `true`: bracketed: every byte kept except a run of ESCs followed by `[201~` (the run is dropped); unbracketed: C0 except TAB, DEL and C1 dropped, malformed UTF-8 passed through |
| `mouse_x10_max` | `93` (X10 coordinates stay single bytes below 0x7F: no UTF-8 merging, no DEL) | `222` (clamped to `TERM_MOUSE_X10_LIMIT`) |
| `host` | null = `%COMPUTERNAME%` (what `term_init` reads) | any name; `""` = none (only no host / `localhost` pass) |

`input_paste` / `input_mouse` read the options from the `Term*` they get; with a null `Term*` they use the defaults.
The hot paths (ASCII print, parser) have no option checks.

Not an option (a fix in both modes, no app depends on it): an OSC 7 / 9;9 directory that doesn't fit is ignored
instead of stored truncated: the OSC string overflowed its 4095-byte buffer (`VtParser::osc_overflow`, e.g. a long
OSC 7 host under `cwd_permissive`), or the decoded path is `TERM_CWD_MAX` (1024) bytes or longer. Both copies used
to keep the cut-off prefix, which could name a different directory. Titles are still truncated (display text).

Not options (identical output, only faster): sane-win-term's insert-mode ASCII fast path and `scr_repeat` for REP
(CSI b), which multi-acc-ade did as a `scr_print` loop.

## sane-win-term

No behaviour change and no options to set: the defaults are its current behaviour (`Term.host` from
`%COMPUTERNAME%` in `term_init`, as before). Tests that write `t.host` directly keep working; `term_set_options`
with `host` is the new way.

## multi-acc-ade

To keep today's behaviour exactly, right after `term_init` in `app/terminal_tabs.cpp`:

```cpp
TermOptions o;
o.cwd_permissive = true;     // OSC 7 / 9;9: any host, any path without C0 / DEL (UNC included), 9;9 verbatim
o.copy_concealed = true;     // selection copies SGR 8 text
o.paste_legacy = true;       // older paste filter (bracketed keeps controls; unbracketed passes malformed UTF-8)
o.mouse_x10_max = 222;       // X10 mouse coordinates up to 222
term_set_options(&t->term, &o);
```

Recommended instead: keep the defaults (no call). They are sane-win-term's security fixes: a `cat`ed file or remote
output can no longer point the terminal's cwd at a UNC / WebDAV share (credential leak when a shell is started
there), hide a command behind SGR 8 that a copy-paste would run, smuggle ESC / ^C / an end-of-paste marker through
the clipboard, or produce X10 mouse bytes >= 0x7F that ConPTY's UTF-8 input merges into characters. The old
expectations are pinned in `tests/term/test_term_options.cpp` and `test_term_input.cpp` (`*_legacy_*`,
`mouse_x10_max`).

## App-layer code that stays in the apps

Seen while porting, not moved here (they draw with ImGui or know app config):

- `app/box_glyphs.{h,cpp}`: byte-identical in both apps; handled by the `ui` area.
- `app/term_view.{h,cpp}` (both; ADE's is a trimmed copy of sane-win-term's): drawing, selection UI, clipboard,
  mouse / wheel; calls `term_text`, `input_paste`, `input_mouse`.
- Colour schemes: sane-win-term `app/schemes.{h,cpp}`, multi-acc-ade `app/term_schemes.{h,cpp}` (different tables).
- Key handling: sane-win-term `app/hotkeys.cpp`, multi-acc-ade `app/terminal_keys.cpp` (both call `input_key` /
  `input_char`).
