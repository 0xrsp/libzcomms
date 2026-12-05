# libzcomms

Shared C-style C++ library for the Win32 / Dear ImGui apps (`K:\source\peregrine-decomp`, `K:\source\multi-acc-ade`,
`K:\source\lw-github-gui`, `K:\source\sane-win-term`) and future ones. Public on GitHub; apps add it as a git
submodule, `require libzcomms third_party/libzcomms` in their `simpbuild.sb` (the package: `libzcomms.sb`; zc_ui
uses the app's own `imgui`; `set zc_cfg` empty to disable `/guard:cf`) and `use` the static libraries. Only general code lives here: nothing that knows about one app. Per-app migration
notes: [docs/MIGRATION.md](docs/MIGRATION.md) and `docs/migration/<area>.md`.

## Git

- All work happens on `dev`; never commit to `main` unless the user asks.
- Do NOT add yourself as co-author: no `Co-Authored-By` trailer, no "Generated with Claude" lines.
- Commit messages: short one-line subject.

## Layout

- `include/zc/<name>.h` public headers, included as `"zc/<name>.h"`. Header names are unique across areas.
- `src/<area>/*.cpp` (+ private `*.h`) → static library `zc_<area>` (`simpbuild` globs: no list to edit).
- `tests/<area>/*.cpp` → `zc-<area>-tests.exe`; all of them → `zcomms-tests.exe`. Harness: `zc/test.h`; fuzz
  helpers: `tests/fuzz.h` (labels `fuzz: ...`, budget via `ZC_FUZZ_ITERS` / `ZC_FUZZ_SEED`).
- `examples/*.cpp` → `zc-example-<name>.exe` (zc_ui smoke apps).
- `third_party/imgui`: Dear ImGui 1.93.1-docking, byte-identical to the apps' copies. Never edited by hand.

| Area | Depends on | Contents |
|---|---|---|
| core | — | types, vec, arena, hashmap/hash64, strpool, sort, timer, json (+buf_append/printf), str (UTF-8/16, bounded copies), file (mmap), err, rand |
| text | core | pure (no `<windows.h>`): UTF-8 decode/clean, base64, FNV hashes, ini |
| fs | core, text | file I/O (read all, atomic write, mkdir -p), path safety, app folders, file trust |
| os | core | child processes, crypto (bcrypt), jobs, crash reporter, process hardening, shell open |
| net | core | secure named pipes, line framing, JSON-RPC, MCP server core, WinHTTP client, SSE, URL |
| ui | core, imgui | Win32 + D3D11 + ImGui app shell, fonts, colours, clipboard, dialogs, capture, chords |

## Rules

- **Same names as the apps.** Types and functions keep the names the apps use today (`arena_init`, `Vec`,
  `json_parse`, `proc_run`, ...) so migrating an app = delete its copy, include `zc/x.h` instead of `core/x.h`.
  New API gets the area's prefix. No namespaces.
- **No behaviour change for any app.** Where apps' copies differ, the library takes the newest / most hardened
  version as the default, and every behaviour an app depends on today stays reachable through an explicit option
  (flag, field, parameter). Each such difference is written down in `docs/migration/<area>.md` with the setting
  that keeps the old behaviour.
- **Nothing app-specific:** no app names, env var names, pipe names, resource ids, config structs. Those become
  parameters (with neutral defaults).
- Errors: `(char* err, u32 cap)` UTF-8 messages (`zc/err.h`); bool / count returns. No exceptions.

## Code style

- C-style C++: procedural, data-oriented. Plain structs + free functions, flat arrays indexed by `u32` ids,
  static tables instead of class hierarchies.
- Light C++ only: `std::atomic`, `constexpr`, `enum class` / plain enums, default member initializers, occasional
  small templates / lambdas. Fixed-width types (`u8`..`u64`, `i32`, `f32`) from `zc/types.h`.
- Avoid: inheritance / virtuals, exceptions (`/EHs-c-`), RTTI, iostreams, smart pointers, STL containers, hidden
  allocations. Use `Vec<T>`, arenas, fixed arrays.
- Strings: UTF-8 `char` inside, UTF-16 only at Win32 calls (`zc/str.h`). `utf8_from_wide` / `wide_from_utf8` fail when the
  string doesn't fit (never act on a truncated path); `_trunc` variants are for display text. Fixed-size buffers are always bounds-checked.
- Every byte from a child process, the network, a pipe or a file is untrusted: bounds-check while parsing;
  malformed input degrades with an error, never crashes or hangs.
- `src/text` stays pure (no `<windows.h>`).
- ODR: types local to one `.cpp` go in an anonymous namespace; header types are unique library-wide.
- Use Win32 APIs directly. No dependencies beyond Dear ImGui and the Windows SDK.
- Clean, readable code: short files per area, clear names, comments only where intent isn't obvious.

## Build

- `simpbuild` + `clang-cl` + `lld-link` (no vcvars): `simpbuild build -c release` (or `simpbuild build` for debug).
  Static CRT (`/MT` / `/MTd`), like every consumer. Keep both debug and release builds warning-free. `libzcomms.sb`
  = the package (libraries only, what apps build), `simpbuild.sb` = standalone build (tests, example, vendored imgui).
  simpbuildcpp's own CMake build compiles the areas it needs from the sources directly (no CMakeLists.txt here).
- Tests: `build\sb-release\zcomms-tests.exe [filter...] [-v] [-l] [-k]` (or `build\sb-debug\zcomms-tests.exe`, or one
  area: `zc-<area>-tests.exe`), plus `build\sb-release\zc-example-hello.exe`. Must pass before committing. Tests write
  only under their temp folder and start only non-elevated processes.
- Don't rewrite source files through PowerShell `Get-Content` / `Set-Content` (garbles UTF-8).
