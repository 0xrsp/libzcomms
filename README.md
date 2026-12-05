# libzcomms

Shared C-style C++ for native Windows apps built with clang-cl, Win32 and Dear ImGui: the code that
peregrine-decomp, multi-acc-ade (Overseer), lw-github-gui and sane-win-term each carried a copy of, merged into one
reviewed, tested library. It is meant to be pulled into an app as a git submodule and statically linked.

- Plain structs + free functions, no exceptions / RTTI / STL containers, UTF-8 inside and UTF-16 only at Win32 calls.
- Every byte from a child process, pipe, socket or file is treated as untrusted.
- One static library per area, so an app links only what it uses.

## Areas

| Target | Headers (`#include "zc/<name>.h"`) |
|---|---|
| `zc_core` | `types` `vec` `arena` `hashmap` (+`hash64`) `strpool` `sort` `timer` `json` (+`buf_append` / `buf_printf`) `str` (UTF-8 ⇄ UTF-16, bounded copies) `file` (mmap) `err` `rand` |
| `zc_text` | `text` (UTF-8 decode / clean) `base64` `fnv` `ini` — pure, no `<windows.h>` |
| `zc_fs` | `fileio` (read all, atomic write, mkdir -p, long paths) `pathsafe` `appdirs` (exe dir, known folders, portable ini) `filetrust` |
| `zc_os` | `proc` (child processes, capture, jobs, safe exe search) `shellopen` `crypto` (BCrypt hash / HMAC / AES) `jobs` (thread pool) `crash` (crash reporter + minidump) `harden` (process mitigations) |
| `zc_net` | `pipe` (current-user named pipes, bridge) `lines` `jsonrpc` `mcp_server` `mcp_result` `log_ring` `http` (WinHTTP, streaming) `sse` `url` |
| `zc_ui` | `app` (optional all-in-one shell) `gfx` `win_style` `placement` `wake` `capture` `clipboard` `dialogs` `fonts` `colors` `chord` |
| `zc_test` (+ `zc_test_main`) | `test` — `TEST` / `CHECK` harness and runner |

`zcomms` links every non-UI area.

## Using it

```sh
git submodule add https://github.com/<owner>/libzcomms third_party/libzcomms
```

```cmake
# Define your own `imgui` target first if you have one (its defines win); otherwise the vendored
# Dear ImGui 1.93.1-docking is built (IMGUI_USE_WCHAR32 per ZCOMMS_IMGUI_WCHAR32).
add_subdirectory(third_party/libzcomms EXCLUDE_FROM_ALL)
target_link_libraries(app PRIVATE zcomms zc_ui)
```

Requirements match the apps: clang-cl + lld, C++20, static CRT (`/MT`, `/MTd`), `/EHs-c- /GR-`, x86-64-v2.
Options: `ZCOMMS_UI` (default ON), `ZCOMMS_CFG` (`/guard:cf`, default ON), `ZCOMMS_IMGUI_WCHAR32` (default ON),
`ZCOMMS_TESTS` (default: only when top-level).

A new GUI app is a few lines (see [examples/hello.cpp](examples/hello.cpp)):

```cpp
#include "zc/app.h"
#include "imgui.h"

static void draw(void*) { ImGui::Text("hello"); }

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    ZcAppDesc d;
    d.title = L"Hello";
    d.draw = draw;
    d.dev_args = true;          // --shot <png> --after <ms> --exit-after <ms>
    return zc_app_run(&d);
}
```

Every piece of the shell (`gfx`, `placement`, `wake`, `capture`, ...) is also usable on its own by apps that keep
their own main loop.

## Building and testing

```sh
cmake --preset release
cmake --build --preset release -- -j 6
build/release/zcomms-tests.exe [filter...] [-v] [-l] [-k]     # or zc-<area>-tests.exe
build/release/zc-example-hello.exe
```

Both presets build warning-free at `/W4`. Tests use loopback / named pipes only, write only under their temp folder
and never start an elevated process.

Fuzz tests (labels `fuzz: ...`, helpers in `tests/fuzz.h`) run with every test run on a small, deterministic
budget. For a longer soak, raise the iteration multiplier and vary the seed:

```sh
ZC_FUZZ_ITERS=100 ZC_FUZZ_SEED=0x1234 build/release/zcomms-tests.exe fuzz
```

A failing fuzz check prints the seed, iteration and input so it can be replayed or turned into a regression test.

## Migrating an app

Names match what the apps already use (`arena_init`, `Vec`, `json_parse`, `proc_run`, ...), so a
migration is: delete the app's copy, include `zc/x.h` instead of `core/x.h`, apply the listed settings. Every
behaviour difference between the apps' copies is either an option (the default is the newest, most hardened
version) or listed explicitly: [docs/MIGRATION.md](docs/MIGRATION.md), with one doc per area in
[docs/migration/](docs/migration).

## Third party

- [Dear ImGui](https://github.com/ocornut/imgui) 1.93.1-docking, MIT — `third_party/imgui` (used only by `zc_ui`).
