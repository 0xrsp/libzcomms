# libzcomms

Shared C-style C++ base and Win32 / Dear ImGui library for native Windows apps built with `clang-cl`. Meant to be
consumed as a git submodule and statically linked.

- Plain structs and free functions: no exceptions, RTTI or STL containers; UTF-8 internally, UTF-16 only at Win32
  boundaries.
- Defensive by default: bytes from child processes, pipes, sockets and files are treated as untrusted.
- Modular: one static library per area so apps link only what they need.

## Areas

| Target | Headers (`#include "zc/<name>.h"`) |
|---|---|
| `zc_core` | `types`, `vec`, `arena`, `hashmap` (`+hash64`), `strpool`, `sort`, `timer`, `json` (`+buf_append`/`buf_printf`), `str` (UTF-8 <-> UTF-16, bounded copies), `file` (mmap), `err`, `rand` |
| `zc_text` | `text` (UTF-8 decode/clean), `base64`, `fnv`, `ini` — pure, no `<windows.h>` |
| `zc_fs` | `fileio` (read all, atomic write, `mkdir -p`, long paths), `pathsafe`, `appdirs` (exe dir, known folders, portable ini), `filetrust` |
| `zc_os` | `proc` (child processes, capture, jobs, safe exe search), `shellopen`, `crypto` (BCrypt hash/HMAC/AES), `jobs` (thread pool), `crash` (crash reporter + minidump), `harden` (process mitigations) |
| `zc_net` | `pipe` (current-user named pipes, bridge), `lines`, `jsonrpc`, `mcp_server`, `mcp_result`, `log_ring`, `http` (WinHTTP, streaming), `sse`, `url` |
| `zc_ui` | `app` (optional all-in-one shell), `gfx`, `win_style`, `placement`, `wake`, `capture`, `clipboard`, `dialogs`, `fonts`, `colors`, `chord` |
| `zc_test` (+ `zc_test_main`) | `test` — `TEST` / `CHECK` harness and runner |

The `zcomms` interface target links all non-UI areas (`zc_core`, `zc_text`, `zc_fs`, `zc_os`, `zc_net`).

## Usage

Add as a git submodule:

```sh
git submodule add https://github.com/0xrsp/libzcomms third_party/libzcomms
```

```cmake
# Define your own `imgui` target first to override it; otherwise the vendored
# Dear ImGui 1.93.1-docking is built (IMGUI_USE_WCHAR32 controlled by ZCOMMS_IMGUI_WCHAR32).
add_subdirectory(third_party/libzcomms EXCLUDE_FROM_ALL)
target_link_libraries(app PRIVATE zcomms zc_ui)
```

### Build requirements and options

Targets Windows x64 (`clang-cl` + `lld-link`, C++20, static CRT `/MT` / `/MTd`, `/EHs-c- /GR-`, `x86-64-v2`).

| Option | Default | Description |
|---|---|---|
| `ZCOMMS_UI` | `ON` | Build `zc_ui` (Win32 + D3D11 + Dear ImGui) |
| `ZCOMMS_CFG` | `ON` | Compile with Control Flow Guard (`/guard:cf`) |
| `ZCOMMS_IMGUI_WCHAR32` | `ON` | Enable `IMGUI_USE_WCHAR32` on the vendored ImGui target |
| `ZCOMMS_TESTS` | top-level only | Build test executables and example app |

### Minimal GUI app

A complete GUI window takes only a few lines (see [examples/hello.cpp](examples/hello.cpp)):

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

Every part of `zc_ui` (`gfx`, `placement`, `wake`, `capture`, ...) can also be used standalone in apps with their own
main loop.

## Build and test

Requires Windows x64, [LLVM](https://github.com/llvm/llvm-project/releases) (`clang-cl`, `lld-link` on `PATH`),
CMake >= 3.29, Ninja, and MSVC headers/libraries + Windows SDK.

```
cmake --preset release
cmake --build --preset release -- -j 6
build\release\zcomms-tests.exe [filter...] [-v] [-l] [-k]     # or zc-<area>-tests.exe
build\release\zc-example-hello.exe
```

Both `debug` and `release` presets build warning-free at `/W4`. Tests use loopback sockets and named pipes only, write
only under their temp directory, and never spawn elevated processes.

Fuzz tests (`fuzz: ...`, helpers in `tests/fuzz.h`) run on a small deterministic budget by default. For a longer soak,
set `ZC_FUZZ_ITERS` and `ZC_FUZZ_SEED`:

```powershell
$env:ZC_FUZZ_ITERS=100; $env:ZC_FUZZ_SEED="0x1234"; build\release\zcomms-tests.exe fuzz
```

Failing fuzz checks print the seed, iteration and input for replay or regression tests.

## Migration notes

Notes on migrating existing apps (Overseer, Peregrine, Sandcat, sane-win-term) onto `libzcomms` live in
[docs/MIGRATION.md](docs/MIGRATION.md) and [docs/migration/](docs/migration).

## License

MIT. See [LICENSE](LICENSE).

Third-party code:

- [Dear ImGui](https://github.com/ocornut/imgui) 1.93.1-docking (MIT) in `third_party/imgui` (used only by `zc_ui`).
