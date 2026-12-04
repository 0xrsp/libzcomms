# Migrating the apps to libzcomms

Nothing in the apps has been changed yet. This is the plan: one area per commit and per app, each a
delete-and-include change that keeps the app's behaviour (the area docs list the exact settings).

## Hooking the submodule up (once per app)

```cmake
# CMakeLists.txt, after the app's own `imgui` target (the library then uses it instead of its vendored copy)
add_subdirectory(third_party/libzcomms EXCLUDE_FROM_ALL)
target_link_libraries(<app>_core PUBLIC zcomms)   # or only the areas it uses: zc_core zc_term ...
target_link_libraries(<app-gui> PRIVATE zc_ui)    # optional
```

The static CRT, C++20, `/EHs-c- /GR-` and x86-64-v2 match all four apps. The library compiles with `/guard:cf`
(`ZCOMMS_CFG`), so sane-win-term's CFG-hardened binary keeps full coverage.

## Per app

Line counts are files that go away entirely (src only); partial removals (window shell, atomic-write sites,
base64 / FNV / random copies, tests) come on top.

| App | Areas | Removed source files (≈ lines) | Area docs, in order |
|---|---|---|---|
| peregrine-decomp | core, os (crypto, jobs, crash, proc), net (pipe host / bridge / MCP), fs, text, ui | ≈ 3,200 | [core](migration/core.md), [text](migration/text.md), [fs](migration/fs.md), [os](migration/os.md), [net](migration/net.md), [ui](migration/ui.md) |
| multi-acc-ade | core, text (ini, base64), fs (file_io), os (proc), term, pty (+shell), net (mcp, jsonrpc, http, sse, url), ui | ≈ 9,000 (+ ≈ 2,800 test lines) | [core](migration/core.md), [text](migration/text.md), [fs](migration/fs.md), [os](migration/os.md), [term](migration/term.md), [pty](migration/pty.md), [net](migration/net.md), [ui](migration/ui.md) |
| lw-github-gui | core, os (proc, shell_open), fs (pathsafe), ui | ≈ 1,700 | [core](migration/core.md), [os](migration/os.md), [fs](migration/fs.md), [ui](migration/ui.md) |
| sane-win-term | core, text (textclean, ini dialect), fs (pathcheck, config file / trust), os (harden), term, pty (+shell), ui | ≈ 6,500 (+ ≈ 2,800 test lines) | [core](migration/core.md), [text](migration/text.md), [fs](migration/fs.md), [os](migration/os.md), [term](migration/term.md), [pty](migration/pty.md), [ui](migration/ui.md) |

## Settings that keep today's behaviour (summary; details in the area docs)

- **core**: ADE / SWT rename `utf8_from_wide` / `wide_from_utf8` calls to the `_trunc` variants (the plain names
  now fail instead of truncating — peregrine / LW semantics). ADE sets `StrPool.max_len = 0xFFFFFFEF`.
  peregrine keeps `Rva` in its own header.
- **term** (ADE only): `TermOptions{ cwd_permissive, copy_concealed, paste_legacy, mouse_x10_max = 222 }`.
- **pty / shell**: SWT calls `pty_configure({ L"\\.\pipe\sane-term-", "sane-term.exe", "--pty-broker" })`.
  ADE sets `PtySpawn.legacy_search`, `PtySpawn.plain_env`, `ShellBuildOpts{ git_bash_override, detect_msystem,
  env_locations }`, `shells_default(..., SHELL_ORDER_GIT_BASH_FIRST)`, `shell_program_cmdline(..., comspec_from_env)`.
- **os**: LW adds `PROC_BREAKAWAY_OK | PROC_JOB_OPTIONAL` to its two `proc_run` sites; ADE sets
  `search = PROC_SEARCH_LEGACY` at its `proc_spawn` sites; peregrine fills `CrashConfig` / `JobsConfig` (names,
  env vars, Zydis + RAM hooks); SWT deletes `hardening.cpp` (the TLS callback must exist once).
- **net**: ADE calls `http_set_user_agent("multi-acc-ade/0.1")`, sets `caller_method = "ade/caller"`; peregrine
  uses the pipe-server flags (`PIPE_SERVER_PID_NAME`, ...) and the `dispatch` hook for its UI-thread hand-off.
- **text**: SWT parses its ini with the six `IniDialect` flags. **fs**: per-app `APPINI_*` flags for the portable
  ini rule, `ATOMIC_*` flags per atomic-write site.
- **ui**: `d3d_flags` (ADE BGRA), `DPI_TRUST_PARAMS` and `keep_alt_space = false` (peregrine / LW / ADE),
  `PlacementOptions` default sizes and `min_saved_w/h = 0` (peregrine / LW), `clipboard_get` `max_len`
  (SWT 1 MiB, ADE 0), `QUIET_ABORT` (LW). `IMGUI_USE_WCHAR32` stays per app (its own `imgui` target).

## Differences that have no switch

These happen only on malformed / hostile / over-long input or on failure paths, where the old behaviour was a
latent bug. Each is listed in its area doc; decide per app before migrating.

- **core**: `str_expand_env` fails instead of returning a truncated expansion (ADE); `path_is_dir` / `path_is_file`
  never probe a cut path (ADE, SWT; paths of 1024..2047 units now work).
- **fs**: atomic-write temp files are always `<path>.<16 hex>.tmp`, created with `CREATE_NEW` + no reparse-point
  following (peregrine used a fixed `<path>.tmp`, ADE `<tid>.tmp`); `\?\` long paths work; invalid-UTF-8 paths are
  refused; ADE's in-place overwrite fallback also flushes.
- **os**: LW — a child that couldn't be put in the job is killed directly on cancel / timeout (was left running);
  spawn-failure messages are worded differently. ADE — `NAME=` in env overrides removes the variable, last entry
  for a name wins, no duplicate PATH entries. All — over-long PATH candidates are skipped (were checked truncated);
  crash-report text that's too long is truncated (was dropped).
- **net**: stricter JSON-RPC validation for peregrine (object / array / bool ids → Invalid Request, `"id": null`
  is a notification, non-object tool arguments → protocol error); a client's buffered requests are dropped after a
  failed reply write; a tool result exactly at the 1 MiB cap gets the truncation note; peregrine's bridge becomes
  ADE's byte-exact relay; `pipe_connect` only accepts `\.\pipe\` names.
- **pty**: Win32 error text for codes without a system message reads `error 0x...` (was decimal).
- **ui**: file dialogs no longer change the process's current directory; a picked path too long for the caller's
  buffer is dropped instead of truncated; `chord_parse` accepts ImGui's own key names too (superset).

## Not in the library (stays in the apps, or later)

- App-specific UI: theme palettes / widget kits, `term_view`, custom title bars, SWT's input-trust layer, ADE's
  DirectWrite fallback, LW's `dev_script` engine (a good next candidate: generic step engine + app hooks).
- ADE's OAuth, MCP client / hub, ACP; peregrine's decompressors, regex, profiler (single users today — move when a
  second app needs them). Regex (peregrine) / glob (ADE) are the next most duplicated pieces.
