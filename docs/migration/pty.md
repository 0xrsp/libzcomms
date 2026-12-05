# Migrating to zc_pty

Area `pty` (`zc_pty`, links `zc_core` + advapi32 shell32 ole32): ConPTY sessions, the elevated broker, shell
detection / profiles. Sources: sane-win-term (SWT, newest and hardened: `src/pty`, `src/shell`) and multi-acc-ade
(ADE: `src/pty` local sessions only, `src/shell`). The library default is SWT's behaviour; every ADE behaviour has an
option, listed below.

| zc header | replaces | apps |
|---|---|---|
| `zc/pty.h` | `pty/pty.h` (+ `process_query_cwd` from `pty_internal.h`) | SWT, ADE |
| `zc/pty_proto.h` | `pty/proto.h` (broker wire protocol; only the tests need it) | SWT |
| `zc/shell.h` | `shell/profiles.h` (SWT), `shell/shells.h` (ADE) | SWT, ADE |

Files to delete: SWT `src/pty/*` (pty, pty_local, pty_resolve, pty_env, pty_cwd, pty_util, pty_broker,
pty_elevated, proto, pty_internal.h), `src/shell/*` (detect, profiles); ADE `src/pty/*` (pty_local, pty_env,
pty_cwd, pty_util, pty_internal.h), `src/shell/*` (shell_detect, shells, shell_launch). Tests that moved here: SWT
`tests/test_pty.cpp`, `test_pty_harden.cpp`, `test_pty_proto.cpp`, `test_shell.cpp`; ADE `tests/test_pty.cpp`,
`test_shell.cpp` (now `tests/pty/*.cpp`).

Private helpers got a `pty_` prefix so they can't collide with other areas (`local_spawn` → `pty_local_spawn`,
`env_build_block` / ADE `pty_env_block` → `pty_env_block`, `resolve_program` → `pty_resolve_program`,
`broker_parse_args` → `pty_broker_parse_args`, `win_error_text` / ADE `pty_error_text` → `pty_error_text`, ...).
Only the apps' own tests used them.

## Public API

- `PtySpawn {cmdline, cwd, env, cols, rows, elevated, legacy_search, plain_env}`, `pty_spawn`, `pty_write`,
  `pty_resize`, `pty_close`, `pty_pid`, `pty_is_elevated`, `pty_query_cwd`, `pty_process_elevated`,
  `process_query_cwd(void* process, ...)` (was `HANDLE`; same type), `pty_broker_main`,
  `pty_test_broker_without_uac`.
- New: `PtyHostConfig {pipe_prefix, exe_display_name, broker_flag}` + `pty_configure(const PtyHostConfig*)`
  (validated; false = nothing changed) and `pty_broker_flag()` (UTF-16, to compare with argv[1]). Defaults:
  pipe prefix `\\.\pipe\zc-pty-`, display name `the program`, flag `--pty-broker`. Call it once at start-up with the
  same values in the app and in its broker (same exe), before `pty_spawn` / `pty_broker_main`.
- `zc/shell.h`: `ShellProfile`, `ShellList`, `ShellKind` (`SHK_CMD`, `SHK_POWERSHELL`, `SHK_PWSH`, `SHK_GIT_BASH`,
  `SHK_WSL`, `SHK_CUSTOM`), `ShellIssue` (`SHELL_ISSUE_NONE / UNQUOTED / TOO_LONG`), `ShellCustom {name, cmdline,
  env}`, `ShellBuildOpts {git_bash_override, customs, custom_count, detect_msystem, env_locations}`,
  `shells_build(list, opts = null)`, `shells_find`, `shells_default(list, preferred_id, fallback_order,
  fallback_count)`, `SHELL_ORDER_GIT_BASH_FIRST`, `shell_command`, `shell_issue_text`, `shell_quote_path`,
  `shell_quote_program`, `shell_env_merge`, `shell_start_dir`, `shell_program_cmdline(exe, args, out, cap,
  comspec_from_env = false)`, `shell_system_exe`, `shell_find_git_bash(out, cap, per_user, env_locations)`,
  `shell_find_pwsh(out, cap, per_user, env_locations)`, `shell_find_on_path`.
  Limits: `SHELL_LIST_MAX` 48, `SHELL_ID_MAX` 80, `SHELL_NAME_MAX` 64, `SHELL_CMDLINE_MAX` 1024, `SHELL_ENV_MAX` 512,
  `SHELL_PATH_MAX` 1024 (= SWT's `CFG_*` values).

## sane-win-term

Settings that keep SWT's exact pipe names, messages and flag — call at the very top of `wWinMain` (before the
`--pty-broker` check, so the broker process uses them too):

```cpp
const PtyHostConfig host = { "\\\\.\\pipe\\sane-term-", "sane-term.exe", "--pty-broker" };
pty_configure(&host);
```

The broker check can stay as it is (`!wcscmp(argv[i], L"--pty-broker")`) or use `pty_broker_flag()`. The broker
still requires the flag to be argv[1] (unchanged). `PtySpawn` fields are SWT's plus two compatibility switches that
stay false.

Shell renames (types / functions / constants; behaviour unchanged):

| SWT | zc/shell.h |
|---|---|
| `Profile`, `ProfileList`, `ProfileKind`, `ProfileIssue` | `ShellProfile`, `ShellList`, `ShellKind`, `ShellIssue` |
| `PROF_CMD` ... `PROF_CUSTOM` | `SHK_CMD` ... `SHK_CUSTOM` |
| `PROF_ISSUE_NONE / UNQUOTED / TOO_LONG` | `SHELL_ISSUE_NONE / UNQUOTED / TOO_LONG` |
| `PROFILE_MAX` | `SHELL_LIST_MAX` (48) |
| `profiles_build(list, &cfg)` | `shells_build(list, &opts)` with `opts.customs` = the config's custom profiles |
| `profiles_find` | `shells_find` |
| `profiles_default(list, &cfg)` | `shells_default(list, cfg.default_profile)` |
| `profile_command` | `shell_command` |
| `profile_issue_text` | `shell_issue_text` |

`profiles_build` read `Config::customs` directly; the library takes plain `ShellCustom` pointers instead:

```cpp
ShellCustom customs[CUSTOM_PROFILE_MAX];
u32 n = 0;
for (u32 i = 0; i < cfg->custom_count && i < CUSTOM_PROFILE_MAX; ++i)
    customs[n++] = { cfg->customs[i].name, cfg->customs[i].cmdline, cfg->customs[i].env };
ShellBuildOpts opts = {};              // detect_msystem / env_locations stay false: SWT's detection
opts.customs = customs;
opts.custom_count = n;
shells_build(&g_profiles, &opts);
```

Remaining differences for SWT:
- Error text for a code Windows has no message for: `error 0x0000ABCD` (zc/err.h `win32_error_text`) instead of
  `error 43981`. Messages Windows knows are byte-identical.
- The broker pipe's random part comes from `rand_hex` (BCryptGenRandom) instead of RtlGenRandom: same format
  (32 lowercase hex).
- A custom profile whose name is 64 bytes or longer is skipped instead of being cut (SWT's config never holds one:
  `CFG_NAME_MAX` = 64).
- The broker is started with the system directory as its current directory (`lpDirectory` of the "runas"
  `ShellExecuteEx`), not the GUI's: the elevated loader no longer searches the GUI's current directory for DLLs before
  `pty_broker_main` moves to System32. Nothing else changes (the broker already switched to System32 first thing).
- `shell_find_on_path` (and so the `pwsh` profile found on PATH) decides `per_user` on the normalized path
  (`GetFullPathNameW`): a PATH entry like `C:\Program Files\..\Users\me\bin` is now reported per-user instead of
  passing for Program Files. The returned path itself is unchanged. `per_user` is informational only (settings
  page), so no option keeps the old classification.

## multi-acc-ade

ADE had local sessions only (no broker) and a 5-shell list. Options that keep its exact behaviour:

| ADE behaviour | setting |
|---|---|
| `CreateProcessW(nullptr, cmdline)` program search (exe dir, current dir, System32, Windows, every PATH entry incl. relative ones; unquoted paths with spaces tried shortest first) | `PtySpawn::legacy_search = true` |
| no `cwd` = the process's current directory (library default: `%USERPROFILE%`, else System32) | `PtySpawn::legacy_search = true` |
| environment never hardened, also when ADE itself runs elevated | `PtySpawn::plain_env = true` |
| `shells_build(&list, g_config.shell)` (bash.exe override) | `ShellBuildOpts::git_bash_override = g_config.shell` |
| Git Bash `MSYSTEM` = ucrt64 / mingw64 / clangarm64, whichever the install ships (library default: `MINGW64`) | `ShellBuildOpts::detect_msystem = true` |
| cmd from `%ComSpec%` (else `%SystemRoot%\System32\cmd.exe`); powershell / wsl under `%SystemRoot%`; Git: HKLM, HKCU, `%ProgramFiles%`, `%ProgramW6432%`, `%LocalAppData%`; pwsh under `%ProgramFiles%`, else `SearchPathW` over `%PATH%` (relative entries included) | `ShellBuildOpts::env_locations = true` |
| `shells_default(&list)` = Git Bash > PowerShell 7 > Windows PowerShell > cmd > first | `shells_default(&list, nullptr, SHELL_ORDER_GIT_BASH_FIRST, ARRAY_COUNT(SHELL_ORDER_GIT_BASH_FIRST))` |
| `shell_program_cmdline` runs .cmd / .bat through `%ComSpec%` (else `cmd.exe`) | `shell_program_cmdline(exe, args, out, cap, true)` (default: `<System32>\cmd.exe`) |
| `shell_find_git_bash(out, cap)` / `shell_find_pwsh(out, cap)` with the env-var sources (tests only) | `shell_find_git_bash(out, cap, nullptr, true)` / `shell_find_pwsh(out, cap, nullptr, true)` |

```cpp
PtySpawn spec = {};
... // as today
spec.legacy_search = true;
spec.plain_env = true;

ShellBuildOpts opts = {};
opts.git_bash_override = g_config.shell;
opts.detect_msystem = true;
opts.env_locations = true;
shells_build(&s_shells, &opts);
```

ADE needs no `pty_configure` (it never starts a broker) and no `pty_broker_main` (the broker object file is only
linked when the app references it). `shell_env_merge`, `shell_start_dir`, `shell_command`, `shell_quote_path`,
`shells_find` are unchanged.

Remaining differences for ADE:
- `ShellList` / `ShellProfile` are bigger (48 entries, id 80, env 512 bytes; ~81 KB per list): keep lists static
  or on the heap, as ADE already does. `ShellProfile` gains `issue` and `per_user` (always `NONE` / informational
  for built-ins); `ShellKind` gains `SHK_CUSTOM` (ADE passes no customs).
- `shell_command` returns false for a profile with an empty command line (ADE returned true with an empty line).
  Built-ins never have one, so ADE sees no change.
- Detected paths that don't fit the UTF-8 buffer (1024 bytes) are dropped instead of cut (ADE then failed the
  `path_is_file` check anyway).
- Error text for a code Windows has no message for: `error 0x0000ABCD` instead of `error 43981`.
- New, unused by ADE: `PtySpawn::elevated`, `pty_is_elevated`, `pty_process_elevated`, the broker.
- Without `plain_env`, an elevated ADE would now drop `NODE_OPTIONS`, `COR_PROFILER*`, `BASH_ENV`, ... from its
  terminals and set `NoDefaultCurrentDirectoryInExePath=1`; without `legacy_search` a program in ADE's current or exe
  directory is no longer found by bare name, relative program paths (`.\x.exe`, `bin\x`) are refused, and terminals
  without a cwd start in `%USERPROFILE%` (ADE passes `shell_start_dir`'s result, usually `%USERPROFILE%` already).
  Dropping both switches is recommended once ADE is checked against these.
