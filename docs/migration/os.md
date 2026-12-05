# Migrating to zc_os

Area `os` (`zc_os`, links `zc_core` + advapi32 shell32 ole32 bcrypt dbghelp): child processes, shell open, crypto
(BCrypt), jobs / threads, crash reporter, process hardening. Sources: lw-github-gui (LW: `src/core/proc.*`,
`src/app/external.cpp`), multi-acc-ade (ADE: `src/agent/proc.*`, `ShellExecuteW` call sites), peregrine-decomp
(PG: `src/core/bcrypt_util.*`, `jobs.*`, `crash.*`, the inline compiler runner in `src/export/crecompile.cpp`),
sane-win-term (SWT: `src/app/hardening.*`).

| zc header | replaces | apps |
|---|---|---|
| `zc/proc.h` | LW `core/proc.h`, ADE `agent/proc.h`, PG inline `CreateProcessW` + pipe loop | LW, ADE, PG |
| `zc/shellopen.h` | LW `shell_open` (was in `core/proc.h`) + the generic half of `app/external.cpp`; ADE `ShellExecuteW` sites | LW, ADE |
| `zc/crypto.h` | PG `core/bcrypt_util.h` | PG (ADE / PG for SHA-256) |
| `zc/jobs.h` | PG `core/jobs.h` | PG |
| `zc/crash.h` | PG `core/crash.h` | PG |
| `zc/harden.h` | SWT `app/hardening.h` | SWT |

Tests that moved here (`tests/os/*.cpp`): LW `tests/test_proc.cpp` (git-based cases now use this exe as the child),
ADE `tests/test_proc.cpp` (ping replaced by this exe's `--zc-os-sleep`), PG `tests/test_crash.cpp` (child mode is
`--zc-os-crash`), plus new crypto / jobs / hardening / shellopen tests.

## zc/proc.h — one module, three origins

Design: ADE's async core (`Proc`, `proc_spawn`, `proc_wait`, `proc_wait_output`, `proc_take`, `proc_write`,
`proc_close_stdin`, `proc_kill`, `proc_close`, `OutCap`, `ProcStream`) with LW's `proc_run` built on it (it installs
its own reader callbacks, a stdin writer thread and LW's poll / teardown sequence), and LW's detached spawn.
`ProcOpts` is the union of both apps' fields; zero-initialized fields keep each function's documented default.

Name mapping (same names where possible):

| app name | zc |
|---|---|
| LW `proc_run`, `ProcResult`, `proc_result_free`, `PROC_STDERR_KEEP`, `proc_append_capped`, `proc_quote_arg` | same |
| LW `proc_spawn(const ProcOpts*, char*, u32)` (detached) | `proc_spawn_detached`; the 3-argument `proc_spawn` overload forwards to it, so LW code compiles unchanged |
| LW `proc_find_exe(name, out, cap)` (safe search) | same (inline: `proc_find_exe_ex(name, PROC_SEARCH_SAFE, nullptr, ...)`) |
| ADE `proc_find_exe(name, bin_dir, out, cap)` (SearchPathW) | same 4-argument overload (`PROC_SEARCH_PATH`) |
| ADE `cmdline_arg` | same (one quoting algorithm, templated over UTF-8 / UTF-16 with `proc_quote_arg`) |
| LW `ProcOpts.on_stderr` | anonymous union with ADE's `on_err`: same field, both names compile |
| ADE `ProcFlags` `PROC_STDIN_PIPE`, `PROC_STDERR_SEPARATE`, `PROC_NO_CAPTURE` | same values |
| LW `shell_open` | moved to `zc/shellopen.h`; `zc/proc.h` includes it |

New `ProcOpts` fields / flags: `cmdline` + `exe` may be combined (exe = lpApplicationName, cmdline as is),
`bin_dir`, `search` (`PROC_SEARCH_SAFE` default / `PROC_SEARCH_PATH` / `PROC_SEARCH_LEGACY` / `PROC_SEARCH_SYSTEM`), `stdout_keep`,
`stderr_keep`, flags `PROC_STDERR_MERGED` (proc_run), `PROC_BREAKAWAY_OK`, `PROC_JOB_OPTIONAL`, `PROC_NO_JOB`,
`PROC_KEEP_HEAD`. Defaults are the hardened choices: safe program search, job required, no breakaway.

Changes for every app (security fixes, no option):

| before | now | if you need the old result |
|---|---|---|
| `exe` + `args` naming a `.bat` / `.cmd` (`PROC_SEARCH_PATH` / `PROC_SEARCH_LEGACY`): arguments quoted for the CRT only, so cmd.exe, which re-parses a batch file's command line, ran `x&calc` as a second command, broke out of quotes at `\"` and expanded `%VAR%` / `!VAR!` | started as `%SystemRoot%\System32\cmd.exe /s /c "<line>"` (`/s` strips exactly the outer quote pair; the implicit `cmd /c` of CreateProcessW strips the first and last quote of a line that starts with one, which moved an operator out of its quotes whenever the batch path was quoted). The batch path is always quoted; an argument with `& \| < > ^ ( )` is always quoted; one with `"`, `%`, `!`, CR or LF (in an argument or the batch path) is refused (`... can't be passed to a batch file ...`, nothing started). Trailing dots / spaces (`x.cmd.`) count as a batch file. `.exe` programs and prebuilt `cmdline`s are unchanged | build `cmdline` yourself (escaped for cmd.exe, e.g. through `cmd.exe /d /c`) |
| an `env` override that couldn't be converted (out of memory) was skipped: the inherited value (a secret the override removed) reached the child | the spawn fails (`out of memory`) | — |
| `PROC_SEARCH_PATH` / `PROC_SEARCH_LEGACY` lookups (`SearchPathW`) reported a directory as the program (`..`, `.`, a folder on PATH named like the tool) | only files are found ("<name> not found") | — |
| `proc_run` with `stdout_keep` and `max_stdout`: the limit compared the kept bytes (at most `stdout_keep`), so it never triggered | the limit counts every stdout byte read, as documented | — |

### lw-github-gui

Delete `src/core/proc.{h,cpp}`; include `zc/proc.h`. In `git/run.cpp` and `gh/run.cpp` (the `proc_run` call sites)
add `o.flags |= PROC_BREAKAWAY_OK | PROC_JOB_OPTIONAL;`. `external.cpp` keeps working through the `proc_spawn`
overload; `is_console_exe`, `explore`, the `SHOpenFolderAndSelectItems` branch and `ext_split_command` can become
`shell_exe_is_console`, `shell_explore`, `shell_select_in_folder` and the library's `ext_split_command` (the
`path_abs_safe` / `url_web_safe` / `path_opens_as_program` checks stay in LW or come from area fs: zc_os never
validates).

| LW behaviour | zc default | keep LW behaviour with |
|---|---|---|
| job: `KILL_ON_JOB_CLOSE \| BREAKAWAY_OK` (git fsmonitor daemons may leave the tree) | no breakaway | `PROC_BREAKAWAY_OK` |
| job create / assign failure ignored, child runs | spawn fails, child terminated | `PROC_JOB_OPTIONAL` |
| assign failure kept the job handle, so cancel / timeout called `TerminateJobObject` on an empty job and the child survived | with `PROC_JOB_OPTIONAL` the job is dropped and kill uses `TerminateProcess` | (bug fix, no option) |
| stdout reader stops reading once `max_stdout` is passed | keeps draining the pipe (dropping bytes) until the tree is killed; result identical (`out_limited`, same bytes kept, same message) | — |
| stderr always separate in `ProcResult.err` | same (`PROC_STDERR_MERGED` to merge) | — |
| no stdin data: a pipe closed at once | same | — |
| env: `NAME=` removes, last entry per name wins, `_wcsnicmp` names | same, names compared with `CompareStringOrdinal` (also non-ASCII case folding); an entry without `=` is now ignored (LW removed the variable) | — |
| `cwd = ""` passed as an empty directory (CreateProcess failed) | `""` = inherit | — |
| error texts `CreateProcess failed (error N)`, `CreatePipe failed (error N)`, `attribute list failed` | `can't start process: <system message> (N)`, `CreatePipe failed (N)`, `process attribute setup failed`; `"<exe> not found"`, the batch-file refusal, `cancelled`, `timed out after N ms`, `output larger than N bytes` are unchanged | — |
| PATH candidates built with `swprintf` into `MAX_PATH*2` (a long candidate was checked truncated) | over-long candidates are skipped; PATH read into a heap buffer | — |
| `proc_find_exe` accepted `X:name` style names as a PATH-relative name | names with `:` must be absolute paths | — |
| pipe buffer: system default | 64 KiB (ADE's) | — |
| reader chunk 16 KiB on the reader's stack | 16 KiB heap buffer per stream | — |

`NoDefaultCurrentDirectoryInExePath=1` (all apps): `proc_spawn` / `proc_run` children get it in their environment
unless it is already set or named in `env` (ADE's hardening: cmd.exe, SearchPath and Node in the child then don't run
a program planted in its working directory for a bare command name, e.g. `git` inside a repository). LW / peregrine
children didn't get it; `PROC_CWD_EXE_SEARCH` (flag) leaves it out. Detached spawns never get it (an editor
outlives us; its own terminals keep the user's settings).

Detached spawn (`proc_spawn` 3-arg): unchanged (no job, `CREATE_NEW_PROCESS_GROUP`, no inheritance, same search).

### multi-acc-ade

Delete `src/agent/proc.{h,cpp}`; include `zc/proc.h`. `Proc`, `ProcStream.thread` (used by `client_stdio.cpp` for
`RegisterWaitForSingleObject`), `OutCap` and all functions keep their names and semantics. To keep today's program
lookup exactly, set at every `proc_spawn(Proc*, ...)` call site (harness_auto, harness_detect, acp_client,
tools_grep, tools_shell, tool_status, client_stdio, env_info, worktrees):

```cpp
o.search = PROC_SEARCH_SYSTEM;     // Windows' search minus the current directory, as ADE does since its security review
```

ADE's security-review additions are in the library with the same names: `cmdline_arg_cmd` (quoting for a line
cmd.exe parses), `proc_job_runs_any` (programs running in a Proc's job), the bare-name lookup without the current
directory (`PROC_SEARCH_SYSTEM`; same "can't start process: the program of "..." wasn't found" error) and
`NoDefaultCurrentDirectoryInExePath=1` in every child's environment (now the default for every app, below).

| ADE behaviour | zc default | keep ADE behaviour with |
|---|---|---|
| a bare `.exe` / `.com` name: exe dir, System32, Windows, absolute PATH entries (never the current dir); anything else to `CreateProcessW(nullptr, cmdline)` (`.cmd` / `.bat` through cmd.exe) | the cmdline's first token is resolved like LW (absolute PATH dirs, `.exe` / `.com` only, never the current dir) and passed as lpApplicationName | `search = PROC_SEARCH_SYSTEM` (`PROC_SEARCH_LEGACY`: Windows' search including the current directory) |
| job: `KILL_ON_JOB_CLOSE`, setup / assign failure = spawn error | same | — |
| env overrides appended after the inherited block, duplicates kept, `NAME=` sets an empty value | one entry per name (last wins), `NAME=` removes the variable | — |
| `path_prepend` with an overriding `PATH=` in `env`: two PATH entries | prepended to the overriding value | — |
| `proc_find_exe(name, bin_dir)`: 128-char name / 1024-char path buffers | `PATH_CAP` buffers, same SearchPathW calls | — |
| reader buffer 8 KiB on the reader stack | 16 KiB heap buffer (callbacks get up to 16 KiB per call; more stack left for them) | — |
| spawn error text | same (`can't start process: <message> (N)`), plus `"<program> not found"` when the safe search is used | — |

`ShellExecuteW(..., L"open", ...)` sites: `ui_open_path`, `md_open_url`, `changes_panel.cpp`,
`projects_panel_menu.cpp` → `shell_open(path)`; `chatgpt_open_browser` → `shell_open_ex(url, SHELL_OPEN_WIPE, err,
cap)` (zeroes the UTF-16 copy as before; no 16384-char limit). The callers' own checks (`md_open_url`'s https-only
filter) stay in ADE.

### peregrine-decomp (crecompile.cpp compiler runner)

Optional: the inline `CreateProcessW` + `PeekNamedPipe` loop maps to

```cpp
ProcOpts o = {};
o.exe = compiler_path_utf8;          // spec->path
o.cmdline = cmd_utf8;                // the same command line, converted with utf8_from_wide
o.flags = PROC_STDERR_MERGED | PROC_KEEP_HEAD | PROC_NO_JOB;
o.stdout_keep = 65536;               // first 64 KiB, the rest read and dropped
o.timeout_ms = 15000;
ProcResult r; proc_run(&o, &r);      // r.timed_out / r.exit_code / r.out as before
```

Differences: stdin is an empty pipe instead of `INVALID_HANDLE_VALUE`; only the pipe handles are inherited (PG
passed every inheritable handle); reader threads instead of polling; after exit, waits up to 3 s for grandchildren
holding the pipe. Drop `PROC_NO_JOB` to also kill the compiler's children on timeout.

## zc/shellopen.h

`shell_open` (LW / ADE: `ShellExecuteW "open"`, `SW_SHOWNORMAL`), `shell_open_ex(target, flags, err, cap)` with
`SHELL_OPEN_WIPE` / `SHELL_OPEN_BACKSLASHES` / `SHELL_OPEN_EXPLORE`, `shell_explore` (LW `explore`),
`shell_select_in_folder(path, err, cap)` (LW `ext_show_in_explorer` minus `check_path`; same error texts),
`shell_exe_is_console` (LW `is_console_exe`, takes a full path), `ext_split_command` (LW, same signature and
results). Nothing here validates: callers pass input already checked (area fs path / URL checks).
Differences: UTF-16 copies are heap-allocated (LW's 4096 / 2048-char fixed buffers in `ext_split_command` and
`MAX_PATH*4` in `explore` are gone; `ext_split_command` is now thread-safe — it used a static buffer);
`shell_select_in_folder` initializes COM (balanced) if the calling thread hadn't.

## zc/crypto.h (peregrine)

`bcrypt_util.h` → `zc/crypto.h`, API unchanged (`bcr_hash*`, `BcrHash`, `bcr_hmac`, `bcr_hex`, `bcr_aes_*`,
`BcrAesMode`, `bcr_pkcs7_unpad`). New: `bcr_sha256(p, n, digest)`, `bcr_sha256_hex(p, n, out[65])`,
`BCR_SHA256_SIZE`. PG's `db.h sha256(data, size, out)` and ADE's `oauth_sha256` / checkpoint `sha256` can map to
`bcr_sha256` (named with the prefix to avoid colliding with those). The `#pragma comment(lib, "bcrypt.lib")` is
gone (CMake links bcrypt).

## zc/jobs.h (peregrine)

`core/jobs.h` → `zc/jobs.h`, API unchanged. The two peregrine dependencies became hooks, set once at start-up:

```cpp
JobsConfig jc = {};
jc.concurrency_limit = ram_budget_analysis_threads;   // was hard-wired in job_start / job_threads
#ifdef PG_CRASH_REPORT
jc.thread_init = crash_thread_init;                    // was crash_thread_init(L"job-worker") in worker_main
#endif
jc.disable_env_var = "PG_NO_JOBS";                     // was hard-wired
jobs_configure(&jc);
```

Defaults: no limit, nothing on new workers (`worker_name` defaults to `L"job-worker"`), no disable variable.
`job_start_raw` / `job_threads_raw` ignore the limit as before. New: `thread_start(fn, arg, name, stack)`,
`thread_join`, `thread_set_name`.

## zc/crash.h (peregrine)

`core/crash.h` → `zc/crash.h`; `crash_init`, `CrashConfig {dir, app_name, show_dialog, write_minidump}`,
`crash_set_show_dialog`, `crash_shutdown`, `crash_thread_init`, `crash_breadcrumb_always`,
`crash_context_set_always`, `crash_dir` unchanged. New: `crash_last_report()`. Settings that keep peregrine's report
byte-for-byte (GUI shown; CLI: `app_name = "peregrine-cli"`, `show_dialog = false`):

```cpp
CrashConfig c = {};
c.app_name = "peregrine";
c.show_dialog = true;
c.write_minidump = true;
c.report_title = "PEREGRINE CRASH REPORT";
c.display_name = "Peregrine";
c.dialog_title = "Peregrine Debug Crash Report";
c.local_dir_name = L"peregrine";                // %LOCALAPPDATA%\peregrine\crashes, %TEMP%\peregrine-crashes
c.dir_env_var = L"PEREGRINE_CRASH_DIR";
c.no_dialog_env_var = L"PEREGRINE_NO_CRASH_DIALOG";
c.disasm = pg_crash_disasm;                     // Zydis, below
c.header_extra = pg_crash_ram_line;             // "RAM budget:     limit=%u GiB%s\n"
crash_init(&c);
```

The Zydis block of `write_disasm_at_rip` becomes the app's hook (the loop over 6 instructions, the hex column and
the `=>` marker stay in the library):

```cpp
static u32 pg_crash_disasm(const u8* bytes, u32 len, u64 addr, char* out, u32 cap) {
    ZydisDecoder dec; ZydisFormatter fmt;
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatterInit(&fmt, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisDecodedInstruction insn; ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT_VISIBLE]; ZydisDecoderContext dctx;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, &dctx, bytes, len, &insn))) return 0;
    if (insn.operand_count_visible &&
        !ZYAN_SUCCESS(ZydisDecoderDecodeOperands(&dec, &dctx, &insn, ops, insn.operand_count_visible))) return 0;
    if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&fmt, &insn, ops, insn.operand_count_visible, out, cap, addr, nullptr)))
        snprintf(out, cap, "?");
    return insn.length;
}
static void pg_crash_ram_line(char* out, u32 cap) {
    snprintf(out, cap, "RAM budget:     limit=%u GiB%s\n", ram_budget_get_gb(), ram_budget_sys_low_ram() ? " (low-RAM guard active)" : "");
}
```

| peregrine behaviour | zc default | keep with |
|---|---|---|
| title `PEREGRINE CRASH REPORT` | `CRASH REPORT` | `report_title` |
| app name fallback `peregrine` | `app` | `app_name` (always set by PG) |
| `PEREGRINE_CRASH_DIR`, `PEREGRINE_NO_CRASH_DIALOG` | no variables | `dir_env_var`, `no_dialog_env_var` |
| `%LOCALAPPDATA%\peregrine\crashes`, `%TEMP%\peregrine-crashes` (also for `peregrine-cli`) | `<app_name>` in both | `local_dir_name = L"peregrine"` |
| dialog "Peregrine encountered a fatal crash", caption "Peregrine Debug Crash Report" | `<display_name> ...`, "`<display_name>` Crash Report" | `display_name`, `dialog_title` |
| Zydis disassembly at RIP | hex dump of 16 bytes `(no disassembler)` | `disasm` hook |
| `RAM budget:` header line | none | `header_extra` hook |
| macros on with `PG_CRASH_REPORT` | on with `ZC_CRASH_REPORT` | add `ZC_CRASH_REPORT` next to `PG_CRASH_REPORT` in CMake |
| display strings (command line, assert / invalid-parameter text, thread names, paths in the banner) dropped when too long | truncated | — |
| `crash_breadcrumb_always` unchecked format | `PRINTF_FMT` checked (a mismatched argument is now a compile warning) | — |
| user32 loaded with the default search | `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` (normally already loaded) | — |
| report files (.txt, .dmp, latest.txt) inherit the folder's permissions (`<exe_dir>\crashes` is often readable by every local user; the minidump holds memory, the report the command line) | protected DACL: this user, SYSTEM, Administrators only (falls back to the folder's permissions when the volume refuses a DACL) | `shared_files = true` |
| `.dmp` opened with `CREATE_ALWAYS` (overwrote / followed an existing file of that name) | `CREATE_NEW` like the `.txt` (an existing file: no dump) | — |
| `crash_context_set_always` with a key over 31 bytes: compared untruncated with the stored (truncated) key, so every set took a new slot (table filled, stale values reported, never removed) | keys compare as stored (first 31 bytes) | — |

Hooks run on the writer thread inside the crash and are SEH-guarded. With `/guard:cf`, a call through a null /
invalid function pointer is a CFG fail-fast (0xC0000409) that no unhandled-exception filter sees (no report) — same
as in peregrine if it enables CFG.

## zc/harden.h (sane-win-term)

`app/hardening.h` → `zc/harden.h`; `harden_dll_search()` unchanged, `harden_process()` with no argument applies
exactly SWT's set (`HARDEN_DEFAULT` = image-load policy {no remote, no low-label, prefer System32}, extension points
off, process DACL, thread DACL via the TLS callback). Each piece is a flag (`HARDEN_NO_REMOTE_IMAGES`,
`HARDEN_NO_LOW_LABEL_IMAGES`, `HARDEN_PREFER_SYSTEM32`, `HARDEN_NO_EXTENSION_POINTS`, `HARDEN_PROCESS_DACL`,
`HARDEN_THREAD_DACL`) for apps that want a subset. New: `harden_tls_thread_count()` (tests).

Static-library linking: the TLS callback (`.CRT$XLB`, now `zc_harden_tls_callback`, was `st_harden_tls`) and the
`/INCLUDE:_tls_used` / `/INCLUDE:zc_harden_tls_callback` directives live in `harden.obj` with `harden_process`, so
calling `harden_process` links the callback; `tests/os/test_harden.cpp` checks in a child process that new threads
get the restricted DACL. Delete SWT's `hardening.cpp` (keeping both would run two callbacks).
