# Migrating to zc_fs

Area `fs` (`zc_fs`, links `zc_text`, `zc_core` + advapi32 shell32 ole32; shlwapi through `#pragma comment`): file I/O
(read all, atomic write, append, mkdir -p, set-aside of unreadable files), path safety, app folders, file trust.

| zc header | replaces | apps |
|---|---|---|
| `zc/fileio.h` | ADE `config/file_io.{h,cpp}` (all of it); ADE `agent/fsutil.{h,cpp}` `fs_wide`, `fs_error`, `fs_mkdirs`, `fs_write_atomic`; SWT `config/config_file.cpp` `create_temp` / the save path of `config_save` / `set_aside` / the file part of `config_load`; peregrine's ad-hoc `<path>.tmp` writers (below) | ADE, SWT, peregrine |
| `zc/pathsafe.h` | LW `core/pathsafe.{h,cpp}`; SWT `core/pathcheck.{h,cpp}` | LW, SWT |
| `zc/appdirs.h` | peregrine `store_ini_path` (`db/store.cpp`); LW `find_path` (`app/settings.cpp`); SWT `config_default_path` (`config/config_file.cpp`); ADE `exe_dir` / `known_folder` / the portable-ini choice in `paths_init` (`project/paths.cpp`); the SHGetKnownFolderPath sites listed below | all four |
| `zc/filetrust.h` | SWT `config/config_trust.cpp` (`config_portable_ini_ok`) | SWT |

## Public API

- **fileio.h**
  - paths: `path_wide_long` (UTF-8 → UTF-16; `\\?\` form only when a path is too long for the classic API; refuses
    invalid UTF-8), `fs_wide` (ADE: always `\\?\`, no normalization), `path_join`, `path_dir_of`.
  - read: `file_read_all`, `file_read_head`.
  - write: `file_write_all(HANDLE, data, u64)`, `AtomicWriteFlags` (`ATOMIC_CREATE_DIRS`, `ATOMIC_FLUSH`,
    `ATOMIC_WRITE_THROUGH`, `ATOMIC_REPLACE_KEEP_ACL`, `ATOMIC_OVERWRITE_FALLBACK`, `ATOMIC_NO_NORMALIZE`,
    `ATOMIC_NO_RETRY`), `ATOMIC_DEFAULT` (= create dirs + flush + write-through), `file_write_atomic_ex(path, data,
    u64 len, flags, err, cap)`, `file_write_atomic`, `file_append_line`, `file_delete`, `file_mtime_ms`,
    `file_set_mtime_ms`.
  - behaviour change (all apps): a rename that fails with access denied / a sharing or lock violation is retried
    with growing pauses for about 0.5 s (a just-written file is often held for a moment by a virus scanner or the
    search indexer; peregrine's project saves failed ~1 in 40 under load). `ATOMIC_NO_RETRY` fails at once as before.
  - folders: `dir_create_all`; ADE fsutil names `fs_error`, `fs_mkdirs`, `fs_write_atomic`.
  - unreadable files: `file_set_aside` (→ `<path>.bad-<yyyymmdd-hhmmss>[-n]`), `FileLoad`, `FileLoadStatus`
    (`OK`, `MISSING`, `NOT_FILE`, `SET_ASIDE`, `STUCK`), `FileCheckFn`, `file_check_text`, `file_load_or_set_aside`.
- **pathsafe.h**: `path_rel_safe`, `path_abs_safe`, `path_opens_as_program`, `path_plain_document`,
  `path_ok_for_program`, `url_web_safe` (LW);
  `path_check_local`, `path_check_posix`, `path_is_network_form`, `path_may_be_remote`, `path_drive_is_local`,
  `path_dir_ok_nonblocking` (SWT); `path_is_device_name` (the DOS device check both apps had, one copy, now public).
- **appdirs.h**: `exe_path`, `exe_dir`, `KnownFolder` (`KNOWN_ROAMING_APP_DATA`, `KNOWN_LOCAL_APP_DATA`,
  `KNOWN_LOCAL_APP_DATA_LOW`, `KNOWN_DOCUMENTS`, `KNOWN_DESKTOP`, `KNOWN_DOWNLOADS`, `KNOWN_PROFILE`,
  `KNOWN_PROGRAM_FILES`, `KNOWN_PROGRAM_FILES_X86`, `KNOWN_USER_PROGRAM_FILES`; GUIDs defined in the library, no
  uuid.lib), `known_folder`, `app_data_dir(which, app, create, out, cap)`, `AppIniCheckFn`, `AppIniFlags`
  (`APPINI_PORTABLE_ANY`, `APPINI_CREATE_DIR`), `AppIni {path, portable, rejected, why}`, `app_ini_path(dir_name,
  file_name, flags, check, user, out)`, `app_ini_path_at(portable_dir, ...)`.
- **filetrust.h**: `FileTrustFlags` (`FILETRUST_ZONE`, `FILETRUST_FILE_ACL`, `FILETRUST_FOLDER_ACL`, `FILETRUST_ALL`),
  `file_trust_ok(path8, flags, why, cap)`, `filetrust_portable_check` (an `AppIniCheckFn`).

All paths are UTF-8. Apps holding `wchar_t` paths (peregrine, SWT) convert with `utf8_from_wide` (fails rather than
truncates) at the call.

Hardening that applies to every app (no option: nothing depends on the old behaviour):
- A UTF-8 path that is not valid UTF-8 is refused (before: converted with U+FFFD, i.e. a different name).
- Paths too long for the classic Win32 API work (`\\?\` form); paths whose UTF-16 form exceeds 4095 units fail
  cleanly instead of being truncated (ADE's / SWT's old converters truncated: ADE `file_io` acted on a cut path).
- Atomic writes use a random temp name `<path>.<16 hex>.tmp` created with `CREATE_NEW |
  FILE_FLAG_OPEN_REPARSE_POINT` (up to 16 attempts): a file, symlink or hard link planted at the temp name is never
  opened, truncated or followed. Only the name of a temp file left behind by a crash differs from before.
- `fs_wide` refuses invalid UTF-8 too (and leaves `out` = "" on failure), like `path_wide_long`.
- `path_dir_of` gives "" when the path doesn't fit in `cap` (before: the folder of the cut path, i.e. an ancestor).
- `file_read_all` returns null when a `ReadFile` fails (e.g. another process holds an exclusive byte-range lock on
  the file), as documented for unreadable files (before, ADE: whatever was read until the error, often an empty
  buffer, which a caller parsed as empty contents and could save defaults over). A file that shrinks while it is read
  still gives what was read.
- `path_wide_long` gives a long UNC path whose server name starts with `?` or `.` (`\\?x\share\...`) the `\\?\UNC\`
  prefix like any other UNC path (before: it was returned unprefixed, so the long path failed).
- `fs_mkdirs` is a loop instead of a recursion (each level used ~10 KB of stack: a path ~100 levels deep, e.g. from an
  agent tool call, overflowed the stack). Same steps, same error texts.
- `ATOMIC_OVERWRITE_FALLBACK` opens the target with `FILE_FLAG_OPEN_REPARSE_POINT` + `OPEN_ALWAYS` and truncates it
  through the handle (before: `CREATE_ALWAYS`, which followed a symlink at the target — e.g. a directory-type link
  to a file, which the rename can't replace — and overwrote the link's target). A symlink / junction / folder at the
  target is refused with the rename's error; hidden / system files are refused as `CREATE_ALWAYS` +
  `FILE_ATTRIBUTE_NORMAL` refused them. Regular files: same result.
- pathsafe: `path_is_device_name` also ends the base name at ':' (`con:x`, `nul:` are devices; the callers in the
  library already refused ':' in a component, so their results don't change). `path_opens_as_program` counts a
  `{...}` extension (`x.txt.{3050F4D8-...}`: the shell runs it through that COM class) as a program.
  `path_is_network_form` accepts `/` for either separator of `\??\` (`/??/C:/x`), so such paths are never probed.
- filetrust (SWT): the broad principals that must not be able to write the file / folder now also include LOCAL,
  CONSOLE LOGON, NETWORK, BATCH, REMOTE INTERACTIVE, Remote Desktop Users, Power Users, Local account (and
  administrator), This / Other Organization, ALL APPLICATION PACKAGES, RESTRICTED and the domain / machine groups
  Domain Users (the local "None" group), Domain Guests, Domain Computers (RID 513 / 514 / 515); conditional
  (callback) and object allow ACEs are counted like plain ones (before: only `ACCESS_ALLOWED_ACE_TYPE`). The folder
  checked is the part before the last `\` **or** `/` (before: last `\` only, so `C:\a\b/x.ini` checked `C:\a`). With
  `FILETRUST_ZONE` a path whose file name contains ':' or ends in '.' / ' ' is refused ("the path is not a plain file
  name"): the `Zone.Identifier` lookup on such a name missed the stream of the file actually opened. No option keeps
  the old results: a portable ini writable by any of these groups, or named that way, is exactly what the check is for;
  SWT's own paths (`<exe dir>\sane-term.ini`) are unaffected unless the folder really is writable by such a group.

## multi-acc-ade (ADE)

- **`config/file_io.{h,cpp}`**: delete, include `zc/fileio.h`. Same names and signatures (`file_read_all`,
  `file_read_head`, `file_write_atomic`, `file_append_line`, `file_delete`, `file_mtime_ms`, `file_set_mtime_ms`,
  `dir_create_all`, `path_join`, `path_dir_of`). Differences:
  - `file_write_atomic` = `file_write_atomic_ex(ATOMIC_DEFAULT)`: temp `<path>.<tid>.tmp` with `CREATE_ALWAYS` →
    random name with `CREATE_NEW` (above); flush + `MOVEFILE_WRITE_THROUGH` + parent folders as before. A parent
    folder that can't be created now fails before the temp file is tried (the result was false anyway).
  - long / invalid paths: above.
  - `tests/test_config.cpp` `test_file_io` is in `tests/fs/test_fileio.cpp` (+ long-path, flag and set-aside tests).
- **`agent/fsutil.{h,cpp}`**: delete `fs_wide`, `fs_error`, `fs_mkdirs`, `fs_write_atomic` (and `base64_encode`, see
  text.md); include `zc/fileio.h` there. The rest of fsutil (`fs_stat`, `fs_read`, `fs_walk`, text encodings,
  `media_sniff`, ...) stays ADE code. `fs_write_atomic` = `fs_mkdirs(parent)` + `file_write_atomic_ex(ATOMIC_FLUSH |
  ATOMIC_WRITE_THROUGH | ATOMIC_REPLACE_KEEP_ACL | ATOMIC_OVERWRITE_FALLBACK | ATOMIC_NO_NORMALIZE)`: `ReplaceFileW`
  for an existing target (attributes / ACL / owner kept), rename otherwise, overwrite-in-place as the last resort,
  `\\?\` paths without normalization — as before. Differences: the temp name `<path>.ade-tmp-<pid>-<n>` → random
  `.tmp` name (`CREATE_NEW`, reparse points not followed); the in-place fallback now also flushes (ADE didn't); a
  path of 2048+ bytes is an error (`fs_mkdirs` / `fs_write_atomic` used to cut it with `str_copy`). Error texts are
  the same (`fs_error`: "<path>: access denied", ...).
- **`project/paths.cpp`**: delete the static `exe_dir` and `known_folder` (same names as the library's: keeping them
  is a redefinition / overload error) and the two GUIDs. Mapping of `paths_init` without `--data-dir`:

  ```cpp
  app_data_dir(KNOWN_LOCAL_APP_DATA, "multi-acc-ade", false, s->data_dir, PATH_CAP);
  AppIni ini;
  if (app_ini_path("multi-acc-ade", "multi-acc-ade.ini", 0, nullptr, nullptr, &ini))
      path_dir_of(s->config_dir, PATH_CAP, ini.path);     // exe dir when portable, else %APPDATA%\multi-acc-ade
  ```

  Same rule as today (portable only when `<exe dir>\multi-acc-ade.ini` is a regular file — the default; folders not
  created here). Differences: the exe path is no longer limited to `PATH_CAP` UTF-16 units, and the known-folder path
  is converted exactly (ADE's `utf8_from_wide` truncated).
- `hash_fnv1a64`: see text.md.

## sane-win-term (SWT)

- **`core/pathcheck.{h,cpp}`**: delete, include `zc/pathsafe.h`. Same functions, same code; the DOS device check is
  `path_is_device_name`. Differences: `path_may_be_remote` converts with the failing (not truncating) converter: a path
  over 1023 UTF-16 units is "can't tell → remote" without calling `GetFullPathNameW` (before: the cut path was
  checked, with the same drive letter, so the answer is the same in practice). `path_dir_ok_nonblocking` uses core
  `path_is_dir`, which refuses (false) a path that doesn't fit instead of probing a cut one. `tests/test_pathcheck.cpp`
  moved to `tests/fs/test_pathsafe.cpp` (host names `*.invalid` renamed); its `text_clean` part to
  `tests/text/test_text.cpp`.
- **`config/config_trust.cpp`**: delete; `config_portable_ini_ok(wpath, why, cap)` → `utf8_from_wide` +
  `file_trust_ok(path8, FILETRUST_ALL, why, cap)` (or pass `filetrust_portable_check` to `app_ini_path`). Same checks
  in the same order with the same `why` texts ("it was downloaded from the internet (it has a Mark of the Web)",
  "other users can change its folder", ...). A wide path that doesn't convert to UTF-8 (an unpaired surrogate) must be
  treated as untrusted by the caller. Long paths now get the `\\?\` form for the `Zone.Identifier` stream and the
  security query (before: 4096-unit buffers, `_TRUNCATE` → "the path is too long"). `test_config_portable_trust` is
  in `tests/fs/test_appdirs.cpp` (`test_file_trust`).
- **`config/config_file.cpp`**:
  - `config_default_path(out, cap)`:

    ```cpp
    AppIni ini;
    app_ini_path("sane-term", "sane-term.ini", 0, filetrust_portable_check, nullptr, &ini);
    if (ini.rejected) note_add(<"Ignored sane-term.ini next to sane-term.exe: %s. ..." with ini.why>);
    wide_from_utf8(out, cap, ini.path);
    ```

    Same rule: portable only when `<exe dir>\sane-term.ini` exists and is not a folder (the default) and passes the
    trust check; else `%APPDATA%\sane-term\sane-term.ini` (folder not created here; `config_save` creates it). The
    note text stays SWT's. Difference: `out` gets "" instead of a `_TRUNCATE`d path when it doesn't fit.
  - `config_load`: the file part → `file_load_or_set_aside(path8, 1 * MiB, file_check_text, nullptr, &l)`:
    `FILE_LOAD_MISSING` and `FILE_LOAD_NOT_FILE` → return false, no note (first run / a folder in the way);
    `FILE_LOAD_SET_ASIDE` → note "...could not be read (`l.reason`). It was moved to `l.moved_to`..."; `FILE_LOAD_STUCK` →
    remember the path in `s_no_save` + the "not saved until sane-term restarts" note; `FILE_LOAD_OK` →
    `config_parse(c, l.data, l.len)`, `free(l.data)`. The reasons are SWT's strings: "error %lu opening it", "can't get
    its size", "larger than 1 MiB", "out of memory", "read error", "not a UTF-8 text file". The set-aside name,
    local-time stamp, `-2`..`-9` suffixes and never-replace rule are unchanged. Difference: the file is read in a loop
    instead of one `ReadFile` (same result for files up to 1 MiB).
  - `config_save`: keep the `s_no_save` check and `config_write`; the file part → `file_write_atomic_ex(path8,
    text.data, text.count, ATOMIC_DEFAULT, nullptr, 0)` (parent folders, random `<path>.<16 hex>.tmp` with
    `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT`, flush, `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`: the
    same steps and the same temp-name format; the random bits now come from BCryptGenRandom instead of `rand_s`).
    `test_config_save_temp`'s planted-temp checks are in `tests/fs/test_fileio.cpp`.
- Known folders: `app/main_gui.cpp` (`FOLDERID_Profile` GUID) → `known_folder(KNOWN_PROFILE, ...)`;
  `shell/detect.cpp` `SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, ...)` → `known_folder(KNOWN_..., ...)`.
- `core/textclean`: see text.md.

## lw-github-gui (LW)

- **`core/pathsafe.{h,cpp}`**: delete, include `zc/pathsafe.h`. Identical to LW as of its commit 34ceb4a (same
  logic, the library's helper names): `path_rel_safe`, `path_abs_safe`, `path_opens_as_program` (extended
  extension list incl. sh / bash / zsh / csh / ahk / au3 / wsb / vsto / vsix / legacy Office / slk / iqy / one /
  diagpkg / pyzw / pyo ..., `"{CLSID}"` extensions), `path_plain_document`, `path_ok_for_program`, `url_web_safe`;
  shlwapi is linked by the library's `#pragma comment`. `path_opens_as_program` converts with core
  `wide_from_utf8`, which is LW's exact `core/file.h` converter. The pathsafe part of `tests/test_security.cpp`
  (`test_sec_rel_paths`, `test_sec_abs_paths`, `test_sec_open_types`, `test_sec_urls`) and all of
  `tests/test_security_open.cpp` (`test_sec_open_types_more`, `test_sec_plain_document`,
  `test_sec_template_program`) are in `tests/fs/test_pathsafe.cpp`.
- **`app/settings.cpp` `find_path`** (no override):

  ```cpp
  AppIni ini;
  if (app_ini_path("lw-gh-gui", "lw-gh-gui.ini", APPINI_PORTABLE_ANY | APPINI_CREATE_DIR, nullptr, nullptr, &ini))
      str_copy(s_path, sizeof(s_path), ini.path);
  ```

  `APPINI_PORTABLE_ANY`: LW tests `GetFileAttributesW != INVALID` (a folder named `lw-gh-gui.ini` counts too);
  `APPINI_CREATE_DIR`: LW creates `%APPDATA%\lw-gh-gui`. The `--settings` override stays LW code. Differences: the exe
  path is no longer cut at `MAX_PATH`; when `%APPDATA%` is unknown LW used to keep the (missing) exe-dir path as the
  save location — `app_ini_path` returns false with `path = ""`; to keep the old fallback, use
  `exe_dir` + `path_join` in that case.
- Known folders: `settings.cpp` `FOLDERID_Documents` → `known_folder(KNOWN_DOCUMENTS, ...)`; `app/external.cpp`
  `FOLDERID_UserProgramFiles` / `FOLDERID_ProgramFiles` → `KNOWN_USER_PROGRAM_FILES` / `KNOWN_PROGRAM_FILES` (no
  uuid.lib / `FOLDERID_*` symbols needed).

## peregrine-decomp

- **`db/store.cpp` `store_ini_path(out, cap)`**:

  ```cpp
  AppIni ini;
  app_ini_path("peregrine", "peregrine.ini", APPINI_PORTABLE_ANY, nullptr, nullptr, &ini);
  wide_from_utf8(out, cap, ini.path);
  ```

  `APPINI_PORTABLE_ANY` reproduces the `GetFileAttributesW != INVALID` test; the `%APPDATA%\peregrine` folder is not
  created (as today); `""` when `%APPDATA%` is unknown (as today). Difference: no `MAX_PATH` cut of the exe path.
  `store.cpp:52` `FOLDERID_LocalAppData` → `known_folder(KNOWN_LOCAL_APP_DATA, ...)`; `app/views.cpp:617`
  `FOLDERID_Desktop` → `known_folder(KNOWN_DESKTOP, ...)`.
- **Ad-hoc atomic writes** — all write a fixed `<path>.tmp` with `CREATE_ALWAYS` (a planted link at that name is
  followed and its target truncated; two writers share one temp) and rename it. Replace each with
  `file_write_atomic_ex` and these flags to keep the current durability:

  | site | today | flags |
  |---|---|---|
  | `db/an_cache.cpp:796` (`.pgcache`) | no flush, `MOVEFILE_WRITE_THROUGH`, `store_make_dir` first | `ATOMIC_WRITE_THROUGH` (keep `store_make_dir`) |
  | `db/pgdb.cpp:232` (`db_save`) | `FlushFileBuffers` (its `write_file`), `MOVEFILE_WRITE_THROUGH`, `store_make_dir` first | `ATOMIC_FLUSH \| ATOMIC_WRITE_THROUGH` |
  | `db/project.cpp:439` | no flush, `MOVEFILE_WRITE_THROUGH` | `ATOMIC_WRITE_THROUGH` |
  | `diff/corpus.cpp:101` (`corpus_save`, several writes) | no flush, plain `MOVEFILE_REPLACE_EXISTING` | `0` (build one buffer first) |
  | `export/common.cpp:46` (`out_save`) | no flush, plain rename | `0` |
  | `export/grow.cpp:780`, `export/patch.cpp:369` | no flush, plain rename | `0` |
  | `types/archive.cpp:93` (`types_save`) | no flush, plain rename | `0` |

  The error texts of those functions stay peregrine's (pass `err` to get "<path>: <reason>" instead). Peregrine's
  paths there are `wchar_t` (MAX_PATH-ish buffers, `_TRUNCATE` / `swprintf`): convert to UTF-8 at the call.
