# Migrating to zc_core

Mechanical for every app: delete `src/core/<x>.{h,cpp}` for each module below, replace `#include "core/<x>.h"` with
`#include "zc/<x>.h"`, link `zc_core` (or `zcomms`). Names and signatures are unchanged unless listed here.

| zc header | replaces | apps |
|---|---|---|
| `zc/types.h` | `core/types.h` | all four |
| `zc/vec.h` | `core/vec.h` | all four |
| `zc/arena.h` | `core/arena.{h,cpp}` | peregrine, ADE, LW (byte-identical) |
| `zc/hashmap.h` | `core/hashmap.{h,cpp}` (`HashMap`, `hm_*`, `hash64`, `hash64_str`) | peregrine, LW (LW's seeded version, below) |
| `zc/strpool.h` | `core/strpool.{h,cpp}` | peregrine, LW (identical), ADE (38-line variant) |
| `zc/sort.h` | `core/sort.{h,cpp}` | peregrine, LW (identical) |
| `zc/timer.h` | `core/timer.{h,cpp}` | all four |
| `zc/json.h` | `core/json.{h,cpp}` (+ `buf_append`, `buf_printf`) | peregrine, ADE, LW (identical .cpp) |
| `zc/str.h` | `core/str.{h,cpp}` (ADE, SWT); the converters in `core/file.h` (peregrine, LW) | all four |
| `zc/file.h` | `core/file.{h,cpp}` (`MappedFile`, `file_map`, `file_unmap`) | peregrine, LW (identical) |
| `zc/err.h` | new: `win32_error_text`, `err_set`, `err_set_win32` (replaces per-file FormatMessageW helpers) | — |
| `zc/rand.h` | new: `rand_bytes`, `rand_u64`, `rand_hex` (replaces 8 ad-hoc BCryptGenRandom / RtlGenRandom / rand_s sites) | — |
| `zc/test.h` (`zc_test`) | `tests/test.h` + runner | all four (optional) |

## Differences per module

### types.h
- `Rva` / `RVA_NONE` are not in the library (PE-specific): **peregrine** keeps them in its own header (e.g. a
  `core/types.h` that is just `#include "zc/types.h"` + the two lines).
- Union of all four copies: `TARGET_AVX2`, `FORCE_INLINE`, `PRINTF_FMT` (was LW only), `KiB/MiB/GiB`, `PATH_CAP`
  (was ADE only). Nothing changes meaning.

### vec.h
- Union: peregrine/LW's `vec_push(v, x)` (fast path + zeroing struct padding before the copy) and `vec_unique`,
  plus ADE/SWT's `vec_append`. **ADE / SWT**: `vec_push(v, x)` now also zeroes padding bytes of padded structs
  before assigning — no visible change (values identical), only deterministic padding.

### hashmap.h
- LW's version (as of its commit 34ceb4a): the slot function mixes the key with a per-process seed (`mix64` of
  QueryPerformanceCounter, process id, a stack address and GetTickCount64; function-local static, so maps used by
  static initializers work too). Hash-flooding hardening: keys a hostile input chose offline (hashes of names / shas)
  can no longer be precomputed to pile into one probe run. **peregrine** (fixed multiplicative slot): the slot order
  inside `keys` / `vals` now differs per process; `hm_put` / `hm_get` / `hm_remove` results are unchanged and no app
  iterates the storage outside `hashmap.cpp`, so there is no visible change. `hash64` / `hash64_str` are unchanged
  (unseeded, stable across runs).

### timer.h
- peregrine/LW API: `timer_ticks()`, `timer_tick_seconds()`, inline `timer_now()`. **ADE / SWT** used only
  `timer_now()` — same meaning (seconds from QueryPerformanceCounter).

### strpool.h
- peregrine/LW version (`strpool_init`, `strpool_intern`, `strpool_assign`, the `interned` map).
- **ADE**: its variant rejected NUL-terminated strings ≥ 0xFFFFFFF0 bytes; the library cuts strlen'd strings at
  `max_len` (default 16 MiB − 1, peregrine/LW behaviour). To keep ADE's behaviour exactly set
  `pool.max_len = 0xFFFFFFEF` after zero-initialising / `strpool_free` (`Transcript` in `llm/transcript.cpp`).
  `strpool_get(p, 0)` returns `""` in both versions.

### json.h
- Identical. `buf_printf` carries `PRINTF_FMT(2, 3)` (was LW only): peregrine / ADE may see new *compile-time*
  format warnings — no run-time change.

### str.h — UTF-8 ⇄ UTF-16 converters (the one rename)
Two behaviours existed under the same names:

| | peregrine / LW (`core/file.h`) | ADE / SWT (`core/str.h`) | library |
|---|---|---|---|
| doesn't fit | returns 0, out = "" | truncates at a code point boundary, returns the cut length | `utf8_from_wide` / `wide_from_utf8` = **fail** (peregrine/LW semantics); `utf8_from_wide_trunc` / `wide_from_utf8_trunc` = truncate (ADE/SWT semantics) |

- **peregrine, LW**: no change (`#include "core/file.h"` → `"zc/file.h"`, which includes `zc/str.h`).
- **ADE (97 call sites), SWT (37)**: to keep behaviour exactly, rename calls to `utf8_from_wide_trunc` /
  `wide_from_utf8_trunc` (`sed -i 's/\butf8_from_wide(/utf8_from_wide_trunc(/; s/\bwide_from_utf8(/wide_from_utf8_trunc(/'`).
  Call sites that convert *paths* are better off with the plain (failing) names — review case by case later.
- New: `wide_dup` / `utf8_dup` (heap, replaces LW `proc.cpp`, ADE `agent/proc.cpp`, `net/http.cpp` `wide_dup`
  copies), `str_copy_n` (LW `text_copy`).

### str.h — the rest (SWT version)
- **SWT**: identical except `path_is_dir` / `path_is_file` (below).
- **ADE** gains `path_is_network`, `path_is_absolute` and SWT's `str_expand_env`. Difference: when the input or
  the expanded result doesn't fit (> 2047 UTF-16 units in, or more than `cap` bytes out) ADE returned a truncated
  string and `true`; the library returns `false` and `""`. Only reachable with over-long inputs.
- `path_is_dir` / `path_is_file` (ADE, SWT): converted the path through a truncating 1024-unit buffer, so a path
  longer than that probed a *different* (cut) path. The library uses a `PATH_CAP` (2048) buffer and the failing
  converter: paths of 1024..2047 units now work, longer ones return false instead of probing a cut path.

### file.h
- `file_map` / `file_unmap` unchanged. The converters moved to `zc/str.h` (same semantics, see above).

### test.h (optional)
- Same `TEST` / `CHECK` / `CHECKF` / `TestReg` as all four apps. `g_checks` / `g_failures` are `std::atomic<u32>`
  (LW) and `check_failed` has `PRINTF_FMT` (LW). Runner: `[filter...] [-v] [-l] [-k]`, case-insensitive
  substring filters (ADE/SWT style), temp folder `%TEMP%\<test_set_name>-<pid>` removed on success (ADE).
  `TEST_EARLY(fn)` routes helper-child flags (e.g. `--broker`) before tests run.
- App-specific helpers stay in the apps (`test_cred_prefix`, `test_data_path`, LW git fixtures, peregrine fuzz /
  PDB helpers); LW's per-test child-process parallel runner (`-j`) and peregrine's `s_tests[]` table are not in the
  library runner — those apps can keep their own `main` and use only the header + registry.

## Hardening (security review)

Fixes that change behaviour only for malformed input or misuse; no option keeps the old behaviour (nothing relied
on it):

- **json.h**: `json_get` compares whole keys: a key containing `\u0000` (`"a\u0000b"`) no longer matches `"a"`.
  `JsonNode` gained `klen` (key length; the struct stays 40 bytes). `json_key` returns `""` for an out-of-range node.
  `json_u64` parses by hand: digits only (or `0x` + hex digits), so `" -1"` / `"+5"` / `"0x-1"` / `"0x"` / text with an
  embedded NUL and values above 2^64 − 1 now return false (before: `_strtoui64` skipped blanks, negated `-1` to
  2^64 − 1, clamped overflow to 2^64 − 1 and read `"0x"` as 0). The JSON writer keeps commas between values nested
  deeper than its comma table (they used to run together: `[12]` for `[1,2]`); the table has `JSON_MAX_DEPTH + 1`
  levels, so every document the reader accepts writes back unchanged. From ADE's review: `JSON_MAX_DEPTH` (64) and
  `JSON_MAX_NODES` (2^22) are public, and a document with more values fails ("too many values") instead of growing the
  node table without bound; a lone high surrogate escape followed by another `\u` escape (`"\ud800\u0041"`) is
  U+FFFD and then that character (it used to swallow the character).
- **vec.h / json.h / strpool.h**: `vec_append`, `buf_append` and `strpool_add` / `strpool_intern` accept a source
  inside their own storage (`strpool_intern(p, strpool_get(p, x))`, `buf_append(b, b->data + i, n)`): it used to be
  read after the reallocation freed it. Same for `buf_printf` arguments that point into `b` when the output is 512
  bytes or more (now formatted into a scratch block, then appended).
- **arena.h**: `arena_push_raw` aligns the address, not the offset from `base` (only 64 KiB-aligned), so alignments
  above 64 KiB are honoured; results for alignments up to 64 KiB are unchanged.
- **str.h**: `utf8_from_wide` / `wide_from_utf8` with a `cap` above `INT_MAX` work (the cap was cast to a negative
  `int` and the conversion failed), like the `_trunc` variants.
- **str.h**: `utf8_from_wide_trunc` / `wide_from_utf8_trunc` leave `out` NUL-terminated on every failure path and
  never copy more than the converted text. `path_is_network` is also true for `\??\...` (NT prefix that Win32 file
  APIs pass through, e.g. `\??\UNC\host\share`).
- **test.h**: the runner exits (code 2) instead of using a cut or empty temp-folder name (it deletes that folder
  recursively), removes a link standing in for the temp folder instead of following it, and `test_temp_path(8)`
  return `""` rather than a cut path.
