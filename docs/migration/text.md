# Migrating to zc_text

Area `text` (`zc_text`, links `zc_core`; pure, no `<windows.h>`): UTF-8 decode / clean, base64, FNV hashes, ini.

| zc header | replaces | apps |
|---|---|---|
| `zc/text.h` | SWT `core/textclean.{h,cpp}` (`text_utf8_decode`, `text_is_hidden_control`, `text_clean`) | SWT |
| `zc/base64.h` | ADE `base64_encode` (`agent/fsutil.h`), `base64url_encode` / `base64url_decode` (`net/oauth.h`, `net/oauth_pkce.cpp`); peregrine `b64_val` / `b64_decode_buf` (`fmt/vm/wasm_sourcemap.cpp`) and the kind-0 branch of `wasm_js_decode` (`fmt/vm/wasm_js.cpp`) | ADE, peregrine |
| `zc/fnv.h` | ADE `hash_fnv1a64` (`project/paths.h`); peregrine `dyn_fnv1a`, `FNV1A_BASIS` / `FNV1A_PRIME` (`analysis/dynimport.h`), `mix64` / `hash_combine` (`diff/internal.h`) | ADE, peregrine |
| `zc/ini.h` | ADE `config/ini.{h,cpp}`; the lexical part of SWT `config/config_ini.cpp` | ADE, SWT |

`hash64` / `hash64_str` (FNV-1a + avalanche, for hash maps) stay in `zc/hashmap.h` (core).

## Public API

- **text.h**: `text_utf8_decode(s, &cp)`, `text_is_hidden_control(cp)`, `text_clean(out, cap, s)`. Byte-identical to SWT.
- **base64.h**: `Base64Flags` (`B64_URL`, `B64_NO_PAD`, `B64_ANY_ALPHABET`, `B64_SKIP_SPACE`, `B64_PAD_REQUIRED`,
  `B64_STRICT_BITS`, `B64_PAD_ANY`, `B64_STOP_AT_PAD`, `B64_STOP_AT_INVALID`, `B64_IGNORE_DANGLING`, `B64_TRUNCATE`),
  `B64_ERROR`, `base64_encoded_len`, `base64_decoded_max`, `base64_encode_buf` (fixed buffer), `base64_encode_append`
  (`Vec<char>`, NUL-terminated), `base64_decode_buf` (fixed buffer), `base64_decode_append` (`Vec<u8>`); the existing
  names `base64_encode`, `base64url_encode`, `base64url_decode` with their exact behaviour.
- **fnv.h**: `FNV1A32_BASIS/PRIME`, `FNV1A64_BASIS/PRIME`, `fnv1a32`, `fnv1a64`, `fnv1a32_seed`, `fnv1a64_seed`,
  `fnv1a32_str(s, basis, ascii_lower)`, `fnv1a64_str(...)`, `hash_fnv1a64` (ADE's name), `hash_mix64` (splitmix64
  finalizer), `hash_combine64`.
- **ini.h**: ADE's API unchanged (`IniDoc`, `ini_parse`, `ini_section`, `ini_next`, `ini_get*`, `ini_parse_*`,
  `ini_put*`) plus `IniFlags` / `IniDialect` / `ini_parse_ex`, `ini_value_raw` / `ini_get_raw`, `ini_put_ex` /
  `ini_put_n_ex`, `ini_put_verbatim`.

## multi-acc-ade (ADE)

- **ini**: delete `config/ini.{h,cpp}`, include `zc/ini.h`. Same parser and writer (the default dialect *is* ADE's
  format). API additions visible to ADE:
  - `IniEntry` gained `raw` (== `value` unless `INI_KEEP_RAW`), `IniSection` gained `bad_header` (always false in the
    default dialect), `IniDoc` gained `flags`. Code that only uses the accessor functions is unaffected; aggregate
    initialisation `IniDoc d = {}` still works.
  - The `ini_put*` writers return `bool` (false when out of memory) instead of `void`; existing calls that ignore the
    result compile unchanged. Output bytes are identical (they no longer go through `buf_printf`, same text).
  - `tests/test_config_ini.cpp` moved here (`tests/text/test_ini.cpp`) unchanged apart from labels.
- **base64**: delete `base64_encode` from `agent/fsutil.{h,cpp}` and `base64url_encode` / `base64url_decode` from
  `net/oauth.h` / `net/oauth_pkce.cpp`; include `zc/base64.h` where they are used (`agent/attach.cpp`,
  `agent/tools_read.cpp`, `mcp/client_http.cpp`, `acct/chatgpt_jwt.cpp`, `net/oauth_pkce.cpp`, tests). Behaviour is
  identical: `base64_encode` = standard alphabet with padding, replaces the vector's contents, `count == 0` on
  failure; `base64url_encode` = URL alphabet, no padding, 0 and `""` when it doesn't fit; `base64url_decode` =
  `base64_decode_buf(..., B64_ANY_ALPHABET | B64_PAD_ANY)`: either alphabet, any number of trailing `=`, `~0u` on a
  bad character, a lone last character or no room; non-zero unused bits accepted, whitespace rejected (as before).
  ADE's `test_oauth_base64url` vectors are in `tests/text/test_base64.cpp`.
- **FNV**: delete `hash_fnv1a64` from `project/paths.{h,cpp}` and include `zc/fnv.h` (an inline with the same
  signature `u64 hash_fnv1a64(const void*, u32)`; keeping both is a redefinition error). Bit-exact: the credential
  prefix of `--data-dir` runs (`multi-acc-ade-scratch/%08x/`) is unchanged.

## sane-win-term (SWT)

- **textclean**: delete `core/textclean.{h,cpp}`, include `zc/text.h` (users: `core/pathcheck.cpp` → now in `zc_fs`,
  `app/tabbar.cpp`, `app/tabs.cpp`). Identical code; the `text_clean` / `text_utf8_decode` tests moved to
  `tests/text/test_text.cpp`.
- **ini** (`config/config_ini.cpp`). SWT keeps its `Config` mapping (section dispatch, typed handlers, `parse_env`,
  `parse_window`); the line / value lexing becomes `zc/ini.h` with this dialect, which reproduces the current format
  byte for byte:

  ```cpp
  static const IniDialect SWT_INI = {
      INI_TRAILING_COMMENTS | INI_QUOTES_VERBATIM | INI_KEEP_RAW | INI_CUT_LONG_LINES | INI_BAD_HEADER_SKIPS |
          INI_KEEP_LEADING_CR,
      4096,           // VALUE_MAX: longer lines are cut, not skipped
  };
  ```

  | SWT rule today | zc setting |
  |---|---|
  | `trim`: leading `' '` / `'\t'` only, trailing `' '` / `'\t'` / `'\r'` (a `'\r'` at the start of a line, key or value is kept) | `INI_KEEP_LEADING_CR` |
  | lines longer than 4096 bytes (including a CR) are cut to 4096 and parsed | `INI_CUT_LONG_LINES`, `line_max = 4096` |
  | `plain_value`: a value starting with `"` that has another `"` later is the text between the first and the *last* quote, verbatim (no escapes, anything after the closing quote ignored) | `INI_TRAILING_COMMENTS` (last-quote rule) + `INI_QUOTES_VERBATIM` |
  | `plain_value`: otherwise cut at the first `;` / `#` preceded by a blank (scanning the untrimmed text after `=`, so `Key= ;x` is empty and `Key=;x` is `;x`), then trimmed | `INI_TRAILING_COMMENTS` → `ini_value` / `ini_get` |
  | `Command=` and `Env=` are `trim(raw)` only (`;` / `#` are common in command lines) | `INI_KEEP_RAW` → `ini_value_raw` / `ini_get_raw` |
  | `[name` without `]`: ends the current section; the keys after it are ignored until the next header | `INI_BAD_HEADER_SKIPS` (a section with `bad_header = true` that `ini_section` never returns) |
  | BOM skipped, LF or CRLF, `;` / `#` comment lines, lines without `=` ignored, keys with an empty name ignored, case-insensitive names | default |

  Mapping of `config_parse`: `ini_parse_ex(&doc, text, len, &SWT_INI)`, then walk `doc.sections` in order; for each
  section call `end_section` and pick the state from its name (`str_ieq` against General / Bookmark / Profile /
  StartupTab; `bad_header` sections, the unnamed `""` section before the first header and unknown names → none),
  then feed its entries in file order (`first .. first + count`) to the existing handlers with `ini_value(d, e)`
  (or `ini_value_raw(d, e)` for `Command` / `Env`). Walking every entry in order (rather than `ini_get`, which takes
  the last occurrence) keeps today's semantics exactly: repeated `[General]` sections all apply, a later invalid value
  keeps the earlier valid one, `DefaultProfile=` / `Scheme=` / `Theme=` ignore empty values.
  - Differences to handle in SWT, not in the library: `config_parse` never failed, `ini_parse_ex` returns false when
    out of memory (fall back to the defaults). SWT's `parse_int` (at most 15 digits, no overflow, `+`/`-`) and
    `parse_float` (|x| < 1e9) are stricter than `ini_parse_i64` / `ini_parse_f32` (full i64; |x| < 1e30): a
    16-digit number or 1e20 is "invalid, keep the old value" in SWT but "valid, clamp" with the library parsers, so
    SWT keeps `parse_int` / `parse_float` (applied to the value strings). `ini_parse_bool` is identical to SWT's
    `parse_bool`.
  - Writer (`config_write`): `put_kv(key, v, false)` → `ini_put_ex(out, key, v, INI_TRAILING_COMMENTS |
    INI_QUOTES_VERBATIM)` (quotes when empty → no, leading / trailing blank, leading `"`, a blank-preceded `;` / `#`;
    no escapes; CR / LF → spaces, decided on the original value exactly as `needs_quotes` did); `put_kv(..., true)`
    (Command) → `ini_put_verbatim`. Section headers: `ini_put_section` (no blank line before the first one when the
    buffer starts empty, `\r\n[Name]\r\n` after that, as SWT writes). `put_env` stays SWT code (or join the env lines
    with `;` and call `ini_put_verbatim`, which differs only for a CR inside one env line: verbatim turns it into a
    space). `ini_put*` keep the buffer NUL-terminated like SWT's final push / pop, and return false when out of memory.
  - SWT's dialect tests are in `tests/text/test_ini.cpp` (`test_ini_dialect_*`), including the
    `test_config_syntax` lines.

## peregrine-decomp

- **base64**: `fmt/vm/wasm_sourcemap.cpp` `b64_decode_buf(s, &size)` → `base64_decode_append(&vec, s, len,
  B64_SKIP_SPACE | B64_STOP_AT_PAD | B64_IGNORE_DANGLING)` (standard alphabet only, `=` ends the data, ASCII
  whitespace skipped, an invalid character fails, a dangling last character is dropped). Keep the existing
  "empty input or larger than `MAX_SOURCEMAP_BYTES * 2` → null" checks in the caller.
  `fmt/vm/wasm_js.cpp` `wasm_js_decode` kind 0 → `base64_decode_buf(out, cap, s, len, B64_ANY_ALPHABET |
  B64_SKIP_SPACE | B64_STOP_AT_PAD | B64_STOP_AT_INVALID | B64_IGNORE_DANGLING | B64_TRUNCATE)` (both alphabets,
  stops at `=` or the first invalid character, returns what fit when `out` is full). The library takes `u32`
  lengths: callers clamp / check `h->len` and `cap` (both are far below 4 GiB in practice). `b64_value` / `is_b64`
  (the scanner that finds candidate strings) stay in peregrine.
- **FNV**: `dyn_fnv1a(s, basis, nocase)` → `fnv1a32_str(s, basis, nocase)` (identical); `FNV1A_BASIS` /
  `FNV1A_PRIME` → `FNV1A32_BASIS` / `FNV1A32_PRIME` (same values; keep the old names as aliases if preferred).
  `diff/internal.h` `mix64` → `hash_mix64`, `hash_combine` → `hash_combine64` (identical formulas: diff signatures
  stored in corpora don't change). The API-hash tables in `analysis/apihash.cpp` are data, not code: unchanged.

## lw-github-gui (LW)

Nothing in this area today.

## Hardening (security review)

- **ini**: the writers (`ini_put_section`, `ini_put*`, `ini_put_verbatim`, the typed `ini_put_*`) turn CR / LF in a
  key or section name into spaces, like values already were, so a name can't inject a `[Section]` or `Key=Value`
  line. Constant names (every current app) are written byte for byte as before.
- **base64**: `base64_encode` leaves `out` as `""` (not the old contents) when it fails.
- **ini**: `ini_parse_i64` accepts `-9223372036854775808` (`INT64_MIN`, which `ini_put_i64` writes for it); before,
  that value read back as "malformed" (`ini_get_i64` returned `def`). Every other input parses as before.
