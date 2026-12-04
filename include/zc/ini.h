#pragma once
// Generic ini reader / writer. Pure (no Win32): text in, text out. Typed loaders pick the keys they know.
//
// Default format (ini_parse, ini_put)
// - `[Section]` headers and `Key=Value` lines. Section and key names are case-insensitive. Sections may repeat (list
//   sections) and keys may repeat inside a section (list values); a single-value lookup takes the last occurrence.
// - A line whose first non-blank character is `;` or `#` is a comment. There are no trailing comments: values may
//   contain `;` and `#` (command lines, PATH lists).
// - Values are trimmed. A value in double quotes is unescaped: \ \" \n \r \t \xHH (other backslashes stay as they
//   are, so a hand-written "C:\dir" works). The writer quotes only values that need it (leading / trailing blanks, a
//   leading quote, control characters), so plain paths are written as they are.
// - UTF-8 with or without BOM, CRLF or LF. Lines longer than INI_LINE_MAX are skipped whole; lines without '=' are
//   ignored; keys before the first header belong to an unnamed section ""; a malformed header ("[name" without ']')
//   still starts a new section (named "name") so its keys never land in the previous one.
//
// Dialects (ini_parse_ex / ini_put_ex): IniFlags below switch individual rules; IniDialect.line_max changes the
// long-line limit. docs/migration/text.md lists the settings that reproduce each app's format.
#include "zc/vec.h"

constexpr u32 INI_NONE = 0xFFFFFFFFu;
constexpr u32 INI_LINE_MAX = 256 * 1024;

enum IniFlags : u32 {
    // Reader: in an unquoted value, ';' or '#' preceded by a blank starts a trailing comment ("x  ; note" -> "x"), and
    // a quoted value ends at the last '"' on the line (text after it is ignored). Writer: values containing a
    // blank-preceded ';' / '#' are quoted.
    INI_TRAILING_COMMENTS = 1u << 0,
    // Reader: a quoted value is taken verbatim (no backslash escapes). Writer: no escapes inside quotes, control
    // characters are written as they are except CR / LF, which become spaces (values stay single-line).
    INI_QUOTES_VERBATIM   = 1u << 1,
    // Reader: also keep every value as written, only trimmed (no quote / comment processing): ini_value_raw,
    // ini_get_raw. Without it those return the processed value.
    INI_KEEP_RAW          = 1u << 2,
    // Reader: a line longer than the limit is cut to the limit and parsed, instead of skipped.
    INI_CUT_LONG_LINES    = 1u << 3,
    // Reader: a header without ']' starts a section no ini_section lookup finds (its keys are ignored by name
    // lookups), instead of one named after the rest of the line.
    INI_BAD_HEADER_SKIPS  = 1u << 4,
    // Reader: only ' ' and '\t' are trimmed at the start of lines, keys and values ('\r' is trimmed at the end only).
    INI_KEEP_LEADING_CR   = 1u << 5,
};

struct IniDialect {
    u32 flags;              // IniFlags
    u32 line_max;           // bytes per line including a trailing '\r'; 0 = INI_LINE_MAX
};

struct IniEntry {
    u32 key, value;         // offsets into IniDoc.strs (NUL-terminated)
    u32 raw;                // INI_KEEP_RAW: the value as written (trimmed); else == value
};

struct IniSection {
    u32 name;               // offset into IniDoc.strs
    u32 first, count;       // entries[first .. first + count)
    bool bad_header;        // INI_BAD_HEADER_SKIPS: "[name" without ']' (never found by ini_section)
};

struct IniDoc {
    Vec<IniSection> sections;
    Vec<IniEntry> entries;
    Vec<char> strs;
    u32 flags;              // IniFlags of the last parse
};

// Parses `len` bytes (the doc is cleared first). False only when out of memory; malformed lines are skipped.
bool ini_parse(IniDoc* d, const char* text, u64 len);
bool ini_parse_ex(IniDoc* d, const char* text, u64 len, const IniDialect* dialect);    // dialect null = default
void ini_free(IniDoc* d);

// Next section named `name` after index `after` (INI_NONE: from the start); INI_NONE when there is none.
u32 ini_section(const IniDoc* d, const char* name, u32 after = INI_NONE);
inline const char* ini_section_name(const IniDoc* d, u32 sec) { return d->strs.data + d->sections.data[sec].name; }
// Next entry index of `key` in section `sec` after entry `after` (INI_NONE: from the section's start).
u32 ini_next(const IniDoc* d, u32 sec, const char* key, u32 after = INI_NONE);
inline const char* ini_key(const IniDoc* d, u32 e) { return d->strs.data + d->entries.data[e].key; }
inline const char* ini_value(const IniDoc* d, u32 e) { return d->strs.data + d->entries.data[e].value; }
inline const char* ini_value_raw(const IniDoc* d, u32 e) { return d->strs.data + d->entries.data[e].raw; }
bool ini_has(const IniDoc* d, u32 sec, const char* key);

// Last value of `key` in section `sec` (sec may be INI_NONE), else `def`.
const char* ini_get(const IniDoc* d, u32 sec, const char* key, const char* def = "");
// Same for the raw value (INI_KEEP_RAW).
const char* ini_get_raw(const IniDoc* d, u32 sec, const char* key, const char* def = "");
// Typed lookups: `def` when missing or malformed; numbers are clamped to [lo, hi].
bool ini_get_bool(const IniDoc* d, u32 sec, const char* key, bool def);
i64 ini_get_i64(const IniDoc* d, u32 sec, const char* key, i64 def, i64 lo, i64 hi);
u64 ini_get_u64(const IniDoc* d, u32 sec, const char* key, u64 def);
f32 ini_get_f32(const IniDoc* d, u32 sec, const char* key, f32 def, f32 lo, f32 hi);
// Bounded copy of a value into a fixed buffer (truncated on a UTF-8 boundary). Leaves `out` alone when missing.
void ini_get_str(const IniDoc* d, u32 sec, const char* key, char* out, u32 cap);

// Value parsers ("1/true/yes/on", "0/false/no/off"; decimal integers; finite floats with |x| < 1e30).
bool ini_parse_bool(const char* v, bool* out);
bool ini_parse_i64(const char* v, i64* out);
bool ini_parse_u64(const char* v, u64* out);
bool ini_parse_f32(const char* v, f32* out);

// ---- writer: appends CRLF lines to `out` (kept NUL-terminated, the NUL not counted). False when out of memory
// (a partial line may have been appended). ----
bool ini_put_section(Vec<char>* out, const char* name);        // blank line before it unless `out` is empty
bool ini_put(Vec<char>* out, const char* key, const char* value);
bool ini_put_n(Vec<char>* out, const char* key, const char* value, u32 len);
// With IniFlags (INI_TRAILING_COMMENTS, INI_QUOTES_VERBATIM matter here).
bool ini_put_ex(Vec<char>* out, const char* key, const char* value, u32 flags);
bool ini_put_n_ex(Vec<char>* out, const char* key, const char* value, u32 len, u32 flags);
// Never quoted (a value read back raw); CR / LF become spaces.
bool ini_put_verbatim(Vec<char>* out, const char* key, const char* value);
bool ini_put_u64(Vec<char>* out, const char* key, u64 v);
bool ini_put_i64(Vec<char>* out, const char* key, i64 v);
bool ini_put_bool(Vec<char>* out, const char* key, bool v);
bool ini_put_f32(Vec<char>* out, const char* key, f32 v);     // shortest text that reads back as the same f32
bool ini_put_comment(Vec<char>* out, const char* text);        // "; text" (line breaks become spaces)
