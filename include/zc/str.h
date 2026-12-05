#pragma once
// String helpers: UTF-8 <-> UTF-16 at the Win32 boundary, bounded copies, small path helpers.
#include "zc/types.h"

// Return the output length in units; 0 and out = "" on failure, empty input, or when the whole string doesn't fit
// (paths: never act on a truncated name). Always NUL-terminated.
u32 utf8_from_wide(char* out, u32 cap, const wchar_t* s);
u32 wide_from_utf8(wchar_t* out, u32 cap, const char* s);
// Truncating (display text): when it doesn't fit, the output is cut at a code point boundary (never half a UTF-8
// sequence or surrogate pair) and the cut length is returned.
u32 utf8_from_wide_trunc(char* out, u32 cap, const wchar_t* s);
u32 wide_from_utf8_trunc(wchar_t* out, u32 cap, const char* s);
// Heap copies (free with free()); len = ~0u: NUL-terminated. Null on failure or out of memory.
wchar_t* wide_dup(const char* s, u32 len = 0xFFFFFFFFu);
char* utf8_dup(const wchar_t* s, u32 len = 0xFFFFFFFFu);

// Bounded copy / append (always NUL-terminated; truncates). Return the resulting length.
u32 str_copy(char* out, u32 cap, const char* s);
u32 str_append(char* out, u32 cap, const char* s);
u32 str_copy_n(char* out, u32 cap, const char* s, u32 len);    // at most len bytes of s (stops at a NUL)
bool str_ieq(const char* a, const char* b);            // ASCII case-insensitive equality
bool str_starts_with(const char* s, const char* prefix);

// Encodes one Unicode scalar as UTF-8 into out (>= 4 bytes). Returns the byte count (invalid → U+FFFD, 3 bytes).
u32 utf8_encode(u32 cp, char* out);

// Expands %VARS% in a UTF-8 string (ExpandEnvironmentStringsW). Returns false (and out = "") when the input or the
// result doesn't fit: never a truncated result.
bool str_expand_env(char* out, u32 cap, const char* s);
// True when `path8` names an existing directory / file.
bool path_is_dir(const char* path8);
bool path_is_file(const char* path8);
// True when `path8` is (or may be) on another machine: "\\..." / "//..." (UNC, \\?\UNC\, device paths), "\??\..."
// (NT prefix) or a drive letter mapped to a network share. Probing such a path can block for seconds and sends credentials to the server.
bool path_is_network(const char* path8);
// True for "X:\..." / "X:/..." and "\\..." / "//..." (not "X:foo", "\foo" or relative names).
bool path_is_absolute(const char* path8);
