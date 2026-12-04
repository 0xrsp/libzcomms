#pragma once
// Base64 (RFC 4648): standard ('+' '/') and URL ('-' '_') alphabets, padding optional, lenient modes for scanning
// text. Pure: no Win32. Decoding treats its input as untrusted: bounds-checked, never reads past `len`.
#include "zc/vec.h"

enum Base64Flags : u32 {
    B64_URL             = 1u << 0,      // URL alphabet '-' '_' (encode and decode); default '+' '/'
    B64_NO_PAD          = 1u << 1,      // encode: no '=' padding
    B64_ANY_ALPHABET    = 1u << 2,      // decode: accept both alphabets
    B64_SKIP_SPACE      = 1u << 3,      // decode: ignore ' ', '\t', '\r', '\n' anywhere
    B64_PAD_REQUIRED    = 1u << 4,      // decode: the input must be padded to a multiple of 4 characters
    B64_STRICT_BITS     = 1u << 5,      // decode: the unused low bits of the last character must be zero
    B64_PAD_ANY         = 1u << 6,      // decode: any number of trailing '=' is accepted
    B64_STOP_AT_PAD     = 1u << 7,      // decode: the first '=' ends the input (whatever follows is ignored)
    B64_STOP_AT_INVALID = 1u << 8,      // decode: an invalid character ends the input instead of failing
    B64_IGNORE_DANGLING = 1u << 9,      // decode: a lone last character (6 bits, no whole byte) is dropped, not an error
    B64_TRUNCATE        = 1u << 10,     // decode into a buffer: stop when it is full instead of failing
};
// Default decoding (flags 0): the alphabet of B64_URL, no whitespace, padding optional but when present exactly
// what completes the last group of 4; '=' only at the end; a lone last character is an error.

constexpr u32 B64_ERROR = 0xFFFFFFFFu;

// Characters base64 of `n` bytes takes (without the NUL).
u64 base64_encoded_len(u64 n, u32 flags);
// Upper bound of the bytes `len` characters decode to.
inline u32 base64_decoded_max(u32 len) { return len / 4 * 3 + 3; }

// Encodes into a fixed buffer. Returns the length; 0 and out = "" when it doesn't fit with its NUL.
u32 base64_encode_buf(char* out, u32 cap, const void* data, u32 n, u32 flags);
// Appends to `out` (kept NUL-terminated, the NUL not counted). False when out of memory (out unchanged).
bool base64_encode_append(Vec<char>* out, const void* data, u32 n, u32 flags);
// Decodes `len` characters into a fixed buffer. Returns the byte count, B64_ERROR on bad input or no room.
u32 base64_decode_buf(void* out, u32 cap, const char* s, u32 len, u32 flags);
// Appends the decoded bytes to `out`. False on bad input or out of memory (out unchanged).
bool base64_decode_append(Vec<u8>* out, const char* s, u32 len, u32 flags);

// ---- the apps' existing names (exact behaviour) ----

// Standard alphabet with padding; replaces out's contents (NUL-terminated). On failure out->count == 0.
void base64_encode(const void* data, u32 len, Vec<char>* out);
// base64url without padding. Returns the length (0 and out = "" when it doesn't fit with its NUL).
u32 base64url_encode(char* out, u32 cap, const void* data, u32 n);
// Accepts either alphabet, missing or present (any number of trailing) '='. Returns the byte count, or ~0u on bad
// input / no room. = base64_decode_buf(out, cap, s, len, B64_ANY_ALPHABET | B64_PAD_ANY).
u32 base64url_decode(void* out, u32 cap, const char* s, u32 len);
