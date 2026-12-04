#pragma once
// UTF-8 decoding and cleaning of untrusted text (child process output, OSC titles, reported paths) before it is
// shown in the UI or a window title. Pure: no Win32.
#include "zc/types.h"

// Decodes one UTF-8 sequence at `s` (s[0] != 0). Returns its length in bytes (>= 1). Invalid, overlong, surrogate
// or truncated sequences give *cp = U+FFFD and length 1 (the caller skips one byte and resynchronizes). Never reads
// past a NUL terminator.
u32 text_utf8_decode(const char* s, u32* cp);
// C0, DEL, C1 (U+0080-U+009F), and the format characters that reorder or hide text: bidi marks / embeddings /
// overrides / isolates (U+061C, U+200E/F, U+202A-U+202E, U+2066-U+2069), zero-width and invisible characters
// (U+200B-U+200D, U+2060-U+206F, U+FEFF, U+180E), line / paragraph separators, interlinear annotations, musical
// format controls, tag characters.
bool text_is_hidden_control(u32 cp);
// Copies `s` for display: drops invalid UTF-8 and every text_is_hidden_control character, never ends inside a
// UTF-8 sequence. Returns the output length (out is always NUL-terminated when cap > 0; s may be null).
u32 text_clean(char* out, u32 cap, const char* s);
