#pragma once
// Clipboard text as UTF-8 (CF_UNICODETEXT underneath). `owner` is the HWND that opens the clipboard (may be null).
#include "zc/types.h"

// OpenClipboard, retried 5 times 5 ms apart (another process may hold it for a moment). Close with CloseClipboard.
bool open_clipboard(void* owner);
// Replaces the clipboard with `len` bytes of UTF-8 `s`. False when empty, not convertible, or the clipboard is busy.
bool clipboard_set(void* owner, const char* s, u32 len);
// The clipboard text (malloc'd, NUL-terminated, caller frees; *out_len bytes); null when there is none or it is
// unavailable. `max_len` > 0: text longer than max_len UTF-8 bytes is refused (*too_large = true, nothing that big
// is allocated). `max_len` 0: no limit except that the text is cut at 64 Mi UTF-16 units (multi-acc-ade); that cut
// also applies to larger max_len values.
char* clipboard_get(void* owner, u32* out_len, u32 max_len = 0, bool* too_large = nullptr);
