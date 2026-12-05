#pragma once
// URL / form encoding and query strings (RFC 3986, application/x-www-form-urlencoded). Pure, no Win32.
#include "zc/vec.h"

// Percent-encodes everything but the unreserved set (A-Z a-z 0-9 - . _ ~); spaces become %20, hex is upper case.
// False when the result (plus NUL) doesn't fit (out then holds a truncated, NUL-terminated prefix).
bool url_encode(char* out, u32 cap, const char* s);
// Same, appended to a buffer (not NUL-terminated). False when out of memory.
bool url_encode_append(Vec<char>* out, const char* s, u32 len);
// Decodes %XX escapes (and '+' as space when plus_space); malformed escapes are kept literally. False when the
// result doesn't fit or would contain a NUL byte (%00). out is always NUL-terminated (empty on failure).
bool url_decode(char* out, u32 cap, const char* s, u32 len, bool plus_space);
// Looks up `name` in a query string ("a=1&b=2", a leading '?' and a trailing "#fragment" are skipped); names and
// values are form-decoded. A name without '=' has the value "". False when absent or the value doesn't fit.
bool url_query_get(const char* query, const char* name, char* out, u32 cap);
// True for an http:// URL whose host isn't loopback (localhost, 127.x.y.z, [::1]): whatever is sent there (API keys)
// crosses the network unencrypted.
bool url_plain_http_remote(const char* url);
// Appends "name=value" (preceded by '&' when the buffer isn't empty), both encoded. Not NUL-terminated.
bool url_form_add(Vec<char>* form, const char* name, const char* value);
