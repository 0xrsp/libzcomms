#include "zc/url.h"
#include <string.h>

static const char HEX[] = "0123456789ABCDEF";

static bool unreserved(u8 c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' ||
           c == '_' || c == '~';
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool url_encode(char* out, u32 cap, const char* s) {
    if (!cap) return false;
    u32 n = 0;
    for (; *s; ++s) {
        const u8 c = (u8)*s;
        const u32 need = unreserved(c) ? 1 : 3;
        if (n + need >= cap) {
            out[n] = 0;
            return false;
        }
        if (need == 1) {
            out[n++] = (char)c;
        } else {
            out[n++] = '%';
            out[n++] = HEX[c >> 4];
            out[n++] = HEX[c & 15];
        }
    }
    out[n] = 0;
    return true;
}

bool url_encode_append(Vec<char>* out, const char* s, u32 len) {
    if (len > (0xFFFFFFFFu - out->count) / 3 || !vec_reserve(out, out->count + len * 3)) return false;
    for (u32 i = 0; i < len; ++i) {
        const u8 c = (u8)s[i];
        if (unreserved(c)) {
            out->data[out->count++] = (char)c;
        } else {
            out->data[out->count++] = '%';
            out->data[out->count++] = HEX[c >> 4];
            out->data[out->count++] = HEX[c & 15];
        }
    }
    return true;
}

bool url_decode(char* out, u32 cap, const char* s, u32 len, bool plus_space) {
    if (!cap) return false;
    u32 n = 0;
    for (u32 i = 0; i < len; ++i) {
        char c = s[i];
        if (c == '%' && len - i >= 3 && hex_val(s[i + 1]) >= 0 && hex_val(s[i + 2]) >= 0) {
            c = (char)(hex_val(s[i + 1]) * 16 + hex_val(s[i + 2]));
            i += 2;
        } else if (c == '+' && plus_space) {
            c = ' ';
        }
        if (c == 0 || n + 1 >= cap) {
            out[0] = 0;
            return false;
        }
        out[n++] = c;
    }
    out[n] = 0;
    return true;
}

bool url_query_get(const char* q, const char* name, char* out, u32 cap) {
    if (cap) out[0] = 0;
    if (!q || !name) return false;
    if (*q == '?') ++q;
    u32 end = 0;
    while (q[end] && q[end] != '#') ++end;
    u32 i = 0;
    while (i < end) {
        u32 j = i;
        while (j < end && q[j] != '&') ++j;
        u32 eq = i;
        while (eq < j && q[eq] != '=') ++eq;
        char key[256];
        if (eq > i && url_decode(key, sizeof(key), q + i, eq - i, true) && !strcmp(key, name)) {
            if (eq == j) return url_decode(out, cap, "", 0, true);
            return url_decode(out, cap, q + eq + 1, j - eq - 1, true);
        }
        i = j + 1;
    }
    return false;
}

bool url_form_add(Vec<char>* form, const char* name, const char* value) {
    if (form->count && !vec_push(form, '&')) return false;
    if (!url_encode_append(form, name, (u32)strlen(name)) || !vec_push(form, '=')) return false;
    return url_encode_append(form, value, (u32)strlen(value));
}
