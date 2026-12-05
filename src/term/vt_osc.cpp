// OSC dispatch: window title (0 / 2), current directory (7 file:// URL, ConEmu 9;9). Everything else is ignored
// (8 hyperlinks, 52 clipboard, 4 / 10 / 11 / 104 colors, other ConEmu 9;x).
//
// The reported directory is untrusted (any `cat`ed file can carry one) and the GUI starts shells in it, so only local
// absolute paths are kept: "X:\..." or a POSIX "/..." (WSL). UNC / device / WebDAV forms (\\, //, /\, \\?\, \\.\,
// \??\), rooted "\x", drive-relative "X:x" and control characters are rejected. TermOptions::cwd_permissive restores
// the older rule (any path without C0 / DEL, any OSC 7 host, OSC 9;9 verbatim) for apps that still depend on it.
#include "term_internal.h"
#include "zc/str.h"
#include <string.h>

namespace {

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// C0, DEL, and (when `c1`) C1 as UTF-8 (C2 80..C2 9F).
bool has_control(const char* s, bool c1) {
    for (; *s; ++s) {
        const u8 c = (u8)*s;
        if (c < 0x20 || c == 0x7F) return true;
        if (c1 && c == 0xC2 && (u8)s[1] >= 0x80 && (u8)s[1] <= 0x9F) return true;
    }
    return false;
}

bool is_drive(const char* s) {
    return ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':';
}

bool is_sep(char c) { return c == '\\' || c == '/'; }

char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c; }

bool equal_nocase(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; ++i)
        if (lower(a[i]) != lower(b[i])) return false;
    return b[n] == 0;
}

// "X:\" + anything (local drive, absolute), or "/" + not a second separator (POSIX, no backslashes).
bool cwd_acceptable(const char* p) {
    if (!p[0] || has_control(p, true)) return false;
    if (is_drive(p)) return p[2] == '\\';
    if (p[0] == '/') return !is_sep(p[1]) && !strchr(p, '\\');
    return false;
}

void set_cwd(Term* t, const char* path) {
    const bool ok = t->opts.cwd_permissive ? path[0] && !has_control(path, false) : cwd_acceptable(path);
    if (!ok) return;
    str_copy(t->cwd, TERM_CWD_MAX, path);
    t->cwd_changed = true;
}

// "X:" / "X:/a/b/" → "X:\" / "X:\a\b" (in place; `p` is a drive path).
void normalize_drive_path(char* p) {
    for (char* q = p; *q; ++q)
        if (*q == '/') *q = '\\';
    size_t len = strlen(p);
    while (len > 3 && p[len - 1] == '\\') p[--len] = 0;     // keep "C:\"
    if (len == 2) {
        p[2] = '\\';
        p[3] = 0;
    }
}

// The URL host of OSC 7 must be this machine: empty, "localhost" or Term.host (case-insensitive).
bool host_is_local(const Term* t, const char* host, size_t n) {
    if (n == 0 || equal_nocase(host, "localhost", n)) return true;
    return t->host[0] && equal_nocase(host, t->host, n);
}

// file://host/C:/dir%20x  or  file:///C:/dir  →  C:\dir x. POSIX paths (WSL, msys) are kept as they are.
void osc7(Term* t, const char* url) {
    if (strncmp(url, "file://", 7) != 0) return;
    const char* path = strchr(url + 7, '/');
    if (!path) return;
    const bool permissive = t->opts.cwd_permissive;
    if (!permissive && !host_is_local(t, url + 7, (size_t)(path - (url + 7)))) return;
    char buf[TERM_CWD_MAX];
    u32 n = 0;
    const char* s = path;
    for (; *s && n + 1 < sizeof(buf); ++s) {
        int hi, lo;
        if (*s == '%' && (hi = hex_digit(s[1])) >= 0 && (lo = hex_digit(s[2])) >= 0) {
            buf[n++] = (char)(hi * 16 + lo);
            s += 2;
        } else {
            buf[n++] = *s;
        }
    }
    if (*s) return;                     // doesn't fit: never a truncated path
    buf[n] = 0;
    if (strlen(buf) != n) return;       // %00
    char* p = buf;
    if (p[0] == '/' && is_drive(p + 1) && (permissive || p[3] == 0 || is_sep(p[3]))) {
        ++p;
        normalize_drive_path(p);
    }
    set_cwd(t, p);
}

// ConEmu: ESC ] 9 ; 9 ; "C:\path" ST (quotes optional).
void osc9_9(Term* t, const char* s) {
    char buf[TERM_CWD_MAX];
    if (strlen(s) >= sizeof(buf)) return;   // doesn't fit: never a truncated path
    str_copy(buf, sizeof(buf), s);
    char* p = buf;
    size_t len = strlen(p);
    if (len >= 2 && p[0] == '"' && p[len - 1] == '"') {
        p[len - 1] = 0;
        ++p;
    }
    if (!t->opts.cwd_permissive && is_drive(p) && (p[2] == 0 || is_sep(p[2]))) normalize_drive_path(p);
    set_cwd(t, p);
}

} // namespace

void vt_osc_dispatch(Term* t) {
    VtParser* p = &t->vt;
    p->osc[p->osc_len < VT_MAX_OSC ? p->osc_len : VT_MAX_OSC - 1] = 0;
    const char* s = p->osc;
    u32 num = 0;
    if (*s < '0' || *s > '9') return;
    while (*s >= '0' && *s <= '9') {
        num = num * 10 + (u32)(*s++ - '0');
        if (num > VT_PARAM_MAX) return;
    }
    if (*s == ';') ++s;
    else if (*s) return;
    switch (num) {
    case 0:
    case 2:
        str_copy(t->title, TERM_TITLE_MAX, s);
        t->title_changed = true;
        break;
    case 7:     // a truncated OSC string never yields a cwd (the title above is display text: truncation is fine)
        if (!p->osc_overflow) osc7(t, s);
        break;
    case 9:
        if (!p->osc_overflow && s[0] == '9' && s[1] == ';') osc9_9(t, s + 2);
        break;
    default: break;
    }
}
