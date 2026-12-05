// Path / URL safety checks (zc/pathsafe.h).
#include "zc/pathsafe.h"
#include "zc/str.h"
#include "zc/text.h"
#include <windows.h>
#include <shlwapi.h>
#include <string.h>

#pragma comment(lib, "shlwapi.lib")

namespace {

char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

// Case-insensitive equality of a span with a lower-case literal.
bool span_ieq(const char* s, u32 n, const char* lit) {
    const u32 ln = (u32)strlen(lit);
    if (n != ln) return false;
    for (u32 i = 0; i < n; ++i)
        if (lower(s[i]) != lit[i]) return false;
    return true;
}

bool span_icontains(const char* s, u32 len, const char* lit) {
    const u32 wl = (u32)strlen(lit);
    for (u32 i = 0; i + wl <= len; ++i)
        if (span_ieq(s + i, wl, lit)) return true;
    return false;
}

bool is_alpha(char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }

// ".git", and its 8.3 short name "git~1" (git's own protectNTFS rules).
bool is_git_dir_name(const char* s, u32 n) {
    if (span_ieq(s, n, ".git")) return true;
    if (n >= 5 && span_ieq(s, 4, "git~")) {
        for (u32 i = 4; i < n; ++i)
            if (s[i] < '0' || s[i] > '9') return false;
        return true;
    }
    return false;
}

bool component_ok(const char* s, u32 n) {
    if (!n) return false;
    if ((n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.')) return false;
    for (u32 i = 0; i < n; ++i) {
        const u8 c = (u8)s[i];
        if (c < 0x20 || c == 0x7F || c == ':' || c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*')
            return false;
    }
    if (s[n - 1] == '.' || s[n - 1] == ' ') return false;
    return !path_is_device_name(s, n);
}

}  // namespace

bool path_is_device_name(const char* s, u32 n) {
    u32 base = 0;
    while (base < n && s[base] != '.' && s[base] != ':') ++base;     // "nul.txt", "con:stream" (Win32 maps both)
    while (base && s[base - 1] == ' ') --base;
    if (span_ieq(s, base, "con") || span_ieq(s, base, "prn") || span_ieq(s, base, "aux") || span_ieq(s, base, "nul") ||
        span_ieq(s, base, "conin$") || span_ieq(s, base, "conout$"))
        return true;
    if (base >= 4 && (span_ieq(s, 3, "com") || span_ieq(s, 3, "lpt"))) {
        if (base == 4 && s[3] >= '0' && s[3] <= '9') return true;
        // superscript one / two / three: C2 B9, C2 B2, C2 B3
        if (base == 5 && (u8)s[3] == 0xC2 && ((u8)s[4] == 0xB9 || (u8)s[4] == 0xB2 || (u8)s[4] == 0xB3)) return true;
    }
    return false;
}

// ---- lw-github-gui ----

bool path_rel_safe(const char* rel) {
    if (!rel || !rel[0] || rel[0] == '/') return false;
    if (strchr(rel, '\\')) return false;
    for (const char* p = rel;;) {
        const char* e = strchr(p, '/');
        const u32 n = e ? (u32)(e - p) : (u32)strlen(p);
        if (!component_ok(p, n) || is_git_dir_name(p, n)) return false;
        if (!e) return true;
        p = e + 1;
        if (!*p) return true;       // "dir/": a directory entry (untracked folders)
    }
}

bool path_abs_safe(const char* path) {
    if (!path) return false;
    const char* p;
    const auto sep = [](char c) { return c == '\\' || c == '/'; };
    if (is_alpha(path[0]) && path[1] == ':' && sep(path[2])) {
        p = path + 3;
    } else if (sep(path[0]) && sep(path[1])) {
        if (path[2] == '?' || path[2] == '.' || sep(path[2]) || !path[2]) return false;     // \\?\, \\.\ device paths
        p = path + 2;
    } else {
        return false;
    }
    while (*p) {
        const char* e = p;
        while (*e && !sep(*e)) ++e;
        const u32 n = (u32)(e - p);
        if (n && !component_ok(p, n)) return false;
        p = *e ? e + 1 : e;
    }
    return true;
}

// The '.' starting the extension of the last component of `path` (null: none, or nothing after the '.').
static const char* ext_dot(const char* path) {
    const char* name = path;
    for (const char* p = path; *p; ++p)
        if (*p == '\\' || *p == '/' || *p == ':') name = p + 1;
    const char* dot = strrchr(name, '.');
    return dot && dot[1] ? dot : nullptr;
}

bool path_opens_as_program(const char* path) {
    if (!path || !path[0]) return true;
    const u32 len = (u32)strlen(path);
    if (path[len - 1] == '.' || path[len - 1] == ' ' || path[len - 1] == '\\' || path[len - 1] == '/') return true;
    const char* dot = ext_dot(path);
    if (!dot) return true;
    // Includes types whose handler runs code although AssocIsDangerous says no: Git for Windows maps .sh to
    // git-bash, Python launchers, AutoHotkey / AutoIt, Windows Sandbox configs, Office add-ins and the legacy Office
    // formats (macros without an "m" in the extension), Office web queries / SYLK.
    static const char* const k_runs[] = {
        "exe", "com", "bat", "cmd", "ps1", "psm1", "psd1", "ps1xml", "vbs", "vbe", "js", "jse", "wsf", "wsh", "ws",
        "msc", "msi", "msp", "mst", "scr", "pif", "lnk", "url", "hta", "cpl", "jar", "reg", "application", "appref-ms",
        "gadget", "library-ms", "search-ms", "searchconnector-ms", "settingcontent-ms", "diagcab", "diagpkg",
        "diagcfg", "chm", "inf", "scf", "website", "xll", "py", "pyw", "pyz", "pyzw", "pyc", "pyo", "rb", "pl", "sh",
        "bash", "zsh", "ksh", "csh", "ahk", "au3", "wsb", "vsto", "vsix", "appx", "msix", "appxbundle", "msixbundle",
        "appinstaller", "iso", "img", "vhd", "vhdx", "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam",
        "ppsm", "sldm", "doc", "dot", "xls", "xlt", "xla", "xlw", "xlsb", "ppt", "pot", "pps", "ppa", "slk", "iqy",
        "dqy", "rqy", "one", "onepkg", "accde", "mde", "sys", "dll", "ocx", "drv", "shb", "shs", "xbap", "mcl",
        "theme", "themepack", "deskthemepack", "msh", "msh1", "msh2", "mshxml", "msh1xml", "msh2xml", "plg",
        "printerexport", "pssc", "rdp", "cer", "crt", "der", "partial", "ins", "isp", "its", "jnlp", "ade", "adp",
        "sct", "wcx", "wpc", "wsc", "psc1", "php", "lua", "tcl", "hlp", "mda", "ax",
    };
    const char* ext = dot + 1;
    const u32 el = (u32)strlen(ext);
    // "x.{CLSID}": the shell hands the file to that COM class (e.g. the HTML application host), whatever it contains.
    if (strchr(ext, '{') || strchr(ext, '}')) return true;
    for (const char* r : k_runs)
        if (span_ieq(ext, el, r)) return true;
    wchar_t w[64];
    if (el + 2 >= ARRAY_COUNT(w) || !wide_from_utf8(w, ARRAY_COUNT(w), dot)) return true;
    return AssocIsDangerous(w) != FALSE;
}

bool path_plain_document(const char* path) {
    if (path_opens_as_program(path)) return false;
    static const char* const k_plain[] = {
        "txt", "text", "md", "markdown", "json", "jsonc", "yaml", "yml", "toml", "ini", "cfg", "conf", "log",
        "png", "jpg", "jpeg", "gif", "bmp", "webp", "ico", "tif", "tiff", "pdf",
    };
    const char* ext = ext_dot(path) + 1;
    const u32 el = (u32)strlen(ext);
    for (const char* r : k_plain)
        if (span_ieq(ext, el, r)) return true;
    return false;
}

bool path_ok_for_program(const char* program, const char* path) {
    if (!program || !path) return false;
    const char* base = program;
    for (const char* p = program; *p; ++p)
        if (*p == '\\' || *p == '/' || *p == ':') base = p + 1;
    u32 n = (u32)strlen(base);
    while (n && (base[n - 1] == '.' || base[n - 1] == ' ')) --n;
    if (n > 4 && span_ieq(base + n - 4, 4, ".exe")) n -= 4;
    static const char* const k_reparse[] = {
        "cmd", "powershell", "powershell_ise", "pwsh", "wsl", "bash", "sh", "zsh", "git-bash", "wt",
        "windowsterminal", "conhost",
    };
    bool reparses = false;
    for (const char* r : k_reparse)
        if (span_ieq(base, n, r)) reparses = true;
    if (!reparses) return true;
    for (const u8* p = (const u8*)path; *p; ++p) {
        if (*p < 0x20 || *p == 0x7F || strchr("&|<>^%!;$`'\"(){},@#", *p)) return false;
        // U+2018..U+201F: PowerShell treats the curly single / double quotes like ' and "
        if (p[0] == 0xE2 && p[1] == 0x80 && p[2] >= 0x98 && p[2] <= 0x9F) return false;
    }
    return true;
}

bool url_web_safe(const char* url) {
    if (!url) return false;
    const char* host;
    if (!_strnicmp(url, "https://", 8)) host = url + 8;
    else if (!_strnicmp(url, "http://", 7)) host = url + 7;
    else return false;
    if (!host[0] || host[0] == '/' || host[0] == '.' || host[0] == '-' || host[0] == '@' || host[0] == ':') return false;
    for (const char* p = url; *p; ++p) {
        const u8 c = (u8)*p;
        if (c <= 0x20 || c >= 0x7F || c == '"' || c == '<' || c == '>' || c == '\\' || c == '^' || c == '`' ||
            c == '{' || c == '|' || c == '}')
            return false;
    }
    return strlen(url) < 8192;
}

// ---- sane-win-term ----

static bool is_sep(char c, bool posix) { return c == '/' || (!posix && c == '\\'); }

// Valid UTF-8 without hidden controls, '%' or '"'; no backslash in POSIX paths, none of * < > ? | in Windows ones.
static bool chars_ok(const char* s, bool posix) {
    while (*s) {
        u32 cp;
        const u32 len = text_utf8_decode(s, &cp);
        if (cp == 0xFFFD && len == 1 && (u8)*s >= 0x80) return false;
        if (text_is_hidden_control(cp) || cp == '%' || cp == '"') return false;
        if (posix ? cp == '\\' : (cp == '*' || cp == '<' || cp == '>' || cp == '?' || cp == '|')) return false;
        s += len;
    }
    return true;
}

static bool windows_segment_ok(const char* s, u32 len) {
    if (s[len - 1] == '.' || s[len - 1] == ' ') return false;      // Win32 strips them: "a." names "a"
    if (path_is_device_name(s, len)) return false;
    if (span_icontains(s, len, "@ssl") || span_ieq(s, len, "davwwwroot")) return false;
    return true;
}

// Appends the segments of `rest` to out (which holds the root, root_len bytes ending in a separator), resolving
// "." and "..". A ".." at the root fails for Windows paths and stays at the root for POSIX ones.
static bool add_segments(const char* rest, char* out, u32 cap, u32 root_len, bool posix) {
    const char sep = posix ? '/' : '\\';
    u32 n = root_len;
    const char* s = rest;
    for (;;) {
        while (is_sep(*s, posix)) ++s;
        if (!*s) break;
        const char* e = s;
        while (*e && !is_sep(*e, posix)) ++e;
        const u32 len = (u32)(e - s);
        if (len == 1 && s[0] == '.') {
            s = e;
            continue;
        }
        if (len == 2 && s[0] == '.' && s[1] == '.') {
            if (n == root_len && !posix) return false;
            while (n > root_len && out[n - 1] != sep) --n;
            if (n > root_len) --n;
            s = e;
            continue;
        }
        if (!posix && !windows_segment_ok(s, len)) return false;
        const u32 need = (n > root_len ? 1 : 0) + len;
        if (n + need + 1 > cap) return false;
        if (n > root_len) out[n++] = sep;
        memcpy(out + n, s, len);
        n += len;
        s = e;
    }
    out[n] = 0;
    return true;
}

bool path_check_local(const char* in, char* out, u32 cap) {
    if (!cap) return false;
    out[0] = 0;
    if (!in || cap < 4) return false;
    if (!is_alpha(in[0]) || in[1] != ':' || !is_sep(in[2], false)) return false;
    if (!chars_ok(in, false) || strchr(in + 2, ':')) return false;
    out[0] = in[0] >= 'a' ? (char)(in[0] - 32) : in[0];
    out[1] = ':';
    out[2] = '\\';
    out[3] = 0;
    if (add_segments(in + 3, out, cap, 3, false)) return true;
    out[0] = 0;
    return false;
}

bool path_check_posix(const char* in, char* out, u32 cap) {
    if (!cap) return false;
    out[0] = 0;
    if (!in || cap < 2 || in[0] != '/' || in[1] == '/') return false;
    if (!chars_ok(in, true)) return false;
    out[0] = '/';
    out[1] = 0;
    if (add_segments(in + 1, out, cap, 1, true)) return true;
    out[0] = 0;
    return false;
}

bool path_is_network_form(const char* p) {
    if (!p) return false;
    if (is_sep(p[0], false) && is_sep(p[1], false)) return true;
    // "\??\" (the NT object namespace: "\??\UNC\host\x", "\??\C:\x", devices), any separator mix.
    return is_sep(p[0], false) && p[1] == '?' && p[2] == '?' && is_sep(p[3], false);
}

bool path_may_be_remote(const char* p) {
    if (!p || !*p) return false;
    if (path_is_network_form(p)) return true;
    wchar_t w[1024], full[1024];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), p)) return true;     // can't tell: don't probe
    const DWORD n = GetFullPathNameW(w, ARRAY_COUNT(full), full, nullptr);     // string-only (relative -> cwd)
    if (n == 0 || n >= ARRAY_COUNT(full)) return true;
    if (full[0] == L'\\' && full[1] == L'\\') return true;
    if (full[0] && full[1] == L':') {
        const wchar_t root[4] = { full[0], L':', L'\\', 0 };
        return GetDriveTypeW(root) == DRIVE_REMOTE;
    }
    return true;
}

bool path_drive_is_local(const char* checked) {
    if (!checked || !is_alpha(checked[0]) || checked[1] != ':') return false;
    const wchar_t root[4] = { (wchar_t)checked[0], L':', L'\\', 0 };
    switch (GetDriveTypeW(root)) {
        case DRIVE_FIXED:
        case DRIVE_REMOVABLE:
        case DRIVE_CDROM:
        case DRIVE_RAMDISK: return true;
        default: return false;
    }
}

bool path_dir_ok_nonblocking(const char* p) {
    if (!p || !*p) return false;
    if (path_may_be_remote(p)) return true;
    return path_is_dir(p);
}
