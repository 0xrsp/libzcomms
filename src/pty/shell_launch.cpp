// Pieces of a terminal launch that are easy to get wrong: environment extras, start directory, program command line.
#include "zc/shell.h"
#include "zc/str.h"
#include <string.h>

namespace {
struct EnvLine {
    const char* s;      // "NAME=value"
    u32 len;            // bytes, without the line end
    u32 name_len;
};
}  // namespace

constexpr u32 ENV_LINES_MAX = 128;

static bool name_eq(const EnvLine& a, const EnvLine& b) {
    if (a.name_len != b.name_len) return false;
    for (u32 i = 0; i < a.name_len; ++i) {
        char x = a.s[i], y = b.s[i];
        if (x >= 'a' && x <= 'z') x = (char)(x - 32);
        if (y >= 'a' && y <= 'z') y = (char)(y - 32);
        if (x != y) return false;
    }
    return true;
}

// Adds or replaces (same name). False when malformed or the table is full.
static bool add_line(EnvLine* lines, u32* count, const char* s, u32 len) {
    if (!len) return true;      // blank lines are skipped
    u32 eq = 0;
    while (eq < len && s[eq] != '=') ++eq;
    if (eq == 0 || eq == len) return false;
    for (u32 i = 0; i < len; ++i)
        if (s[i] == '\r' || s[i] == '\n' || s[i] == 0) return false;
    const EnvLine e = { s, len, eq };
    for (u32 i = 0; i < *count; ++i)
        if (name_eq(lines[i], e)) {
            lines[i] = e;
            return true;
        }
    if (*count >= ENV_LINES_MAX) return false;
    lines[(*count)++] = e;
    return true;
}

bool shell_env_merge(const char* base, const char* const* extras, u32 extra_count, char* out, u32 cap) {
    if (!cap) return false;
    out[0] = 0;
    EnvLine lines[ENV_LINES_MAX];
    u32 count = 0;
    for (const char* p = base; p && *p;) {
        const char* e = p;
        while (*e && *e != '\n') ++e;
        u32 len = (u32)(e - p);
        if (len && p[len - 1] == '\r') --len;
        if (!add_line(lines, &count, p, len)) return false;
        p = *e ? e + 1 : e;
    }
    for (u32 i = 0; i < extra_count; ++i) {
        const char* s = extras[i];
        if (!s || !*s || !add_line(lines, &count, s, (u32)strlen(s))) return false;
    }
    u32 n = 0;
    for (u32 i = 0; i < count; ++i) {
        if (n + lines[i].len + 2 > cap) {
            out[0] = 0;
            return false;
        }
        memcpy(out + n, lines[i].s, lines[i].len);
        n += lines[i].len;
        out[n++] = '\n';
    }
    out[n] = 0;
    return true;
}

void shell_start_dir(const char* wanted, char* out, u32 cap) {
    if (!cap) return;
    out[0] = 0;
    if (wanted && wanted[0] && path_is_dir(wanted) && str_copy(out, cap, wanted) == strlen(wanted)) return;
    if (!str_expand_env(out, cap, "%USERPROFILE%") || !path_is_dir(out)) out[0] = 0;
}

static bool ends_with_ci(const char* s, const char* suffix) {
    const size_t n = strlen(s), m = strlen(suffix);
    return n >= m && str_ieq(s + n - m, suffix);
}

bool shell_program_cmdline(const char* exe, const char* args, char* out, u32 cap, bool comspec_from_env) {
    if (!cap) return false;
    out[0] = 0;
    if (!exe || !exe[0]) return false;
    char quoted[1100];
    if (!shell_quote_path(exe, quoted, sizeof(quoted))) return false;
    const bool batch = ends_with_ci(exe, ".cmd") || ends_with_ci(exe, ".bat");
    const u32 args_len = args && args[0] ? (u32)strlen(args) + 1 : 0;
    if (!batch) {
        if (strlen(quoted) + args_len + 1 > cap) return false;
        str_copy(out, cap, quoted);
    } else {
        // cmd /c "<line>": with outer quotes cmd strips the first and last quote and runs the rest verbatim.
        char comspec[600];
        const bool found = comspec_from_env ? str_expand_env(comspec, sizeof(comspec), "%ComSpec%") && comspec[0] &&
                                                  comspec[0] != '%'
                                            : shell_system_exe("cmd.exe", comspec, sizeof(comspec));
        if (!found) str_copy(comspec, sizeof(comspec), "cmd.exe");
        char cs_quoted[620];
        if (!shell_quote_path(comspec, cs_quoted, sizeof(cs_quoted))) return false;
        if (strlen(cs_quoted) + 5 + strlen(quoted) + args_len + 2 > cap) return false;
        str_copy(out, cap, cs_quoted);
        str_append(out, cap, " /c \"");
        str_append(out, cap, quoted);
    }
    if (args_len) {
        str_append(out, cap, " ");
        str_append(out, cap, args);
    }
    if (batch) str_append(out, cap, "\"");
    return true;
}
