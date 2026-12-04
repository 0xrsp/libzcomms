// Shell open / explore / select (shellopen.h). No validation here: callers pass checked input.
#include "zc/shellopen.h"
#include "zc/str.h"
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdio.h>
#include <string.h>

static void to_backslashes(wchar_t* w) {
    for (; *w; ++w)
        if (*w == L'/') *w = L'\\';
}

bool shell_open_ex(const char* target, u32 flags, char* err, u32 cap) {
    if (cap) err[0] = 0;
    wchar_t* w = target ? wide_dup(target) : nullptr;
    if (!w || !w[0]) {
        free(w);
        snprintf(err, cap, "nothing to open");
        return false;
    }
    if (flags & SHELL_OPEN_BACKSLASHES) to_backslashes(w);
    const HINSTANCE h = ShellExecuteW(nullptr, (flags & SHELL_OPEN_EXPLORE) ? L"explore" : L"open", w, nullptr, nullptr,
                                      SW_SHOWNORMAL);
    if (flags & SHELL_OPEN_WIPE) SecureZeroMemory(w, wcslen(w) * sizeof(wchar_t));
    free(w);
    const INT_PTR code = (INT_PTR)h;
    if (code > 32) return true;
    snprintf(err, cap, "the shell could not open it (error %d)", (int)code);
    return false;
}

bool shell_open(const char* url_or_path) {
    char err[96];
    return shell_open_ex(url_or_path, 0, err, sizeof(err));
}

bool shell_explore(const char* dir) {
    char err[96];
    return shell_open_ex(dir, SHELL_OPEN_EXPLORE | SHELL_OPEN_BACKSLASHES, err, sizeof(err));
}

bool shell_select_in_folder(const char* path, char* err, u32 cap) {
    if (cap) err[0] = 0;
    wchar_t* w = path ? wide_dup(path) : nullptr;
    if (!w || !w[0]) {
        free(w);
        snprintf(err, cap, "Bad path");
        return false;
    }
    to_backslashes(w);
    const DWORD attr = GetFileAttributesW(w);
    bool ok = false;
    if (attr == INVALID_FILE_ATTRIBUTES) {
        free(w);
        snprintf(err, cap, "\"%s\" does not exist.", path);
        return false;
    }
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        ok = shell_explore(path);
    } else {
        // SHOpenFolderAndSelectItems needs COM: balanced init when the caller hasn't (S_FALSE: already was).
        const HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        PIDLIST_ABSOLUTE pidl = nullptr;
        if (SUCCEEDED(SHParseDisplayName(w, nullptr, &pidl, 0, nullptr))) {
            ok = SUCCEEDED(SHOpenFolderAndSelectItems(pidl, 0, nullptr, 0));
            CoTaskMemFree(pidl);
        }
        if (SUCCEEDED(co)) CoUninitialize();
    }
    free(w);
    if (!ok) snprintf(err, cap, "Explorer could not open \"%s\".", path);
    return ok;
}

bool shell_exe_is_console(const char* exe_path) {
    wchar_t* w = exe_path ? wide_dup(exe_path) : nullptr;
    if (!w) return false;
    const DWORD_PTR r = SHGetFileInfoW(w, 0, nullptr, 0, SHGFI_EXETYPE);
    free(w);
    return LOWORD(r) == 0x4550 && HIWORD(r) == 0;      // "PE", no subsystem version = console
}

u32 ext_split_command(const char* cmdline, const char* path, bool append_path, char* buf, u32 buf_cap, const char** out,
                      u32 out_cap) {
    if (!cmdline || !cmdline[0] || !buf || !out) return 0;
    wchar_t* wline = wide_dup(cmdline);
    if (!wline) return 0;
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(wline, &argc);
    free(wline);
    if (!argv) return 0;
    u32 n = 0, used = 0;
    bool mentioned = false, overflow = false;
    auto put = [&](const char* s, u32 len) {
        if (used + (u64)len >= buf_cap) { overflow = true; return; }
        memcpy(buf + used, s, len);
        used += len;
    };
    for (int i = 0; i < argc && n + 1 < out_cap && !overflow; ++i) {
        char* arg = utf8_dup(argv[i]);
        if (!arg) { overflow = true; break; }
        out[n++] = buf + used;
        for (const char* p = arg; *p && !overflow;) {
            const char* hit = strstr(p, "{path}");
            if (!hit) { put(p, (u32)strlen(p)); break; }
            put(p, (u32)(hit - p));
            if (path) put(path, (u32)strlen(path));
            mentioned = true;
            p = hit + 6;
        }
        put("", 1);
        free(arg);
    }
    LocalFree(argv);
    if (!overflow && append_path && !mentioned && path && n && n < out_cap) {
        out[n++] = buf + used;
        put(path, (u32)strlen(path) + 1);
    }
    return overflow ? 0 : n;
}
