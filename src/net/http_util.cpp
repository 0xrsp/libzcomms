// Header lookup and error messages.
#include "zc/http.h"
#include "zc/str.h"
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>

bool http_header_get(const char* headers, const char* name, char* out, u32 cap) {
    if (cap) out[0] = 0;
    if (!headers || !name || !name[0]) return false;
    const size_t name_len = strlen(name);
    const char* line = headers;
    while (*line) {
        const char* end = line;
        while (*end && *end != '\r' && *end != '\n') ++end;
        if ((size_t)(end - line) > name_len && line[name_len] == ':' && !_strnicmp(line, name, name_len)) {
            const char* v = line + name_len + 1;
            const char* ve = end;
            while (v < ve && (*v == ' ' || *v == '\t')) ++v;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) --ve;
            if (cap) {
                u32 n = (u32)(ve - v);
                if (n >= cap) n = cap - 1;
                memcpy(out, v, n);
                out[n] = 0;
            }
            return true;
        }
        line = end;
        while (*line == '\r' || *line == '\n') ++line;
    }
    return false;
}

namespace {
struct ErrText {
    u32 code;
    const char* text;
};
}  // namespace

static const ErrText s_errors[] = {
    { ERROR_WINHTTP_TIMEOUT, "timed out" },
    { ERROR_WINHTTP_NAME_NOT_RESOLVED, "could not resolve the server name" },
    { ERROR_WINHTTP_CANNOT_CONNECT, "could not connect to the server" },
    { ERROR_WINHTTP_CONNECTION_ERROR, "the connection was reset" },
    { ERROR_WINHTTP_OPERATION_CANCELLED, "cancelled" },
    { ERROR_WINHTTP_SECURE_FAILURE, "TLS / certificate error" },
    { ERROR_WINHTTP_INVALID_URL, "invalid URL" },
    { ERROR_WINHTTP_UNRECOGNIZED_SCHEME, "unsupported URL scheme" },
    { ERROR_WINHTTP_INVALID_SERVER_RESPONSE, "invalid server response" },
    { ERROR_WINHTTP_REDIRECT_FAILED, "redirect failed" },
    { ERROR_WINHTTP_RESEND_REQUEST, "the request must be resent" },
    { ERROR_WINHTTP_LOGIN_FAILURE, "proxy / server login failed" },
    { ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR, "automatic proxy configuration failed" },
    { ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT, "bad proxy auto-config script" },
    { ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT, "could not download the proxy auto-config script" },
    { ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED, "the server requires a client certificate" },
    { ERROR_WINHTTP_HEADER_SIZE_OVERFLOW, "response headers too large" },
    { ERROR_WINHTTP_INTERNAL_ERROR, "internal WinHTTP error" },
    { ERROR_NOT_ENOUGH_MEMORY, "out of memory" },
    { ERROR_BUFFER_OVERFLOW, "response too large" },
};

void http_error_text(u32 err, char* out, u32 cap) {
    if (!cap) return;
    for (const ErrText& e : s_errors) {
        if (e.code == err) {
            snprintf(out, cap, "%s (%u)", e.text, err);
            return;
        }
    }
    wchar_t w[200] = {};
    DWORD n = 0;
    if (err >= WINHTTP_ERROR_BASE && err <= WINHTTP_ERROR_LAST)
        n = FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, GetModuleHandleW(L"winhttp.dll"), err,
                           0, w, ARRAY_COUNT(w), nullptr);
    if (!n)
        n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, err, 0, w, ARRAY_COUNT(w),
                           nullptr);
    while (n && (w[n - 1] == L'\r' || w[n - 1] == L'\n' || w[n - 1] == L' ' || w[n - 1] == L'.')) w[--n] = 0;
    char msg[200];
    if (!n || !utf8_from_wide_trunc(msg, sizeof(msg), w)) str_copy(msg, sizeof(msg), "error");
    snprintf(out, cap, "%s (%u)", msg, err);
}
