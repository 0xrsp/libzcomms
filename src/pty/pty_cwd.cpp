// Current directory of a child process: PEB -> ProcessParameters -> CurrentDirectory.DosPath (64-bit layout).
#include "pty_internal.h"
#include <stdlib.h>

static_assert(sizeof(void*) == 8, "the PEB offsets below are the 64-bit layout");

namespace {
struct BasicInfo {      // PROCESS_BASIC_INFORMATION
    LONG exit_status;
    u64 peb;
    u64 affinity;
    LONG base_priority;
    u64 pid;
    u64 parent_pid;
};
struct UnicodeString64 {
    u16 length;         // bytes
    u16 max_length;
    u32 pad;
    u64 buffer;
};
typedef LONG(NTAPI* NtQueryInformationProcessFn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
}  // namespace

constexpr u64 PEB_PROCESS_PARAMETERS = 0x20;
constexpr u64 PARAMS_CURRENT_DIRECTORY = 0x38;     // CURDIR.DosPath
constexpr u32 MAX_PATH_BYTES = 32767 * 2;

static bool read_exact(HANDLE process, u64 at, void* out, size_t n) {
    SIZE_T got = 0;
    return at && ReadProcessMemory(process, (const void*)at, out, n, &got) && got == n;
}

bool process_query_cwd(void* process, char* out, u32 cap) {
    if (!cap) return false;
    out[0] = 0;
    static NtQueryInformationProcessFn query =
        (NtQueryInformationProcessFn)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    BOOL wow = FALSE;
    if (!query || !process || !IsWow64Process(process, &wow) || wow) return false;
    BasicInfo bi = {};
    if (query(process, 0 /* ProcessBasicInformation */, &bi, sizeof(bi), nullptr) < 0) return false;
    u64 params = 0;
    UnicodeString64 dir = {};
    if (!read_exact(process, bi.peb + PEB_PROCESS_PARAMETERS, &params, sizeof(params))) return false;
    if (!read_exact(process, params + PARAMS_CURRENT_DIRECTORY, &dir, sizeof(dir))) return false;
    if (dir.length == 0 || (dir.length & 1) || dir.length > MAX_PATH_BYTES || !dir.buffer) return false;
    u32 n = dir.length / 2;
    wchar_t* w = (wchar_t*)malloc(((size_t)n + 1) * sizeof(wchar_t));
    if (!w) return false;
    bool ok = read_exact(process, dir.buffer, w, dir.length);
    if (ok) {
        if (n > 1 && w[n - 1] == L'\\' && !(n == 3 && w[1] == L':')) --n;     // keep "C:\"
        w[n] = 0;
        const int need = WideCharToMultiByte(CP_UTF8, 0, w, (int)n + 1, nullptr, 0, nullptr, nullptr);
        ok = need > 1 && (u32)need <= cap && WideCharToMultiByte(CP_UTF8, 0, w, (int)n + 1, out, (int)cap, nullptr, nullptr) > 0;
        if (!ok) out[0] = 0;
    }
    free(w);
    return ok;
}
