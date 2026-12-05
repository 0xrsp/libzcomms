// Process hardening (zc/harden.h). Hardening can't be undone, so it runs in a helper child (this exe with
// --zc-os-harden FLAGS) that checks itself and reports through its exit code. The TLS callback that protects new
// threads must be linked from the static library: the child proves it ran (count + the new thread's DACL).
#include "zc/harden.h"
#include "zc/proc.h"
#include "zc/str.h"
#include "zc/test.h"
#include <windows.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdlib.h>

namespace {
enum HardenFail : int {
    HF_TLS_COUNT = 1,
    HF_THREAD_DACL = 2,
    HF_PROCESS_DACL = 4,
    HF_IMAGE_POLICY = 8,
    HF_EXT_POLICY = 16,
    HF_RETURN = 32,
    HF_UNEXPECTED = 64,
};
struct IdleSync {
    HANDLE ready;
    HANDLE stop;
};
}  // namespace

static DWORD WINAPI idle_thread(void* p) {
    IdleSync* s = (IdleSync*)p;
    SetEvent(s->ready);
    WaitForSingleObject(s->stop, INFINITE);
    return 0;
}

// DACL of a kernel object: ACE count and the first ACE's mask (the user's entry when hardened).
static bool dacl_info(HANDLE h, u32* count, u32* first_mask) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(h, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS)
        return false;
    bool ok = dacl != nullptr;
    if (ok) {
        *count = dacl->AceCount;
        void* ace = nullptr;
        ok = GetAce(dacl, 0, &ace) && ((ACE_HEADER*)ace)->AceType == ACCESS_ALLOWED_ACE_TYPE;
        if (ok) *first_mask = ((ACCESS_ALLOWED_ACE*)ace)->Mask;
    }
    LocalFree(sd);
    return ok;
}

TEST_EARLY(os_harden_helper) {
    if (argc < 3 || wcscmp(argv[1], L"--zc-os-harden")) return -1;
    const u32 flags = (u32)wcstoul(argv[2], nullptr, 10);
    int fail = 0;
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY base_img = {};
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY base_ext = {};
    GetProcessMitigationPolicy(GetCurrentProcess(), ProcessImageLoadPolicy, &base_img, sizeof(base_img));
    GetProcessMitigationPolicy(GetCurrentProcess(), ProcessExtensionPointDisablePolicy, &base_ext, sizeof(base_ext));
    harden_dll_search();
    if (!harden_process(flags)) fail |= HF_RETURN;
    IdleSync sync = { CreateEventW(nullptr, TRUE, FALSE, nullptr), CreateEventW(nullptr, TRUE, FALSE, nullptr) };
    HANDLE t = CreateThread(nullptr, 0, idle_thread, &sync, 0, nullptr);
    if (t) WaitForSingleObject(sync.ready, 10000);      // DLL_THREAD_ATTACH (the TLS callback) ran before the start routine
    u32 count = 0, mask = 0;
    const bool got = t && dacl_info(t, &count, &mask);
    constexpr u32 THREAD_USER = THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
    constexpr u32 PROCESS_USER = PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE;
    if (flags & HARDEN_THREAD_DACL) {
        if (harden_tls_thread_count() < 1) fail |= HF_TLS_COUNT;
        if (!got || count != 4 || mask != THREAD_USER) fail |= HF_THREAD_DACL;
    } else {
        if (harden_tls_thread_count() != 0) fail |= HF_UNEXPECTED;
        if (got && count == 4 && mask == THREAD_USER) fail |= HF_UNEXPECTED;
    }
    const bool pgot = dacl_info(GetCurrentProcess(), &count, &mask);
    if (flags & HARDEN_PROCESS_DACL) {
        if (!pgot || count != 4 || mask != PROCESS_USER) fail |= HF_PROCESS_DACL;
    } else if (pgot && count == 4 && mask == PROCESS_USER) {
        fail |= HF_UNEXPECTED;
    }
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY img = {};
    if (!GetProcessMitigationPolicy(GetCurrentProcess(), ProcessImageLoadPolicy, &img, sizeof(img)) ||
        img.NoRemoteImages != ((base_img.NoRemoteImages || (flags & HARDEN_NO_REMOTE_IMAGES)) ? 1u : 0u) ||
        img.NoLowMandatoryLabelImages != ((base_img.NoLowMandatoryLabelImages || (flags & HARDEN_NO_LOW_LABEL_IMAGES)) ? 1u : 0u) ||
        img.PreferSystem32Images != ((base_img.PreferSystem32Images || (flags & HARDEN_PREFER_SYSTEM32)) ? 1u : 0u))
        fail |= HF_IMAGE_POLICY;
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ext = {};
    if (!GetProcessMitigationPolicy(GetCurrentProcess(), ProcessExtensionPointDisablePolicy, &ext, sizeof(ext)) ||
        ext.DisableExtensionPoints != ((base_ext.DisableExtensionPoints || (flags & HARDEN_NO_EXTENSION_POINTS)) ? 1u : 0u))
        fail |= HF_EXT_POLICY;
    SetEvent(sync.stop);
    if (t) {
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
    }
    CloseHandle(sync.ready);
    CloseHandle(sync.stop);
    return fail;
}

static int run_harden_child(u32 flags) {
    char exe[PATH_CAP], f[16];
    utf8_from_wide(exe, sizeof(exe), test_self_exe());
    snprintf(f, sizeof(f), "%u", flags);
    const char* args[] = { "--zc-os-harden", f };
    ProcOpts o = {};
    o.exe = exe;
    o.args = args;
    o.arg_count = 2;
    o.timeout_ms = 30000;
    ProcResult r;
    proc_run(&o, &r);
    const int code = r.started && !r.timed_out ? (int)r.exit_code : -1;
    proc_result_free(&r);
    return code;
}

TEST(test_os_harden, "os/harden: mitigations, process / thread DACLs, TLS callback linked") {
    // In this (not hardened) process the callback is linked but not armed.
    CHECK(harden_tls_thread_count() == 0);
    int code = run_harden_child(HARDEN_DEFAULT);
    CHECKF(code == 0, "default flags: child failures 0x%x", code);
    code = run_harden_child(HARDEN_THREAD_DACL);
    CHECKF(code == 0, "thread DACL only: child failures 0x%x", code);
    code = run_harden_child(HARDEN_NO_REMOTE_IMAGES | HARDEN_NO_EXTENSION_POINTS);
    CHECKF(code == 0, "two mitigations only: child failures 0x%x", code);
    code = run_harden_child(0);
    CHECKF(code == 0, "nothing: child failures 0x%x", code);
}
