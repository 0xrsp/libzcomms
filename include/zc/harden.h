#pragma once
// Process hardening (area os), first thing in main / wWinMain (also in helper modes such as an elevated broker).
#include "zc/types.h"

// Run-time DLL loads (delay loads, COM servers, LoadLibrary calls) search System32 only; the current directory and
// the exe's folder are never searched. Static imports get the same through the linker's /DEPENDENTLOADFLAG:0x800.
void harden_dll_search();

enum HardenFlags : u32 {
    // Image-load mitigation policy.
    HARDEN_NO_REMOTE_IMAGES = 1,        // no DLLs from network shares
    HARDEN_NO_LOW_LABEL_IMAGES = 2,     // no DLLs with a low mandatory label (written by sandboxed processes)
    HARDEN_PREFER_SYSTEM32 = 4,         // System32 before the application folder for known names
    // Extension points: no AppInit DLLs, legacy hooks (SetWindowsHookEx DLL injection), legacy IMEs, Winsock LSPs.
    HARDEN_NO_EXTENSION_POINTS = 8,
    // Other processes of the same user can open this process only for query (limited) / synchronize / terminate
    // (Task Manager, taskkill): no memory reads / writes, handle duplication, remote threads or DACL edits. SYSTEM
    // and Administrators keep full access. Debuggers must start the process (or run elevated) to attach.
    HARDEN_PROCESS_DACL = 16,
    // The same for every thread (query limited / synchronize): existing threads now, new ones from a TLS callback as
    // they start. Not through the token's default DACL, which children would inherit (shells, their named objects).
    HARDEN_THREAD_DACL = 32,

    HARDEN_DEFAULT = 63,                // all of the above (sane-win-term's set)
};

// Applies `flags` (HardenFlags). Returns false when a step failed (the process still runs; the other steps are
// applied anyway). The thread DACL can't be undone for threads that already started.
bool harden_process(u32 flags = HARDEN_DEFAULT);

// Threads that had the thread DACL applied by the TLS callback so far (tests: proves the callback is linked).
u32 harden_tls_thread_count();
