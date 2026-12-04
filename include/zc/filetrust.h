#pragma once
// Whether a file next to a portable exe (a settings file that can define what runs, also elevated) can be trusted:
// not downloaded from the internet, and not changeable by other users.
#include "zc/types.h"

enum FileTrustFlags : u32 {
    FILETRUST_ZONE       = 1u << 0,     // no Mark of the Web: no "<path>:Zone.Identifier" stream, or ZoneId 0 / 1
                                        // (this computer / intranet); a stream without a ZoneId is untrusted
    FILETRUST_FILE_ACL   = 1u << 1,     // the file is owned by the current user / Administrators / SYSTEM /
                                        // TrustedInstaller and not writable by Everyone / Authenticated Users /
                                        // Users / INTERACTIVE / Guests / Anonymous (allow ACEs; deny ACEs not credited)
    FILETRUST_FOLDER_ACL = 1u << 2,     // the same for the folder it is in (no adding / deleting files there)
};
constexpr u32 FILETRUST_ALL = FILETRUST_ZONE | FILETRUST_FILE_ACL | FILETRUST_FOLDER_ACL;

// Runs the checks in `flags` (in the order above). On false `why` (UTF-8, may be null) says which check failed,
// e.g. "it was downloaded from the internet (it has a Mark of the Web)", "other users can change its folder".
bool file_trust_ok(const char* path8, u32 flags, char* why, u32 cap);
// file_trust_ok(FILETRUST_ALL) with the AppIniCheckFn signature (zc/appdirs.h).
bool filetrust_portable_check(const char* path8, char* why, u32 cap, void* user);
