// Mark-of-the-Web and owner / ACL checks of a portable file (zc/filetrust.h).
#include "zc/filetrust.h"
#include "zc/fileio.h"
#include "zc/str.h"
#include <windows.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
constexpr u32 WPATH = 4096;

// Principals that stand for "other users" when they may write.
const WELL_KNOWN_SID_TYPE BROAD_SIDS[] = {
    WinWorldSid, WinAuthenticatedUserSid, WinBuiltinUsersSid, WinInteractiveSid, WinBuiltinGuestsSid, WinAnonymousSid,
};

const DWORD FILE_WRITE_RIGHTS = FILE_WRITE_DATA | FILE_APPEND_DATA | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
const DWORD DIR_WRITE_RIGHTS = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER |
                               GENERIC_WRITE | GENERIC_ALL;

struct UserSid {
    union {
        TOKEN_USER user;
        u8 buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    };
};
}  // namespace

static void set_why(char* why, u32 cap, const char* text) {
    if (why && cap) str_copy(why, cap, text);
}

// True when "<path>:Zone.Identifier" is absent or says ZoneId 0 (this computer) / 1 (intranet).
static bool zone_ok(const char* path8, char* why, u32 cap) {
    const size_t n = strlen(path8);
    char* ads8 = (char*)malloc(n + 20);
    wchar_t ads[WPATH];
    const bool conv = ads8 && snprintf(ads8, n + 20, "%s:Zone.Identifier", path8) > 0 && path_wide_long(ads8, ads, WPATH);
    free(ads8);
    if (!conv) {
        set_why(why, cap, "the path is too long");
        return false;
    }
    HANDLE h = CreateFileW(ads, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        // No stream; or a file system without alternate streams (FAT), which the ACL check rejects anyway.
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND || e == ERROR_INVALID_NAME ||
            e == ERROR_INVALID_PARAMETER)
            return true;
        set_why(why, cap, "its Zone.Identifier (download mark) can't be read");
        return false;
    }
    char text[4096];
    DWORD got = 0;
    const bool read = ReadFile(h, text, sizeof(text) - 1, &got, nullptr) != 0;
    CloseHandle(h);
    text[read ? got : 0] = 0;
    i32 zone = -1;
    for (const char* p = text; *p; ++p) {
        const bool line_start = p == text || p[-1] == '\n';
        if (!line_start || _strnicmp(p, "ZoneId=", 7) != 0) continue;
        p += 7;
        zone = 0;
        u32 digits = 0;
        for (; *p >= '0' && *p <= '9' && digits < 3; ++p, ++digits) zone = zone * 10 + (*p - '0');
        if (!digits) zone = -1;
        break;
    }
    if (zone >= 0 && zone <= 1) return true;
    set_why(why, cap, "it was downloaded from the internet (it has a Mark of the Web)");
    return false;
}

static bool current_user(UserSid* u) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD size = 0;
    const bool ok = GetTokenInformation(token, TokenUser, u->buf, sizeof(u->buf), &size) != 0;
    CloseHandle(token);
    return ok;
}

// S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464 (NT SERVICE\TrustedInstaller).
static bool is_trusted_installer(PSID sid) {
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID ti = nullptr;
    if (!AllocateAndInitializeSid(&nt, 6, 80, 956008885u, 3418522649u, 1831038044u, 1853292631u, 2271478464u, 0, 0, &ti))
        return false;
    const bool same = EqualSid(sid, ti) != 0;
    FreeSid(ti);
    return same;
}

static bool trusted_owner(PSID owner, PSID user) {
    if (!owner || !IsValidSid(owner)) return false;
    return EqualSid(owner, user) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) ||
           IsWellKnownSid(owner, WinLocalSystemSid) || is_trusted_installer(owner);
}

// True when an allow ACE that applies to the object itself gives a broad principal any of `rights`. Deny ACEs are
// not credited (stricter).
static bool broad_write(PACL dacl, DWORD rights) {
    if (!dacl) return true;     // NULL DACL: full access for everyone
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void* ace = nullptr;
        if (!GetAce(dacl, i, &ace) || !ace) continue;
        const ACE_HEADER* h = (const ACE_HEADER*)ace;
        if (h->AceType != ACCESS_ALLOWED_ACE_TYPE || (h->AceFlags & INHERIT_ONLY_ACE)) continue;
        const ACCESS_ALLOWED_ACE* a = (const ACCESS_ALLOWED_ACE*)ace;
        if (!(a->Mask & rights)) continue;
        PSID sid = (PSID)&a->SidStart;
        for (u32 k = 0; k < ARRAY_COUNT(BROAD_SIDS); ++k)
            if (IsWellKnownSid(sid, BROAD_SIDS[k])) return true;
    }
    return false;
}

// Owner + DACL check of one object; `what` names it in the reason ("it", "its folder").
static bool object_ok(const char* path8, bool dir, PSID user, const char* what, char* why, u32 cap) {
    wchar_t w[WPATH];
    if (!path_wide_long(path8, w, WPATH)) {
        set_why(why, cap, "the path is too long");
        return false;
    }
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    char msg[160];
    const DWORD e = GetNamedSecurityInfoW(w, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                          &owner, nullptr, &dacl, nullptr, &sd);
    bool ok = false;
    if (e != ERROR_SUCCESS) {
        snprintf(msg, sizeof(msg), "the permissions of %s can't be read (error %lu)", what, e);
    } else if (!owner) {
        snprintf(msg, sizeof(msg), "%s is on a drive without permissions (FAT / exFAT): anyone can change it", what);
    } else if (!trusted_owner(owner, user)) {
        snprintf(msg, sizeof(msg), "%s is owned by another user", what);
    } else if (broad_write(dacl, dir ? DIR_WRITE_RIGHTS : FILE_WRITE_RIGHTS)) {
        snprintf(msg, sizeof(msg), "other users can change %s", what);
    } else {
        ok = true;
    }
    if (sd) LocalFree(sd);
    if (!ok) set_why(why, cap, msg);
    return ok;
}

bool file_trust_ok(const char* path8, u32 flags, char* why, u32 cap) {
    if (why && cap) why[0] = 0;
    if (!path8 || !path8[0]) {
        set_why(why, cap, "no path");
        return false;
    }
    if ((flags & FILETRUST_ZONE) && !zone_ok(path8, why, cap)) return false;
    if (!(flags & (FILETRUST_FILE_ACL | FILETRUST_FOLDER_ACL))) return true;
    UserSid u;
    if (!current_user(&u)) {
        set_why(why, cap, "the current user is unknown");
        return false;
    }
    if ((flags & FILETRUST_FILE_ACL) && !object_ok(path8, false, u.user.User.Sid, "it", why, cap)) return false;
    if (!(flags & FILETRUST_FOLDER_ACL)) return true;
    const size_t n = strlen(path8);
    char* dir = (char*)malloc(n + 2);
    if (!dir) {
        set_why(why, cap, "out of memory");
        return false;
    }
    memcpy(dir, path8, n + 1);
    char* slash = strrchr(dir, '\\');
    if (!slash) {
        free(dir);
        set_why(why, cap, "the path has no folder");
        return false;
    }
    // "C:\x.ini" -> "C:\" (the root itself), else drop the name.
    if (slash > dir && slash[-1] == ':') slash[1] = 0;
    else *slash = 0;
    const bool ok = object_ok(dir, true, u.user.User.Sid, "its folder", why, cap);
    free(dir);
    return ok;
}

bool filetrust_portable_check(const char* path8, char* why, u32 cap, void* user) {
    return file_trust_ok(path8, FILETRUST_ALL, why, cap);
}
