// Exe path, known folders, portable ini rule (zc/appdirs.h); portable file trust (zc/filetrust.h).
#include "zc/test.h"
#include "zc/appdirs.h"
#include "zc/fileio.h"
#include "zc/filetrust.h"
#include "zc/str.h"
#include <windows.h>
#include <shlobj.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>

TEST(test_exe_path, "fs: exe_path / exe_dir") {
    char p[PATH_CAP], d[PATH_CAP], want[PATH_CAP];
    CHECK(exe_path(p, sizeof(p)) && utf8_from_wide(want, sizeof(want), test_self_exe()) && str_ieq(p, want));
    CHECK(exe_dir(d, sizeof(d)) && path_is_dir(d) && strlen(d) < strlen(p) && !_strnicmp(p, d, strlen(d)));
    CHECK(p[strlen(d)] == '\\');
    char tiny[4] = "x";
    CHECK(!exe_path(tiny, sizeof(tiny)) && tiny[0] == 0);
    CHECK(!exe_dir(tiny, sizeof(tiny)) && tiny[0] == 0);
}

TEST(test_known_folders, "fs: known folders match the shell's CSIDL paths (GUIDs without uuid.lib)") {
    struct { u8 kf; int csidl; } pairs[] = {
        { KNOWN_ROAMING_APP_DATA, CSIDL_APPDATA }, { KNOWN_LOCAL_APP_DATA, CSIDL_LOCAL_APPDATA },
        { KNOWN_DOCUMENTS, CSIDL_PERSONAL }, { KNOWN_DESKTOP, CSIDL_DESKTOPDIRECTORY }, { KNOWN_PROFILE, CSIDL_PROFILE },
        { KNOWN_PROGRAM_FILES, CSIDL_PROGRAM_FILES }, { KNOWN_PROGRAM_FILES_X86, CSIDL_PROGRAM_FILESX86 },
    };
    for (const auto& pr : pairs) {
        char got[PATH_CAP], want8[PATH_CAP];
        wchar_t want[MAX_PATH];
        CHECKF(known_folder(pr.kf, got, sizeof(got)), "known folder %u", pr.kf);
        CHECK(SUCCEEDED(SHGetFolderPathW(nullptr, pr.csidl, nullptr, SHGFP_TYPE_CURRENT, want)));
        utf8_from_wide(want8, sizeof(want8), want);
        CHECKF(str_ieq(got, want8), "%u: %s vs %s", pr.kf, got, want8);
    }
    char p[PATH_CAP];
    CHECK(known_folder(KNOWN_LOCAL_APP_DATA_LOW, p, sizeof(p)) && strstr(p, "LocalLow"));
    CHECK(known_folder(KNOWN_DOWNLOADS, p, sizeof(p)) && p[0]);
    if (known_folder(KNOWN_USER_PROGRAM_FILES, p, sizeof(p))) CHECK(strstr(p, "\\Programs") != nullptr);
    CHECK(!known_folder(KNOWN_FOLDER_COUNT, p, sizeof(p)) && !p[0]);
    char tiny[3] = "x";
    CHECK(!known_folder(KNOWN_PROFILE, tiny, sizeof(tiny)) && !tiny[0]);
    // <roaming>\<app>, not created.
    char base[PATH_CAP], want[PATH_CAP];
    CHECK(known_folder(KNOWN_ROAMING_APP_DATA, base, sizeof(base)) && path_join(want, sizeof(want), base, "zc-test-app"));
    CHECK(app_data_dir(KNOWN_ROAMING_APP_DATA, "zc-test-app", false, p, sizeof(p)) && !strcmp(p, want));
    CHECK(!app_data_dir(KNOWN_ROAMING_APP_DATA, "", false, p, sizeof(p)) && !p[0]);
}

static bool refuse(const char* path8, char* why, u32 cap, void* user) {
    ++*(u32*)user;
    str_copy(why, cap, "nope");
    return false;
}

static bool accept_any(const char* path8, char* why, u32 cap, void* user) {
    ++*(u32*)user;
    return true;
}

TEST(test_app_ini_path, "fs: portable ini next to the exe, else %APPDATA%\\<app>\\<app>.ini") {
    char dir[PATH_CAP], ini[PATH_CAP], base[PATH_CAP], roaming[PATH_CAP];
    test_temp_path8("portable", dir, sizeof(dir));
    CHECK(dir_create_all(dir));
    CHECK(known_folder(KNOWN_ROAMING_APP_DATA, base, sizeof(base)));
    snprintf(roaming, sizeof(roaming), "%s\\zc-test-app\\zc-test-app.ini", base);
    AppIni r;
    // No portable file: the per-user path (not created without APPINI_CREATE_DIR).
    CHECK(app_ini_path_at(dir, "zc-test-app", "zc-test-app.ini", 0, nullptr, nullptr, &r));
    CHECK(!strcmp(r.path, roaming) && !r.portable && !r.rejected);
    CHECK(app_ini_path_at(nullptr, "zc-test-app", "zc-test-app.ini", 0, nullptr, nullptr, &r) && !strcmp(r.path, roaming));
    // A folder with that name counts only with APPINI_PORTABLE_ANY.
    path_join(ini, sizeof(ini), dir, "zc-test-app.ini");
    CHECK(dir_create_all(ini));
    CHECK(app_ini_path_at(dir, "zc-test-app", "zc-test-app.ini", 0, nullptr, nullptr, &r) && !r.portable);
    CHECK(app_ini_path_at(dir, "zc-test-app", "zc-test-app.ini", APPINI_PORTABLE_ANY, nullptr, nullptr, &r));
    CHECK(r.portable && !strcmp(r.path, ini));
    wchar_t wini[PATH_CAP];
    CHECK(wide_from_utf8(wini, PATH_CAP, ini) && RemoveDirectoryW(wini));
    // A file: portable, after the check.
    CHECK(file_write_atomic(ini, "[S]\n", 4));
    u32 calls = 0;
    CHECK(app_ini_path_at(dir, "zc-test-app", "zc-test-app.ini", 0, accept_any, &calls, &r));
    CHECK(r.portable && !strcmp(r.path, ini) && calls == 1 && !r.why[0]);
    CHECK(app_ini_path_at(dir, "zc-test-app", "zc-test-app.ini", 0, refuse, &calls, &r));
    CHECK(!r.portable && r.rejected && !strcmp(r.why, "nope") && !strcmp(r.path, roaming) && calls == 2);
    // The real exe folder: no zc-test-app.ini there.
    CHECK(app_ini_path("zc-test-app", "zc-test-app.ini", 0, nullptr, nullptr, &r) && !r.portable && !strcmp(r.path, roaming));
}

static bool write_file(const char* path8, const char* text) { return file_write_atomic(path8, text, (u32)strlen(text)); }

static bool write_ads(const char* path8, const char* text) {
    char ads[PATH_CAP];
    snprintf(ads, sizeof(ads), "%s:Zone.Identifier", path8);
    wchar_t w[PATH_CAP];
    if (!wide_from_utf8(w, PATH_CAP, ads)) return false;
    HANDLE f = INVALID_HANDLE_VALUE;
    for (u32 attempt = 0; attempt < 16; ++attempt) {
        f = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE) break;
        const DWORD e = GetLastError();
        if (e != ERROR_SHARING_VIOLATION && e != ERROR_LOCK_VIOLATION) return false;
        Sleep(20);
    }
    if (f == INVALID_HANDLE_VALUE) return false;
    const bool ok = file_write_all(f, text, strlen(text));
    CloseHandle(f);
    return ok;
}

// A folder (and the files created in it) with an explicit DACL: SYSTEM, Administrators and the current user, plus
// `extra` ACEs (SDDL).
static bool make_dir_with_acl(const char* dir8, const wchar_t* extra) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    union {
        TOKEN_USER user;
        u8 buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } u;
    DWORD size = 0;
    const bool got = GetTokenInformation(token, TokenUser, u.buf, sizeof(u.buf), &size) != 0;
    CloseHandle(token);
    LPWSTR sid = nullptr;
    if (!got || !ConvertSidToStringSidW(u.user.User.Sid, &sid)) return false;
    wchar_t sddl[512];
    swprintf(sddl, 512, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)%s", sid, extra);
    LocalFree(sid);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, FALSE };
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr))
        return false;
    wchar_t dir[PATH_CAP];
    const bool ok = wide_from_utf8(dir, PATH_CAP, dir8) && CreateDirectoryW(dir, &sa) != 0;
    LocalFree(sa.lpSecurityDescriptor);
    return ok;
}

TEST(test_file_trust, "fs: portable file trust (Mark of the Web, owner, ACLs)") {
    char dir[PATH_CAP], ini[PATH_CAP], why[256];

    // A private folder: trusted.
    test_temp_path8("trust-ok", dir, sizeof(dir));
    CHECK(make_dir_with_acl(dir, L""));
    path_join(ini, sizeof(ini), dir, "app.ini");
    CHECK(write_file(ini, "[General]\n"));
    CHECKF(file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)), "why: %s", why);
    CHECKF(filetrust_portable_check(ini, why, sizeof(why), nullptr), "why: %s", why);

    // Mark of the Web from the internet (ZoneId=3): rejected. Local / intranet zones are fine.
    CHECK(write_ads(ini, "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.invalid/app.zip\r\n"));
    CHECK(!file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)) && strstr(why, "Mark of the Web"));
    CHECKF(file_trust_ok(ini, FILETRUST_FILE_ACL | FILETRUST_FOLDER_ACL, why, sizeof(why)), "why: %s", why);   // zone not checked
    CHECK(write_ads(ini, "[ZoneTransfer]\r\nZoneId=1\r\n"));
    CHECKF(file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)), "why: %s", why);
    CHECK(write_ads(ini, "[ZoneTransfer]\r\n"));        // no zone: treated as untrusted
    CHECK(!file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)));
    char ads[PATH_CAP];
    snprintf(ads, sizeof(ads), "%s:Zone.Identifier", ini);
    bool deleted = false;
    for (u32 attempt = 0; attempt < 16 && !deleted; ++attempt) {
        deleted = file_delete(ads);
        if (!deleted && GetLastError() == ERROR_SHARING_VIOLATION) Sleep(20);
        else break;
    }
    CHECK(deleted);
    CHECK(file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)));

    // The file writable by Users: rejected.
    char ini2[PATH_CAP];
    path_join(ini2, sizeof(ini2), dir, "writable.ini");
    wchar_t w2[PATH_CAP];
    CHECK(wide_from_utf8(w2, PATH_CAP, ini2));
    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, FALSE };
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;OW)(A;;FW;;;BU)",
                                                               SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr));
    HANDLE f = CreateFileW(w2, GENERIC_WRITE, 0, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    LocalFree(sa.lpSecurityDescriptor);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    CHECK(!file_trust_ok(ini2, FILETRUST_ALL, why, sizeof(why)) && strstr(why, "other users can change it"));
    CHECK(file_trust_ok(ini2, FILETRUST_ZONE | FILETRUST_FOLDER_ACL, why, sizeof(why)));
    file_delete(ini2);
    file_delete(ini);

    // A folder where Everyone may add files (like the root of a secondary drive): rejected.
    test_temp_path8("trust-open", dir, sizeof(dir));
    CHECK(make_dir_with_acl(dir, L"(A;;0x2;;;WD)"));
    path_join(ini, sizeof(ini), dir, "app.ini");
    CHECK(write_file(ini, "[General]\n"));
    CHECK(!file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)) && strstr(why, "its folder"));
    CHECK(file_trust_ok(ini, FILETRUST_ZONE | FILETRUST_FILE_ACL, why, sizeof(why)));
    file_delete(ini);

    // Authenticated Users with inherited Modify (C:\ subfolders, secondary drives): rejected.
    test_temp_path8("trust-au", dir, sizeof(dir));
    CHECK(make_dir_with_acl(dir, L"(A;OICI;0x1301bf;;;AU)"));
    path_join(ini, sizeof(ini), dir, "app.ini");
    CHECK(write_file(ini, "[General]\n"));
    CHECK(!file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)));
    file_delete(ini);

    CHECK(!file_trust_ok("", FILETRUST_ALL, why, sizeof(why)) && !strcmp(why, "no path"));
    CHECK(!file_trust_ok(nullptr, FILETRUST_ALL, nullptr, 0));
    CHECK(!file_trust_ok("noslash.ini", FILETRUST_FOLDER_ACL, why, sizeof(why)));
    CHECK(file_trust_ok("whatever", 0, why, sizeof(why)));
}

TEST(test_file_trust_bypasses, "fs: file trust: more broad groups, conditional ACEs, '/' folders, stream paths") {
    char dir[PATH_CAP], ini[PATH_CAP], why[256];
    // Folders where a broad group other than the original six may add files: LOCAL, Remote Desktop Users, and a
    // conditional (callback) allow ACE for Everyone.
    const wchar_t* extra[] = { L"(A;;0x2;;;S-1-2-0)", L"(A;;0x2;;;RD)", L"(XA;;0x2;;;WD;(Member_of {SID(BA)}))" };
    for (u32 i = 0; i < ARRAY_COUNT(extra); ++i) {
        char name[32];
        snprintf(name, sizeof(name), "trust-broad%u", i);
        test_temp_path8(name, dir, sizeof(dir));
        CHECKF(make_dir_with_acl(dir, extra[i]), "acl %u", i);
        path_join(ini, sizeof(ini), dir, "app.ini");
        CHECK(write_file(ini, "[General]\n"));
        CHECKF(!file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)) && strstr(why, "its folder"), "acl %u: %s", i, why);
        file_delete(ini);
    }

    // The folder of "<private>\sub/app.ini" is "sub" (open to Everyone), not the private one above it.
    test_temp_path8("trust-slash", dir, sizeof(dir));
    CHECK(make_dir_with_acl(dir, L""));
    char sub[PATH_CAP];
    path_join(sub, sizeof(sub), dir, "sub");
    CHECK(make_dir_with_acl(sub, L"(A;;0x2;;;WD)"));
    snprintf(ini, sizeof(ini), "%s\\sub/app.ini", dir);
    CHECK(write_file(ini, "[General]\n"));
    CHECK(!file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)) && strstr(why, "its folder"));

    // A Mark of the Web can't be skipped with a stream path or a name Win32 trims.
    test_temp_path8("trust-ads", dir, sizeof(dir));
    CHECK(make_dir_with_acl(dir, L""));
    path_join(ini, sizeof(ini), dir, "app.ini");
    CHECK(write_file(ini, "[General]\n"));
    CHECK(write_ads(ini, "[ZoneTransfer]\r\nZoneId=3\r\n"));
    const char* suffix[] = { "::$DATA", ".", " ", ":x" };
    for (const char* s : suffix) {
        char p[PATH_CAP];
        snprintf(p, sizeof(p), "%s%s", ini, s);
        CHECKF(!file_trust_ok(p, FILETRUST_ALL, why, sizeof(why)), "accepted %s", p);
    }
    CHECK(!file_trust_ok(ini, FILETRUST_ALL, why, sizeof(why)) && strstr(why, "Mark of the Web"));
    file_delete(ini);
}
