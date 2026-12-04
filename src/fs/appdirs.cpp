// Exe path, known folders, app data folder, portable ini rule (zc/appdirs.h).
#include "zc/appdirs.h"
#include "zc/fileio.h"
#include "zc/str.h"
#include <windows.h>
#include <shlobj.h>
#include <stdlib.h>
#include <string.h>

namespace {
// Known folder ids, defined here so no uuid.lib is needed (values from KnownFolders.h).
const GUID KNOWN_IDS[KNOWN_FOLDER_COUNT] = {
    { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } },     // RoamingAppData
    { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } },     // LocalAppData
    { 0xA520A1A4, 0x1780, 0x4FF6, { 0xBD, 0x18, 0x16, 0x73, 0x43, 0xC5, 0xAF, 0x16 } },     // LocalAppDataLow
    { 0xFDD39AD0, 0x238F, 0x46AF, { 0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7 } },     // Documents
    { 0xB4BFCC3A, 0xDB2C, 0x424C, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } },     // Desktop
    { 0x374DE290, 0x123F, 0x4565, { 0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B } },     // Downloads
    { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } },     // Profile
    { 0x905E63B6, 0xC1BF, 0x494E, { 0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A } },     // ProgramFiles
    { 0x7C5A40EF, 0xA0FB, 0x4BFC, { 0x87, 0x4A, 0xC0, 0xF2, 0xE0, 0xB9, 0xFA, 0x8E } },     // ProgramFilesX86
    { 0x5CD7AEE2, 0x2219, 0x4A67, { 0xB8, 0x5D, 0x6C, 0x9C, 0xE1, 0x56, 0x60, 0xCB } },     // UserProgramFiles
};
}  // namespace

bool exe_path(char* out, u32 cap) {
    if (!cap) return false;
    out[0] = 0;
    for (DWORD size = MAX_PATH; size <= 32768; size *= 2) {
        wchar_t* w = (wchar_t*)malloc((size_t)size * sizeof(wchar_t));
        if (!w) return false;
        const DWORD n = GetModuleFileNameW(nullptr, w, size);
        const bool done = n > 0 && n < size;
        const bool ok = done && utf8_from_wide(out, cap, w) > 0;
        free(w);
        if (n == 0) return false;
        if (done) return ok;
    }
    return false;
}

bool exe_dir(char* out, u32 cap) {
    if (!exe_path(out, cap)) return false;
    char* slash = strrchr(out, '\\');
    if (!slash) {
        out[0] = 0;
        return false;
    }
    if (slash > out && slash[-1] == ':') slash[1] = 0;      // "C:\x.exe" -> "C:\"
    else *slash = 0;
    return true;
}

bool known_folder(u8 which, char* out, u32 cap) {
    if (!cap) return false;
    out[0] = 0;
    if (which >= KNOWN_FOLDER_COUNT) return false;
    PWSTR w = nullptr;
    const bool ok = SUCCEEDED(SHGetKnownFolderPath(KNOWN_IDS[which], KF_FLAG_DEFAULT, nullptr, &w)) && w &&
                    utf8_from_wide(out, cap, w) > 0;
    CoTaskMemFree(w);
    if (!ok) out[0] = 0;
    return ok;
}

bool app_data_dir(u8 which, const char* app, bool create, char* out, u32 cap) {
    char base[PATH_CAP];
    if (!known_folder(which, base, sizeof(base)) || !app || !*app || !path_join(out, cap, base, app)) {
        if (cap) out[0] = 0;
        return false;
    }
    if (create && !dir_create_all(out)) {
        out[0] = 0;
        return false;
    }
    return true;
}

bool app_ini_path(const char* dir_name, const char* file_name, u32 flags, AppIniCheckFn check, void* user, AppIni* out) {
    char dir[PATH_CAP];
    if (!exe_dir(dir, sizeof(dir))) dir[0] = 0;
    return app_ini_path_at(dir, dir_name, file_name, flags, check, user, out);
}

bool app_ini_path_at(const char* portable_dir, const char* dir_name, const char* file_name, u32 flags, AppIniCheckFn check,
                     void* user, AppIni* out) {
    *out = {};
    char path[PATH_CAP];
    if (portable_dir && portable_dir[0] && path_join(path, sizeof(path), portable_dir, file_name)) {
        wchar_t w[PATH_CAP + 16];
        const DWORD a = path_wide_long(path, w, ARRAY_COUNT(w)) ? GetFileAttributesW(w) : INVALID_FILE_ATTRIBUTES;
        const bool exists = a != INVALID_FILE_ATTRIBUTES && ((flags & APPINI_PORTABLE_ANY) || !(a & FILE_ATTRIBUTE_DIRECTORY));
        if (exists) {
            if (!check || check(path, out->why, sizeof(out->why), user)) {
                str_copy(out->path, sizeof(out->path), path);
                out->why[0] = 0;
                out->portable = true;
                return true;
            }
            out->rejected = true;
            if (!out->why[0]) str_copy(out->why, sizeof(out->why), "refused by the check");
        }
    }
    char appdir[PATH_CAP];
    if (!app_data_dir(KNOWN_ROAMING_APP_DATA, dir_name, (flags & APPINI_CREATE_DIR) != 0, appdir, sizeof(appdir))) {
        // The folder couldn't be created: still name it (saving will report the failure).
        char base[PATH_CAP];
        if (!known_folder(KNOWN_ROAMING_APP_DATA, base, sizeof(base)) || !path_join(appdir, sizeof(appdir), base, dir_name))
            return false;
    }
    return path_join(out->path, sizeof(out->path), appdir, file_name);
}
