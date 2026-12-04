#pragma once
// Where an app's files live: its exe, the user's known folders (no uuid.lib needed), the per-user app data
// folder, and the portable-ini rule ("<app>.ini next to the exe when it is there, else %APPDATA%\<app>\<app>.ini").
#include "zc/types.h"

// Full path of the running exe / its folder (UTF-8; no length limit beyond `cap`). False (out = "") on failure.
bool exe_path(char* out, u32 cap);
bool exe_dir(char* out, u32 cap);

enum KnownFolder : u8 {
    KNOWN_ROAMING_APP_DATA,         // %APPDATA%
    KNOWN_LOCAL_APP_DATA,           // %LOCALAPPDATA%
    KNOWN_LOCAL_APP_DATA_LOW,
    KNOWN_DOCUMENTS,
    KNOWN_DESKTOP,
    KNOWN_DOWNLOADS,
    KNOWN_PROFILE,                  // %USERPROFILE%
    KNOWN_PROGRAM_FILES,
    KNOWN_PROGRAM_FILES_X86,
    KNOWN_USER_PROGRAM_FILES,       // %LOCALAPPDATA%\Programs
    KNOWN_FOLDER_COUNT,
};
// SHGetKnownFolderPath(KF_FLAG_DEFAULT) as UTF-8. False (out = "") when unknown or it doesn't fit.
bool known_folder(u8 which, char* out, u32 cap);
// <known folder>\<app> (KNOWN_ROAMING_APP_DATA or KNOWN_LOCAL_APP_DATA, typically), created with its parents when
// `create`. False (out = "") when the folder is unknown, doesn't fit or can't be created.
bool app_data_dir(u8 which, const char* app, bool create, char* out, u32 cap);

// ---- portable ini ----

// Extra check of a portable ini before it is used (e.g. filetrust_portable_check): false + a reason rejects it and
// the per-user path is used instead.
typedef bool (*AppIniCheckFn)(const char* path8, char* why, u32 cap, void* user);

enum AppIniFlags : u32 {
    APPINI_PORTABLE_ANY = 1u << 0,      // anything with that name next to the exe counts (even a folder); default: a
                                        // regular file only
    APPINI_CREATE_DIR   = 1u << 1,      // create the %APPDATA%\<dir> folder when the per-user path is chosen
};

struct AppIni {
    char path[PATH_CAP];        // the ini to use ("" when not even the per-user folder is known)
    bool portable;              // path is next to the exe
    bool rejected;              // a portable ini was there but the check refused it (reason in why)
    char why[256];
};

// "<exe dir>\<file_name>" when it exists (and passes `check`, may be null), else "%APPDATA%\<dir_name>\<file_name>".
// Returns false when out->path is "".
bool app_ini_path(const char* dir_name, const char* file_name, u32 flags, AppIniCheckFn check, void* user, AppIni* out);
// The same rule with another folder in place of the exe's ("" / null: no portable ini).
bool app_ini_path_at(const char* portable_dir, const char* dir_name, const char* file_name, u32 flags, AppIniCheckFn check,
                     void* user, AppIni* out);
