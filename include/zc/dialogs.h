#pragma once
// Native folder / file dialogs (common item dialog: IFileOpenDialog / IFileSaveDialog).
//
// Async (never blocks the ImGui frame; multi-acc-ade's folder_pick): the dialog runs on its own STA thread, owned by
// (and so disabling) the owner window; the result is polled on a later frame or delivered to a callback by
// folder_pick_dispatch() (zc_app_run calls it every frame). One async dialog at a time; start / poll / dispatch on
// the UI thread. The worker calls app_wake() (zc/wake.h) when the dialog closes.
//
//     if (ImGui::Button("Add folder...")) folder_pick("Add a folder", nullptr, on_folder, user);   // callback form
//     s_ticket = folder_pick_start("Add a folder", nullptr);                                      // polling form
//     each frame: char path[PATH_CAP]; if (folder_pick_poll(s_ticket, path, sizeof(path)) == PICK_DONE) use(path);
//
// Sync (peregrine / lw-github-gui / sane-win-term: run between frames, the dialog pumps messages into the window
// procedure): pick_run(&opts, out, cap). Needs COM (STA) on the calling thread.
#include "zc/types.h"

enum PickKind : u8 {
    PICK_FOLDER,                // a folder
    PICK_EXE,                   // an .exe file ("Programs (*.exe)" + "All files"; filters in the options are ignored)
    PICK_FILES,                 // existing files, multi-select: the result is the paths joined by '\n'
    PICK_FILE,                  // one existing file
    PICK_SAVE,                  // a file name to save to (overwrite prompt)
};
enum PickResult : u8 { PICK_PENDING, PICK_DONE, PICK_NONE };

struct PickFilter {
    const char* name;           // "Executables"
    const char* spec;           // "*.exe;*.dll"
};

struct PickOptions {
    u8 kind = PICK_FOLDER;
    const char* title = nullptr;            // null / "": the system's title
    const char* initial_dir = nullptr;      // start folder ('/' accepted); an existing file means its folder
    const char* file_name = nullptr;        // PICK_SAVE / PICK_FILE / PICK_FILES: the name field's initial text
    const char* default_ext = nullptr;      // PICK_SAVE: appended when the user types no extension ("exe", no dot)
    const PickFilter* filters = nullptr;    // file kinds (at most 16); the first is selected
    u32 filter_count = 0;
    bool all_files = true;                  // with filters: "All files" (*.*) appended
    void* owner = nullptr;                  // HWND; async: null = the folder_pick_set_owner window
};

// Modal dialog on this thread. True with the UTF-8 result in out (PICK_FILES: '\n'-joined paths; a path that does
// not fit out is left out); false when cancelled / failed / nothing fits.
bool pick_run(const PickOptions* o, char* out, u32 cap);

// Async. Returns a ticket, 0 when another dialog is open or it couldn't start.
u32 pick_start(const PickOptions* o);
// Async, callback form: `done` runs on the UI thread inside folder_pick_dispatch with the result; never on cancel.
bool pick_callback(const PickOptions* o, void (*done)(void* user, const char* path), void* user);

// multi-acc-ade's names (async): kind + title + initial folder, owned by the folder_pick_set_owner window.
void folder_pick_set_owner(void* hwnd);
u32 folder_pick_start(const char* title, const char* initial_dir, u8 kind = PICK_FOLDER);
// PICK_PENDING while open; PICK_DONE once with the UTF-8 result in out; PICK_NONE when cancelled / failed / the
// result doesn't fit out / unknown ticket. The ticket is forgotten after PICK_DONE / PICK_NONE.
u8 folder_pick_poll(u32 ticket, char* out, u32 cap);
bool folder_pick_busy();
bool folder_pick(const char* title, const char* initial_dir, void (*done)(void* user, const char* path), void* user,
                 u8 kind = PICK_FOLDER);
// UI thread, once per frame: delivers a finished callback-form result.
void folder_pick_dispatch();
