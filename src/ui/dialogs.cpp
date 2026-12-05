// Folder / file dialogs, sync and on a worker STA thread (zc/dialogs.h).
#include "zc/dialogs.h"
#include "zc/str.h"
#include "zc/wake.h"
#include <windows.h>
#include <shobjidl.h>
#include <stdlib.h>
#include <string.h>
#include <atomic>

namespace {
constexpr u32 FILTER_MAX = 16;
constexpr u32 FILTER_SPEC_MAX = 2048;   // UTF-16 units of one pattern list ("All supported files" lists run long)
constexpr u32 RESULT_CAP = 32768;       // UTF-16 units; PICK_FILES: paths joined by '\n'

// Everything a dialog needs, as UTF-16 copies (the async form outlives the caller's strings).
struct PickSpec {
    u8 kind;
    void* owner;
    wchar_t title[256];
    wchar_t initial[PATH_CAP];
    wchar_t file_name[512];
    wchar_t ext[32];
    wchar_t filter_name[FILTER_MAX][96];
    wchar_t filter_spec[FILTER_MAX][FILTER_SPEC_MAX];
    u32 filter_count;
    bool all_files;
};

struct PickSlot {
    std::atomic<u8> state;      // PickResult (PICK_PENDING while the dialog is open)
    u32 ticket;                 // 0 = idle
    PickSpec spec;
    wchar_t result[RESULT_CAP];
    void (*done)(void*, const char*);
    void* user;
};
}  // namespace

static PickSlot s_pick;
static u32 s_next_ticket = 1;
static void* s_owner;

// Display text (titles, names): truncated rather than dropped.
static void to_wide(wchar_t* out, u32 cap, const char* s) {
    if (!s || !wide_from_utf8_trunc(out, cap, s)) out[0] = 0;
}

static bool make_spec(const PickOptions* o, PickSpec* s) {
    memset(s, 0, sizeof(*s));
    s->kind = o->kind;
    s->owner = o->owner;
    s->all_files = o->all_files;
    to_wide(s->title, ARRAY_COUNT(s->title), o->title);
    // Paths: exact, never a truncated folder.
    if (o->initial_dir && o->initial_dir[0] && !wide_from_utf8(s->initial, ARRAY_COUNT(s->initial), o->initial_dir)) s->initial[0] = 0;
    if (o->file_name && !wide_from_utf8(s->file_name, ARRAY_COUNT(s->file_name), o->file_name)) s->file_name[0] = 0;
    to_wide(s->ext, ARRAY_COUNT(s->ext), o->default_ext);
    if (o->kind == PICK_EXE) {
        wcscpy_s(s->filter_name[0], L"Programs");
        wcscpy_s(s->filter_spec[0], L"*.exe");
        s->filter_count = 1;
        s->all_files = true;
    } else if (o->kind != PICK_FOLDER) {
        for (u32 i = 0; o->filters && i < o->filter_count && s->filter_count < FILTER_MAX; ++i) {
            const PickFilter& f = o->filters[i];
            if (!f.spec || !f.spec[0]) continue;
            to_wide(s->filter_name[s->filter_count], ARRAY_COUNT(s->filter_name[0]), f.name ? f.name : f.spec);
            if (!wide_from_utf8(s->filter_spec[s->filter_count], ARRAY_COUNT(s->filter_spec[0]), f.spec)) continue;
            ++s->filter_count;
        }
    }
    return true;
}

// The start folder: '/' → '\', an existing file → its folder.
static void set_start_folder(IFileDialog* d, const wchar_t* initial) {
    if (!initial[0]) return;
    wchar_t dir[PATH_CAP];
    if (wcscpy_s(dir, initial)) return;
    for (wchar_t* p = dir; *p; ++p)
        if (*p == L'/') *p = L'\\';
    const DWORD attr = GetFileAttributesW(dir);
    if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        if (wchar_t* slash = wcsrchr(dir, L'\\')) *slash = 0;
    }
    IShellItem* folder = nullptr;
    if (SUCCEEDED(SHCreateItemFromParsingName(dir, nullptr, IID_PPV_ARGS(&folder)))) {
        d->SetFolder(folder);
        folder->Release();
    }
}

// Appends one path to the '\n'-joined result; a path that doesn't fit is left out.
static bool append_path(wchar_t* out, u32 cap, u32* len, const wchar_t* path) {
    const size_t pl = wcslen(path);
    if (*len + pl + 2 > cap) return false;
    if (*len) out[(*len)++] = L'\n';
    memcpy(out + *len, path, pl * sizeof(wchar_t));
    *len += (u32)pl;
    out[*len] = 0;
    return true;
}

static bool item_path(IShellItem* item, wchar_t* out, u32 cap, u32* len) {
    PWSTR p = nullptr;
    if (FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &p)) || !p) return false;
    const bool ok = append_path(out, cap, len, p);
    CoTaskMemFree(p);
    return ok;
}

static bool run_dialog(const PickSpec* s, wchar_t* out, u32 cap) {
    out[0] = 0;
    const bool save = s->kind == PICK_SAVE;
    IFileDialog* d = nullptr;
    if (save) {
        IFileSaveDialog* sd = nullptr;
        if (FAILED(CoCreateInstance(__uuidof(FileSaveDialog), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&sd)))) return false;
        d = sd;
    } else {
        IFileOpenDialog* od = nullptr;
        if (FAILED(CoCreateInstance(__uuidof(FileOpenDialog), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&od)))) return false;
        d = od;
    }
    DWORD opts = 0;
    d->GetOptions(&opts);
    opts |= FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR;
    if (s->kind == PICK_FOLDER) opts |= FOS_PICKFOLDERS;
    else if (save) opts |= FOS_OVERWRITEPROMPT;
    else opts |= FOS_FILEMUSTEXIST;
    if (s->kind == PICK_FILES) opts |= FOS_ALLOWMULTISELECT;
    d->SetOptions(opts);
    if (s->filter_count) {
        COMDLG_FILTERSPEC specs[FILTER_MAX + 1];
        u32 n = 0;
        for (; n < s->filter_count; ++n) specs[n] = { s->filter_name[n], s->filter_spec[n] };
        if (s->all_files) specs[n++] = { L"All files", L"*.*" };
        d->SetFileTypes(n, specs);
    }
    if (s->title[0]) d->SetTitle(s->title);
    if (s->file_name[0] && s->kind != PICK_FOLDER) d->SetFileName(s->file_name);
    if (s->ext[0] && save) d->SetDefaultExtension(s->ext);
    set_start_folder(d, s->initial);

    bool ok = false;
    u32 len = 0;
    if (SUCCEEDED(d->Show((HWND)s->owner))) {
        if (s->kind == PICK_FILES) {
            IShellItemArray* items = nullptr;
            if (SUCCEEDED(((IFileOpenDialog*)d)->GetResults(&items))) {
                DWORD n = 0;
                items->GetCount(&n);
                for (DWORD i = 0; i < n; ++i) {
                    IShellItem* item = nullptr;
                    if (FAILED(items->GetItemAt(i, &item))) continue;
                    item_path(item, out, cap, &len);
                    item->Release();
                }
                items->Release();
                ok = len > 0;
            }
        } else {
            IShellItem* item = nullptr;
            if (SUCCEEDED(d->GetResult(&item))) {
                ok = item_path(item, out, cap, &len);
                item->Release();
            }
        }
    }
    d->Release();
    return ok;
}

// UTF-16 result → UTF-8 out. PICK_FILES: paths that don't fit out are left out; one path: must fit whole.
static bool result_to_utf8(const wchar_t* res, bool multi, char* out, u32 cap) {
    if (!cap) return false;
    out[0] = 0;
    if (!multi) return utf8_from_wide(out, cap, res) != 0;
    u32 len = 0;
    wchar_t path[PATH_CAP];
    char path8[PATH_CAP * 3];
    for (const wchar_t* p = res; *p;) {
        const wchar_t* e = wcschr(p, L'\n');
        const size_t n = e ? (size_t)(e - p) : wcslen(p);
        if (n < ARRAY_COUNT(path)) {
            memcpy(path, p, n * sizeof(wchar_t));
            path[n] = 0;
            const u32 l8 = utf8_from_wide(path8, sizeof(path8), path);
            if (l8 && len + l8 + 2 <= cap) {
                if (len) out[len++] = '\n';
                memcpy(out + len, path8, l8);
                len += l8;
                out[len] = 0;
            }
        }
        p += n;
        if (*p) ++p;
    }
    return len > 0;
}

bool pick_run(const PickOptions* o, char* out, u32 cap) {
    if (cap) out[0] = 0;
    if (!o || !cap) return false;
    PickSpec* s = (PickSpec*)malloc(sizeof(PickSpec));
    wchar_t* res = (wchar_t*)malloc(RESULT_CAP * sizeof(wchar_t));
    bool ok = s && res && make_spec(o, s) && run_dialog(s, res, RESULT_CAP);
    if (ok) ok = result_to_utf8(res, o->kind == PICK_FILES, out, cap);
    free(res);
    free(s);
    return ok;
}

// ---- async -----------------------------------------------------------------------------------------------

static DWORD WINAPI pick_thread(void*) {
    const HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    const bool ok = run_dialog(&s_pick.spec, s_pick.result, RESULT_CAP);
    if (SUCCEEDED(co)) CoUninitialize();
    s_pick.state.store(ok ? PICK_DONE : PICK_NONE);
    app_wake();
    return 0;
}

bool folder_pick_busy() { return s_pick.ticket != 0; }
void folder_pick_set_owner(void* hwnd) { s_owner = hwnd; }

u32 pick_start(const PickOptions* o) {
    if (!o || s_pick.ticket) return 0;
    make_spec(o, &s_pick.spec);
    if (!s_pick.spec.owner) s_pick.spec.owner = s_owner;
    s_pick.done = nullptr;
    s_pick.user = nullptr;
    s_pick.result[0] = 0;
    s_pick.state.store(PICK_PENDING);
    HANDLE t = CreateThread(nullptr, 0, pick_thread, nullptr, 0, nullptr);
    if (!t) return 0;
    CloseHandle(t);
    s_pick.ticket = s_next_ticket++;
    if (!s_next_ticket) s_next_ticket = 1;
    return s_pick.ticket;
}

u32 folder_pick_start(const char* title, const char* initial_dir, u8 kind) {
    PickOptions o;
    o.kind = kind;
    o.title = title;
    o.initial_dir = initial_dir;
    return pick_start(&o);
}

u8 folder_pick_poll(u32 ticket, char* out, u32 cap) {
    if (cap) out[0] = 0;
    if (!ticket || ticket != s_pick.ticket) return PICK_NONE;
    const u8 st = s_pick.state.load();
    if (st == PICK_PENDING) return PICK_PENDING;
    s_pick.ticket = 0;
    if (st == PICK_DONE && result_to_utf8(s_pick.result, s_pick.spec.kind == PICK_FILES, out, cap)) return PICK_DONE;
    return PICK_NONE;
}

bool pick_callback(const PickOptions* o, void (*done)(void* user, const char* path), void* user) {
    if (!pick_start(o)) return false;
    s_pick.done = done;
    s_pick.user = user;
    return true;
}

bool folder_pick(const char* title, const char* initial_dir, void (*done)(void* user, const char* path), void* user, u8 kind) {
    PickOptions o;
    o.kind = kind;
    o.title = title;
    o.initial_dir = initial_dir;
    return pick_callback(&o, done, user);
}

void folder_pick_dispatch() {
    if (!s_pick.ticket || !s_pick.done || s_pick.state.load() == PICK_PENDING) return;
    void (*done)(void*, const char*) = s_pick.done;
    void* user = s_pick.user;
    static char path[RESULT_CAP * 3];      // UTF-8 of the result
    if (folder_pick_poll(s_pick.ticket, path, sizeof(path)) == PICK_DONE) done(user, path);
}
