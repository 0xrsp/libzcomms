// ImGui font helpers (zc/fonts.h).
#include "zc/fonts.h"
#include <windows.h>
#include <math.h>
#include <string.h>
#include <wchar.h>

ImFontConfig sharp_config(bool merge, const ImWchar* exclude_ranges) {
    ImFontConfig cfg;
    cfg.FontDataOwnedByAtlas = false;
    cfg.OversampleH = 1;
    cfg.OversampleV = 1;
    cfg.PixelSnapH = true;
    cfg.MergeMode = merge;
    if (!merge && exclude_ranges) cfg.GlyphExcludeRanges = exclude_ranges;
    return cfg;
}

// ---- %WINDIR%\Fonts cache ------------------------------------------------------------------------------

static MappedFont s_files[64];
static u32 s_file_count;
static SRWLOCK s_files_lock = SRWLOCK_INIT;

static bool bare_font_name(const wchar_t* f) {
    const size_t n = f ? wcsnlen(f, 64) : 0;
    if (n == 0 || n >= 64) return false;
    if (wcschr(f, L'\\') || wcschr(f, L'/') || wcschr(f, L':') || wcsstr(f, L"..")) return false;
    return true;
}

static void map_file(MappedFont* m) {
    // The shared system folder: GetWindowsDirectoryW is a per-user (writable) folder for apps that aren't
    // terminal-server aware. Room for "\Fonts\" + a 63-unit name after any directory under MAX_PATH.
    wchar_t path[MAX_PATH + 80];
    const UINT n = GetSystemWindowsDirectoryW(path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH || wcscat_s(path, L"\\Fonts\\") || wcscat_s(path, m->file)) return;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER size = {};
    if (GetFileSizeEx(h, &size) && size.QuadPart > 0 && size.QuadPart < 0x7FFFFFFF) {
        if (HANDLE map = CreateFileMappingW(h, nullptr, PAGE_READONLY, 0, 0, nullptr)) {
            m->data = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
            if (m->data) m->size = (u32)size.QuadPart;
            CloseHandle(map);   // the view keeps the mapping alive
        }
    }
    CloseHandle(h);
}

MappedFont* map_font(const wchar_t* file) {
    if (!bare_font_name(file)) return nullptr;
    AcquireSRWLockExclusive(&s_files_lock);
    MappedFont* m = nullptr;
    for (u32 i = 0; i < s_file_count && !m; ++i)
        if (!_wcsicmp(s_files[i].file, file)) m = &s_files[i];
    if (!m && s_file_count < ARRAY_COUNT(s_files)) {
        m = &s_files[s_file_count++];
        wcscpy_s(m->file, file);
    }
    if (m && !m->tried) {
        m->tried = true;
        map_file(m);
    }
    ReleaseSRWLockExclusive(&s_files_lock);
    return m && m->data ? m : nullptr;
}

// ---- adding fonts --------------------------------------------------------------------------------------

ImFont* add_memory_font(const void* data, u32 size, bool merge, f32 ref_size, const ImFontConfig* base) {
    if (!data || !size || size > 0x7FFFFFFF) return nullptr;
    ImFontConfig cfg = base ? *base : sharp_config(merge);
    cfg.MergeMode = merge;
    cfg.FontDataOwnedByAtlas = false;
    return ImGui::GetIO().Fonts->AddFontFromMemoryTTF((void*)data, (int)size, ref_size, &cfg);
}

ImFont* add_file_font(const wchar_t* file, bool merge, f32 size, const ImFontConfig* cfg) {
    MappedFont* m = map_font(file);
    return m ? add_memory_font(m->data, m->size, merge, size, cfg) : nullptr;
}

ImFont* add_first_file_font(const wchar_t* const* files, u32 count, bool merge, f32 size, const ImFontConfig* cfg) {
    for (u32 i = 0; files && i < count; ++i)
        if (ImFont* f = add_file_font(files[i], merge, size, cfg)) return f;
    return nullptr;
}

ImFont* add_mono_font(f32 size, const ImFontConfig* cfg) {
    static const wchar_t* const MONO[] = { L"CascadiaMono.ttf", L"consola.ttf" };
    return add_first_file_font(MONO, ARRAY_COUNT(MONO), false, size, cfg);
}

u32 add_fallback_fonts(const wchar_t* const* files, u32 count, f32 size, const ImFontConfig* cfg) {
    u32 n = 0;
    for (u32 i = 0; files && i < count; ++i)
        if (add_file_font(files[i], true, size, cfg)) ++n;
    return n;
}

const wchar_t* const* default_fallback_fonts(u32* count) {
    static const wchar_t* const FALLBACKS[] = { L"seguisym.ttf", L"msgothic.ttc", L"msyh.ttc", L"malgun.ttf", L"seguiemj.ttf" };
    *count = ARRAY_COUNT(FALLBACKS);
    return FALLBACKS;
}

ImFont* add_embedded_font(void* module, const wchar_t* name, f32 size, const ImFontConfig* cfg, FontDecompressFn decompress,
                          void* user) {
    const HMODULE m = (HMODULE)module;
    HRSRC res = FindResourceW(m, name, MAKEINTRESOURCEW(10));     // 10 = RT_RCDATA
    if (!res) return nullptr;
    HGLOBAL h = LoadResource(m, res);
    const DWORD bytes = SizeofResource(m, res);
    const void* data = h ? LockResource(h) : nullptr;
    if (!data || !bytes) return nullptr;
    if (decompress) {
        const void* out = nullptr;
        u32 out_size = 0;
        if (!decompress(user, data, bytes, &out, &out_size) || !out || !out_size) return nullptr;
        return add_memory_font(out, out_size, cfg ? cfg->MergeMode : false, size, cfg);
    }
    return add_memory_font(data, bytes, cfg ? cfg->MergeMode : false, size, cfg);
}

f32 snap_font_size(f32 size, f32 scale) {
    if (!(scale > 0.0f)) scale = 1.0f;     // also NaN
    return roundf(size * scale) / scale;
}
