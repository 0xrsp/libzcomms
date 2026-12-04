#pragma once
// Fonts for Dear ImGui 1.92 (dynamic fonts): sharp configs, %WINDIR%\Fonts files mapped read-only and cached for
// the process, fonts embedded as RT_RCDATA resources (optionally compressed: the caller decompresses), fallback
// merge lists, and whole-pixel font sizes. The atlas never owns the font bytes (mapping / resource / caller buffer),
// so everything here must outlive the atlas (it does: mappings and resources stay for the process lifetime).
#include "zc/types.h"
#include "imgui.h"

// Sharp text: rasterized at the exact pixel size, no oversampling, advances snapped to pixels; data not owned by
// the atlas. `exclude_ranges` (non-merged fonts): code points left to merged fallbacks (e.g. emoji).
ImFontConfig sharp_config(bool merge = false, const ImWchar* exclude_ranges = nullptr);

// A %WINDIR%\Fonts file mapped read-only on first use and kept for the process. `file` is a bare file name
// ("consola.ttf"); names with a path separator, ':' or ".." are refused. Thread-safe. Null when missing / empty /
// over 2 GiB / the cache (64 names) is full.
struct MappedFont {
    wchar_t file[64];
    void* data;
    u32 size;
    bool tried;
};
MappedFont* map_font(const wchar_t* file);

// Adds `file` (map_font) with `cfg` (null = sharp_config(merge)); MergeMode is forced to `merge`. `size`: the
// reference size in pixels (0 = ImGui's default; merged sources with a GlyphOffset need the main font's).
ImFont* add_file_font(const wchar_t* file, bool merge, f32 size = 0.0f, const ImFontConfig* cfg = nullptr);
// The first of `files` that loads (e.g. { L"CascadiaMono.ttf", L"consola.ttf" }). Null when none.
ImFont* add_first_file_font(const wchar_t* const* files, u32 count, bool merge, f32 size = 0.0f, const ImFontConfig* cfg = nullptr);
// Cascadia Mono → Consolas.
ImFont* add_mono_font(f32 size = 0.0f, const ImFontConfig* cfg = nullptr);
// Merges each of `files` that exists into the font added last, in lookup order. Returns how many were merged.
u32 add_fallback_fonts(const wchar_t* const* files, u32 count, f32 size = 0.0f, const ImFontConfig* cfg = nullptr);
// The default fallback list (sane-win-term): Segoe UI Symbol (symbols, box drawing), MS Gothic (Japanese),
// Microsoft YaHei (Chinese), Malgun Gothic (Korean), Segoe UI Emoji (monochrome). *count set.
const wchar_t* const* default_fallback_fonts(u32* count);

// Font bytes from memory the caller keeps alive for the atlas lifetime.
ImFont* add_memory_font(const void* data, u32 size, bool merge, f32 ref_size = 0.0f, const ImFontConfig* cfg = nullptr);

// Optional decompressor for embedded fonts: turns the resource bytes into TTF bytes in *out / *out_size. The output
// must stay valid for the atlas lifetime (it is not freed by the library). False = failure (no font added).
typedef bool (*FontDecompressFn)(void* user, const void* data, u32 size, const void** out, u32* out_size);
// RT_RCDATA resource `name` (a string, or MAKEINTRESOURCEW(id)) of `module` (null = the exe), optionally passed
// through `decompress`. Null when missing / empty / decompress failed.
ImFont* add_embedded_font(void* module, const wchar_t* name, f32 size = 0.0f, const ImFontConfig* cfg = nullptr,
                          FontDecompressFn decompress = nullptr, void* user = nullptr);

// Whole-pixel font size: the rendered size is size × scale (style.FontScaleDpi); returns the size whose product is
// rounded to whole pixels. style.FontSizeBase = snap_font_size(15.0f, scale); theme_font_size(m) =
// snap_font_size(style.FontSizeBase * m, scale). scale <= 0 is treated as 1.
f32 snap_font_size(f32 size, f32 scale);
