#include "zc/file.h"
#include <windows.h>

bool file_map(MappedFile* f, const wchar_t* path) {
    *f = {};
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size;
    if (!GetFileSizeEx(h, &size)) { CloseHandle(h); return false; }
    f->file = h;
    f->size = (u64)size.QuadPart;
    if (f->size == 0) return true;      // CreateFileMapping rejects empty files
    f->mapping = CreateFileMappingW(h, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (f->mapping) f->data = (const u8*)MapViewOfFile(f->mapping, FILE_MAP_READ, 0, 0, 0);
    if (!f->data) { file_unmap(f); return false; }
    return true;
}

void file_unmap(MappedFile* f) {
    if (f->data && f->mapping) UnmapViewOfFile(f->data);     // a caller may fill data itself (no mapping)
    if (f->mapping) CloseHandle(f->mapping);
    if (f->file) CloseHandle(f->file);
    *f = {};
}
