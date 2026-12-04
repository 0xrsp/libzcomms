#pragma once
// Read-only memory-mapped input files.
#include "zc/str.h"     // utf8_from_wide / wide_from_utf8 (same semantics) used to be declared here

struct MappedFile {
    const u8* data;
    u64 size;
    void* file;         // HANDLE
    void* mapping;      // HANDLE (null for an empty file)
};

bool file_map(MappedFile* f, const wchar_t* path);
void file_unmap(MappedFile* f);
