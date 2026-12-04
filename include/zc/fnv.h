#pragma once
// FNV-1a hashes (plain, bit-exact with the reference: persistent ids depend on them) and 64-bit mixing.
// hash64 / hash64_str (FNV-1a + avalanche, for hash maps) live in zc/hashmap.h. Pure: no Win32.
#include "zc/types.h"

constexpr u32 FNV1A32_BASIS = 0x811C9DC5u;
constexpr u32 FNV1A32_PRIME = 0x01000193u;
constexpr u64 FNV1A64_BASIS = 0xCBF29CE484222325ull;
constexpr u64 FNV1A64_PRIME = 0x100000001B3ull;

// Seeded forms: `basis` replaces the offset basis (and lets a hash continue over several pieces:
// fnv1a64_seed(b, nb, fnv1a64(a, na)) == fnv1a64 of a then b).
inline u32 fnv1a32_seed(const void* data, u64 len, u32 basis) {
    const u8* p = (const u8*)data;
    u32 h = basis;
    for (u64 i = 0; i < len; ++i) h = (h ^ p[i]) * FNV1A32_PRIME;
    return h;
}
inline u64 fnv1a64_seed(const void* data, u64 len, u64 basis) {
    const u8* p = (const u8*)data;
    u64 h = basis;
    for (u64 i = 0; i < len; ++i) h = (h ^ p[i]) * FNV1A64_PRIME;
    return h;
}
inline u32 fnv1a32(const void* data, u64 len) { return fnv1a32_seed(data, len, FNV1A32_BASIS); }
inline u64 fnv1a64(const void* data, u64 len) { return fnv1a64_seed(data, len, FNV1A64_BASIS); }

// NUL-terminated strings; `ascii_lower` folds A-Z to a-z before hashing (case-insensitive names).
u32 fnv1a32_str(const char* s, u32 basis = FNV1A32_BASIS, bool ascii_lower = false);
u64 fnv1a64_str(const char* s, u64 basis = FNV1A64_BASIS, bool ascii_lower = false);

// multi-acc-ade's name for plain 64-bit FNV-1a.
inline u64 hash_fnv1a64(const void* data, u32 len) { return fnv1a64(data, len); }

// splitmix64 finalizer: a bijective avalanche of 64 bits.
inline u64 hash_mix64(u64 x) {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ull;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBull;
    x ^= x >> 31;
    return x;
}
// Order-dependent combination of a running hash and a value (boost-style, mixed).
inline u64 hash_combine64(u64 h, u64 v) { return hash_mix64(h ^ (v + 0x9E3779B97F4A7C15ull + (h << 6) + (h >> 2))); }
