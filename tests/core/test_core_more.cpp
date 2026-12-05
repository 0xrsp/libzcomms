// Edge cases of every public core function except json: Vec, arena, hashmap, strpool, sort, timer, str, file, err,
// rand.
#include "zc/test.h"
#include "zc/arena.h"
#include "zc/err.h"
#include "zc/file.h"
#include "zc/hashmap.h"
#include "zc/rand.h"
#include "zc/sort.h"
#include "zc/str.h"
#include "zc/strpool.h"
#include "zc/timer.h"
#include "zc/vec.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

struct Rec {
    u64 key;
    u32 idx;
    u32 pad;
};

struct Block64K {
    u8 b[64 * 1024];
};

struct alignas(64) Wide64 {
    u8 b[64];
};

// Mirrors slot_of in src/core/hashmap.cpp: used only to pick keys that share a home slot (if the hash changes the
// tests still pass, they just lose their collision pressure).
u32 home_slot(u64 key, u32 cap) {
    return (u32)((key * 0x9E3779B97F4A7C15ull) >> 32) & (cap - 1);
}

// `n` keys whose home slot is `slot` for every capacity up to 4096.
void colliding_keys(u64* out, u32 n, u32 slot, u64 start) {
    u32 k = 0;
    for (u64 key = start; k < n; ++key)
        if (home_slot(key, 4096) == slot) out[k++] = key;
}

bool all_bytes(const void* p, u64 n, u8 v) {
    const u8* b = (const u8*)p;
    for (u64 i = 0; i < n; ++i)
        if (b[i] != v) return false;
    return true;
}

bool write_file(const wchar_t* path, const void* data, u32 n) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    const bool ok = !n || (WriteFile(h, data, n, &w, nullptr) && w == n);
    CloseHandle(h);
    return ok;
}

bool is_transient_file_err(DWORD err) { return err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED; }

HANDLE open_exclusive_retry(const wchar_t* path) {
    for (u32 i = 0; i < 50; ++i) {
        HANDLE h = CreateFileW(path, GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE || !is_transient_file_err(GetLastError())) return h;
        Sleep(10);
    }
    return CreateFileW(path, GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
}

bool delete_file_retry(const wchar_t* path) {
    for (u32 i = 0; i < 50; ++i) {
        if (DeleteFileW(path)) return true;
        if (!is_transient_file_err(GetLastError())) return false;
        Sleep(10);
    }
    return DeleteFileW(path) != 0;
}

} // namespace

// ---- Vec ----

TEST(test_cm_vec_reserve, "core: vec_reserve starts at 64, doubles, never shrinks") {
    Vec<u32> v = {};
    CHECK(vec_reserve(&v, 0) && v.cap == 0 && !v.data);
    CHECK(vec_reserve(&v, 1) && v.cap == 64 && v.data);
    CHECK(vec_reserve(&v, 64) && v.cap == 64);
    CHECK(vec_reserve(&v, 65) && v.cap == 128);
    CHECK(vec_reserve(&v, 1000) && v.cap == 1024);
    CHECK(vec_reserve(&v, 10) && v.cap == 1024 && v.count == 0);
    vec_free(&v);
    CHECK(!v.data && !v.count && !v.cap);
    vec_free(&v);       // twice: fine

    bool ok = true;
    for (u32 i = 0; i < 5000; ++i) {
        ok &= vec_push(&v, i);
        ok &= v.count == i + 1 && v.cap >= v.count && (v.cap & (v.cap - 1)) == 0 && v.cap >= 64;
    }
    for (u32 i = 0; i < 5000 && ok; ++i) ok = v.data[i] == i;
    CHECK(ok);
    vec_free(&v);
}

TEST(test_cm_vec_push, "core: vec_push zeroes, copies an aliased element, keeps contents on failure") {
    Vec<Rec> v = {};
    for (u32 i = 0; i < 10; ++i) {
        Rec* r = vec_push(&v);
        CHECK(r && all_bytes(r, sizeof(*r), 0));
        if (r) memset(r, 0xEE, sizeof(*r));
    }
    v.count = 0;        // reuse dirty storage: vec_push still hands out zeroed elements
    Rec* r = vec_push(&v);
    CHECK(r && all_bytes(r, sizeof(*r), 0));
    vec_free(&v);

    // Push an element of the vector itself exactly when the storage must grow.
    Vec<u64> w = {};
    for (u32 i = 0; i < 64; ++i) vec_push(&w, (u64)i * 3 + 1);
    CHECK(w.count == w.cap);
    CHECK(vec_push(&w, w.data[5]));
    CHECK(w.count == 65 && w.data[64] == 16 && w.data[5] == 16);
    vec_free(&w);

    // Growth failure (256 TiB request): false, old contents intact.
    Vec<Block64K> big = {};
    Block64K* b = vec_push(&big);
    CHECK(b != nullptr);
    if (b) b->b[123] = 7;
    Block64K* const before = big.data;
    CHECK(!vec_reserve(&big, 0xFFFFFFFFu));
    CHECK(big.data == before && big.count == 1 && big.cap == 64 && big.data[0].b[123] == 7);
    vec_free(&big);
}

TEST(test_cm_vec_limits, "core: vec_push / vec_append refuse to pass 2^32 - 1 elements") {
    u32 dummy[2] = { 7, 8 };
    Vec<u32> f = { dummy, 0xFFFFFFFFu, 0xFFFFFFFFu };      // never dereferenced past the checks
    CHECK(vec_push(&f) == nullptr);
    CHECK(!vec_push(&f, 1u));
    CHECK(!vec_append(&f, dummy, 1));
    CHECK(vec_append(&f, dummy, 0));
    CHECK(f.count == 0xFFFFFFFFu && f.data == dummy && dummy[0] == 7 && dummy[1] == 8);
    Vec<u32> g = { dummy, 0xFFFFFFF0u, 0xFFFFFFFFu };
    CHECK(!vec_append(&g, dummy, 0x10));                     // count + n would wrap
    CHECK(g.count == 0xFFFFFFF0u);
}

TEST(test_cm_vec_append, "core: vec_append empty / self-overlapping / nested growth") {
    Vec<u32> v = {};
    CHECK(vec_append(&v, (const u32*)nullptr, 0) && v.count == 0);
    const u32 a[5] = { 1, 2, 3, 4, 5 };
    CHECK(vec_append(&v, a, 5) && v.count == 5);
    CHECK(vec_append(&v, v.data + 1, 3) && v.count == 8);   // room left: no realloc
    const u32 want[8] = { 1, 2, 3, 4, 5, 2, 3, 4 };
    CHECK(!memcmp(v.data, want, sizeof(want)));
    while (v.count < v.cap) {
        const u32 c = v.count;
        vec_push(&v, c);
    }
    const u32 n = v.count;
    CHECK(vec_append(&v, v.data + 3, n - 3));               // forces a move while reading from the old block
    bool same = v.count == 2 * n - 3;
    for (u32 i = 0; i < n - 3 && same; ++i) same = v.data[n + i] == v.data[3 + i];
    CHECK(same);
    vec_free(&v);
}

TEST(test_cm_vec_unique, "core: vec_unique on empty / single / all-equal / unique / runs") {
    Vec<u32> v = {};
    vec_unique(&v);
    CHECK(v.count == 0);
    vec_push(&v, 5u);
    vec_unique(&v);
    CHECK(v.count == 1 && v.data[0] == 5);
    for (u32 i = 0; i < 100; ++i) vec_push(&v, 5u);
    vec_unique(&v);
    CHECK(v.count == 1 && v.data[0] == 5);
    v.count = 0;
    for (u32 i = 0; i < 100; ++i) vec_push(&v, i);
    vec_unique(&v);
    CHECK(v.count == 100 && v.data[99] == 99);
    v.count = 0;
    const u32 runs[] = { 0, 0, 1, 2, 2, 2, 9, 9, 0xFFFFFFFFu, 0xFFFFFFFFu };
    vec_append(&v, runs, ARRAY_COUNT(runs));
    vec_unique(&v);
    const u32 want[] = { 0, 1, 2, 9, 0xFFFFFFFFu };
    CHECK(v.count == 5 && !memcmp(v.data, want, sizeof(want)));
    vec_free(&v);
}

// ---- Arena ----

TEST(test_cm_arena_init, "core: arena_init / arena_free edge cases") {
    Arena a;
    memset(&a, 0xCC, sizeof(a));
    CHECK(!arena_init(&a, 0) && !a.base && !a.reserved && !a.used);
    arena_free(&a);
    arena_free(&a);
    CHECK(arena_init(&a, 64 * GiB) && a.base && a.reserved == 64 * GiB && a.committed == 0 && a.used == 0);
    CHECK(((uintptr_t)a.base & 0xFFFF) == 0);
    arena_free(&a);
    CHECK(!a.base && !a.reserved);
}

TEST(test_cm_arena_align, "core: arena_push alignment (1 .. 1 MiB), size 0, bad alignments") {
    Arena a;
    CHECK(arena_init(&a, 1 * GiB));
    u8* last_end = a.base;
    bool ok = true;
    for (u32 round = 0; round < 3; ++round)
        for (u64 align = 1; align <= 64 * KiB; align <<= 1) {
            u8* p = (u8*)arena_push(&a, 3, align);
            ok &= p && ((uintptr_t)p & (align - 1)) == 0 && p >= last_end;
            if (p) last_end = p + 3;
        }
    CHECK(ok);
    arena_push(&a, 1, 1);
    // Above the VirtualAlloc granularity: the address is aligned, not only the offset from base.
    for (u64 align = 128 * KiB; align <= 1 * MiB; align <<= 1) {
        u8* p = (u8*)arena_push(&a, 1, align);
        CHECKF(p && ((uintptr_t)p & (align - 1)) == 0, "align %llu -> %p", (unsigned long long)align, (void*)p);
        arena_push(&a, 1, 1);
    }
    const u64 used = a.used;
    CHECK(!arena_push(&a, 8, 0));
    CHECK(!arena_push(&a, 8, 3));
    CHECK(!arena_push(&a, 8, 48));
    CHECK(!arena_push(&a, 8, 1ull << 63));
    CHECK(!arena_push(&a, ~0ull, 1));
    CHECK(!arena_push(&a, ~0ull - a.used + 1, 1));
    CHECK(!arena_push_raw(&a, 8, 6));
    CHECK(a.used == used);
    void* z = arena_push(&a, 0, 16);
    CHECK(z && ((uintptr_t)z & 15) == 0);
    CHECK(arena_push(&a, 0, 1) != nullptr);
    arena_free(&a);
}

TEST(test_cm_arena_exhaust, "core: arena reservation exhausted exactly, odd reservation sizes") {
    Arena a;
    CHECK(arena_init(&a, 64 * KiB));
    u8* p = (u8*)arena_push(&a, 64 * KiB, 1);
    CHECK(p && a.used == 64 * KiB && a.committed == 64 * KiB);
    if (p) p[64 * KiB - 1] = 1;
    CHECK(!arena_push(&a, 1, 1));
    CHECK(arena_push(&a, 0, 2) != nullptr);     // zero bytes at the very end still fit
    arena_reset(&a);
    CHECK(arena_push(&a, 64 * KiB - 16, 16) && !arena_push(&a, 32, 16));
    CHECK(arena_push(&a, 16, 16));
    arena_free(&a);

    CHECK(arena_init(&a, 5000));        // not a page multiple
    p = (u8*)arena_push(&a, 4999, 1);
    CHECK(p != nullptr);
    if (p) p[4998] = 9;
    CHECK(arena_push(&a, 1, 1) && !arena_push(&a, 1, 1));
    CHECK(a.used == 5000 && a.committed == 5000);
    arena_free(&a);
}

TEST(test_cm_arena_reset, "core: arena reset: push zeroes reused memory, push_raw keeps it, high-water mark") {
    Arena a;
    CHECK(arena_init(&a, 256 * MiB));
    u8* p = (u8*)arena_push(&a, 1000, 16);
    CHECK(p && all_bytes(p, 1000, 0));
    if (p) memset(p, 0xAB, 1000);
    CHECK(a.high == 1000);
    arena_reset(&a);
    CHECK(a.used == 0 && a.high == 1000 && a.committed >= 1000);
    u8* q = (u8*)arena_push_raw(&a, 1000, 16);
    CHECK(q == p && all_bytes(q, 1000, 0xAB));           // documented: not cleared
    arena_reset(&a);
    u8* r = (u8*)arena_push(&a, 600, 16);                // straddles nothing: all reused
    CHECK(r == p && all_bytes(r, 600, 0));
    u8* s = (u8*)arena_push(&a, 2000, 16);               // straddles the high-water mark
    CHECK(s && all_bytes(s, 2000, 0));
    CHECK(a.high == a.used);
    arena_reset(&a);
    CHECK(a.high >= 2600);

    // Large blocks: commit grows in steps, every byte addressable.
    u8* big = (u8*)arena_push(&a, 48 * MiB + 3, 4096);
    CHECK(big && ((uintptr_t)big & 4095) == 0);
    if (big) {
        big[0] = 1;
        big[48 * MiB + 2] = 2;
        CHECK(big[24 * MiB] == 0);
    }
    CHECK(a.committed >= a.used && a.committed <= a.reserved && (a.committed % MiB) == 0);
    u8* big2 = (u8*)arena_push(&a, 100 * MiB, 64);
    CHECK(big2 && big2 >= big + 48 * MiB + 3);
    if (big2) big2[100 * MiB - 1] = 3;
    CHECK(!arena_push(&a, 200 * MiB, 16));
    arena_free(&a);
}

TEST(test_cm_arena_helpers, "core: arena_strdup / arena_push_array(_raw)") {
    Arena a;
    CHECK(arena_init(&a, 16 * MiB));
    char* s = arena_strdup(&a, nullptr, 0);
    CHECK(s && s[0] == 0);
    s = arena_strdup(&a, "a\0b", 3);
    CHECK(s && s[0] == 'a' && s[1] == 0 && s[2] == 'b' && s[3] == 0);
    s = arena_strdup(&a, "hello world", 5);
    CHECK(s && !strcmp(s, "hello"));
    CHECK(!arena_strdup(&a, "x", ~0ull));
    CHECK(!arena_strdup(&a, "x", 32 * MiB));            // exhausted (never reads s)

    u64* arr = arena_push_array<u64>(&a, 100);
    CHECK(arr && ((uintptr_t)arr & 15) == 0 && all_bytes(arr, 800, 0));
    Wide64* w = arena_push_array<Wide64>(&a, 3);
    CHECK(w && ((uintptr_t)w & 63) == 0);
    CHECK(!arena_push_array<u64>(&a, ~0ull / 4));
    CHECK(!arena_push_array<Rec>(&a, ~0ull / 8));
    CHECK(!arena_push_array_raw<u32>(&a, ~0ull / 2));
    u8* b = arena_push_array<u8>(&a, 0);
    CHECK(b != nullptr);
    Rec* r = arena_push_array_raw<Rec>(&a, 7);
    CHECK(r && ((uintptr_t)r & 15) == 0);
    arena_free(&a);
}

// ---- HashMap ----

TEST(test_cm_hm_empty, "core: hashmap on a zero map, reserved key, key 0, overwrite") {
    HashMap m = {};
    u32 v = 123;
    CHECK(!hm_get(&m, 0, &v) && v == 123);
    CHECK(!hm_remove(&m, 0));
    hm_clear(&m);
    hm_free(&m);
    CHECK(!hm_put(&m, HM_EMPTY, 1) && m.count == 0);
    CHECK(hm_put(&m, 0, 10) && hm_put(&m, HM_EMPTY - 1, 11) && m.count == 2 && m.cap == 64);
    CHECK(hm_get(&m, 0, &v) && v == 10);
    CHECK(hm_get(&m, HM_EMPTY - 1, &v) && v == 11);
    CHECK(!hm_get(&m, HM_EMPTY, &v) && !hm_remove(&m, HM_EMPTY));
    CHECK(hm_put(&m, 0, 20) && m.count == 2);
    CHECK(hm_get(&m, 0, &v) && v == 20);
    CHECK(hm_remove(&m, 0) && !hm_remove(&m, 0) && m.count == 1);
    CHECK(!hm_get(&m, 0, &v));
    hm_free(&m);
    CHECK(!m.keys && !m.vals && !m.cap && !m.count);
}

TEST(test_cm_hm_grow, "core: hashmap grows at load 0.75, keeps power-of-two capacity") {
    HashMap m = {};
    bool ok = true;
    for (u32 i = 0; i < 48; ++i) ok &= hm_put(&m, i * 7919ull, i);
    CHECK(ok && m.count == 48 && m.cap == 64);
    CHECK(hm_put(&m, 1, 1) && m.cap == 128);
    for (u32 i = 0; i < 20000; ++i) {
        ok &= hm_put(&m, hash64(&i, 4), i);
        ok &= (m.cap & (m.cap - 1)) == 0 && (u64)m.count * 4 <= (u64)m.cap * 3;
    }
    CHECK(ok);
    u32 v = 0;
    for (u32 i = 0; i < 20000 && ok; ++i) ok = hm_get(&m, hash64(&i, 4), &v) && v == i;
    CHECK(ok);
    const u32 cap = m.cap;
    hm_clear(&m);
    CHECK(m.count == 0 && m.cap == cap && !hm_get(&m, 1, &v));
    CHECK(hm_put(&m, 5, 6) && hm_get(&m, 5, &v) && v == 6);
    hm_free(&m);
}

TEST(test_cm_hm_collisions, "core: hashmap probe runs: remove from the middle, wrap-around, reinsert") {
    // 40 keys with the same home slot (for caps <= 4096) and 40 that land on the last slot, wrapping to slot 0.
    u64 same[40], last[40], first[10];
    colliding_keys(same, 40, 17, 1);
    colliding_keys(last, 40, 4095, 1);         // 4095 & (cap - 1) == cap - 1 for every cap <= 4096
    colliding_keys(first, 10, 0, 1);
    HashMap m = {};
    for (u32 i = 0; i < 40; ++i) hm_put(&m, same[i], i);
    for (u32 i = 0; i < 40; ++i) hm_put(&m, last[i], 100 + i);
    for (u32 i = 0; i < 10; ++i) hm_put(&m, first[i], 200 + i);
    CHECK(m.count == 90);
    bool live_same[40], live_last[40], live_first[10];
    for (u32 i = 0; i < 40; ++i) live_same[i] = live_last[i] = true;
    for (u32 i = 0; i < 10; ++i) live_first[i] = true;
    auto verify = [&]() {
        u32 v = 0;
        bool ok = true;
        for (u32 i = 0; i < 40; ++i) {
            ok &= hm_get(&m, same[i], &v) == live_same[i] && (!live_same[i] || v == i);
            ok &= hm_get(&m, last[i], &v) == live_last[i] && (!live_last[i] || v == 100 + i);
        }
        for (u32 i = 0; i < 10; ++i) ok &= hm_get(&m, first[i], &v) == live_first[i] && (!live_first[i] || v == 200 + i);
        return ok;
    };
    CHECK(verify());
    // Remove in a scattered order: middle of runs, run heads, the wrapped part.
    const u32 order[] = { 20, 0, 39, 5, 6, 7, 33, 1, 2, 38, 10, 11, 12, 13, 14 };
    bool ok = true;
    u32 removed = 0;
    for (u32 k = 0; k < ARRAY_COUNT(order); ++k) {
        const u32 i = order[k];
        ok &= hm_remove(&m, same[i]) && hm_remove(&m, last[i]) && !hm_remove(&m, same[i]);
        live_same[i] = live_last[i] = false;
        removed += 2;
        if (i < 10) {
            ok &= hm_remove(&m, first[i]);
            live_first[i] = false;
            ++removed;
        }
        ok &= verify() && m.count == 90 - removed;
    }
    CHECK(ok && m.cap == 128);
    for (u32 i = 0; i < 40; ++i) {
        hm_put(&m, same[i], i);
        hm_put(&m, last[i], 100 + i);
        live_same[i] = live_last[i] = true;
    }
    for (u32 i = 0; i < 10; ++i) { hm_put(&m, first[i], 200 + i); live_first[i] = true; }
    CHECK(m.count == 90 && verify());
    // Remove everything: the table ends with every slot empty.
    for (u32 i = 0; i < 40; ++i) { hm_remove(&m, same[i]); hm_remove(&m, last[i]); }
    for (u32 i = 0; i < 10; ++i) hm_remove(&m, first[i]);
    CHECK(m.count == 0);
    u32 empty = 0;
    for (u32 i = 0; i < m.cap; ++i) empty += m.keys[i] == HM_EMPTY;
    CHECK(empty == m.cap);
    hm_free(&m);
}

TEST(test_cm_hash64, "core: hash64 / hash64_str") {
    CHECK(hash64(nullptr, 0) == hash64("", 0) && hash64_str("") == hash64("", 0));
    CHECK(hash64("a", 1) != hash64("a\0", 2));
    CHECK(hash64("ab", 2) != hash64("ba", 2));
    CHECK(hash64_str("hello") == hash64("hello world", 5));
    CHECK(hash64_str("hello") == hash64_str("hello"));
    // No HM_EMPTY and few collisions over many small inputs.
    HashMap seen = {};
    u32 dup = 0;
    bool never_empty = true;
    for (u32 i = 0; i < 50000; ++i) {
        const u64 h = hash64(&i, sizeof(i));
        never_empty &= h != HM_EMPTY;
        u32 v;
        if (hm_get(&seen, h, &v)) ++dup;
        else hm_put(&seen, h, i);
    }
    CHECK(never_empty && dup == 0);
    hm_free(&seen);
}

// ---- StrPool ----

TEST(test_cm_strpool_basic, "core: strpool offsets, empty / null / explicit lengths, embedded NUL") {
    StrPool p = {};
    CHECK(!strcmp(strpool_get(&p, 0), "") && !strcmp(strpool_get(&p, 5), ""));      // zero pool: nothing stored
    CHECK(strpool_init(&p) && p.size == 1 && p.data[0] == 0 && p.max_len == 0);
    CHECK(strpool_add(&p, nullptr) == 0 && strpool_add(&p, "") == 0 && strpool_add(&p, "abc", 0) == 0);
    CHECK(strpool_intern(&p, nullptr) == 0 && strpool_intern(&p, "") == 0);
    CHECK(p.size == 1);
    const u32 a = strpool_add(&p, "abc", 2);
    CHECK(a == 1 && !strcmp(strpool_get(&p, a), "ab"));
    const u32 b = strpool_add(&p, "xyz");
    CHECK(b == 4 && !strcmp(strpool_get(&p, b), "xyz") && p.size == 8);
    const u32 c = strpool_add(&p, "a\0b", 3);
    CHECK(c == 8 && !strcmp(strpool_get(&p, c), "a") && p.data[c + 2] == 'b' && p.data[c + 3] == 0);
    CHECK(!strcmp(strpool_get(&p, p.size), "") && !strcmp(strpool_get(&p, 0xFFFFFFFFu), ""));
    CHECK(!strcmp(strpool_get(&p, a + 1), "b"));     // inside a string: its tail
    strpool_free(&p);
    strpool_free(&p);
    CHECK(!p.data && !p.size && !p.cap);
}

TEST(test_cm_strpool_intern, "core: strpool_intern dedup, prefixes, add vs intern, own strings") {
    StrPool p;
    CHECK(strpool_init(&p));
    const u32 a = strpool_intern(&p, "name");
    CHECK(a && strpool_intern(&p, "name") == a && strpool_intern(&p, "names", 4) == a);
    const u32 pre = strpool_intern(&p, "nam");
    CHECK(pre && pre != a && !strcmp(strpool_get(&p, pre), "nam"));
    CHECK(strpool_intern(&p, "name\0x", 6) != a);      // embedded NUL: a different text
    const u32 added = strpool_add(&p, "tag");
    const u32 i1 = strpool_intern(&p, "tag");
    CHECK(i1 && i1 != added);                            // strpool_add doesn't register for interning
    CHECK(strpool_intern(&p, "tag") == i1 && strpool_add(&p, "tag") != i1);
    CHECK(strpool_intern(&p, strpool_get(&p, a)) == a);
    const u32 own = strpool_intern(&p, strpool_get(&p, added));
    CHECK(own == i1);
    // Many interned strings: growth keeps old offsets and dedup working.
    char buf[32];
    u32 offs[2000];
    for (u32 i = 0; i < 2000; ++i) {
        snprintf(buf, sizeof(buf), "s%u", i);
        offs[i] = strpool_intern(&p, buf);
    }
    bool ok = true;
    for (u32 i = 0; i < 2000 && ok; ++i) {
        snprintf(buf, sizeof(buf), "s%u", i);
        ok = offs[i] && strpool_intern(&p, buf) == offs[i] && !strcmp(strpool_get(&p, offs[i]), buf);
    }
    CHECK(ok);
    CHECK(p.interned.count == 2000 + 4 + 0);
    strpool_free(&p);
}

TEST(test_cm_strpool_assign, "core: strpool_assign validates the blob and resets interning") {
    StrPool p;
    CHECK(strpool_init(&p));
    const u32 a = strpool_intern(&p, "keep");
    const u32 size = p.size;
    CHECK(!strpool_assign(&p, "x", 0));
    CHECK(!strpool_assign(&p, "x\0", 2));           // must start with the empty string
    CHECK(!strpool_assign(&p, "\0x", 2));           // must end in NUL
    CHECK(p.size == size && !strcmp(strpool_get(&p, a), "keep") && strpool_intern(&p, "keep") == a);
    CHECK(strpool_assign(&p, "", 1) && p.size == 1);
    CHECK(!strcmp(strpool_get(&p, a), ""));
    static const char blob[] = "\0one\0two";        // sizeof includes the final NUL
    CHECK(strpool_assign(&p, blob, sizeof(blob)) && p.size == sizeof(blob));
    CHECK(!strcmp(strpool_get(&p, 1), "one") && !strcmp(strpool_get(&p, 5), "two"));
    const u32 t = strpool_intern(&p, "two");
    CHECK(t && !strcmp(strpool_get(&p, t), "two") && strpool_intern(&p, "two") == t);
    const u32 n = strpool_add(&p, "three");
    CHECK(n == t + 4 && !strcmp(strpool_get(&p, n), "three"));
    strpool_free(&p);

    StrPool z = {};                                 // never initialised: assign allocates
    CHECK(strpool_assign(&z, blob, sizeof(blob)) && !strcmp(strpool_get(&z, 5), "two"));
    strpool_free(&z);
}

TEST(test_cm_strpool_max_len, "core: strpool max_len applies to strlen'd add and intern") {
    StrPool p = {};
    p.max_len = 4;
    const u32 a = strpool_intern(&p, "abcdefgh");
    CHECK(a && !strcmp(strpool_get(&p, a), "abcd"));
    CHECK(strpool_intern(&p, "abcdxyz") == a);          // both cut to "abcd"
    CHECK(strpool_intern(&p, "abcdxyz", 7) != a);
    CHECK(p.max_len == 4);                              // survives the lazy start
    strpool_free(&p);
    CHECK(p.max_len == 0);
    CHECK(strpool_init(&p) && p.max_len == 0);
    static char big[4096];
    memset(big, 'k', sizeof(big) - 1);
    const u32 b = strpool_add(&p, big);                 // default limit far above
    CHECK(b && strlen(strpool_get(&p, b)) == sizeof(big) - 1);
    strpool_free(&p);
}

// ---- Sort ----

TEST(test_cm_sort_small, "core: radix_sort_u32 on 0, 1, 2 elements, all equal, sorted, reversed, extremes") {
    radix_sort_u32(nullptr, nullptr, 0);
    u32 one = 42;
    radix_sort_u32(&one, nullptr, 1);
    CHECK(one == 42);
    u32 two[2] = { 0xFFFFFFFFu, 0 }, tmp2[2];
    radix_sort_u32(two, tmp2, 2);
    CHECK(two[0] == 0 && two[1] == 0xFFFFFFFFu);
    radix_sort_u32(two, tmp2, 2);
    CHECK(two[0] == 0 && two[1] == 0xFFFFFFFFu);

    u32 a[1000], t[1000];
    for (u32 i = 0; i < 1000; ++i) a[i] = 77;
    radix_sort_u32(a, t, 1000);
    bool ok = true;
    for (u32 i = 0; i < 1000; ++i) ok &= a[i] == 77;
    CHECK(ok);
    for (u32 i = 0; i < 1000; ++i) a[i] = 1000 - i;
    radix_sort_u32(a, t, 1000);
    ok = true;
    for (u32 i = 0; i < 1000; ++i) ok &= a[i] == i + 1;
    CHECK(ok);
    radix_sort_u32(a, t, 1000);                          // already sorted
    ok = true;
    for (u32 i = 0; i < 1000; ++i) ok &= a[i] == i + 1;
    CHECK(ok);
    // Only one byte varies (the other passes are skipped), in each byte position.
    for (u32 shift = 0; shift < 32; shift += 8) {
        for (u32 i = 0; i < 1000; ++i) a[i] = 0x01010101u ^ (((i * 37) & 0xFF) << shift);
        radix_sort_u32(a, t, 1000);
        ok = true;
        for (u32 i = 1; i < 1000; ++i) ok &= a[i - 1] <= a[i];
        CHECKF(ok, "byte %u", shift / 8);
    }
    const u32 ext[] = { 0x80000000u, 0x7FFFFFFFu, 0xFFFFFFFFu, 0, 1, 0xFFFFFFFEu, 0x00FF00FFu };
    u32 e[ARRAY_COUNT(ext)], et[ARRAY_COUNT(ext)];
    memcpy(e, ext, sizeof(e));
    radix_sort_u32(e, et, ARRAY_COUNT(e));
    const u32 want[] = { 0, 1, 0x00FF00FFu, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFEu, 0xFFFFFFFFu };
    CHECK(!memcmp(e, want, sizeof(want)));
}

TEST(test_cm_sort_stable, "core: radix_sort is stable, u64 keys, high-bit-only keys") {
    Rec a[600], t[600];
    for (u32 i = 0; i < 600; ++i) a[i] = { (u64)(i % 7) << 56 | (u64)(i % 3), i, 0 };
    radix_sort(a, t, 600, [](const Rec& r) { return r.key; });
    bool ok = true;
    for (u32 i = 1; i < 600; ++i) {
        ok &= a[i - 1].key <= a[i].key;
        if (a[i - 1].key == a[i].key) ok &= a[i - 1].idx < a[i].idx;
    }
    CHECK(ok);
    // u32 key extracted from a struct field, many duplicates.
    for (u32 i = 0; i < 600; ++i) a[i] = { 0, i, (599 - i) / 50 };
    radix_sort(a, t, 600, [](const Rec& r) { return r.pad; });
    ok = true;
    for (u32 i = 1; i < 600; ++i) {
        ok &= a[i - 1].pad <= a[i].pad;
        if (a[i - 1].pad == a[i].pad) ok &= a[i - 1].idx < a[i].idx;
    }
    CHECK(ok && a[0].pad == 0 && a[0].idx == 550);
}

// ---- Timer ----

TEST(test_cm_timer, "core: timer is monotonic, tick length constant, measures a sleep") {
    const f64 tick = timer_tick_seconds();
    CHECK(tick > 0.0 && tick < 1e-3 && timer_tick_seconds() == tick);
    u64 prev = timer_ticks();
    bool mono = true;
    for (u32 i = 0; i < 10000; ++i) {
        const u64 t = timer_ticks();
        mono &= t >= prev;
        prev = t;
    }
    CHECK(mono);
    const f64 t0 = timer_now();
    Sleep(50);
    const f64 dt = timer_now() - t0;
    CHECKF(dt >= 0.02 && dt < 15.0, "%f", dt);
}

// ---- str: converters ----

TEST(test_cm_str_conv_fit, "core: utf8_from_wide / wide_from_utf8 exact fit, one too small, cap 0 / 1, null") {
    // "h€😀": UTF-8 1 + 3 + 4 = 8 bytes, UTF-16 1 + 1 + 2 = 4 units.
    const wchar_t* w = L"h\u20AC\U0001F600";
    const char* u = "h\xE2\x82\xAC\xF0\x9F\x98\x80";
    char o8[16];
    wchar_t o16[16];
    memset(o8, 'Z', sizeof(o8));
    CHECK(utf8_from_wide(o8, 9, w) == 8 && !strcmp(o8, u) && o8[9] == 'Z');
    memset(o8, 'Z', sizeof(o8));
    CHECK(utf8_from_wide(o8, 8, w) == 0 && o8[0] == 0 && o8[8] == 'Z');
    CHECK(utf8_from_wide(o8, 1, w) == 0 && o8[0] == 0);
    CHECK(utf8_from_wide(nullptr, 0, w) == 0);
    memset(o8, 'Z', sizeof(o8));
    CHECK(utf8_from_wide(o8, sizeof(o8), nullptr) == 0 && o8[0] == 0);
    CHECK(utf8_from_wide(o8, sizeof(o8), L"") == 0 && o8[0] == 0);
    CHECK(utf8_from_wide(o8, 2, L"a") == 1 && !strcmp(o8, "a"));

    for (u32 i = 0; i < 16; ++i) o16[i] = L'Z';
    CHECK(wide_from_utf8(o16, 5, u) == 4 && !wcscmp(o16, w) && o16[5] == L'Z');
    for (u32 i = 0; i < 16; ++i) o16[i] = L'Z';
    CHECK(wide_from_utf8(o16, 4, u) == 0 && o16[0] == 0 && o16[4] == L'Z');
    CHECK(wide_from_utf8(o16, 1, u) == 0 && o16[0] == 0);
    CHECK(wide_from_utf8(nullptr, 0, u) == 0);
    CHECK(wide_from_utf8(o16, 16, nullptr) == 0 && o16[0] == 0);
    CHECK(wide_from_utf8(o16, 16, "") == 0 && o16[0] == 0);
    CHECK(wide_from_utf8(o16, 2, "a") == 1 && !wcscmp(o16, L"a"));
    // Input stops at the first NUL.
    CHECK(wide_from_utf8(o16, 16, "ab\0cd") == 2 && !wcscmp(o16, L"ab"));
    CHECK(utf8_from_wide(o8, 16, L"ab\0cd") == 2 && !strcmp(o8, "ab"));
}

TEST(test_cm_str_conv_bigcap, "core: plain converters with a cap above INT_MAX still convert") {
    char u[16];
    memset(u, 'z', sizeof(u));
    CHECK(utf8_from_wide(u, 0x80000000u, L"abc") == 3 && !strcmp(u, "abc") && u[4] == 'z');
    CHECK(utf8_from_wide(u, 0xFFFFFFFFu, L"\u00e9") == 2 && !strcmp(u, "\xC3\xA9"));
    wchar_t w[16];
    for (u32 i = 0; i < 16; ++i) w[i] = L'z';
    CHECK(wide_from_utf8(w, 0x80000000u, "abc") == 3 && !wcscmp(w, L"abc") && w[4] == L'z');
    CHECK(wide_from_utf8(w, 0xFFFFFFFFu, "\xC3\xA9") == 1 && w[0] == 0xE9 && w[1] == 0);
}

TEST(test_cm_str_conv_trunc, "core: _trunc converters cut at every cap on a code point boundary") {
    const wchar_t* w = L"h\u20AC\U0001F600x";
    const char* u = "h\xE2\x82\xAC\xF0\x9F\x98\x80x";
    // UTF-8 boundaries: 0 1 4 8 9 -> for cap c the result is the largest boundary <= c - 1.
    static const u32 b8[] = { 0, 1, 4, 8, 9 };
    for (u32 cap = 1; cap <= 12; ++cap) {
        char o[16];
        memset(o, 'Z', sizeof(o));
        u32 want = 0;
        for (u32 b : b8)
            if (b <= cap - 1) want = b;
        const u32 got = utf8_from_wide_trunc(o, cap, w);
        CHECKF(got == want && o[got] == 0 && !memcmp(o, u, got) && (cap >= 16 || all_bytes(o + cap, 16 - cap, 'Z')),
               "cap %u: got %u want %u", cap, got, want);
    }
    // UTF-16 boundaries: 0 1 2 4 5 (the pair is units 2..3).
    static const u32 b16[] = { 0, 1, 2, 4, 5 };
    for (u32 cap = 1; cap <= 8; ++cap) {
        wchar_t o[16];
        for (u32 i = 0; i < 16; ++i) o[i] = L'Z';
        u32 want = 0;
        for (u32 b : b16)
            if (b <= cap - 1) want = b;
        const u32 got = wide_from_utf8_trunc(o, cap, u);
        bool guard = true;
        for (u32 i = cap; i < 16; ++i) guard &= o[i] == L'Z';
        CHECKF(got == want && o[got] == 0 && !wmemcmp(o, w, got) && guard, "cap %u: got %u want %u", cap, got, want);
    }
    CHECK(utf8_from_wide_trunc(nullptr, 0, w) == 0 && wide_from_utf8_trunc(nullptr, 0, u) == 0);
    char o8[4] = "zz";
    wchar_t o16[4] = L"zz";
    CHECK(utf8_from_wide_trunc(o8, 4, nullptr) == 0 && o8[0] == 0);
    CHECK(wide_from_utf8_trunc(o16, 4, nullptr) == 0 && o16[0] == 0);
    CHECK(wide_from_utf8_trunc(o16, 2, "\xF0\x9F\x98\x80") == 0 && o16[0] == 0);     // a lone pair never fits in 1
    CHECK(wide_from_utf8_trunc(o16, 3, "\xF0\x9F\x98\x80") == 2);
}

TEST(test_cm_str_conv_invalid, "core: converters replace lone surrogates / invalid UTF-8 with U+FFFD") {
    char o8[64];
    CHECK(utf8_from_wide(o8, sizeof(o8), L"a\xD800" L"b") == 5 && !strcmp(o8, "a\xEF\xBF\xBD" "b"));
    CHECK(utf8_from_wide(o8, sizeof(o8), L"\xDC00") == 3 && !strcmp(o8, "\xEF\xBF\xBD"));
    CHECK(utf8_from_wide(o8, sizeof(o8), L"\xDC00\xD800") == 6);         // reversed pair: two lone halves
    CHECK(utf8_from_wide_trunc(o8, 4, L"ab\xD800") == 2 && !strcmp(o8, "ab"));
    CHECK(utf8_from_wide_trunc(o8, 6, L"ab\xD800") == 5);
    char* d = utf8_dup(L"\xD800x");
    CHECK(d && !strcmp(d, "\xEF\xBF\xBDx"));
    free(d);

    wchar_t o16[64];
    CHECK(wide_from_utf8(o16, 64, "\xFF") == 1 && o16[0] == 0xFFFD);
    CHECK(wide_from_utf8(o16, 64, "a\xC3") == 2 && o16[0] == L'a' && o16[1] == 0xFFFD);
    // Never decoded to something else: overlong '/', CESU surrogates, above U+10FFFF, stray continuation bytes.
    static const char* const bad[] = { "\xC0\xAF", "\xE0\x80\xAF", "\xF0\x80\x80\xAF", "\xED\xA0\x80", "\xED\xBF\xBF",
                                       "\xED\xA0\xBD\xED\xB8\x80", "\xF4\x90\x80\x80", "\xF8\x88\x80\x80\x80", "\x80\xBF",
                                       "\xFE\xFF" };
    for (const char* s : bad) {
        const u32 n = wide_from_utf8(o16, 64, s);
        bool ok = n > 0;
        for (u32 i = 0; i < n; ++i) ok &= o16[i] == 0xFFFD;
        CHECKF(ok, "input %02X.. -> %u units", (u8)s[0], n);
    }
    CHECK(wide_from_utf8_trunc(o16, 2, "\xFF\xFF\xFF") == 1 && o16[0] == 0xFFFD);
}

TEST(test_cm_str_dup, "core: wide_dup / utf8_dup explicit lengths, embedded NUL, limits") {
    CHECK(!wide_dup(nullptr) && !utf8_dup(nullptr));
    wchar_t* w = wide_dup("");
    CHECK(w && w[0] == 0);
    free(w);
    w = wide_dup("abc", 0);
    CHECK(w && w[0] == 0);
    free(w);
    w = wide_dup("a\0b", 3);
    CHECK(w && w[0] == L'a' && w[1] == 0 && w[2] == L'b' && w[3] == 0);
    free(w);
    w = wide_dup("\xC3\xA9x", 1);          // cut inside a sequence: U+FFFD
    CHECK(w && w[0] == 0xFFFD && w[1] == 0);
    free(w);
    w = wide_dup("\xF0\x9F\x98\x80");
    CHECK(w && w[0] == 0xD83D && w[1] == 0xDE00 && w[2] == 0);
    free(w);
    CHECK(!wide_dup("x", 0x7FFFFFFFu) && !wide_dup("x", 0xFFFFFFFEu));      // refused before reading
    char* u = utf8_dup(L"");
    CHECK(u && u[0] == 0);
    free(u);
    u = utf8_dup(L"a\0b", 3);
    CHECK(u && u[0] == 'a' && u[1] == 0 && u[2] == 'b' && u[3] == 0);
    free(u);
    u = utf8_dup(L"\xD83D\xDE00", 1);      // half a pair: U+FFFD
    CHECK(u && !strcmp(u, "\xEF\xBF\xBD"));
    free(u);
    u = utf8_dup(L"\u20AC\u20AC", 2);
    CHECK(u && !strcmp(u, "\xE2\x82\xAC\xE2\x82\xAC"));
    free(u);
    CHECK(!utf8_dup(L"x", 0x7FFFFFFFu));
}

TEST(test_cm_utf8_encode, "core: utf8_encode for every code point decodes back (surrogates / out of range -> U+FFFD)") {
    char o[4];
    CHECK(utf8_encode(0, o) == 1 && o[0] == 0);
    CHECK(utf8_encode(0x7F, o) == 1 && utf8_encode(0x80, o) == 2 && utf8_encode(0x7FF, o) == 2);
    CHECK(utf8_encode(0x800, o) == 3 && utf8_encode(0xFFFF, o) == 3 && utf8_encode(0x10000, o) == 4);
    CHECK(utf8_encode(0x10FFFF, o) == 4 && !memcmp(o, "\xF4\x8F\xBF\xBF", 4));
    CHECK(utf8_encode(0x110000, o) == 3 && !memcmp(o, "\xEF\xBF\xBD", 3));
    CHECK(utf8_encode(0xFFFFFFFFu, o) == 3 && !memcmp(o, "\xEF\xBF\xBD", 3));
    CHECK(utf8_encode(0xDFFF, o) == 3 && !memcmp(o, "\xEF\xBF\xBD", 3));
    u32 bad = 0;
    for (u32 cp = 0; cp <= 0x10FFFF; ++cp) {
        const u32 n = utf8_encode(cp, o);
        const u8* b = (const u8*)o;
        u32 dec = 0, want_n = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
        if (n == 1) dec = b[0];
        else if (n == 2) dec = (b[0] & 0x1Fu) << 6 | (b[1] & 0x3Fu);
        else if (n == 3) dec = (b[0] & 0x0Fu) << 12 | (b[1] & 0x3Fu) << 6 | (b[2] & 0x3Fu);
        else dec = (b[0] & 0x07u) << 18 | (b[1] & 0x3Fu) << 12 | (b[2] & 0x3Fu) << 6 | (b[3] & 0x3Fu);
        const bool sur = cp >= 0xD800 && cp <= 0xDFFF;
        if (sur ? (n != 3 || dec != 0xFFFD) : (n != want_n || dec != cp)) ++bad;
    }
    CHECKF(bad == 0, "%u code points encode wrongly", bad);
}

// ---- str: bounded copies ----

TEST(test_cm_str_copy, "core: str_copy / str_copy_n bounds and UTF-8 cuts") {
    char b[16];
    CHECK(str_copy(nullptr, 0, "abc") == 0);
    memset(b, 'Z', sizeof(b));
    CHECK(str_copy(b, 1, "abc") == 0 && b[0] == 0 && b[1] == 'Z');
    CHECK(str_copy(b, 4, "abc") == 3 && !strcmp(b, "abc"));          // exact fit
    CHECK(str_copy(b, 3, "abc") == 2 && !strcmp(b, "ab"));
    CHECK(str_copy(b, sizeof(b), nullptr) == 0 && b[0] == 0);
    CHECK(str_copy(b, sizeof(b), "") == 0 && b[0] == 0);
    // "ab😀": cuts back to "ab" until the whole 4-byte sequence fits.
    for (u32 cap = 3; cap <= 6; ++cap) CHECKF(str_copy(b, cap, "ab\xF0\x9F\x98\x80") == 2 && !strcmp(b, "ab"), "cap %u", cap);
    CHECK(str_copy(b, 7, "ab\xF0\x9F\x98\x80") == 6);
    CHECK(str_copy(b, 3, "a\xC3\xA9") == 1);
    CHECK(str_copy(b, 4, "a\xC3\xA9") == 3);
    CHECK(str_copy(b, 4, "ab\xC3") == 3);                               // fits: copied as is (no validation)
    CHECK(str_copy(b, 3, "\x80\x80\x80\x80") == 0 && b[0] == 0);       // only continuation bytes: nothing

    memset(b, 'Z', sizeof(b));
    CHECK(str_copy_n(nullptr, 0, "abc", 3) == 0);
    CHECK(str_copy_n(b, sizeof(b), "abc", 0) == 0 && b[0] == 0);
    CHECK(str_copy_n(b, sizeof(b), "abc", 99) == 3 && !strcmp(b, "abc"));      // stops at the NUL
    CHECK(str_copy_n(b, sizeof(b), "a\0bc", 4) == 1 && !strcmp(b, "a"));
    CHECK(str_copy_n(b, sizeof(b), nullptr, 4) == 0 && b[0] == 0);
    CHECK(str_copy_n(b, 4, "abcdef", 3) == 3 && !strcmp(b, "abc"));            // exact fit
    CHECK(str_copy_n(b, 4, "abcdef", 5) == 3 && !strcmp(b, "abc"));
    CHECK(str_copy_n(b, 3, "a\xC3\xA9", 3) == 1 && !strcmp(b, "a"));          // cap cut: whole code points
    CHECK(str_copy_n(b, sizeof(b), "a\xC3\xA9", 2) == 2 && !memcmp(b, "a\xC3", 3));  // len cut: caller's range
}

TEST(test_cm_str_append, "core: str_append bounds, unterminated buffer, UTF-8 cuts") {
    char b[8] = "ab";
    CHECK(str_append(b, sizeof(b), "cd") == 4 && !strcmp(b, "abcd"));
    CHECK(str_append(b, sizeof(b), "") == 4 && str_append(b, sizeof(b), nullptr) == 4 && !strcmp(b, "abcd"));
    CHECK(str_append(b, sizeof(b), "efgh") == 7 && !strcmp(b, "abcdefg"));
    CHECK(str_append(b, sizeof(b), "x") == 7 && !strcmp(b, "abcdefg"));       // full
    CHECK(str_append(nullptr, 0, "x") == 0);
    char u[4] = { 'a', 'b', 'c', 'd' };                                         // not terminated within cap
    CHECK(str_append(u, sizeof(u), "x") == 3 && !strcmp(u, "abc"));
    char e[6] = "ab";
    CHECK(str_append(e, 5, "\xE2\x82\xAC") == 2 && !strcmp(e, "ab"));          // 3 bytes don't fit in 2
    CHECK(str_append(e, 6, "\xE2\x82\xAC") == 5 && !strcmp(e, "ab\xE2\x82\xAC"));
    char one[1] = { 'q' };
    CHECK(str_append(one, 1, "x") == 0 && one[0] == 0);
}

TEST(test_cm_str_misc, "core: str_ieq / str_starts_with") {
    CHECK(str_ieq("", "") && str_ieq("ABCxyz", "abcXYZ") && str_ieq("a1-_", "A1-_"));
    CHECK(!str_ieq("a", "") && !str_ieq("", "a") && !str_ieq("abc", "abd"));
    CHECK(!str_ieq("[", "{") && !str_ieq("@", "`") && !str_ieq("\\", "|"));      // only A-Z fold
    CHECK(!str_ieq("\xC3\x89", "\xC3\xA9"));                                       // non-ASCII: exact
    CHECK(str_ieq("\xC3\xA9", "\xC3\xA9"));
    CHECK(str_starts_with("", "") && str_starts_with("abc", "") && str_starts_with("abc", "abc"));
    CHECK(!str_starts_with("abc", "abcd") && !str_starts_with("", "a") && !str_starts_with("Abc", "abc"));
}

TEST(test_cm_str_expand_env, "core: str_expand_env expands, fails instead of truncating") {
    CHECK(SetEnvironmentVariableW(L"ZC_CORE_MORE_TEST_VAR", L"v\u00e9"));
    char o[64];
    const char* want = "v\xC3\xA9/x";
    CHECK(str_expand_env(o, sizeof(o), "%ZC_CORE_MORE_TEST_VAR%/x") && !strcmp(o, want));
    CHECK(str_expand_env(o, (u32)strlen(want) + 1, "%ZC_CORE_MORE_TEST_VAR%/x") && !strcmp(o, want));   // exact fit
    CHECK(!str_expand_env(o, (u32)strlen(want), "%ZC_CORE_MORE_TEST_VAR%/x") && o[0] == 0);
    CHECK(str_expand_env(o, sizeof(o), "%ZC_CORE_MORE_NO_SUCH_VAR%") && !strcmp(o, "%ZC_CORE_MORE_NO_SUCH_VAR%"));
    CHECK(str_expand_env(o, sizeof(o), "") && o[0] == 0);
    CHECK(str_expand_env(o, sizeof(o), nullptr) && o[0] == 0);
    CHECK(!str_expand_env(nullptr, 0, "x"));
    CHECK(str_expand_env(o, sizeof(o), "100%") && !strcmp(o, "100%"));
    // Input of 2047 units fits, 2048 doesn't; an expansion past 2048 units fails.
    static char in[2100];
    static char out[2100];
    memset(in, 'a', 2047);
    in[2047] = 0;
    CHECK(str_expand_env(out, sizeof(out), in) && strlen(out) == 2047);
    in[2047] = 'a';
    in[2048] = 0;
    CHECK(!str_expand_env(out, sizeof(out), in) && out[0] == 0);
    static wchar_t val[1500];
    for (u32 i = 0; i < 1499; ++i) val[i] = L'q';
    val[1499] = 0;
    CHECK(SetEnvironmentVariableW(L"ZC_CORE_MORE_TEST_VAR", val));
    CHECK(str_expand_env(out, sizeof(out), "%ZC_CORE_MORE_TEST_VAR%") && strlen(out) == 1499);
    CHECK(!str_expand_env(out, sizeof(out), "%ZC_CORE_MORE_TEST_VAR%%ZC_CORE_MORE_TEST_VAR%") && out[0] == 0);
    SetEnvironmentVariableW(L"ZC_CORE_MORE_TEST_VAR", nullptr);
}

TEST(test_cm_paths, "core: path_is_dir / path_is_file / path_is_absolute / path_is_network") {
    wchar_t wdir[MAX_PATH];
    char dir[PATH_CAP], file[PATH_CAP];
    test_temp_path(L"cm_dir", wdir, MAX_PATH);
    CHECK(CreateDirectoryW(wdir, nullptr) || GetLastError() == ERROR_ALREADY_EXISTS);
    test_temp_path8("cm_dir", dir, sizeof(dir));
    test_temp_path8("cm_file \xC3\xA9.txt", file, sizeof(file));
    wchar_t wfile[MAX_PATH];
    CHECK(wide_from_utf8(wfile, MAX_PATH, file) > 0 && write_file(wfile, "x", 1));
    CHECK(path_is_dir(dir) && !path_is_file(dir));
    CHECK(path_is_file(file) && !path_is_dir(file));
    char missing[PATH_CAP];
    test_temp_path8("cm_missing", missing, sizeof(missing));
    CHECK(!path_is_dir(missing) && !path_is_file(missing));
    CHECK(!path_is_dir("") && !path_is_file("") && !path_is_dir(nullptr) && !path_is_file(nullptr));
    static char longp[3000];
    memset(longp, 'a', sizeof(longp) - 1);
    memcpy(longp, "C:\\", 3);
    CHECK(!path_is_dir(longp) && !path_is_file(longp));        // longer than PATH_CAP: never probed cut
    CHECK(!path_is_file("\xFF\xFE"));

    CHECK(path_is_absolute("C:\\x") && path_is_absolute("c:/") && path_is_absolute("\\\\h\\s") &&
          path_is_absolute("//h/s") && path_is_absolute("/\\x"));
    CHECK(!path_is_absolute("C:") && !path_is_absolute("C:x") && !path_is_absolute("\\x") &&
          !path_is_absolute("/x") && !path_is_absolute("") && !path_is_absolute(nullptr) &&
          !path_is_absolute("1:\\x") && !path_is_absolute("rel\\x"));
    CHECK(path_is_network("//host/share") && path_is_network("\\\\?\\C:\\x") && path_is_network("\\\\.\\pipe\\x") &&
          path_is_network("/\\host"));
    CHECK(!path_is_network(nullptr) && !path_is_network("") && !path_is_network("\\") && !path_is_network("\\?") &&
          !path_is_network("\\??") && !path_is_network("C") && !path_is_network("rel\\x") && !path_is_network("/x"));
    wchar_t sys[MAX_PATH];
    char sys8[MAX_PATH * 3];
    CHECK(GetSystemDirectoryW(sys, MAX_PATH) && utf8_from_wide(sys8, sizeof(sys8), sys));
    CHECK(!path_is_network(sys8));
}

// ---- file ----

TEST(test_cm_file_map, "core: file_map missing / directory / empty / large / locked / non-ASCII name") {
    MappedFile f;
    memset(&f, 0xCC, sizeof(f));
    CHECK(!file_map(&f, L"") && !f.data && !f.file && !f.mapping && !f.size);
    wchar_t p[MAX_PATH];
    CHECK(!file_map(&f, test_temp_path(L"cm_nope.bin", p, MAX_PATH)) && !f.file);
    wchar_t d[MAX_PATH];
    test_temp_path(L"cm_mapdir", d, MAX_PATH);
    CreateDirectoryW(d, nullptr);
    CHECK(!file_map(&f, d) && !f.file);

    test_temp_path(L"cm_empty_\u00e9\U0001F600.bin", p, MAX_PATH);
    CHECK(write_file(p, nullptr, 0));
    CHECK(file_map(&f, p) && f.size == 0 && !f.data && !f.mapping && f.file);
    file_unmap(&f);
    CHECK(!f.file && !f.data);
    file_unmap(&f);                                              // twice: fine
    CHECK(delete_file_retry(p));                                 // the handle was closed

    const u32 n = 9 * (u32)MiB + 7;
    u8* buf = (u8*)malloc(n);
    CHECK(buf != nullptr);
    if (!buf) return;
    for (u32 i = 0; i < n; ++i) buf[i] = (u8)(i * 31 + (i >> 13));
    test_temp_path(L"cm_large.bin", p, MAX_PATH);
    CHECK(write_file(p, buf, n));
    MappedFile g;
    CHECK(file_map(&f, p) && f.size == n && f.data && !memcmp(f.data, buf, n));
    CHECK(file_map(&g, p) && g.size == n && g.data != f.data && g.data[n - 1] == buf[n - 1]);    // two views
    HANDLE r = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(r != INVALID_HANDLE_VALUE);                            // readers may share
    if (r != INVALID_HANDLE_VALUE) CloseHandle(r);
    file_unmap(&g);
    file_unmap(&f);
    free(buf);

    // Held exclusively by someone else: fails cleanly.
    HANDLE x = open_exclusive_retry(p);
    CHECK(x != INVALID_HANDLE_VALUE);
    CHECK(!file_map(&f, p) && !f.file && !f.data);
    if (x != INVALID_HANDLE_VALUE) CloseHandle(x);
    CHECK(delete_file_retry(p));

    // A caller-filled MappedFile (no mapping) is just cleared.
    static const u8 own[3] = { 1, 2, 3 };
    MappedFile c = {};
    c.data = own;
    c.size = 3;
    file_unmap(&c);
    CHECK(!c.data && !c.size && own[2] == 3);
}

// ---- err ----

TEST(test_cm_err_text, "core: win32_error_text trims, falls back, truncates on code point boundaries") {
    char full[512], t[512];
    CHECK(win32_error_text(0, nullptr, 0) == nullptr);
    CHECK(win32_error_text(2, t, 0) == t);
    win32_error_text(ERROR_ACCESS_DENIED, full, sizeof(full));
    const size_t n = strlen(full);
    CHECKF(n > 0 && !str_starts_with(full, "error 0x"), "%s", full);
    CHECKF(n && full[n - 1] != '.' && full[n - 1] != '\n' && full[n - 1] != '\r' && full[n - 1] != ' ', "%s", full);
    for (u32 cap = 2; cap < 40 && cap <= n; ++cap) {
        win32_error_text(ERROR_ACCESS_DENIED, t, cap);
        const size_t m = strlen(t);
        const bool prefix = !memcmp(t, full, m) && (m == n || ((u8)full[m] & 0xC0) != 0x80);
        CHECKF(m < cap && (prefix || str_starts_with("error 0x00000005", t)), "cap %u: %s", cap, t);
    }
    CHECK(!strcmp(win32_error_text(0xDEADBEEFu, t, sizeof(t)), "error 0xDEADBEEF"));
    CHECK(!strcmp(win32_error_text(0xDEADBEEFu, t, 8), "error 0"));
    CHECK(!strcmp(win32_error_text(0xDEADBEEFu, t, 1), ""));
    win32_error_text(0x80070005u, t, sizeof(t));                // HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)
    CHECKF(t[0] && !str_starts_with(t, "error 0x"), "%s", t);
    win32_error_text(0, t, sizeof(t));
    CHECK(t[0] != 0);
}

TEST(test_cm_err_set, "core: err_set / err_set_win32 null buffers, truncation, code 0") {
    CHECK(!err_set(nullptr, 0, "x %d", 1));
    CHECK(!err_set(nullptr, 10, "x"));
    CHECK(!err_set_win32(nullptr, 0, 2, "x"));
    char e[64];
    memset(e, 'Z', sizeof(e));
    CHECK(!err_set(e, 0, "x") && e[0] == 'Z');
    CHECK(!err_set(e, 1, "abc") && e[0] == 0 && e[1] == 'Z');
    CHECK(!err_set(e, 6, "plain %d", 12345) && !strcmp(e, "plain"));
    CHECK(!err_set(e, sizeof(e), "%s|%u|%c", "s", 7u, 'c') && !strcmp(e, "s|7|c"));
    CHECK(!err_set_win32(e, sizeof(e), 0, "no code %s", "here") && !strcmp(e, "no code here"));
    CHECK(!err_set_win32(e, 1, 2, "x") && e[0] == 0);

    char full[512];
    CHECK(!err_set_win32(full, sizeof(full), ERROR_FILE_NOT_FOUND, "open %s", "a.txt"));
    char text[384];
    win32_error_text(ERROR_FILE_NOT_FOUND, text, sizeof(text));
    char want[512];
    snprintf(want, sizeof(want), "open a.txt: %s", text);
    CHECKF(!strcmp(full, want), "%s", full);
    for (u32 cap = 1; cap < 30; ++cap) {
        memset(e, 'Z', sizeof(e));
        err_set_win32(e, cap, ERROR_FILE_NOT_FOUND, "open %s", "a.txt");
        const size_t m = strnlen(e, cap);
        CHECKF(m < cap && !memcmp(e, want, m) && e[cap] == 'Z', "cap %u: %s", cap, e);
    }
    // A failing conversion inside vsnprintf leaves "" rather than garbage.
    memset(e, 'Z', sizeof(e));
    err_set(e, sizeof(e), "x%lsy", L"\x0100\xD800");
    CHECK(strnlen(e, sizeof(e)) < sizeof(e));
}

// ---- rand ----

TEST(test_cm_rand, "core: rand_bytes / rand_u64 / rand_hex sizes and spread") {
    CHECK(rand_bytes(nullptr, 0));
    static u8 buf[65536];
    CHECK(rand_bytes(buf, sizeof(buf)));
    u32 hist[256] = {};
    for (u32 i = 0; i < sizeof(buf); ++i) ++hist[buf[i]];
    u32 lo = 0xFFFFFFFFu, hi = 0;
    for (u32 i = 0; i < 256; ++i) {
        if (hist[i] < lo) lo = hist[i];
        if (hist[i] > hi) hi = hist[i];
    }
    CHECKF(lo > 120 && hi < 400, "byte counts %u..%u (expected ~256)", lo, hi);
    u64 orv = 0, andv = ~0ull;
    for (u32 i = 0; i < 64; ++i) {
        const u64 v = rand_u64();
        orv |= v;
        andv &= v;
    }
    CHECK(orv == ~0ull && andv == 0);

    char h[8194];
    CHECK(!rand_hex(nullptr, 10, 1) && !rand_hex(h, 0, 1));
    CHECK(rand_hex(h, 1, 0) && h[0] == 0);
    CHECK(rand_hex(h, 3, 1) && strlen(h) == 2);
    memset(h, 'Z', sizeof(h));
    CHECK(!rand_hex(h, 2, 1) && h[0] == 0 && h[1] == 'Z');
    CHECK(!rand_hex(h, 32, 16) && h[0] == 0);
    CHECK(rand_hex(h, 8193, 4096) && strlen(h) == 8192);
    CHECK(strspn(h, "0123456789abcdef") == 8192);
    CHECK(!rand_hex(h, sizeof(h), 4097) && h[0] == 0);
    CHECK(!rand_hex(h, 0xFFFFFFFFu, 0x80000000u) && h[0] == 0);
    char h2[33];
    CHECK(rand_hex(h, 33, 16) && rand_hex(h2, 33, 16) && strcmp(h, h2) != 0);
}
