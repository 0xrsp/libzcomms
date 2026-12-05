#include "zc/test.h"
#include "zc/arena.h"
#include "zc/err.h"
#include "zc/rand.h"
#include "zc/file.h"
#include "zc/hashmap.h"
#include "zc/json.h"
#include "zc/sort.h"
#include "zc/str.h"
#include "zc/strpool.h"
#include "zc/timer.h"
#include "zc/vec.h"
#include <windows.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

TEST(test_vec_basic, "core: vec push / append / unique") {
    Vec<u32> v = {};
    for (u32 i = 0; i < 1000; ++i) CHECK(vec_push(&v, 999 - i));
    CHECK(v.count == 1000 && v.data[0] == 999 && v.data[999] == 0);
    const u32 more[3] = { 5, 5, 6 };
    CHECK(vec_append(&v, more, 3));
    CHECK(v.count == 1003);
    u32* tmp = (u32*)malloc(v.count * sizeof(u32));
    radix_sort_u32(v.data, tmp, v.count);
    free(tmp);
    for (u32 i = 1; i < v.count; ++i) CHECK(v.data[i - 1] <= v.data[i]);
    vec_unique(&v);
    CHECK(v.count == 1000);
    u32* z = vec_push(&v);
    CHECK(z && *z == 0);
    vec_free(&v);
    CHECK(!v.data && !v.count);
}

TEST(test_arena_basic, "core: arena push / reset zeroes reused memory") {
    Arena a;
    CHECK(arena_init(&a, 1 * GiB));
    u8* p = (u8*)arena_push(&a, 100, 16);
    CHECK(p && ((uintptr_t)p & 15) == 0);
    memset(p, 0xAB, 100);
    arena_reset(&a);
    u8* q = (u8*)arena_push(&a, 100, 16);
    CHECK(q == p);
    bool zero = true;
    for (u32 i = 0; i < 100; ++i) zero &= q[i] == 0;
    CHECK(zero);
    CHECK(!arena_push(&a, 2 * GiB));
    CHECK(!arena_push(&a, 8, 3));       // not a power of two
    char* s = arena_strdup(&a, "hello", 5);
    CHECK(s && !strcmp(s, "hello"));
    arena_free(&a);
}

TEST(test_hashmap_basic, "core: hashmap put / get / remove") {
    HashMap m = {};
    for (u32 i = 0; i < 5000; ++i) CHECK(hm_put(&m, hash64(&i, 4), i));
    CHECK(m.count == 5000);
    u32 v = 0;
    for (u32 i = 0; i < 5000; i += 7) CHECK(hm_get(&m, hash64(&i, 4), &v) && v == i);
    for (u32 i = 0; i < 5000; i += 2) CHECK(hm_remove(&m, hash64(&i, 4)));
    for (u32 i = 0; i < 5000; ++i) CHECK(hm_get(&m, hash64(&i, 4), &v) == (i % 2 == 1));
    CHECK(!hm_put(&m, HM_EMPTY, 1));
    CHECK(hash64_str("abc") == hash64("abc", 3));
    hm_free(&m);
}

TEST(test_strpool_basic, "core: strpool add / intern / assign") {
    StrPool p = {};
    CHECK(strpool_add(&p, "") == 0);
    const u32 a = strpool_add(&p, "alpha");
    const u32 b = strpool_intern(&p, "beta");
    CHECK(a && b && a != b);
    CHECK(strpool_intern(&p, "beta") == b);
    CHECK(!strcmp(strpool_get(&p, a), "alpha"));
    CHECK(!strcmp(strpool_get(&p, 0), ""));
    CHECK(!strcmp(strpool_get(&p, 0xFFFFFF), ""));
    const char blob[] = "\0x\0yz";
    CHECK(strpool_assign(&p, blob, sizeof(blob)));
    CHECK(!strcmp(strpool_get(&p, 3), "yz"));
    CHECK(!strpool_assign(&p, "x", 1));
    strpool_free(&p);
}

TEST(test_json_roundtrip, "core: json parse / write") {
    Vec<char> out = {};
    JsonWriter w;
    jw_init(&w, &out);
    jw_obj_begin(&w);
    jw_key(&w, "name");
    jw_str(&w, "a\"b\\c\n\x01");
    jw_key(&w, "n");
    jw_u64(&w, 42);
    jw_key(&w, "list");
    jw_arr_begin(&w);
    jw_bool(&w, true);
    jw_null(&w);
    jw_i64(&w, -7);
    jw_arr_end(&w);
    jw_obj_end(&w);
    JsonDoc d = {};
    CHECKF(json_parse(&d, out.data, out.count), "%s", d.err);
    CHECK(!strcmp(json_str(&d, json_get(&d, 0, "name")), "a\"b\\c\n\x01"));
    u64 n = 0;
    CHECK(json_u64(&d, json_get(&d, 0, "n"), &n) && n == 42);
    const u32 list = json_get(&d, 0, "list");
    CHECK(json_kind(&d, list) == JSON_ARRAY && json_node(&d, list)->count == 3);
    CHECK(json_get(&d, 0, "missing") == JSON_NONE);
    json_free(&d);
    vec_free(&out);
    JsonDoc bad = {};
    CHECK(!json_parse(&bad, "{\"a\":", 5) && bad.err[0]);
    json_free(&bad);
    Vec<char> deep = {};
    for (u32 i = 0; i < 100; ++i) buf_append(&deep, "[", 1);
    JsonDoc dd = {};
    CHECK(!json_parse(&dd, deep.data, deep.count));
    json_free(&dd);
    vec_free(&deep);
}

TEST(test_str_utf, "core: str UTF-8 / UTF-16 truncating and exact") {
    char u[8];
    wchar_t w[8];
    CHECK(utf8_from_wide_trunc(u, sizeof(u), L"h\u00e9llo") == 6 && !strcmp(u, "h\xc3\xa9llo"));
    // 4 cap: "h" + 2-byte é fits (3) -> cut before 'l'
    CHECK(utf8_from_wide_trunc(u, 4, L"h\u00e9llo") == 3);
    CHECK(utf8_from_wide_trunc(u, 3, L"h\u00e9llo") == 1 && !strcmp(u, "h"));      // never half a code point
    CHECK(utf8_from_wide(u, 4, L"h\u00e9llo") == 0 && u[0] == 0);
    CHECK(utf8_from_wide(u, 8, L"h\u00e9llo") == 6);
    CHECK(wide_from_utf8_trunc(w, 3, "abcdef") == 2 && !wcscmp(w, L"ab"));
    CHECK(wide_from_utf8(w, 3, "abcdef") == 0 && w[0] == 0);
    CHECK(wide_from_utf8_trunc(w, 3, "a\xf0\x9f\x98\x80") == 1);      // surrogate pair not split
    wchar_t* d = wide_dup("x\xc3\xa9", 0xFFFFFFFFu);
    CHECK(d && !wcscmp(d, L"x\u00e9"));
    char* e = utf8_dup(d);
    CHECK(e && !strcmp(e, "x\xc3\xa9"));
    free(d);
    free(e);
    char b[6];
    CHECK(str_copy(b, sizeof(b), "abcdefgh") == 5 && !strcmp(b, "abcde"));
    CHECK(str_copy(b, 3, "a\xc3\xa9") == 1);
    CHECK(str_copy_n(b, sizeof(b), "abcdef", 2) == 2 && !strcmp(b, "ab"));
    CHECK(str_append(b, sizeof(b), "xyz1") == 5 && !strcmp(b, "abxyz"));
    CHECK(str_ieq("HeLLo", "hello") && !str_ieq("a", "ab"));
    CHECK(str_starts_with("prefix-x", "prefix") && !str_starts_with("pre", "prefix"));
    char enc[4];
    CHECK(utf8_encode(0x1F600, enc) == 4 && utf8_encode(0xD800, enc) == 3);
    char ex[16];
    CHECK(!str_expand_env(ex, sizeof(ex), "%SystemRoot%\\System32\\drivers\\etc"));     // doesn't fit: fails
    CHECK(path_is_absolute("C:\\x") && path_is_absolute("\\\\srv\\s") && !path_is_absolute("C:x"));
    CHECK(path_is_network("\\\\srv\\share") && !path_is_network("relative"));
}

static FILE* wfopen_retry(const wchar_t* path, const wchar_t* mode) {
    for (u32 i = 0; i < 50; ++i) {
        if (FILE* fp = _wfopen(path, mode)) return fp;
        Sleep(10);
    }
    return _wfopen(path, mode);
}

TEST(test_file_map, "core: file_map / timer") {
    wchar_t path[260];
    test_temp_path(L"map.bin", path, 260);
    char path8[520];
    test_temp_path8("map.bin", path8, sizeof(path8));
    CHECK(utf8_from_wide(path8, sizeof(path8), path) > 0);
    MappedFile f;
    CHECK(!file_map(&f, path));                  // missing
    FILE* fp = wfopen_retry(path, L"wb");
    CHECK(fp != nullptr);
    if (fp) { fwrite("", 1, 0, fp); fclose(fp); }
    CHECK(file_map(&f, path) && f.size == 0);     // empty files map with no view
    file_unmap(&f);
    fp = wfopen_retry(path, L"wb");
    CHECK(fp != nullptr);
    if (fp) { fwrite("hello", 1, 5, fp); fclose(fp); }
    CHECK(file_map(&f, path) && f.size == 5 && !memcmp(f.data, "hello", 5));
    file_unmap(&f);
    const f64 t0 = timer_now();
    CHECK(timer_ticks() > 0 && timer_tick_seconds() > 0.0 && timer_now() >= t0);
}

TEST(test_err_rand, "core: err text / rand") {
    char e[128];
    CHECK(!err_set_win32(e, sizeof(e), 2, "open %s", "x"));
    CHECKF(str_starts_with(e, "open x: ") && strlen(e) > 9, "%s", e);
    CHECK(!err_set(e, sizeof(e), "plain %d", 5) && !strcmp(e, "plain 5"));
    char t[64];
    CHECK(win32_error_text(0xDEADBEEF, t, sizeof(t))[0] != 0);
    char h[33];
    CHECK(rand_hex(h, sizeof(h), 16) && strlen(h) == 32);
    CHECK(!rand_hex(h, sizeof(h), 17));
    CHECK(rand_u64() != rand_u64());
}

TEST(test_strpool_max_len, "core: strpool max_len cuts strlen'd strings") {
    StrPool p = {};
    p.max_len = 3;
    const u32 a = strpool_add(&p, "abcdef");
    CHECK(a && !strcmp(strpool_get(&p, a), "abc"));
    const u32 b = strpool_add(&p, "abcdef", 6);         // explicit length isn't cut
    CHECK(b && !strcmp(strpool_get(&p, b), "abcdef"));
    strpool_free(&p);
    CHECK(p.max_len == 0);
}
