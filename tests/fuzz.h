#pragma once
// Deterministic fuzz helpers for the tests: a seeded PRNG, random inputs and structure-aware mutators.
//     TEST(test_fuzz_x, "fuzz: x") {
//         FuzzRng r = fuzz_rng("fuzz: x");
//         for (u32 it = 0, n = fuzz_iters(2000); it < n; ++it) { ... u32 len = fuzz_mutate(&r, buf, len, cap, dict, nd); ... }
//     }
// Labels start with "fuzz:" so `zcomms-tests fuzz` runs only them. Environment (all optional):
//   ZC_FUZZ_ITERS  multiplier for every fuzz_iters() count (default 1; e.g. 100 for a long soak)
//   ZC_FUZZ_SEED   base seed (default 0: runs are reproducible); mixed with the label, printed by fuzz_fail
// A fuzz test checks invariants that hold for any input (no crash / hang / overrun, round trips, bounded outputs,
// agreement with a reference model); on a failure fuzz_fail prints the seed, iteration and the input.
#include "zc/test.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct FuzzRng {
    u64 s;
};

static inline u64 fuzz_next(FuzzRng* r) {       // splitmix64
    u64 z = (r->s += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static inline u32 fuzz_below(FuzzRng* r, u32 n) { return n ? (u32)(fuzz_next(r) % n) : 0; }
static inline u32 fuzz_range(FuzzRng* r, u32 lo, u32 hi) { return lo + fuzz_below(r, hi - lo + 1); }      // [lo, hi]
static inline bool fuzz_chance(FuzzRng* r, u32 one_in) { return fuzz_below(r, one_in) == 0; }

static inline u64 fuzz_env_u64(const char* name, u64 def) {
    char v[32];
    const DWORD n = GetEnvironmentVariableA(name, v, sizeof(v));
    if (n == 0 || n >= sizeof(v)) return def;
    return _strtoui64(v, nullptr, 0);
}

static inline u64 fuzz_base_seed() { return fuzz_env_u64("ZC_FUZZ_SEED", 0); }

// Iteration count: `base` times ZC_FUZZ_ITERS (at least 1).
static inline u32 fuzz_iters(u32 base) {
    u64 m = fuzz_env_u64("ZC_FUZZ_ITERS", 1);
    if (m == 0) m = 1;
    const u64 n = (u64)base * m;
    return n > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)n;
}

// PRNG seeded from ZC_FUZZ_SEED and `label` (FNV-1a), so each test has its own reproducible stream.
static inline FuzzRng fuzz_rng(const char* label) {
    u64 h = 0xCBF29CE484222325ull;
    for (const char* p = label; p && *p; ++p) h = (h ^ (u8)*p) * 0x100000001B3ull;
    FuzzRng r = { h ^ fuzz_base_seed() };
    fuzz_next(&r);
    return r;
}

static inline void fuzz_bytes(FuzzRng* r, void* buf, u32 n) {
    u8* p = (u8*)buf;
    for (u32 i = 0; i < n; ++i) p[i] = (u8)fuzz_next(r);
}

// Random bytes drawn from `alphabet` (NUL-terminated set); out is NOT NUL-terminated.
static inline void fuzz_bytes_from(FuzzRng* r, void* buf, u32 n, const char* alphabet) {
    u8* p = (u8*)buf;
    const u32 k = (u32)strlen(alphabet);
    for (u32 i = 0; i < n; ++i) p[i] = (u8)alphabet[fuzz_below(r, k)];
}

// Bytes that tend to matter to parsers: NUL, high bit, UTF-8 lead / continuation bytes, quotes, brackets, escapes,
// separators, whitespace.
static inline u8 fuzz_interesting_byte(FuzzRng* r) {
    static const u8 k[] = { 0x00, 0x01, 0x07, 0x08, 0x09, 0x0A, 0x0D, 0x1F, 0x20, 0x22, 0x27, 0x2B, 0x2C, 0x2D,
                            0x2E, 0x2F, 0x30, 0x39, 0x3A, 0x3B, 0x3D, 0x45, 0x5B, 0x5C, 0x5D, 0x65, 0x7B, 0x7D,
                            0x7F, 0x80, 0xBF, 0xC0, 0xC1, 0xC2, 0xDF, 0xE0, 0xED, 0xEF, 0xF0, 0xF4, 0xF5, 0xFE,
                            0xFF };
    return k[fuzz_below(r, ARRAY_COUNT(k))];
}

// One random edit of buf[0..len) (capacity cap); returns the new length (<= cap). `dict` (may be null) holds tokens
// spliced in by some edits (keywords, delimiters, escapes of the format under test).
static inline u32 fuzz_mutate_once(FuzzRng* r, u8* buf, u32 len, u32 cap, const char* const* dict, u32 ndict) {
    static const char* const numbers[] = { "0", "-0", "1", "-1", "127", "128", "255", "256", "65535", "65536",
                                           "2147483647", "2147483648", "-2147483649", "4294967295", "4294967296",
                                           "9223372036854775807", "18446744073709551615", "18446744073709551616",
                                           "1e308", "1e309", "-1e999", "1e-400", "0.000000000000000000001",
                                           "99999999999999999999999999999999", "0x7fffffff", "NaN", "Infinity" };
    const u32 op = fuzz_below(r, dict && ndict ? 11 : 10);
    switch (op) {
    case 0:     // flip a bit
        if (len) buf[fuzz_below(r, len)] ^= (u8)(1u << fuzz_below(r, 8));
        return len;
    case 1:     // random byte
        if (len) buf[fuzz_below(r, len)] = (u8)fuzz_next(r);
        return len;
    case 2:     // interesting byte
        if (len) buf[fuzz_below(r, len)] = fuzz_interesting_byte(r);
        return len;
    case 3: {   // insert a byte
        if (len >= cap) return len;
        const u32 at = fuzz_below(r, len + 1);
        memmove(buf + at + 1, buf + at, len - at);
        buf[at] = fuzz_chance(r, 2) ? fuzz_interesting_byte(r) : (u8)fuzz_next(r);
        return len + 1;
    }
    case 4: {   // delete a range
        if (!len) return len;
        const u32 at = fuzz_below(r, len);
        const u32 n = 1 + fuzz_below(r, (len - at) < 16 ? (len - at) : 16);
        memmove(buf + at, buf + at + n, len - at - n);
        return len - n;
    }
    case 5: {   // duplicate a range in place (deep nesting, repeated keys)
        if (!len) return len;
        const u32 at = fuzz_below(r, len);
        u32 n = 1 + fuzz_below(r, (len - at) < 64 ? (len - at) : 64);
        if (n > cap - len) n = cap - len;
        if (!n) return len;
        memmove(buf + at + n, buf + at, len - at);      // the copy source [at, at+n) is untouched by the move
        return len + n;
    }
    case 6:     // truncate
        return len ? fuzz_below(r, len) : 0;
    case 7: {   // swap two bytes
        if (len < 2) return len;
        const u32 a = fuzz_below(r, len), b = fuzz_below(r, len);
        const u8 t = buf[a];
        buf[a] = buf[b];
        buf[b] = t;
        return len;
    }
    case 8: {   // overwrite a range with copies of one byte
        if (!len) return len;
        const u32 at = fuzz_below(r, len);
        const u32 n = 1 + fuzz_below(r, len - at);
        memset(buf + at, fuzz_interesting_byte(r), n);
        return len;
    }
    case 9:
    case 10: {  // insert a number token (9) or a dictionary token (10)
        const char* tok = op == 9 || !dict || !ndict ? numbers[fuzz_below(r, ARRAY_COUNT(numbers))]
                                                                    : dict[fuzz_below(r, ndict)];
        const u32 n = (u32)strlen(tok);
        if (n > cap - len) return len;
        const u32 at = fuzz_below(r, len + 1);
        memmove(buf + at + n, buf + at, len - at);
        memcpy(buf + at, tok, n);
        return len + n;
    }
    }
    return len;
}

// 1..max_edits random edits (stacked, like AFL's havoc stage).
static inline u32 fuzz_mutate(FuzzRng* r, u8* buf, u32 len, u32 cap, const char* const* dict, u32 ndict,
                              u32 max_edits = 8) {
    const u32 n = 1 + fuzz_below(r, max_edits ? max_edits : 1);
    for (u32 i = 0; i < n; ++i) len = fuzz_mutate_once(r, buf, len, cap, dict, ndict);
    return len;
}

// Prints the failing input (escaped, first 512 bytes) with the label, seed and iteration, so it can be replayed or
// pasted into a regression test. Call it from the failure branch of a CHECKF or after one.
static inline void fuzz_fail(const char* what, u32 iter, const void* data, u32 len) {
    const u8* p = (const u8*)data;
    fprintf(stderr, "  fuzz input [%s] seed=0x%llx iter=%u len=%u: \"", what ? what : test_current(),
            (unsigned long long)fuzz_base_seed(), iter, len);
    for (u32 i = 0; i < len && i < 512; ++i) {
        const u8 c = p[i];
        if (c == '"' || c == '\\') fprintf(stderr, "\\%c", c);
        else if (c >= 0x20 && c < 0x7F) fputc(c, stderr);
        else fprintf(stderr, "\\x%02X", c);
    }
    fprintf(stderr, len > 512 ? "\"...\n" : "\"\n");
}

// A fuzz check: on failure also prints the input. Use inside the iteration loop (`it` is the iteration).
#define FUZZ_CHECK(cond, it, data, len)                                         \
    do {                                                                        \
        ++g_checks;                                                             \
        if (!(cond)) {                                                          \
            check_failed(__FILE__, __LINE__, "%s", #cond);                      \
            fuzz_fail(nullptr, (it), (data), (u32)(len));                       \
        }                                                                       \
    } while (0)

// Watchdog for "never hangs": kills the test process (exit 3) with a message when a scope runs longer than
// `seconds`. One per scope: { FuzzWatchdog wd(30); ... }.
struct FuzzWatchdog {
    HANDLE timer = nullptr;
    static void CALLBACK fire(void* label, BOOLEAN) {
        fprintf(stderr, "FAIL [%s]: fuzz watchdog expired (hang?)\n", (const char*)label);
        fflush(stderr);
        TerminateProcess(GetCurrentProcess(), 3);
    }
    explicit FuzzWatchdog(u32 seconds) {
        u64 mult = fuzz_env_u64("ZC_FUZZ_ITERS", 1);
        if (mult == 0) mult = 1;
#if defined(_DEBUG) || !defined(NDEBUG)
        const u64 base_ms = (u64)seconds * 4000;
#else
        const u64 base_ms = (u64)seconds * 1000;
#endif
        const u64 max_ms = 0xFFFFFFF0ull;
        const u64 ms = (base_ms && mult > max_ms / base_ms) ? max_ms : base_ms * mult;
        CreateTimerQueueTimer(&timer, nullptr, fire, (void*)test_current(), (DWORD)ms, 0, WT_EXECUTEONLYONCE);
    }
    ~FuzzWatchdog() {
        if (timer) DeleteTimerQueueTimer(nullptr, timer, INVALID_HANDLE_VALUE);
    }
    FuzzWatchdog(const FuzzWatchdog&) = delete;
    FuzzWatchdog& operator=(const FuzzWatchdog&) = delete;
};
