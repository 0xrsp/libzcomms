#pragma once
// Fixed-width types and a few build-wide macros shared by every libzcomms module and the apps built on it.
#include <stdint.h>
#include <stddef.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t   i8;
typedef int16_t  i16;
typedef int32_t  i32;
typedef int64_t  i64;
typedef float    f32;
typedef double   f64;

#define ARRAY_COUNT(a) (sizeof(a) / sizeof((a)[0]))

// The build baseline is x86-64-v2 (SSE4.2 + POPCNT). Code that needs more is compiled per function with one of
// these and only called after checking the CPU.
#define TARGET_AVX2 __attribute__((target("avx2,fma,bmi,bmi2,lzcnt,f16c,movbe")))
#define FORCE_INLINE __attribute__((always_inline)) inline
// printf-style checking (clang): a non-literal format with untrusted text is a compile warning, not a bug at run time.
#define PRINTF_FMT(fmt_index, first_arg) __attribute__((format(printf, fmt_index, first_arg)))

constexpr u64 KiB = 1024ull;
constexpr u64 MiB = 1024ull * KiB;
constexpr u64 GiB = 1024ull * MiB;

constexpr u32 PATH_CAP = 2048;      // UTF-8 bytes for any path buffer
