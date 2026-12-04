#pragma once
// Cryptographically secure random bytes (BCryptGenRandom with the system RNG).
#include "zc/types.h"

bool rand_bytes(void* out, u32 n);          // false only if the system RNG fails
u64 rand_u64();                             // 0 if the system RNG fails
// 2*nbytes lowercase hex chars + NUL into out (cap >= 2*nbytes+1). False if it doesn't fit or the RNG fails.
bool rand_hex(char* out, u32 cap, u32 nbytes);
