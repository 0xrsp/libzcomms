#include "zc/rand.h"
#include <windows.h>
#include <bcrypt.h>

bool rand_bytes(void* out, u32 n) {
    if (!n) return true;
    return BCRYPT_SUCCESS(BCryptGenRandom(nullptr, (PUCHAR)out, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

u64 rand_u64() {
    u64 v = 0;
    return rand_bytes(&v, sizeof(v)) ? v : 0;
}

bool rand_hex(char* out, u32 cap, u32 nbytes) {
    if (!out || !cap) return false;
    out[0] = 0;
    if (nbytes > 4096 || (u64)nbytes * 2 + 1 > cap) return false;
    u8 buf[4096];
    if (!rand_bytes(buf, nbytes)) return false;
    static const char HEX[] = "0123456789abcdef";
    for (u32 i = 0; i < nbytes; ++i) {
        out[2 * i] = HEX[buf[i] >> 4];
        out[2 * i + 1] = HEX[buf[i] & 15];
    }
    out[2 * nbytes] = 0;
    return true;
}
