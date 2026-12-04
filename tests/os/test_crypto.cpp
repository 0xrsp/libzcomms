// BCrypt wrappers (zc/crypto.h): known-answer vectors (FIPS 180, RFC 2104 / 4231, NIST SP 800-38A) and round trips.
#include "zc/crypto.h"
#include "zc/test.h"
#include <stdlib.h>
#include <string.h>

static bool unhex(const char* s, u8* out, u32 n) {
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    for (u32 i = 0; i < n; ++i) {
        const int hi = nib(s[2 * i]), lo = nib(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (u8)(hi << 4 | lo);
    }
    return s[2 * n] == 0;
}

static bool digest_is(u8 alg, const char* msg, const char* want) {
    u8 d[BCR_MAX_DIGEST];
    char hex[2 * BCR_MAX_DIGEST + 1];
    if (!bcr_hash(alg, msg, strlen(msg), d)) return false;
    bcr_hex(d, bcr_hash_size(alg), hex);
    return !strcmp(hex, want);
}

TEST(test_os_crypto_hash, "os/crypto: digests (known answers)") {
    CHECK(digest_is(BCR_MD5, "abc", "900150983cd24fb0d6963f7d28e17f72"));
    CHECK(digest_is(BCR_SHA1, "abc", "a9993e364706816aba3e25717850c26c9cd0d89d"));
    CHECK(digest_is(BCR_SHA256, "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK(digest_is(BCR_SHA256, "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    CHECK(digest_is(BCR_SHA384, "abc",
                    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"));
    CHECK(digest_is(BCR_SHA512, "abc",
                    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
    CHECK(bcr_hash_size(BCR_SHA256) == 32 && bcr_hash_size(BCR_HASH_COUNT) == 0);
    CHECK(!strcmp(bcr_hash_name(BCR_SHA1), "sha1") && !strcmp(bcr_hash_name(200), "?"));
    u8 d[64];
    CHECK(!bcr_hash(BCR_HASH_COUNT, "x", 1, d));

    // SHA-256 conveniences.
    char hex[65];
    CHECK(bcr_sha256_hex("abc", 3, hex) && !strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    u8 s[32], want[32];
    CHECK(bcr_sha256("abc", 3, s) && unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", want, 32) &&
          !memcmp(s, want, 32));

    // Incremental = one-shot, whatever the split.
    static const char msg[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    BcrHash h;
    CHECK(bcr_hash_begin(&h, BCR_SHA256));
    for (const char* p = msg; *p; ++p) CHECK(bcr_hash_update(&h, p, 1));
    CHECK(bcr_hash_end(&h, s) && h.handle == nullptr);
    bcr_hex(s, 32, hex);
    CHECK(!strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
    CHECK(bcr_hash_begin(&h, BCR_SHA1));
    bcr_hash_abort(&h);
    CHECK(h.handle == nullptr);
}

TEST(test_os_crypto_hmac, "os/crypto: HMAC (RFC 2104 / 4231)") {
    static const char data[] = "what do ya want for nothing?";
    u8 d[64];
    char hex[129];
    CHECK(bcr_hmac(BCR_SHA256, "Jefe", 4, data, strlen(data), d));
    bcr_hex(d, 32, hex);
    CHECK(!strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    CHECK(bcr_hmac(BCR_MD5, "Jefe", 4, data, strlen(data), d));
    bcr_hex(d, 16, hex);
    CHECK(!strcmp(hex, "750c783e6ab0b503eaa86e310a5db738"));
    // Empty key and message are valid.
    CHECK(bcr_hmac(BCR_SHA256, nullptr, 0, "", 0, d));
    bcr_hex(d, 32, hex);
    CHECK(!strcmp(hex, "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"));
}

TEST(test_os_crypto_aes, "os/crypto: AES modes (NIST SP 800-38A)") {
    u8 key[16], iv[16], ctr[16], pt[32], ct[32], out[32];
    unhex("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
    unhex("000102030405060708090a0b0c0d0e0f", iv, 16);
    unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", ctr, 16);
    unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51", pt, 32);
    struct Row { u8 mode; const u8* iv; u32 n; const char* ct; };
    const Row rows[] = {
        { BCR_AES_ECB, nullptr, 16, "3ad77bb40d7a3660a89ecaf32466ef97" },
        { BCR_AES_CBC, iv, 16, "7649abac8119b246cee98e9b12e9197d" },
        { BCR_AES_CFB128, iv, 16, "3b3fd92eb72dad20333449f8e83cfb4a" },
        { BCR_AES_CFB8, iv, 18, "3b79424c9c0dd436bace9e0ed4586a4f32b9" },
        { BCR_AES_CTR, ctr, 32, "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff" },
    };
    for (const Row& r : rows) {
        CHECK(unhex(r.ct, ct, r.n));
        CHECKF(bcr_aes_encrypt(r.mode, key, 16, r.iv, pt, r.n, out) && !memcmp(out, ct, r.n), "encrypt mode %u", r.mode);
        CHECKF(bcr_aes_decrypt(r.mode, key, 16, r.iv, ct, r.n, out) && !memcmp(out, pt, r.n), "decrypt mode %u", r.mode);
    }
    // ECB / CBC need whole blocks; bad key sizes are refused.
    CHECK(!bcr_aes_encrypt(BCR_AES_CBC, key, 16, iv, pt, 17, out));
    CHECK(!bcr_aes_encrypt(BCR_AES_CTR, key, 15, ctr, pt, 16, out));
    CHECK(!bcr_aes_encrypt(BCR_AES_CBC, key, 16, nullptr, pt, 16, out));
}

TEST(test_os_crypto_roundtrip, "os/crypto: AES round trips, in place, partial blocks, counter carry") {
    const u32 n = 200003;       // > the 64 KiB keystream buffer, not a multiple of 16
    u8* src = (u8*)malloc(n);
    u8* buf = (u8*)malloc(n);
    for (u32 i = 0; i < n; ++i) src[i] = (u8)(i * 31 + 7);
    u8 key[32], iv[16];
    for (u32 i = 0; i < 32; ++i) key[i] = (u8)(i + 1);
    memset(iv, 0xFF, sizeof(iv));       // the counter wraps on the first increment
    const u8 modes[] = { BCR_AES_CFB8, BCR_AES_CFB128, BCR_AES_CTR };
    for (u8 m : modes) {
        static const u32 key_lens[] = { 16, 24, 32 };
        for (u32 kl : key_lens) {
            memcpy(buf, src, n);
            CHECK(bcr_aes_encrypt(m, key, kl, iv, buf, n, buf));
            CHECK(memcmp(buf, src, n) != 0);
            CHECK(bcr_aes_decrypt(m, key, kl, iv, buf, n, buf));
            CHECKF(!memcmp(buf, src, n), "mode %u key %u", m, kl);
        }
    }
    const u32 whole = n & ~15u;
    static const u8 block_modes[] = { BCR_AES_ECB, BCR_AES_CBC };
    for (u8 m : block_modes) {
        memcpy(buf, src, whole);
        CHECK(bcr_aes_encrypt(m, key, 32, iv, buf, whole, buf) && bcr_aes_decrypt(m, key, 32, iv, buf, whole, buf));
        CHECK(!memcmp(buf, src, whole));
    }
    free(src);
    free(buf);

    const u8 padded[16] = { 'a', 'b', 'c', 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13 };
    CHECK(bcr_pkcs7_unpad(padded, 16) == 3);
    const u8 bad[4] = { 'a', 2, 3, 2 };
    CHECK(bcr_pkcs7_unpad(bad, 4) == ~0ull);
    CHECK(bcr_pkcs7_unpad(nullptr, 0) == ~0ull);
}
