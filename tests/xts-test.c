#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "xts.h"

static int failures = 0;

static void to_hex(const uint8_t *b, size_t n, char *out)
{
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2]     = h[b[i] >> 4];
        out[i * 2 + 1] = h[b[i] & 0x0f];
    }
    out[n * 2] = '\0';
}

static void check_kat(const char *name, const uint8_t *key, size_t key_len,
                      uint64_t sector, const uint8_t *pt, size_t len,
                      const uint8_t *expected)
{
    struct xts_ctx ctx;
    uint8_t ct[512], rt[512];
    char got[513 * 2 + 1], exp[513 * 2 + 1];

    if (xts_init(&ctx, key, key_len) != 0) {
        printf("FAIL  %s: xts_init\n", name); failures++; return;
    }
    if (xts_encrypt_sector(&ctx, sector, pt, ct, len) != 0) {
        printf("FAIL  %s: encrypt\n", name); failures++; xts_clear(&ctx); return;
    }
    to_hex(ct, len, got);
    to_hex(expected, len, exp);
    if (strcmp(got, exp) == 0) printf("PASS  %s encrypt\n", name);
    else {
        printf("FAIL  %s encrypt\n      expected: %s\n      got:      %s\n",
               name, exp, got);
        failures++;
    }
    if (xts_decrypt_sector(&ctx, sector, ct, rt, len) != 0) {
        printf("FAIL  %s: decrypt\n", name); failures++;
    } else if (memcmp(pt, rt, len) == 0) printf("PASS  %s decrypt\n", name);
    else { printf("FAIL  %s decrypt\n", name); failures++; }
    xts_clear(&ctx);
}

static void check_roundtrip(const char *name, const uint8_t *key, size_t key_len,
                            size_t unit_size, uint64_t first_unit, int n_units)
{
    struct xts_ctx ctx;
    uint8_t pt[4096], ct[4096], rt[4096];
    for (size_t i = 0; i < unit_size; i++) pt[i] = (uint8_t)(i * 31 + 7);

    if (xts_init(&ctx, key, key_len) != 0) {
        printf("FAIL  %s: xts_init\n", name); failures++; return;
    }
    int ok = 1;
    for (int u = 0; u < n_units && ok; u++) {
        uint64_t sec = first_unit + (uint64_t)u;
        if (xts_encrypt_sector(&ctx, sec, pt, ct, unit_size) != 0) { ok = 0; break; }
        if (xts_decrypt_sector(&ctx, sec, ct, rt, unit_size) != 0) { ok = 0; break; }
        if (memcmp(pt, rt, unit_size) != 0) ok = 0;
    }
    if (ok) printf("PASS  %s (%d x %zu bytes from unit %llu)\n",
                   name, n_units, unit_size, (unsigned long long)first_unit);
    else { printf("FAIL  %s\n", name); failures++; }
    xts_clear(&ctx);
}

int main(void)
{
    static const uint8_t k32[32] = {
        0x27,0x18,0x28,0x18,0x28,0x45,0x90,0x45,
        0x23,0x53,0x60,0x28,0x74,0x71,0x35,0x26,
        0x62,0x49,0x0f,0x24,0x76,0x12,0x47,0x28,
        0x23,0x18,0x24,0x68,0x24,0x56,0x12,0x12
    };
    static const uint8_t k64[64] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
        0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
        0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,
        0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,
        0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f
    };
    static const uint8_t kat_pt[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    static const uint8_t kat_ct[32] = {
        0x74,0xa1,0x09,0xaa,0xbf,0x19,0x37,0xc0,
        0x22,0xd1,0x9d,0xa4,0xb9,0x6c,0xbc,0x40,
        0xb8,0xdd,0xc9,0xc0,0x65,0x3a,0x7f,0xb0,
        0xdc,0x84,0x25,0xc7,0xef,0x27,0x6d,0xea
    };
    static const uint8_t kat_k32[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    check_kat("XTS-AES-128 KAT (cryptography lib)", kat_k32, 32, 0,
              kat_pt, 32, kat_ct);

    check_roundtrip("XTS-AES-128 512-byte", k32, 32, 512, 0, 4);
    check_roundtrip("XTS-AES-128 4096-byte", k32, 32, 4096, 0, 4);
    check_roundtrip("XTS-AES-256 512-byte", k64, 64, 512, 0, 4);
    check_roundtrip("XTS-AES-256 4096-byte", k64, 64, 4096, 0, 4);
    check_roundtrip("XTS-AES-256 512-byte, sector 1024+", k64, 64, 512, 1024, 4);

    struct xts_ctx ctx;
    uint8_t key[64] = {0};
    if (xts_init(&ctx, key, 0) == 0) {
        printf("FAIL  reject key_len=0\n"); failures++;
    } else printf("PASS  reject key_len=0\n");
    if (xts_init(&ctx, key, 16) == 0) {
        printf("FAIL  reject key_len=16\n"); failures++;
    } else printf("PASS  reject key_len=16\n");
    if (xts_init(&ctx, key, 48) == 0) {
        printf("FAIL  reject key_len=48\n"); failures++;
    } else printf("PASS  reject key_len=48\n");
    if (xts_init(&ctx, key, 33) == 0) {
        printf("FAIL  reject key_len=33\n"); failures++;
    } else printf("PASS  reject key_len=33\n");

    if (xts_init(&ctx, key, 32) != 0) {
        printf("FAIL  xts_init(32)\n"); failures++;
    } else {
        uint8_t buf[32] = {0};
        if (xts_encrypt_sector(&ctx, 0, buf, buf, 0) == 0) {
            printf("FAIL  reject len=0\n"); failures++;
        } else printf("PASS  reject len=0\n");
        if (xts_encrypt_sector(&ctx, 0, buf, buf, 17) == 0) {
            printf("FAIL  reject len=17\n"); failures++;
        } else printf("PASS  reject len=17\n");
        if (xts_decrypt_sector(&ctx, 0, buf, buf, 24) == 0) {
            printf("FAIL  reject decrypt len=24\n"); failures++;
        } else printf("PASS  reject decrypt len=24\n");
        xts_clear(&ctx);
    }

    printf("\n");
    if (failures == 0) {
        printf("all XTS tests passed\n");
        return 0;
    }
    printf("%d failure(s)\n", failures);
    return 1;
}