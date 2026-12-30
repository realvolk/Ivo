#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "aes.h"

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

static void check_kat(const char *name,
                      const uint8_t *key, size_t key_len,
                      const uint8_t *pt, const uint8_t *expected_ct)
{
    struct aes_ctx ctx;
    uint8_t ct[16], rt[16];
    char got[33], exp[33];

    if (aes_init(&ctx, key, key_len) != 0) {
        printf("FAIL  %s: aes_init rejected key\n", name);
        failures++;
        return;
    }
    aes_encrypt_block(&ctx, pt, ct);
    to_hex(ct, 16, got);
    to_hex(expected_ct, 16, exp);
    if (strcmp(got, exp) == 0) printf("PASS  %s encrypt\n", name);
    else {
        printf("FAIL  %s encrypt\n      expected: %s\n      got:      %s\n",
               name, exp, got);
        failures++;
    }

    aes_decrypt_block(&ctx, expected_ct, rt);
    to_hex(rt, 16, got);
    if (memcmp(rt, pt, 16) == 0) printf("PASS  %s decrypt\n", name);
    else {
        printf("FAIL  %s decrypt\n      got: %s\n", name, got);
        failures++;
    }
    aes_clear(&ctx);
}

static void check_roundtrip(const char *name,
                            const uint8_t *key, size_t key_len)
{
    struct aes_ctx ctx;
    uint8_t pt[16], ct[16], rt[16];
    for (int i = 0; i < 16; i++) pt[i] = (uint8_t)(i * 17 + 3);

    if (aes_init(&ctx, key, key_len) != 0) {
        printf("FAIL  %s: aes_init\n", name);
        failures++;
        return;
    }
    aes_encrypt_block(&ctx, pt, ct);
    aes_decrypt_block(&ctx, ct, rt);
    if (memcmp(pt, rt, 16) == 0) printf("PASS  %s roundtrip\n", name);
    else {
        printf("FAIL  %s roundtrip\n", name);
        failures++;
    }
    aes_clear(&ctx);
}

int main(void)
{
    static const uint8_t k128[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    static const uint8_t k256[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    static const uint8_t pt[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    static const uint8_t ct128[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,
        0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };
    static const uint8_t ct256[16] = {
        0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,
        0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89
    };

    check_kat("FIPS-197 AES-128", k128, 16, pt, ct128);
    check_kat("FIPS-197 AES-256", k256, 32, pt, ct256);

    check_roundtrip("AES-128", k128, 16);
    check_roundtrip("AES-256", k256, 32);

    struct aes_ctx ctx;
    uint8_t bad_key[16] = {0};
    if (aes_init(&ctx, bad_key, 0) == 0) {
        printf("FAIL  reject key_len=0\n"); failures++;
    } else printf("PASS  reject key_len=0\n");
    if (aes_init(&ctx, bad_key, 15) == 0) {
        printf("FAIL  reject key_len=15\n"); failures++;
    } else printf("PASS  reject key_len=15\n");
    if (aes_init(&ctx, bad_key, 24) == 0) {
        printf("FAIL  reject key_len=24 (AES-192 unsupported)\n"); failures++;
    } else printf("PASS  reject key_len=24\n");
    if (aes_init(&ctx, bad_key, 17) == 0) {
        printf("FAIL  reject key_len=17\n"); failures++;
    } else printf("PASS  reject key_len=17\n");

    printf("\n");
    if (failures == 0) {
        printf("all AES vectors passed\n");
        return 0;
    }
    printf("%d failure(s)\n", failures);
    return 1;
}