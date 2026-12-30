#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "pbkdf2.h"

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

static void check1(const char *name,
                   const char *pw, const char *salt,
                   uint32_t iters, size_t outlen,
                   const char *expected)
{
    uint8_t out[64];
    char got[129];
    if (pbkdf2_hmac_sha1((const uint8_t *)pw, strlen(pw),
                         (const uint8_t *)salt, strlen(salt),
                         iters, out, outlen) != 0) {
        printf("FAIL  %s (error)\n", name);
        failures++;
        return;
    }
    to_hex(out, outlen, got);
    if (strcmp(got, expected) == 0) printf("PASS  %s\n", name);
    else {
        printf("FAIL  %s\n", name);
        printf("      expected: %s\n", expected);
        printf("      got:      %s\n", got);
        failures++;
    }
}

static void check256(const char *name,
                     const char *pw, const char *salt,
                     uint32_t iters, size_t outlen,
                     const char *expected)
{
    uint8_t out[64];
    char got[129];
    if (pbkdf2_hmac_sha256((const uint8_t *)pw, strlen(pw),
                           (const uint8_t *)salt, strlen(salt),
                           iters, out, outlen) != 0) {
        printf("FAIL  %s (error)\n", name);
        failures++;
        return;
    }
    to_hex(out, outlen, got);
    if (strcmp(got, expected) == 0) printf("PASS  %s\n", name);
    else {
        printf("FAIL  %s\n", name);
        printf("      expected: %s\n", expected);
        printf("      got:      %s\n", got);
        failures++;
    }
}

int main(void)
{
    check1("RFC6070 c=1",  "password", "salt", 1, 20,
           "0c60c80f961f0e71f3a9b524af6012062fe037a6");
    check1("RFC6070 c=2",  "password", "salt", 2, 20,
           "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");
    check1("RFC6070 c=4096", "password", "salt", 4096, 20,
           "4b007901b765489abead49d926f721d065a429c1");
    check1("RFC6070 long salt, long out", "passwordPASSWORDpassword",
           "saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 25,
           "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038");
    {
        static const uint8_t pw[] = { 'p','a','s','s',0,'w','o','r','d' };
        static const uint8_t sa[] = { 's','a',0,'l','t' };
        uint8_t out[16];
        char got[33];
        if (pbkdf2_hmac_sha1(pw, sizeof(pw), sa, sizeof(sa),
                             4096, out, 16) != 0) {
            printf("FAIL  RFC6070 embedded NUL (error)\n");
            failures++;
        } else {
            to_hex(out, 16, got);
            if (strcmp(got, "56fa6aa75548099dcc37d7f03425e0c3") == 0)
                printf("PASS  RFC6070 embedded NUL\n");
            else {
                printf("FAIL  RFC6070 embedded NUL\n");
                printf("      expected: 56fa6aa75548099dcc37d7f03425e0c3\n");
                printf("      got:      %s\n", got);
                failures++;
            }
        }
    }

    check256("sha256 outlen=32, c=1", "password", "salt", 1, 32,
             "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
    check256("sha256 outlen=32, c=2", "password", "salt", 2, 32,
             "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
    check256("sha256 outlen=32, c=4096", "password", "salt", 4096, 32,
             "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
    check256("sha256 outlen=40 (2 blocks)", "passwordPASSWORDpassword",
             "saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 40,
             "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9");

    uint8_t out[32];
    if (pbkdf2_hmac_sha256((const uint8_t *)"p", 1,
                           (const uint8_t *)"s", 1, 0, out, 32) == 0) {
        printf("FAIL  reject iterations=0\n");
        failures++;
    } else printf("PASS  reject iterations=0\n");

    if (pbkdf2_hmac_sha256((const uint8_t *)"p", 1,
                           (const uint8_t *)"s", 1, 1, out, 0) == 0) {
        printf("FAIL  reject out_len=0\n");
        failures++;
    } else printf("PASS  reject out_len=0\n");

    printf("\n");
    if (failures == 0) {
        printf("all PBKDF2 vectors passed\n");
        return 0;
    }
    printf("%d failure(s)\n", failures);
    return 1;
}