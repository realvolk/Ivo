#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "hmac.h"
#include "hmac_sha1.h"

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

static void check256(const char *name,
                     const uint8_t *key, size_t klen,
                     const uint8_t *data, size_t dlen,
                     const char *expected)
{
    uint8_t out[SHA256_DIGEST_SIZE];
    char got[SHA256_DIGEST_SIZE * 2 + 1];
    hmac_sha256(key, klen, data, dlen, out);
    to_hex(out, SHA256_DIGEST_SIZE, got);
    if (strcmp(got, expected) == 0) printf("PASS  %s\n", name);
    else {
        printf("FAIL  %s\n", name);
        printf("      expected: %s\n", expected);
        printf("      got:      %s\n", got);
        failures++;
    }
}

static void check1(const char *name,
                   const uint8_t *key, size_t klen,
                   const uint8_t *data, size_t dlen,
                   const char *expected)
{
    uint8_t out[SHA1_DIGEST_SIZE];
    char got[SHA1_DIGEST_SIZE * 2 + 1];
    hmac_sha1(key, klen, data, dlen, out);
    to_hex(out, SHA1_DIGEST_SIZE, got);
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
    uint8_t k1[20], k2[4], k6[131], k80[80];
    memset(k1, 0x0b, sizeof(k1));
    memcpy(k2, "Jefe", 4);
    memset(k6, 0xaa, sizeof(k6));
    memset(k80, 0xaa, sizeof(k80));

    check256("RFC4231 case 1", k1, sizeof(k1),
             (const uint8_t *)"Hi There", 8,
             "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    check256("RFC4231 case 2", k2, sizeof(k2),
             (const uint8_t *)"what do ya want for nothing?", 28,
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    check256("RFC4231 case 6 (131-byte key)", k6, sizeof(k6),
             (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First", 54,
             "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    check256("RFC4231 case 7 (131-byte key)", k6, sizeof(k6),
             (const uint8_t *)"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", 152,
             "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");

    check1("RFC2202 case 1", k1, sizeof(k1),
           (const uint8_t *)"Hi There", 8,
           "b617318655057264e28bc0b6fb378c8ef146be00");
    check1("RFC2202 case 2", k2, sizeof(k2),
           (const uint8_t *)"what do ya want for nothing?", 28,
           "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    check1("RFC2202 case 6 (80-byte key)", k80, sizeof(k80),
           (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First", 54,
           "aa4ae5e15272d00e95705637ce8a3b55ed402112");
    check1("RFC2202 case 7 (80-byte key)", k80, sizeof(k80),
           (const uint8_t *)"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data", 73,
           "e8e99d0f45237d786d6bbaa7965c7808bbff1a91");

    printf("\n");
    if (failures == 0) {
        printf("all HMAC vectors passed\n");
        return 0;
    }
    printf("%d failure(s)\n", failures);
    return 1;
}