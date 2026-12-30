#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "sha1.h"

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

static void check(const char *name,
                  const uint8_t *msg, size_t len,
                  const char *expected_hex)
{
    uint8_t digest[SHA1_DIGEST_SIZE];
    char got[SHA1_DIGEST_SIZE * 2 + 1];
    sha1(msg, len, digest);
    to_hex(digest, SHA1_DIGEST_SIZE, got);
    if (strcmp(got, expected_hex) == 0) {
        printf("PASS  %s\n", name);
    } else {
        printf("FAIL  %s\n", name);
        printf("      expected: %s\n", expected_hex);
        printf("      got:      %s\n", got);
        failures++;
    }
}

static void check_stream(const char *name, size_t total, size_t chunk,
                         const char *expected_hex)
{
    struct sha1_ctx ctx;
    uint8_t digest[SHA1_DIGEST_SIZE];
    char got[SHA1_DIGEST_SIZE * 2 + 1];
    uint8_t buf[1000];
    memset(buf, 'a', sizeof(buf));

    sha1_init(&ctx);
    size_t done = 0;
    while (done < total) {
        size_t n = total - done;
        if (n > chunk) n = chunk;
        sha1_update(&ctx, buf, n);
        done += n;
    }
    sha1_final(&ctx, digest);
    to_hex(digest, SHA1_DIGEST_SIZE, got);
    if (strcmp(got, expected_hex) == 0) {
        printf("PASS  %s\n", name);
    } else {
        printf("FAIL  %s\n", name);
        printf("      expected: %s\n", expected_hex);
        printf("      got:      %s\n", got);
        failures++;
    }
}

int main(void)
{
    check("empty", (const uint8_t *)"", 0,
          "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    check("abc", (const uint8_t *)"abc", 3,
          "a9993e364706816aba3e25717850c26c9cd0d89d");
    check("448-bit",
          (const uint8_t *)"abcdbcdecdefdefgefghfghighijhijk"
                           "ijkljklmklmnlmnomnopnopq", 56,
          "84983e441c3bd26ebaae4aa1f95129e5e54670f1");

    uint8_t a[127];
    memset(a, 'a', sizeof(a));
    check("55 'a' (padding fits)", a, 55,
          "c1c8bbdc22796e28c0e15163d20899b65621d65a");
    check("56 'a' (0x80 at 56)", a, 56,
          "c2db330f6083854c99d4b5bfb6e8f29f201be699");
    check("63 'a'", a, 63,
          "03f09f5b158a7a8cdad920bddc29b81c18a551f5");
    check("64 'a'", a, 64,
          "0098ba824b5c16427bd7a1122a5a442a25ec644d");

    check_stream("one million 'a' (1000-byte chunks)", 1000000, 1000,
                 "34aa973cd4c4daa4f61eeb2bdbad27316534016f");

    printf("\n");
    if (failures == 0) {
        printf("all SHA-1 vectors passed\n");
        return 0;
    }
    printf("%d failure(s)\n", failures);
    return 1;
}