#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "sha256.h"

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
    uint8_t digest[SHA256_DIGEST_SIZE];
    char got[SHA256_DIGEST_SIZE * 2 + 1];
    sha256(msg, len, digest);
    to_hex(digest, SHA256_DIGEST_SIZE, got);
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
    struct sha256_ctx ctx;
    uint8_t digest[SHA256_DIGEST_SIZE];
    char got[SHA256_DIGEST_SIZE * 2 + 1];
    uint8_t buf[1000];
    memset(buf, 'a', sizeof(buf));

    sha256_init(&ctx);
    size_t done = 0;
    while (done < total) {
        size_t n = total - done;
        if (n > chunk) n = chunk;
        sha256_update(&ctx, buf, n);
        done += n;
    }
    sha256_final(&ctx, digest);
    to_hex(digest, SHA256_DIGEST_SIZE, got);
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
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check("abc", (const uint8_t *)"abc", 3,
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check("448-bit",
          (const uint8_t *)"abcdbcdecdefdefgefghfghighijhijk"
                           "ijkljklmklmnlmnomnopnopq", 56,
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    uint8_t a[127];
    memset(a, 'a', sizeof(a));
    check("55 'a' (padding fits)", a, 55,
          "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
    check("56 'a' (0x80 at 56)", a, 56,
          "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
    check("63 'a'", a, 63,
          "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34");
    check("64 'a'", a, 64,
          "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");

    check_stream("one million 'a' (1000-byte chunks)", 1000000, 1000,
                 "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

    printf("\n");
    if (failures == 0) {
        printf("all SHA-256 vectors passed\n");
        return 0;
    }
    printf("%d failure(s)\n", failures);
    return 1;
}