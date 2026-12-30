#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <termios.h>
#include "ivo.h"
#include "ed25519.h"
#include "ge.h"
#include "wipe.h"
#include "crypto/pbkdf2.h"
#include "security/ivo_guid.h"

static int read_password_line(char *buf, size_t cap)
{
    if (!isatty(STDIN_FILENO)) {
        if (!fgets(buf, (int)cap, stdin)) return -1;
        size_t n = strlen(buf);
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
        return (int)n;
    }

    struct termios old, raw;
    if (tcgetattr(STDIN_FILENO, &old) != 0) return -1;
    raw = old;
    raw.c_lflag &= ~(tcflag_t)ECHO;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) != 0) return -1;

    int rc = -1;
    size_t n = 0;
    for (;;) {
        char c;
        ssize_t r = read(STDIN_FILENO, &c, 1);
        if (r <= 0) goto out;
        if (c == '\n') break;
        if (n + 1 < cap) buf[n++] = c;
    }
    buf[n] = 0;
    rc = (int)n;
out:
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
    fputc('\n', stderr);
    return rc;
}

int cmd_key_password_hash(int argc, char **argv)
{
    int iter = 200000;
    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if (strcmp(argv[i], "--iterations") == 0 && v) {
            iter = atoi(argv[++i]);
            if (iter < 10000 || iter > 10000000) {
                fprintf(stderr, "ivo: iterations out of range\n");
                return 1;
            }
        } else {
            fprintf(stderr, "usage: ivo make password-hash [--iterations N]\n");
            return 1;
        }
    }

    char pass[256];
    fprintf(stderr, "Password: ");
    int n = read_password_line(pass, sizeof(pass));
    if (n <= 0) {
        fprintf(stderr, "ivo: empty or unreadable password\n");
        return 1;
    }

    uint8_t salt[16];
    if (getrandom(salt, sizeof(salt), 0) != (ssize_t)sizeof(salt)) {
        fprintf(stderr, "ivo: entropy source failed\n");
        ivo_wipe(pass, sizeof(pass));
        return 1;
    }

    uint8_t hash[32];
    if (pbkdf2_hmac_sha256((const uint8_t *)pass, (size_t)n,
                           salt, sizeof(salt), (uint32_t)iter,
                           hash, sizeof(hash)) != 0) {
        fprintf(stderr, "ivo: pbkdf2 failed\n");
        ivo_wipe(pass, sizeof(pass));
        return 1;
    }
    ivo_wipe(pass, sizeof(pass));

    printf("pbkdf2-sha256:%d:", iter);
    for (size_t i = 0; i < sizeof(salt); i++) printf("%02x", salt[i]);
    printf(":");
    for (size_t i = 0; i < sizeof(hash); i++) printf("%02x", hash[i]);
    printf("\n");

    ivo_wipe(salt, sizeof(salt));
    ivo_wipe(hash, sizeof(hash));
    return 0;
}

static char *with_suffix(const char *prefix, const char *suffix)
{
    size_t a = strlen(prefix), b = strlen(suffix);
    char *p = malloc(a + b + 1);
    if (!p) { fprintf(stderr, "ivo: out of memory\n"); exit(1); }
    memcpy(p, prefix, a);
    memcpy(p + a, suffix, b + 1);
    return p;
}

int cmd_key_gen(int argc, char **argv)
{
    const char *prefix = NULL;
    int force = 0;
    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if      (strcmp(argv[i], "--out-prefix") == 0 && v) prefix = argv[++i];
        else if (strcmp(argv[i], "--force") == 0)           force = 1;
        else {
            fprintf(stderr, "usage: ivo make key --out-prefix DIR/NAME [--force]\n");
            return 1;
        }
    }
    if (!prefix || !prefix[0]) {
        fprintf(stderr, "usage: ivo make key --out-prefix DIR/NAME [--force]\n");
        return 1;
    }

    char *path_pub = with_suffix(prefix, ".pub");
    char *path_sec = with_suffix(prefix, ".sec");

    if (!force) {
        const char *paths[] = { path_sec, path_pub };
        for (int i = 0; i < 2; i++) {
            struct stat st;
            if (lstat(paths[i], &st) == 0) {
                fprintf(stderr, "ivo: %s exists; refusing to overwrite "
                        "(use --force to replace)\n", paths[i]);
                return 1;
            }
        }
    }

    uint8_t seed[ED25519_SEED_SIZE];
    uint8_t pub[ED25519_PUBLIC_KEY_SIZE];
    uint8_t expanded[ED25519_EXPANDED_KEY_SIZE];
    uint8_t sec[ED25519_SEED_SIZE + ED25519_PUBLIC_KEY_SIZE];

    if (ed25519_create_seed(seed) != 0) {
        fprintf(stderr, "ivo: seed generation failed\n");
        return 1;
    }
    ed25519_create_keypair(pub, expanded, seed);
    memcpy(sec, seed, ED25519_SEED_SIZE);
    memcpy(sec + ED25519_SEED_SIZE, pub, ED25519_PUBLIC_KEY_SIZE);

    {
        static const uint8_t msg[] = "ivo-keygen self-test";
        uint8_t sig[ED25519_SIGNATURE_SIZE];
        ed25519_sign(sig, msg, sizeof(msg), pub, expanded);
        int ok = ed25519_verify(sig, msg, sizeof(msg), pub);
        ivo_wipe(expanded, sizeof(expanded));
        ivo_wipe(seed, sizeof(seed));
        if (!ok) {
            ivo_wipe(sec, sizeof(sec));
            fprintf(stderr, "ivo: internal error: self-test failed\n");
            return 1;
        }
    }

    int flags = force ? 0 : IVO_WRITE_NOCLOBBER;

    int rc = ivo_write_file(path_sec, sec, sizeof(sec), 0600, flags);
    int err = errno;
    ivo_wipe(sec, sizeof(sec));
    if (rc != 0) {
        fprintf(stderr, "ivo: %s: %s\n", path_sec, strerror(err));
        return 1;
    }

    if (ivo_write_file(path_pub, pub, sizeof(pub), 0644, flags) != 0) {
        fprintf(stderr, "ivo: %s: %s\n", path_pub, strerror(errno));
        return 1;
    }

    printf("wrote %s\n", path_pub);
    printf("wrote %s  (KEEP SECRET)\n", path_sec);
    free(path_pub);
    free(path_sec);
    return 0;
}

int cmd_key_enroll(int argc, char **argv)
{
    const char *pub_path = NULL;
    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if (strcmp(argv[i], "--pub") == 0 && v) pub_path = argv[++i];
        else {
            fprintf(stderr, "usage: ivo update --pub KEY.pub --key KEY.sec\n");
            return 1;
        }
    }
    if (!pub_path) {
        fprintf(stderr, "usage: ivo update --pub KEY.pub --key KEY.sec\n");
        return 1;
    }

    uint8_t *pub = NULL;
    size_t pub_len = 0;
    if (ivo_read_file(pub_path, 64, &pub, &pub_len) != 0 ||
        pub_len != ED25519_PUBLIC_KEY_SIZE) {
        fprintf(stderr, "ivo: %s: public key must be 32 bytes\n", pub_path);
        free(pub);
        return 1;
    }

    if (ivo_efivar_write("IvoConfigPubKey", pub, pub_len) != 0) {
        fprintf(stderr, "ivo: efivar write failed: %s\n", strerror(errno));
        free(pub);
        return 1;
    }

    printf("enrolled %s -> IvoConfigPubKey\n", pub_path);
    printf("  pubkey: ");
    for (size_t i = 0; i < pub_len; i++) printf("%02x", pub[i]);
    printf("\n");
    free(pub);
    return 0;
}

int cmd_key_unenroll(int argc, char **argv)
{
    (void)argc; (void)argv;
    if (ivo_efivar_del("IvoConfigPubKey") != 0) {
        fprintf(stderr, "ivo: efivar delete failed: %s\n", strerror(errno));
        return 1;
    }
    printf("unenrolled IvoConfigPubKey\n");
    return 0;
}

int cmd_key_show(int argc, char **argv)
{
    (void)argc; (void)argv;
    uint8_t buf[64];
    size_t len = 0;
    if (ivo_efivar_read("IvoConfigPubKey", buf, &len, sizeof(buf)) != 0) {
        fprintf(stderr, "ivo: IvoConfigPubKey not enrolled\n");
        return 1;
    }
    if (len != ED25519_PUBLIC_KEY_SIZE) {
        fprintf(stderr, "ivo: IvoConfigPubKey has wrong size: %zu\n", len);
        return 1;
    }
    printf("IvoConfigPubKey: ");
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
    return 0;
}