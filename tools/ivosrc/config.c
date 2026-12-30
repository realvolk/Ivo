#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "ivo.h"
#include "config.h"
#include "ed25519.h"
#include "ge.h"
#include "wipe.h"

void *mm_alloc(size_t size) { return malloc(size); }
void  mm_free(void *ptr)    { free(ptr); }

int  ivo_iso_volume_id(const uint8_t *img, size_t size,
                       char *out, size_t out_size);
int  ivo_iso_read_file(const uint8_t *img, size_t size, const char *path,
                       uint8_t **out, size_t *out_len);

#define CONFIG_MAX      (64 * 1024)
#define SEC_KEY_LEN     64
#define MAX_ISOS        8

typedef struct {
    const char *path;
    uint8_t    *map;
    size_t      size;
    char        label[33];
} iso_image_t;

typedef struct {
    const char *root;
    const char *subvol_root;
    iso_image_t isos[MAX_ISOS];
    int         n_isos;
    int         verbose;
    int         no_bump;
} opts_t;

typedef struct {
    char *name, *kernel, *initrd, *cmdline, *chain, *iso_label, *subvol;
    char *kver, *iver, *cver;
    int   is_chainload, is_iso, hidden, timeout;
} snap_t;

typedef struct {
    const char *key;
    const char *path;
    const char *recorded;
} file_ref_t;

static char *xstrdup(const char *s)
{
    if (!s) return NULL;
    char *d = strdup(s);
    if (!d) { fprintf(stderr, "ivo: out of memory\n"); exit(1); }
    return d;
}

static int str_eq(const char *a, const char *b)
{
    if (!a || !b) return a == b;
    return strcmp(a, b) == 0;
}

static int str_eq0(const char *a, const char *b)
{
    return str_eq(a && a[0] ? a : NULL, b && b[0] ? b : NULL);
}

static int read_config(const char *path, uint8_t **buf, size_t *len)
{
    if (ivo_read_file(path, CONFIG_MAX + 1, buf, len) != 0) {
        fprintf(stderr, "ivo: %s: %s\n", path,
                errno == EFBIG ? "larger than the bootloader's 64 KiB limit"
                               : strerror(errno));
        return -1;
    }
    if (*len > CONFIG_MAX || *len == 0) {
        fprintf(stderr, "ivo: %s: %s\n", path, *len ?
                "larger than the bootloader's 64 KiB limit" : "empty");
        free(*buf);
        return -1;
    }
    return 0;
}

static int parse_config(const char *path, const uint8_t *buf, size_t len)
{
    if (config_parse((const char *)buf, len) != 0) {
        int line = config_error_line();
        if (line > 0)
            fprintf(stderr, "ivo: %s:%d: parse error "
                    "(the bootloader would reject this config)\n", path, line);
        else
            fprintf(stderr, "ivo: %s: parse error: no entries, or the "
                    "last entry is incomplete\n", path);
        return -1;
    }
    return 0;
}

static snap_t *snapshot(int *count)
{
    int n = 0;
    entry_t *e = config_get_entries(&n);
    snap_t *s = calloc((size_t)(n ? n : 1), sizeof(*s));
    if (!s) { fprintf(stderr, "ivo: out of memory\n"); exit(1); }
    for (int i = 0; i < n; i++) {
        s[i].name      = xstrdup(e[i].name);
        s[i].kernel    = xstrdup(e[i].kernel_path);
        s[i].initrd    = xstrdup(e[i].initrd_path);
        s[i].cmdline   = xstrdup(e[i].cmdline);
        s[i].chain     = xstrdup(e[i].chainload_path);
        s[i].iso_label = xstrdup(e[i].iso_label);
        s[i].subvol    = xstrdup(e[i].subvol);
        s[i].kver      = xstrdup(e[i].kernel_hash);
        s[i].iver      = xstrdup(e[i].initrd_hash);
        s[i].cver      = xstrdup(e[i].chainload_hash);
        s[i].is_chainload = e[i].is_chainload;
        s[i].is_iso       = e[i].is_iso_boot;
        s[i].hidden       = e[i].hidden;
        s[i].timeout      = e[i].timeout;
    }
    *count = n;
    return s;
}

static void snapshot_free(snap_t *s, int n)
{
    for (int i = 0; i < n; i++) {
        free(s[i].name); free(s[i].kernel); free(s[i].initrd);
        free(s[i].cmdline); free(s[i].chain); free(s[i].iso_label);
        free(s[i].subvol); free(s[i].kver); free(s[i].iver); free(s[i].cver);
    }
    free(s);
}

static int entry_files(const snap_t *e, file_ref_t refs[2])
{
    if (e->is_chainload) {
        refs[0] = (file_ref_t){ "cver", e->chain, e->cver };
        return 1;
    }
    int n = 0;
    refs[n++] = (file_ref_t){ "kver", e->kernel, e->kver };
    if (e->initrd && e->initrd[0])
        refs[n++] = (file_ref_t){ "iver", e->initrd, e->iver };
    return n;
}

static int add_iso(opts_t *o, const char *path)
{
    if (o->n_isos >= MAX_ISOS) {
        fprintf(stderr, "ivo: too many --iso (max %d)\n", MAX_ISOS);
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0) {
        fprintf(stderr, "ivo: %s: %s\n", path,
                fd < 0 ? strerror(errno) : "not a regular file");
        if (fd >= 0) close(fd);
        return -1;
    }
    void *m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED) {
        fprintf(stderr, "ivo: %s: mmap: %s\n", path, strerror(errno));
        return -1;
    }
    iso_image_t *img = &o->isos[o->n_isos];
    img->path = path;
    img->map  = m;
    img->size = (size_t)st.st_size;
    if (ivo_iso_volume_id(img->map, img->size, img->label,
                          sizeof(img->label)) != 0) {
        fprintf(stderr, "ivo: %s: not an ISO9660 image\n", path);
        munmap(m, img->size);
        return -1;
    }
    o->n_isos++;
    return 0;
}

static int hash_ref(const opts_t *o, const snap_t *e, const char *path,
                    char hex[IVO_HASH_HEX_LEN + 1], char *err, size_t err_size)
{
    if (e->is_iso) {
        if (e->subvol && e->subvol[0]) {
            snprintf(err, err_size, "iso-boot entry with subvol: the ISO9660 "
                     "driver has no subvolumes, the bootloader cannot boot it");
            return -1;
        }
        const char *why = ivo_boot_path_problem(path);
        if (why) { snprintf(err, err_size, "%s", why); return -1; }
        for (int i = 0; i < o->n_isos; i++) {
            if (strcmp(o->isos[i].label, e->iso_label) != 0) continue;
            uint8_t *data = NULL;
            size_t len = 0;
            if (ivo_iso_read_file(o->isos[i].map, o->isos[i].size, path,
                                  &data, &len) != 0) {
                snprintf(err, err_size, "not found in %s", o->isos[i].path);
                return -1;
            }
            ivo_sha512_hex(data, len, hex);
            free(data);
            return 0;
        }
        snprintf(err, err_size, "iso-boot entry: pass --iso IMAGE for the "
                 "ISO volume labelled '%s'", e->iso_label);
        return -1;
    }

    const char *root = o->root;
    const char *sub  = NULL;
    if (e->subvol && e->subvol[0]) {
        root = o->subvol_root ? o->subvol_root : o->root;
        sub  = e->subvol;
    }
    int fd = ivo_open_beneath(root, sub, path, err, err_size);
    if (fd < 0) return -1;
    int rc = ivo_sha512_fd(fd, hex);
    if (rc != 0) snprintf(err, err_size, "read: %s", strerror(errno));
    close(fd);
    return rc;
}

static void describe(const opts_t *o, const snap_t *e, const char *path,
                     char *out, size_t out_size)
{
    if (e->is_iso)
        snprintf(out, out_size, "iso:%s:%s", e->iso_label, path);
    else if (e->subvol && e->subvol[0])
        snprintf(out, out_size, "%s/%s%s",
                 o->subvol_root ? o->subvol_root : o->root, e->subvol, path);
    else if (strcmp(o->root, "/") == 0)
        snprintf(out, out_size, "%s", path);
    else
        snprintf(out, out_size, "%s%s", o->root, path);
}

typedef struct {
    const char *start;
    size_t      len;
    size_t      full;
    int         has_nl;
    int         crlf;
    int         kind;
    int         section;
} line_t;

enum { LINE_BLANK, LINE_SECTION, LINE_KEY, LINE_HASHKEY };

static line_t *split_lines(const char *d, size_t n, int *count)
{
    size_t cap = 64;
    int cnt = 0;
    line_t *v = malloc(cap * sizeof(*v));
    if (!v) return NULL;
    int section = -1;

    size_t pos = 0;
    while (pos < n) {
        if ((size_t)cnt == cap) {
            cap *= 2;
            line_t *nv = realloc(v, cap * sizeof(*v));
            if (!nv) { free(v); return NULL; }
            v = nv;
        }
        line_t *l = &v[cnt++];
        l->start = d + pos;
        const char *nl = memchr(d + pos, '\n', n - pos);
        size_t end = nl ? (size_t)(nl - d) : n;
        l->len = end - pos;
        l->has_nl = nl != NULL;
        l->crlf = l->has_nl && l->len > 0 && l->start[l->len - 1] == '\r';
        if (l->crlf) l->len--;
        l->full = (nl ? end + 1 : end) - pos;
        pos += l->full;

        const char *p = l->start, *e = l->start + l->len;
        while (p < e && (*p == ' ' || *p == '\t')) p++;
        if (p == e || *p == '#') {
            l->kind = LINE_BLANK;
        } else if (*p == '[') {
            l->kind = LINE_SECTION;
            section++;
        } else {
            const char *k = p;
            while (p < e && *p != '=' && *p != ' ' && *p != '\t') p++;
            size_t kl = (size_t)(p - k);
            int is_hash = section >= 0 && kl == 4 &&
                (memcmp(k, "kver", 4) == 0 || memcmp(k, "iver", 4) == 0 ||
                 memcmp(k, "cver", 4) == 0);
            l->kind = is_hash ? LINE_HASHKEY : LINE_KEY;
        }
        l->section = section;
    }
    *count = cnt;
    return v;
}

static int is_version_line(const line_t *l)
{
    if (l->section != -1) return 0;
    if (l->kind != LINE_KEY) return 0;
    const char *p = l->start;
    const char *e = l->start + l->len;
    while (p < e && (*p == ' ' || *p == '\t')) p++;
    if (e - p < 7) return 0;
    if (memcmp(p, "version", 7) != 0) return 0;
    p += 7;
    while (p < e && (*p == ' ' || *p == '\t')) p++;
    return p < e && *p == '=';
}

static char *sig_path_for(const char *cfg_path)
{
    char *p = NULL;
    if (asprintf(&p, "%s.sig", cfg_path) < 0) {
        fprintf(stderr, "ivo: out of memory\n");
        exit(1);
    }
    return p;
}

static int load_secret_key(const char *path,
                           uint8_t pub[ED25519_PUBLIC_KEY_SIZE],
                           uint8_t expanded[ED25519_EXPANDED_KEY_SIZE])
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "ivo: %s: %s\n", path, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != SEC_KEY_LEN) {
        fprintf(stderr, "ivo: %s: not a %d-byte key file\n",
                path, SEC_KEY_LEN);
        close(fd);
        return -1;
    }
    if (st.st_mode & 077)
        fprintf(stderr, "ivo: warning: %s is accessible by group/others "
                "(mode %03o); chmod 600 it\n", path, (unsigned)(st.st_mode & 0777));

    uint8_t key[SEC_KEY_LEN];
    size_t got = 0;
    while (got < sizeof(key)) {
        ssize_t r = read(fd, key + got, sizeof(key) - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != sizeof(key)) {
        fprintf(stderr, "ivo: %s: short read\n", path);
        ivo_wipe(key, sizeof(key));
        return -1;
    }

    uint8_t derived[ED25519_PUBLIC_KEY_SIZE];
    ed25519_create_keypair(derived, expanded, key);
    if (memcmp(derived, key + 32, ED25519_PUBLIC_KEY_SIZE) == 0) {
        memcpy(pub, derived, ED25519_PUBLIC_KEY_SIZE);
        ivo_wipe(key, sizeof(key));
        return 0;
    }
    ivo_wipe(expanded, ED25519_EXPANDED_KEY_SIZE);

    int legacy = 0;
    if ((key[32] & 7) == 0 && (key[63] & 0xC0) == 0x40) {
        ge_p3 A;
        uint8_t check[32];
        ge_scalarmult_base(&A, key + 32);
        ge_p3_tobytes(check, &A);
        legacy = memcmp(check, key, 32) == 0;
        ivo_wipe(&A, sizeof(A));
    }
    ivo_wipe(key, sizeof(key));

    if (legacy) {
        fprintf(stderr,
            "ivo: %s: written by an older ivo keygen (public||scalar).\n"
            "  Treat this key as compromised and rotate it:\n"
            "    1. ivo make key --out-prefix NEWKEY\n"
            "    2. sudo ivo update --key NEWKEY.sec --pub NEWKEY.pub\n"
            "    3. destroy the old .sec\n", path);
    } else {
        fprintf(stderr, "ivo: %s: public key half does not match the seed\n",
                path);
    }
    return -1;
}

int cmd_config_hash(int argc, char **argv)
{
    const char *cfg_path = NULL;
    opts_t o;
    memset(&o, 0, sizeof(o));

    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if      (strcmp(argv[i], "-v") == 0)             o.verbose = 1;
        else if (strcmp(argv[i], "--no-bump") == 0)      o.no_bump = 1;
        else if (strcmp(argv[i], "--config") == 0 && v)  cfg_path = argv[++i];
        else if (strcmp(argv[i], "--root") == 0 && v)    o.root = argv[++i];
        else if (strcmp(argv[i], "--subvol-root") == 0 && v) o.subvol_root = argv[++i];
        else if (strcmp(argv[i], "--iso") == 0 && v) {
            if (add_iso(&o, argv[++i]) != 0) return 1;
        }
        else {
            fprintf(stderr, "usage: ivo config hash --config CFG [--root DIR] "
                    "[--subvol-root DIR] [--iso IMG]... [-v] [--no-bump]\n"
                    "  (version bumps without prompting when stdin is not a tty)\n");
            return 1;
        }
    }
    if (!cfg_path) cfg_path = "/ivo/config.toml";
    if (!o.root) o.root = "/";

    uint8_t *cfg = NULL;
    size_t cfg_len = 0;
    if (read_config(cfg_path, &cfg, &cfg_len) != 0) return 1;
    if (parse_config(cfg_path, cfg, cfg_len) != 0) { free(cfg); return 1; }

    int n = 0;
    snap_t *s = snapshot(&n);

    typedef struct { char kver[129], iver[129], cver[129]; } want_t;
    want_t *want = calloc((size_t)n, sizeof(*want));
    if (!want) { fprintf(stderr, "ivo: out of memory\n"); return 1; }

    int failed = 0;
    int changed = 0;
    for (int i = 0; i < n; i++) {
        file_ref_t refs[2];
        int nr = entry_files(&s[i], refs);
        for (int r = 0; r < nr; r++) {
            char hex[IVO_HASH_HEX_LEN + 1], err[512], where[1024];
            describe(&o, &s[i], refs[r].path, where, sizeof(where));
            if (hash_ref(&o, &s[i], refs[r].path, hex, err, sizeof(err)) != 0) {
                fprintf(stderr, "ivo: [%s] %s: %s\n",
                        s[i].name, where, err);
                failed = 1;
                continue;
            }
            char *dst = refs[r].key[0] == 'k' ? want[i].kver :
                        refs[r].key[0] == 'i' ? want[i].iver : want[i].cver;
            memcpy(dst, hex, sizeof(hex));
            if (!refs[r].recorded || strcmp(hex, refs[r].recorded) != 0)
                changed = 1;
            if (o.verbose) printf("[%s] %s = %s\n", s[i].name, refs[r].key, where);
        }
    }
    if (failed) {
        fprintf(stderr,
            "ivo: %s: not modified\n"
            "\n"
            "  One or more files referenced by the config could not be hashed.\n"
            "  The config on disk is now stale relative to the filesystem.\n"
            "  Fix by:\n"
            "\n"
            "    ivo update --hash-only --config %s --root <root>\n"
            "\n", cfg_path, cfg_path);
        snapshot_free(s, n); free(want); free(cfg);
        return 1;
    }
    if (!changed) {
        printf("%s: unchanged (%d entr%s)\n", cfg_path, n,
               n == 1 ? "y" : "ies");
        snapshot_free(s, n); free(want); free(cfg);
        return 0;
    }

    int old_ver = config_get_version();
    int bump = 0;
    int is_initial = (old_ver < 0);
    if (!o.no_bump) {
        if (is_initial) {
            bump = 1;
        } else if (isatty(STDIN_FILENO)) {
            fprintf(stderr, "bump config version %d -> %d? [Y/n] ",
                    old_ver, old_ver + 1);
            fflush(stderr);
            char ans[8];
            if (!fgets(ans, sizeof(ans), stdin) ||
                (ans[0] != 'n' && ans[0] != 'N'))
                bump = 1;
        }
    }

    int nl_count = 0;
    line_t *lines = split_lines((const char *)cfg, cfg_len, &nl_count);
    if (!lines) { fprintf(stderr, "ivo: out of memory\n"); return 1; }

    int *insert_after = malloc((size_t)n * sizeof(int));
    if (!insert_after) { fprintf(stderr, "ivo: out of memory\n"); return 1; }
    for (int i = 0; i < n; i++) insert_after[i] = -1;
    for (int li = 0; li < nl_count; li++) {
        int sec = lines[li].section;
        if (sec < 0 || sec >= n) continue;
        if (lines[li].kind == LINE_SECTION || lines[li].kind == LINE_KEY)
            insert_after[sec] = li;
    }

    ivo_buf_t out = {0};
    if (bump)
        ivo_buf_printf(&out, "version = %d\n", old_ver + 1);
    for (int li = 0; li < nl_count; li++) {
        const line_t *l = &lines[li];
        if (l->kind == LINE_HASHKEY) continue;
        if (bump && is_version_line(l)) continue;
        ivo_buf_append(&out, l->start, l->full);

        int sec = l->section;
        if (sec < 0 || sec >= n || insert_after[sec] != li) continue;
        const char *eol = l->crlf ? "\r\n" : "\n";
        if (!l->has_nl) ivo_buf_puts(&out, eol);
        if (s[sec].is_chainload) {
            ivo_buf_printf(&out, "cver = \"%s\"%s", want[sec].cver, eol);
        } else {
            ivo_buf_printf(&out, "kver = \"%s\"%s", want[sec].kver, eol);
            if (s[sec].initrd && s[sec].initrd[0])
                ivo_buf_printf(&out, "iver = \"%s\"%s", want[sec].iver, eol);
        }
    }
    free(lines);
    free(insert_after);
    if (out.failed) { fprintf(stderr, "ivo: out of memory\n"); return 1; }

    int ok = 1;
    if (out.len > CONFIG_MAX) {
        fprintf(stderr, "ivo: result exceeds the bootloader's 64 KiB config\n");
        ok = 0;
    } else if (config_parse(out.p, out.len) != 0) {
        fprintf(stderr, "ivo: internal error: rewritten config does not parse "
                "(line %d)\n", config_error_line());
        ok = 0;
    } else {
        int n2 = 0;
        entry_t *e = config_get_entries(&n2);
        if (bump && config_get_version() != old_ver + 1) ok = 0;
        if (n2 != n) ok = 0;
        for (int i = 0; ok && i < n; i++) {
            ok = str_eq(e[i].name, s[i].name) &&
                 str_eq(e[i].kernel_path, s[i].kernel) &&
                 str_eq(e[i].initrd_path, s[i].initrd) &&
                 str_eq(e[i].cmdline, s[i].cmdline) &&
                 str_eq(e[i].chainload_path, s[i].chain) &&
                 str_eq(e[i].iso_label, s[i].iso_label) &&
                 str_eq(e[i].subvol, s[i].subvol) &&
                 e[i].is_chainload == s[i].is_chainload &&
                 e[i].is_iso_boot == s[i].is_iso &&
                 e[i].hidden == s[i].hidden &&
                 e[i].timeout == s[i].timeout &&
                 config_entry_hashes_complete(&e[i]);
            if (!ok) break;
            if (s[i].is_chainload) {
                ok = str_eq(e[i].chainload_hash, want[i].cver) &&
                     !(e[i].kernel_hash && e[i].kernel_hash[0]);
            } else {
                ok = str_eq(e[i].kernel_hash, want[i].kver) &&
                     str_eq0(e[i].initrd_hash,
                             s[i].initrd && s[i].initrd[0] ? want[i].iver : NULL) &&
                     !(e[i].chainload_hash && e[i].chainload_hash[0]);
            }
        }
        if (!ok)
            fprintf(stderr, "ivo: internal error: rewritten config does not "
                    "carry the computed hashes\n");
    }

    int rc = 1;
    if (ok) {
        if (ivo_write_file(cfg_path, out.p, out.len, 0644,
                           IVO_WRITE_KEEP_MODE) != 0) {
            fprintf(stderr, "ivo: %s: cannot write: %s\n",
                    cfg_path, strerror(errno));
        } else {
            printf("hashed %s: %d entr%s (%zu bytes)\n", cfg_path, n,
                   n == 1 ? "y" : "ies", out.len);
            if (is_initial)
                printf("  initialized version = 0 "
                       "(rollback protection starts here)\n");
            else if (bump)
                printf("  bumped version %d -> %d\n", old_ver, old_ver + 1);
            rc = 0;
        }
    } else {
        fprintf(stderr, "ivo: %s: not modified\n", cfg_path);
    }

    ivo_buf_free(&out);
    snapshot_free(s, n);
    free(want);
    free(cfg);
    return rc;
}

int cmd_config_check(int argc, char **argv)
{
    const char *cfg_path = NULL;
    opts_t o;
    memset(&o, 0, sizeof(o));

    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if      (strcmp(argv[i], "-v") == 0)             o.verbose = 1;
        else if (strcmp(argv[i], "--config") == 0 && v)  cfg_path = argv[++i];
        else if (strcmp(argv[i], "--root") == 0 && v)    o.root = argv[++i];
        else if (strcmp(argv[i], "--subvol-root") == 0 && v) o.subvol_root = argv[++i];
        else if (strcmp(argv[i], "--iso") == 0 && v) {
            if (add_iso(&o, argv[++i]) != 0) return 1;
        }
        else {
            fprintf(stderr, "usage: ivo config check --config CFG [--root DIR] "
                    "[--subvol-root DIR] [--iso IMG]... [-v]\n");
            return 1;
        }
    }
    if (!cfg_path) cfg_path = "/ivo/config.toml";
    if (!o.root) o.root = "/";

    uint8_t *cfg = NULL;
    size_t cfg_len = 0;
    if (read_config(cfg_path, &cfg, &cfg_len) != 0) return 1;
    if (parse_config(cfg_path, cfg, cfg_len) != 0) { free(cfg); return 1; }
    free(cfg);

    int n = 0;
    snap_t *s = snapshot(&n);
    int n_ok = 0, n_bad = 0, n_missing = 0, n_nohash = 0;

    for (int i = 0; i < n; i++) {
        file_ref_t refs[2];
        int nr = entry_files(&s[i], refs);
        for (int r = 0; r < nr; r++) {
            char where[1024], hex[IVO_HASH_HEX_LEN + 1], err[512];
            describe(&o, &s[i], refs[r].path, where, sizeof(where));
            if (!refs[r].recorded || !refs[r].recorded[0]) {
                printf("[%s] %s: NO-HASH (no %s; the bootloader refuses "
                       "this entry under SECURE_BOOT)\n",
                       s[i].name, where, refs[r].key);
                n_nohash++;
                continue;
            }
            if (hash_ref(&o, &s[i], refs[r].path, hex, err, sizeof(err)) != 0) {
                printf("[%s] %s: MISSING (%s)\n", s[i].name, where, err);
                n_missing++;
                continue;
            }
            if (strcmp(hex, refs[r].recorded) != 0) {
                printf("[%s] %s: MISMATCH (%s)\n", s[i].name, where, refs[r].key);
                n_bad++;
                continue;
            }
            if (o.verbose) printf("[%s] %s: OK\n", s[i].name, where);
            n_ok++;
        }
    }
    snapshot_free(s, n);

    printf("\n%d OK, %d mismatch, %d missing, %d no-hash\n",
           n_ok, n_bad, n_missing, n_nohash);
    return (n_bad || n_missing || n_nohash) ? 1 : 0;
}

int cmd_config_sign(int argc, char **argv)
{
    const char *cfg_path = NULL;
    const char *key_path = NULL;

    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if      (strcmp(argv[i], "--config") == 0 && v) cfg_path = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && v)    key_path = argv[++i];
        else {
            fprintf(stderr, "usage: ivo config sign --config CFG --key KEY.sec\n");
            return 1;
        }
    }
    if (!cfg_path) cfg_path = "/ivo/config.toml";
    if (!key_path) {
        fprintf(stderr, "usage: ivo update --sign-only --key KEY.sec\n");
        return 1;
    }

    uint8_t *cfg = NULL;
    size_t cfg_len = 0;
    if (read_config(cfg_path, &cfg, &cfg_len) != 0) return 1;
    if (parse_config(cfg_path, cfg, cfg_len) != 0) {
        fprintf(stderr, "ivo: refusing to sign\n");
        free(cfg);
        return 1;
    }

    int n = 0;
    entry_t *e = config_get_entries(&n);
    int incomplete = 0;
    for (int i = 0; i < n; i++) {
        if (!config_entry_hashes_complete(&e[i])) {
            fprintf(stderr, "ivo: [%s] is missing %s\n", e[i].name,
                    e[i].is_chainload ? "cver" :
                    (!e[i].kernel_hash || !e[i].kernel_hash[0]) ? "kver" : "iver");
            incomplete = 1;
        }
    }
    if (incomplete) {
        fprintf(stderr, "ivo: refusing to sign: every entry needs the "
                "hash of every file it boots (run `ivo config hash` first)\n");
        free(cfg);
        return 1;
    }

    uint8_t pub[ED25519_PUBLIC_KEY_SIZE];
    uint8_t expanded[ED25519_EXPANDED_KEY_SIZE];
    if (load_secret_key(key_path, pub, expanded) != 0) {
        free(cfg);
        return 1;
    }

    uint8_t sig[ED25519_SIGNATURE_SIZE];
    ed25519_sign(sig, cfg, cfg_len, pub, expanded);
    ivo_wipe(expanded, sizeof(expanded));

    if (!ed25519_verify(sig, cfg, cfg_len, pub)) {
        fprintf(stderr, "ivo: internal error: signature does not verify; "
                "nothing written\n");
        free(cfg);
        return 1;
    }

    char *sig_path = sig_path_for(cfg_path);
    if (ivo_write_file(sig_path, sig, sizeof(sig), 0644, 0) != 0) {
        fprintf(stderr, "ivo: %s: cannot write: %s\n",
                sig_path, strerror(errno));
        free(sig_path); free(cfg);
        return 1;
    }
    printf("signed %s -> %s\n", cfg_path, sig_path);
    free(sig_path);
    free(cfg);
    return 0;
}

int cmd_config_verify(int argc, char **argv)
{
    const char *cfg_path = NULL;
    const char *pub_path = NULL;

    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if      (strcmp(argv[i], "--config") == 0 && v) cfg_path = argv[++i];
        else if (strcmp(argv[i], "--pub") == 0 && v)    pub_path = argv[++i];
        else {
            fprintf(stderr, "usage: ivo config verify --config CFG --pub KEY.pub\n");
            return 1;
        }
    }
    if (!cfg_path) cfg_path = "/ivo/config.toml";
    if (!pub_path) {
        fprintf(stderr, "usage: ivo config verify --config CFG --pub KEY.pub\n");
        return 1;
    }

    uint8_t *cfg = NULL, *pub = NULL, *sig = NULL;
    size_t cfg_len = 0, pub_len = 0, sig_len = 0;

    if (read_config(cfg_path, &cfg, &cfg_len) != 0) return 1;
    if (ivo_read_file(pub_path, 64, &pub, &pub_len) != 0 ||
        pub_len != ED25519_PUBLIC_KEY_SIZE) {
        fprintf(stderr, "ivo: %s: public key must be 32 bytes\n", pub_path);
        free(pub); free(cfg);
        return 1;
    }

    char *sig_path = sig_path_for(cfg_path);
    if (ivo_read_file(sig_path, 128, &sig, &sig_len) != 0 ||
        sig_len != ED25519_SIGNATURE_SIZE) {
        fprintf(stderr, "ivo: %s: signature must be 64 bytes\n", sig_path);
        free(sig); free(sig_path); free(cfg); free(pub);
        return 1;
    }
    free(sig_path);

    int ok = ed25519_verify(sig, cfg, cfg_len, pub);
    free(pub); free(sig);
    if (!ok) {
        free(cfg);
        printf("%s: INVALID\n", cfg_path);
        return 1;
    }

    int rc = 0;
    if (parse_config(cfg_path, cfg, cfg_len) != 0) {
        printf("%s: signature OK, but the config does not parse\n", cfg_path);
        rc = 1;
    } else {
        int n = 0;
        entry_t *e = config_get_entries(&n);
        for (int i = 0; i < n; i++)
            if (!config_entry_hashes_complete(&e[i]))
                printf("%s: warning: [%s] lacks hashes; the bootloader will "
                       "refuse it\n", cfg_path, e[i].name);
        printf("%s: OK\n", cfg_path);
    }
    free(cfg);
    return rc;
}

#define GEN_MAX_FILES  1024
#define GEN_MAX_NAME   256

typedef struct {
    char kernel[GEN_MAX_NAME];
    char initrd[GEN_MAX_NAME];
    char version[GEN_MAX_NAME];
    char entry[GEN_MAX_NAME];
} gen_pair_t;

static const char *gen_kernel_prefixes[] = {
    "vmlinuz-generic-", "vmlinuz-huge-", "vmlinuz.efi-",
    "vmlinuz-", "kernel-", "bzImage-", "Image-",
    NULL
};

static const char *gen_initrd_prefixes[] = {
    "initramfs-", "initrd.img-", "initrd-", "initramfs.", "initrd.",
    NULL
};

static const char *gen_initrd_exts[] = {
    ".img", ".gz", ".xz", ".zst", ".lz4", ".bz2", ".lzma", ".lzo",
    ".efi", ".signed",
    NULL
};

static int gen_strip_prefix(const char *name, const char *prefix,
                            char *out, size_t out_size)
{
    size_t plen = strlen(prefix);
    if (strncmp(name, prefix, plen) != 0) return 0;
    const char *rest = name + plen;
    if (*rest == '\0') return 0;
    size_t n = strlen(rest);
    if (n >= out_size) n = out_size - 1;
    memcpy(out, rest, n);
    out[n] = '\0';
    return 1;
}

static int gen_kernel_version(const char *name, char *out, size_t out_size)
{
    for (int i = 0; gen_kernel_prefixes[i]; i++)
        if (gen_strip_prefix(name, gen_kernel_prefixes[i], out, out_size))
            return 0;
    return -1;
}

static int gen_initrd_version(const char *name, char *out, size_t out_size)
{
    for (int i = 0; gen_initrd_prefixes[i]; i++) {
        char tmp[GEN_MAX_NAME];
        if (!gen_strip_prefix(name, gen_initrd_prefixes[i], tmp, sizeof(tmp)))
            continue;
        int changed = 1;
        while (changed) {
            changed = 0;
            for (int j = 0; gen_initrd_exts[j]; j++) {
                size_t elen = strlen(gen_initrd_exts[j]);
                size_t tlen = strlen(tmp);
                if (tlen > elen &&
                    strcmp(tmp + tlen - elen, gen_initrd_exts[j]) == 0) {
                    tmp[tlen - elen] = '\0';
                    changed = 1;
                    break;
                }
            }
        }
        size_t n = strlen(tmp);
        if (n >= out_size) n = out_size - 1;
        memcpy(out, tmp, n);
        out[n] = '\0';
        return 0;
    }
    return -1;
}

static int gen_versions_match(const char *kv, const char *iv)
{
    if (strcmp(kv, iv) == 0) return 1;
    size_t klen = strlen(kv), ilen = strlen(iv);
    if (klen > ilen && kv[ilen] == '-' && strncmp(kv, iv, ilen) == 0) return 1;
    if (ilen > klen && iv[klen] == '-' && strncmp(kv, iv, klen) == 0) return 1;
    return 0;
}

static int gen_pair_cmp(const void *a, const void *b)
{
    const gen_pair_t *pa = a, *pb = b;
    int c = strverscmp(pb->version, pa->version);
    return c ? c : strcmp(pa->kernel, pb->kernel);
}

static int gen_name_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int gen_join_path(char *out, size_t out_size, const char *prefix,
                         const char *name)
{
    size_t pl = strlen(prefix);
    while (pl > 0 && prefix[pl - 1] == '/') pl--;
    int n = snprintf(out, out_size, "%.*s/%s", (int)pl, prefix, name);
    return (n < 0 || (size_t)n >= out_size) ? -1 : 0;
}

int cmd_config_generate(int argc, char **argv)
{
    const char *boot_dir = "/boot";
    const char *prefix = NULL;
    const char *output = NULL;
    const char *default_name = NULL;
    const char *options = "";
    unsigned long timeout = 5;

    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if      (strcmp(argv[i], "-o")            == 0 && v) output = argv[++i];
        else if (strcmp(argv[i], "--boot")        == 0 && v) boot_dir = argv[++i];
        else if (strcmp(argv[i], "--path-prefix") == 0 && v) prefix = argv[++i];
        else if (strcmp(argv[i], "--default")     == 0 && v) default_name = argv[++i];
        else if (strcmp(argv[i], "--options")     == 0 && v) options = argv[++i];
        else if (strcmp(argv[i], "--timeout")     == 0 && v) {
            if (ivo_parse_uint(argv[++i], 86400, &timeout) != 0) {
                fprintf(stderr, "ivo: --timeout: expected 0..86400\n");
                return 1;
            }
        }
        else {
            fprintf(stderr, "ivo: config generate: unknown argument: %s\n", argv[i]);
            return 1;
        }
    }
    int detect_prefix = (prefix == NULL);
    if (!prefix) prefix = boot_dir;
    if (prefix[0] != '/') {
        fprintf(stderr, "ivo: path prefix must be absolute: %s\n", prefix);
        return 1;
    }

    if (detect_prefix) {
        char parent[PATH_MAX];
        snprintf(parent, sizeof(parent), "%s/..", boot_dir);
        char rp_boot[PATH_MAX], rp_parent[PATH_MAX];
        if (realpath(boot_dir, rp_boot) && realpath(parent, rp_parent)) {
            struct stat sb_boot, sb_parent;
            if (stat(rp_boot, &sb_boot) == 0 && stat(rp_parent, &sb_parent) == 0) {
                if (sb_boot.st_dev != sb_parent.st_dev) {
                    prefix = "/";
                }
            }
        }
    }

    DIR *d = opendir(boot_dir);
    if (!d) {
        fprintf(stderr, "ivo: %s: %s\n", boot_dir, strerror(errno));
        return 1;
    }

    char **names = calloc(GEN_MAX_FILES, sizeof(char *));
    if (!names) { closedir(d); return 1; }
    int n_names = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (strlen(ent->d_name) >= GEN_MAX_NAME) continue;
        struct stat st;
        if (fstatat(dirfd(d), ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
            continue;
        if (S_ISLNK(st.st_mode)) {
            char kv[GEN_MAX_NAME];
            if (gen_kernel_version(ent->d_name, kv, sizeof(kv)) == 0)
                fprintf(stderr, "ivo: skipping symlink %s/%s\n",
                        boot_dir, ent->d_name);
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue;
        if (n_names >= GEN_MAX_FILES) break;
        names[n_names] = strdup(ent->d_name);
        if (!names[n_names]) { closedir(d); return 1; }
        n_names++;
    }
    closedir(d);

    if (n_names == 0) {
        fprintf(stderr, "ivo: %s: no files found\n", boot_dir);
        return 1;
    }
    qsort(names, (size_t)n_names, sizeof(char *), gen_name_cmp);

    gen_pair_t *pairs = calloc((size_t)n_names, sizeof(gen_pair_t));
    if (!pairs) return 1;
    int n_pairs = 0;

    for (int i = 0; i < n_names; i++) {
        char kver[GEN_MAX_NAME];
        if (gen_kernel_version(names[i], kver, sizeof(kver)) != 0) continue;

        gen_pair_t *p = &pairs[n_pairs];
        snprintf(p->kernel, sizeof(p->kernel), "%s", names[i]);
        snprintf(p->version, sizeof(p->version), "%s", kver);
        p->initrd[0] = '\0';
        for (int pass = 0; pass < 2 && !p->initrd[0]; pass++) {
            for (int j = 0; j < n_names; j++) {
                char iver[GEN_MAX_NAME];
                if (gen_initrd_version(names[j], iver, sizeof(iver)) != 0) continue;
                if (pass == 0 ? strcmp(kver, iver) == 0
                              : gen_versions_match(kver, iver)) {
                    snprintf(p->initrd, sizeof(p->initrd), "%s", names[j]);
                    break;
                }
            }
        }
        n_pairs++;
    }

    if (n_pairs == 0) {
        fprintf(stderr, "ivo: %s: no kernels found\n", boot_dir);
        return 1;
    }

    qsort(pairs, (size_t)n_pairs, sizeof(gen_pair_t), gen_pair_cmp);

    if (n_pairs > IVO_CFG_MAX_ENTRIES) {
        fprintf(stderr, "ivo: %d kernels found; keeping newest %d\n",
                n_pairs, IVO_CFG_MAX_ENTRIES);
        n_pairs = IVO_CFG_MAX_ENTRIES;
    }

    for (int i = 0; i < n_pairs; i++) {
        if (ivo_entry_name(pairs[i].version, pairs[i].entry,
                           sizeof(pairs[i].entry)) != 0) {
            fprintf(stderr, "ivo: %s: cannot derive an entry name\n",
                    pairs[i].kernel);
            return 1;
        }
        for (int j = 0; j < i; j++) {
            if (strcmp(pairs[i].entry, pairs[j].entry) == 0) {
                fprintf(stderr, "ivo: %s and %s both map to '%s'\n",
                        pairs[j].kernel, pairs[i].kernel, pairs[i].entry);
                return 1;
            }
        }
    }

    int default_idx = 0;
    if (default_name) {
        default_idx = -1;
        for (int i = 0; i < n_pairs; i++)
            if (strcmp(pairs[i].entry, default_name) == 0) { default_idx = i; break; }
        if (default_idx < 0) {
            fprintf(stderr, "ivo: --default %s: no such entry\n", default_name);
            return 1;
        }
    }

    ivo_buf_t o = {0};
    const char *why = NULL;
    ivo_buf_puts(&o, "# Generated by ivo config generate.\n");
    ivo_buf_puts(&o, "# Run `ivo update --key KEY.sec` to fill kver/iver and sign.\n\n");
    ivo_buf_printf(&o, "timeout = %lu\n", timeout);
    why = ivo_toml_kv(&o, "default", pairs[default_idx].entry);
    ivo_buf_puts(&o, "\n");

    for (int i = 0; i < n_pairs && !why; i++) {
        char path[4096];
        ivo_buf_printf(&o, "[entries.%s]\n", pairs[i].entry);

        if (gen_join_path(path, sizeof(path), prefix, pairs[i].kernel) != 0) {
            why = "path too long";
            break;
        }
        if ((why = ivo_boot_path_problem(path)) ||
            (why = ivo_toml_kv(&o, "kernel", path)))
            break;
        if (pairs[i].initrd[0]) {
            if (gen_join_path(path, sizeof(path), prefix, pairs[i].initrd) != 0) {
                why = "path too long";
                break;
            }
            if ((why = ivo_boot_path_problem(path)) ||
                (why = ivo_toml_kv(&o, "initrd", path)))
                break;
        } else {
            fprintf(stderr, "ivo: warning: no initrd found for %s\n",
                    pairs[i].kernel);
        }
        if (options[0] && (why = ivo_toml_kv(&o, "options", options)))
            break;
        ivo_buf_puts(&o, "\n");
    }
    if (why) {
        fprintf(stderr, "ivo: %s\n", why);
        return 1;
    }
    if (o.failed) {
        fprintf(stderr, "ivo: out of memory\n");
        return 1;
    }

    if (config_parse(o.p, o.len) != 0) {
        fprintf(stderr, "ivo: internal error: generated config does not "
                "parse (line %d)\n", config_error_line());
        return 1;
    }
    int n_parsed = 0;
    config_get_entries(&n_parsed);
    entry_t *def = config_get_default();
    if (n_parsed != n_pairs || !def ||
        strcmp(def->name, pairs[default_idx].entry) != 0) {
        fprintf(stderr, "ivo: internal error: round-trip failed\n");
        return 1;
    }

    int rc;
    if (output) {
        rc = ivo_write_file(output, o.p, o.len, 0644, IVO_WRITE_KEEP_MODE);
        if (rc != 0)
            fprintf(stderr, "ivo: %s: %s\n", output, strerror(errno));
    } else {
        rc = ivo_write_stdout(o.p, o.len);
        if (rc != 0) fprintf(stderr, "ivo: write error on stdout\n");
    }
    ivo_buf_free(&o);
    for (int i = 0; i < n_names; i++) free(names[i]);
    free(names);
    free(pairs);
    return rc == 0 ? 0 : 1;
}

int cmd_config_refresh(int argc, char **argv)
{
    const char *cfg_path = NULL;
    const char *key_path = NULL;
    const char *root = NULL;
    const char *subvol_root = NULL;
    const char **iso_paths = NULL;
    int n_iso = 0;
    int no_bump = 0;

    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if      (strcmp(argv[i], "--config") == 0 && v)      cfg_path = argv[++i];
        else if (strcmp(argv[i], "--key") == 0 && v)         key_path = argv[++i];
        else if (strcmp(argv[i], "--root") == 0 && v)        root = argv[++i];
        else if (strcmp(argv[i], "--subvol-root") == 0 && v) subvol_root = argv[++i];
        else if (strcmp(argv[i], "--no-bump") == 0)          no_bump = 1;
        else if (strcmp(argv[i], "--iso") == 0 && v) {
            iso_paths = realloc(iso_paths, (size_t)(n_iso + 1) * sizeof(*iso_paths));
            if (!iso_paths) { fprintf(stderr, "ivo: out of memory\n"); return 1; }
            iso_paths[n_iso++] = argv[++i];
        } else {
            fprintf(stderr,
                "usage: ivo config refresh --config CFG --key KEY.sec "
                "[--root DIR] [--subvol-root DIR] [--iso IMG]... [--no-bump]\n");
            free(iso_paths);
            return 1;
        }
    }
    if (!cfg_path) cfg_path = "/ivo/config.toml";
    if (!key_path) {
        fprintf(stderr,
            "usage: ivo update --key KEY.sec [--pub KEY.pub]\n"
            "                  [--config CFG] [--root DIR] [--subvol-root DIR]\n"
            "                  [--iso IMG]... [--no-bump]\n");
        free(iso_paths);
        return 1;
    }

    char **hargv = calloc((size_t)(2 + n_iso * 2 + 8), sizeof(char *));
    if (!hargv) { free(iso_paths); return 1; }
    int ha = 0;
    hargv[ha++] = "--config"; hargv[ha++] = (char *)cfg_path;
    if (root)        { hargv[ha++] = "--root";        hargv[ha++] = (char *)root; }
    if (subvol_root) { hargv[ha++] = "--subvol-root"; hargv[ha++] = (char *)subvol_root; }
    if (no_bump)     { hargv[ha++] = "--no-bump"; }
    for (int i = 0; i < n_iso; i++) {
        hargv[ha++] = "--iso"; hargv[ha++] = (char *)iso_paths[i];
    }
    int hrc = cmd_config_hash(ha, hargv);
    free(hargv);
    free(iso_paths);
    if (hrc != 0) {
        fprintf(stderr, "ivo: config refresh: hash failed; not signing\n");
        return 1;
    }

    char *sargv[] = { "--config", (char *)cfg_path,
                      "--key", (char *)key_path, NULL };
    return cmd_config_sign(4, sargv);
}