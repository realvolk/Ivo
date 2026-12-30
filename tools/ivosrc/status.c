#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "ivo.h"
#include "config.h"

int has_flag(const char *flags, const char *name)
{
    size_t nlen = strlen(name);
    const char *p = flags;
    while (*p) {
        const char *end = p;
        while (*end && *end != ' ') end++;
        size_t n = (size_t)(end - p);
        if (n == nlen && strncmp(p, name, nlen) == 0) return 1;
        while (*end == ' ') end++;
        p = end;
    }
    return 0;
}

static int file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int check_entry_hash(const entry_t *e, const char *kind,
                            const char *path, const char *recorded,
                            const char *root)
{
    if (!recorded || !recorded[0]) return 0;
    if (!path || !path[0]) return 0;

    char err[512];
    int fd = ivo_open_beneath(root, NULL, path, err, sizeof(err));
    if (fd < 0) {
        printf("  WARNING: [%s] %s: %s (hash stale)\n", e->name, path, err);
        return 1;
    }
    char hex[IVO_HASH_HEX_LEN + 1];
    int rc = ivo_sha512_fd(fd, hex);
    close(fd);
    if (rc != 0) {
        printf("  WARNING: [%s] %s: read failed (hash stale)\n", e->name, path);
        return 1;
    }
    if (strcmp(hex, recorded) != 0) {
        printf("  WARNING: [%s] %s: hash mismatch (%s stale)\n",
               e->name, path, kind);
        return 1;
    }
    return 0;
}

int cmd_status(int argc, char **argv)
{
    const char *esp_override = NULL;
    const char *efi_override = NULL;
    const char *boot = "/boot";
    const char *root = "/";
    int build_host = 0;

    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if      (strcmp(argv[i], "--esp") == 0 && v)  esp_override = argv[++i];
        else if (strcmp(argv[i], "--efi") == 0 && v)  efi_override = argv[++i];
        else if (strcmp(argv[i], "--boot") == 0 && v) boot = argv[++i];
        else if (strcmp(argv[i], "--root") == 0 && v) root = argv[++i];
        else if (strcmp(argv[i], "--build-host") == 0) build_host = 1;
        else {
            fprintf(stderr,
                "usage: ivo status [--esp DIR] [--efi PATH] [--boot DIR]\n"
                "                  [--root DIR] [--build-host]\n"
                "\n"
                "  --esp DIR      EFI system partition mount point (default: detected)\n"
                "  --efi PATH     ivo.efi to inspect (default: <esp>/EFI/ivo/ivo.efi\n"
                "                 or <esp>/EFI/BOOT/BOOTX64.EFI)\n"
                "  --boot DIR     boot filesystem mount point for config lookup\n"
                "                 (default: /boot)\n"
                "  --root DIR     root for hash comparison (default: /)\n"
                "  --build-host   suppress \"no config\" inconsistency (config will\n"
                "                 be added later; use when inspecting a prepared ESP)\n");
            return 1;
        }
    }

    char esp[PATH_MAX];
    if (esp_override) {
        snprintf(esp, sizeof(esp), "%s", esp_override);
    } else if (ivo_find_esp(esp, sizeof(esp)) != 0) {
        fprintf(stderr, "ivo: no EFI system partition found\n");
        fprintf(stderr, "  pass --esp DIR if the ESP is mounted somewhere unusual\n");
        return 1;
    }
    printf("ESP: %s\n", esp);

    char efi_path[PATH_MAX];
    int have_efi = 0;
    if (efi_override) {
        snprintf(efi_path, sizeof(efi_path), "%s", efi_override);
        have_efi = 1;
    } else {
        static const char *candidates[] = {
            "EFI/ivo/ivo.efi",
            "EFI/BOOT/BOOTX64.EFI",
        };
        for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
            int k = snprintf(efi_path, sizeof(efi_path), "%s/%s",
                             esp, candidates[i]);
            if (k < 0 || (size_t)k >= sizeof(efi_path)) continue;
            if (file_exists(efi_path)) { have_efi = 1; break; }
        }
    }
    if (!have_efi || !file_exists(efi_path)) {
        printf("ivo.efi: not found\n");
        printf("  looked at: %s/EFI/ivo/ivo.efi\n", esp);
        printf("             %s/EFI/BOOT/BOOTX64.EFI\n", esp);
        return 1;
    }
    printf("ivo.efi: %s\n", efi_path);

    char flags[256];
    if (ivo_read_efi_flags(efi_path, flags, sizeof(flags)) != 0) {
        printf("  flags: cannot read (not a build of ivo.efi?)\n");
        return 1;
    }
    if (flags[0])
        printf("  flags: %s\n", flags);
    else
        printf("  flags: (none — plain bootloader, no LUKS/TPM/SB)\n");

    int has_tpm = has_flag(flags, "TPM");
    int has_sb  = has_flag(flags, "SECURE_BOOT");

    int inconsistent = 0;

    if (has_sb) {
        uint8_t pk[64];
        size_t pklen = 0;
        if (ivo_efivar_read("IvoConfigPubKey", pk, &pklen, sizeof(pk)) == 0 &&
            pklen == 32) {
            printf("  config pubkey: enrolled ");
            for (size_t i = 0; i < 8; i++) printf("%02x", pk[i]);
            printf("...\n");
        } else {
            printf("  config pubkey: NOT ENROLLED\n");
            inconsistent = 1;
        }
    }

    char esp_cfg[PATH_MAX], root_cfg[PATH_MAX], boot_cfg[PATH_MAX], cfg_path[PATH_MAX] = "";
    int n = snprintf(esp_cfg, sizeof(esp_cfg), "%s/ivo/config.toml", esp);
    if (n < 0 || (size_t)n >= sizeof(esp_cfg)) {
        fprintf(stderr, "ivo: ESP path too long\n");
        return 1;
    }
    n = snprintf(root_cfg, sizeof(root_cfg), "/ivo/config.toml");
    if (n < 0 || (size_t)n >= sizeof(root_cfg)) return 1;
    n = snprintf(boot_cfg, sizeof(boot_cfg), "%s/ivo/config.toml", boot);
    if (n < 0 || (size_t)n >= sizeof(boot_cfg)) {
        fprintf(stderr, "ivo: boot path too long\n");
        return 1;
    }

    const char *cfg_where = NULL;
    if (file_exists(root_cfg)) {
        snprintf(cfg_path, sizeof(cfg_path), "%s", root_cfg);
        cfg_where = "root filesystem";
    } else if (file_exists(esp_cfg)) {
        snprintf(cfg_path, sizeof(cfg_path), "%s", esp_cfg);
        cfg_where = "ESP";
    } else if (file_exists(boot_cfg) && strcmp(boot_cfg, root_cfg) != 0) {
        snprintf(cfg_path, sizeof(cfg_path), "%s", boot_cfg);
        cfg_where = "boot filesystem";
    }

    if (!cfg_where) {
        printf("config: not found\n");
        printf("  looked at: %s\n", root_cfg);
        printf("             %s\n", esp_cfg);
        printf("             %s\n", boot_cfg);
        if (!build_host) inconsistent = 1;
    } else {
        printf("config: %s (on %s)\n", cfg_path, cfg_where);

        char sig_path[PATH_MAX];
        n = snprintf(sig_path, sizeof(sig_path), "%s.sig", cfg_path);
        int have_sig = (n > 0 && (size_t)n < sizeof(sig_path) &&
                        file_exists(sig_path));

        uint8_t *cfg = NULL;
        size_t cfg_len = 0;
        int parsed = 0;
        if (ivo_read_file(cfg_path, 64u << 20, &cfg, &cfg_len) == 0) {
            if (config_parse((const char *)cfg, cfg_len) == 0) {
                parsed = 1;
                int n_entries = 0;
                config_get_entries(&n_entries);
                printf("  version: %d\n", config_get_version());
                printf("  entries: %d\n", n_entries);
            } else {
                printf("  parse: FAILED at line %d\n", config_error_line());
                inconsistent = 1;
            }
            free(cfg);
        } else {
            printf("  parse: cannot read: %s\n", strerror(errno));
            inconsistent = 1;
        }

        printf("  signature: %s\n", have_sig ? "present" : "MISSING");

        if (has_sb && !have_sig) {
            printf("  WARNING: binary has SECURE_BOOT but config is unsigned\n");
            inconsistent = 1;
        }
        if (!has_sb && have_sig) {
            printf("  WARNING: binary lacks SECURE_BOOT but config is signed\n");
            inconsistent = 1;
        }
        if (has_sb && parsed) {
            int n_entries = 0;
            entry_t *e = config_get_entries(&n_entries);
            for (int i = 0; i < n_entries; i++) {
                if (!config_entry_hashes_complete(&e[i])) {
                    printf("  WARNING: entry '%s' lacks a required hash\n", e[i].name);
                    inconsistent = 1;
                }
            }
            for (int i = 0; i < n_entries; i++) {
                entry_t *en = &e[i];
                if (en->is_chainload) {
                    if (check_entry_hash(en, "cver", en->chainload_path,
                                         en->chainload_hash, root))
                        inconsistent = 1;
                } else {
                    if (check_entry_hash(en, "kver", en->kernel_path,
                                         en->kernel_hash, root))
                        inconsistent = 1;
                    if (en->initrd_path && en->initrd_path[0])
                        if (check_entry_hash(en, "iver", en->initrd_path,
                                             en->initrd_hash, root))
                            inconsistent = 1;
                }
            }
        }
    }

    char sealed_path[PATH_MAX];
    n = snprintf(sealed_path, sizeof(sealed_path),
                 "%s/EFI/ivo/sealed.bin", esp);
    int have_sealed = (n > 0 && (size_t)n < sizeof(sealed_path) &&
                       file_exists(sealed_path));
    if (have_sealed)
        printf("tpm seal: %s\n", sealed_path);
    else
        printf("tpm seal: not present\n");

    if (have_sealed && !has_tpm) {
        printf("  WARNING: sealed.bin exists but binary lacks TPM support\n");
        inconsistent = 1;
    }
    if (!have_sealed && has_tpm) {
        printf("  note: TPM compiled in but no seal enrolled\n");
        printf("        enroll via /EFI/ivo/seal-request on next boot\n");
    }

    char req_path[PATH_MAX];
    n = snprintf(req_path, sizeof(req_path), "%s/EFI/ivo/seal-request", esp);
    if (n > 0 && (size_t)n < sizeof(req_path) && file_exists(req_path))
        printf("seal-request: %s\n", req_path);

    if (inconsistent) {
        printf("\nresult: INCONSISTENT — see warnings above\n");
        return 1;
    }
    printf("\nresult: OK\n");
    return 0;
}