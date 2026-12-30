#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ivo.h"

static int dispatch_update(int argc, char **argv)
{
    int hash_only = 0, sign_only = 0;
    const char *key = NULL;
    const char *pub = NULL;
    const char *cfg = NULL;
    const char *root = NULL;
    const char *subvol_root = NULL;
    const char **isos = NULL;
    int n_iso = 0;
    int no_bump = 0;

    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if      (strcmp(argv[i], "--hash-only") == 0) hash_only = 1;
        else if (strcmp(argv[i], "--sign-only") == 0) sign_only = 1;
        else if (strcmp(argv[i], "--key") == 0 && v)         key = argv[++i];
        else if (strcmp(argv[i], "--pub") == 0 && v)         pub = argv[++i];
        else if (strcmp(argv[i], "--config") == 0 && v)      cfg = argv[++i];
        else if (strcmp(argv[i], "--root") == 0 && v)        root = argv[++i];
        else if (strcmp(argv[i], "--subvol-root") == 0 && v) subvol_root = argv[++i];
        else if (strcmp(argv[i], "--no-bump") == 0)          no_bump = 1;
        else if (strcmp(argv[i], "--iso") == 0 && v) {
            isos = realloc(isos, (size_t)(n_iso + 1) * sizeof(*isos));
            if (!isos) { fprintf(stderr, "ivo: out of memory\n"); return 1; }
            isos[n_iso++] = argv[++i];
        } else {
            fprintf(stderr,
                "usage: ivo update [--key KEY.sec] [--pub KEY.pub]\n"
                "                  [--config CFG] [--root DIR] [--subvol-root DIR]\n"
                "                  [--iso IMG]... [--no-bump]\n"
                "                  [--hash-only | --sign-only]\n");
            free(isos);
            return 1;
        }
    }

    if (hash_only && sign_only) {
        fprintf(stderr, "ivo: --hash-only and --sign-only are mutually exclusive\n");
        free(isos);
        return 1;
    }
    if (pub && !key) {
        fprintf(stderr, "ivo: --pub requires --key\n");
        free(isos);
        return 1;
    }
    if (sign_only && !key) {
        fprintf(stderr, "ivo: --sign-only requires --key\n");
        free(isos);
        return 1;
    }
    if (!hash_only && !sign_only && !key) {
        fprintf(stderr, "ivo: update requires --key KEY.sec\n");
        free(isos);
        return 1;
    }

    if (pub) {
        char *eargv[] = { "--pub", (char *)pub, NULL };
        if (cmd_key_enroll(2, eargv) != 0) {
            free(isos);
            return 1;
        }
    }

    if (sign_only) {
        char *sargv[] = { "--config", (char *)(cfg ? cfg : "/ivo/config.toml"),
                          "--key", (char *)key, NULL };
        int rc = cmd_config_sign(4, sargv);
        free(isos);
        return rc;
    }

    if (hash_only) {
        char **hargv = calloc((size_t)(10 + n_iso * 2), sizeof(char *));
        if (!hargv) { free(isos); return 1; }
        int ha = 0;
        if (cfg)         { hargv[ha++] = "--config";      hargv[ha++] = (char *)cfg; }
        if (root)        { hargv[ha++] = "--root";        hargv[ha++] = (char *)root; }
        if (subvol_root) { hargv[ha++] = "--subvol-root"; hargv[ha++] = (char *)subvol_root; }
        if (no_bump)     { hargv[ha++] = "--no-bump"; }
        for (int i = 0; i < n_iso; i++) {
            hargv[ha++] = "--iso"; hargv[ha++] = (char *)isos[i];
        }
        int rc = cmd_config_hash(ha, hargv);
        free(hargv);
        free(isos);
        return rc;
    }

    char **rargv = calloc((size_t)(12 + n_iso * 2), sizeof(char *));
    if (!rargv) { free(isos); return 1; }
    int ra = 0;
    rargv[ra++] = "--key"; rargv[ra++] = (char *)key;
    if (cfg)         { rargv[ra++] = "--config";      rargv[ra++] = (char *)cfg; }
    if (root)        { rargv[ra++] = "--root";        rargv[ra++] = (char *)root; }
    if (subvol_root) { rargv[ra++] = "--subvol-root"; rargv[ra++] = (char *)subvol_root; }
    if (no_bump)     { rargv[ra++] = "--no-bump"; }
    for (int i = 0; i < n_iso; i++) {
        rargv[ra++] = "--iso"; rargv[ra++] = (char *)isos[i];
    }
    int rc = cmd_config_refresh(ra, rargv);
    free(rargv);
    free(isos);
    return rc;
}

static int dispatch_make(int argc, char **argv)
{
    if (argc == 0) {
        fprintf(stderr,
            "usage: ivo make <key|config|password-hash|usb> ...\n"
            "\n"
            "  make key           --out-prefix P [--force]\n"
            "  make config        -o FILE [--boot DIR] [--from grub|limine|refind INPUT]\n"
            "  make password-hash [--iterations N]\n"
            "  make usb           --device DEV --iso IMG [--efi PATH] [--yes]\n");
        return 1;
    }
    if (strcmp(argv[0], "key") == 0)
        return cmd_key_gen(argc - 1, argv + 1);
    if (strcmp(argv[0], "password-hash") == 0)
        return cmd_key_password_hash(argc - 1, argv + 1);
    if (strcmp(argv[0], "usb") == 0)
        return cmd_install_usb(argc - 1, argv + 1);
    if (strcmp(argv[0], "config") == 0) {
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--from") == 0 && i + 1 < argc) {
                char **cargv = calloc((size_t)argc + 2, sizeof(char *));
                if (!cargv) return 1;
                int ca = 0;
                cargv[ca++] = "--from";
                cargv[ca++] = argv[i + 1];
                for (int j = 1; j < argc; j++) {
                    if (j == i || j == i + 1) continue;
                    cargv[ca++] = argv[j];
                }
                int rc = cmd_config_convert(ca, cargv);
                free(cargv);
                return rc;
            }
        }
        return cmd_config_generate(argc - 1, argv + 1);
    }
    fprintf(stderr, "ivo: unknown make target: %s\n", argv[0]);
    return 1;
}

static int dispatch_install(int argc, char **argv)
{
    if (argc > 0 && strcmp(argv[0], "usb") == 0)
        return cmd_install_usb(argc - 1, argv + 1);
    return cmd_install_uefi(argc, argv);
}

void usage(void)
{
    fprintf(stderr,
        "ivo <command> [args]\n"
        "\n"
        "  status           check installed ivo.efi, config, pubkey, hashes\n"
        "  update           re-hash and re-sign the config\n"
        "                   --key KEY.sec [--pub KEY.pub]\n"
        "                   --hash-only | --sign-only\n"
        "  make             create things:\n"
        "                   key --out-prefix P [--force]\n"
        "                   config -o FILE [--boot DIR] [--from grub|limine|refind INPUT]\n"
        "                   password-hash [--iterations N]\n"
        "                   usb --device DEV --iso IMG [--yes]\n"
        "  install          put ivo.efi on the ESP:\n"
        "                   --esp DIR [--efi PATH] [--force] [--replace-boot]\n"
        "\n"
        "Defaults: config = /ivo/config.toml, root = /, esp = auto-detected.\n");
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    if (argc < 2) { usage(); return 1; }

    if (strcmp(argv[1], "status") == 0)  return cmd_status(argc - 2, argv + 2);
    if (strcmp(argv[1], "update") == 0)  return dispatch_update(argc - 2, argv + 2);
    if (strcmp(argv[1], "make") == 0)    return dispatch_make(argc - 2, argv + 2);
    if (strcmp(argv[1], "install") == 0) return dispatch_install(argc - 2, argv + 2);
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0 ||
        strcmp(argv[1], "help") == 0) {
        usage();
        return 0;
    }
    usage();
    return 1;
}