#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include "ivo.h"

int run_cmd(char *const argv[], const char *input, int quiet)
{
    int pfd[2] = { -1, -1 };
    if (input && pipe2(pfd, O_CLOEXEC) != 0) return -1;

    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        if (input) { close(pfd[0]); close(pfd[1]); }
        return -1;
    }
    if (pid == 0) {
        int in = input ? pfd[0] : open("/dev/null", O_RDONLY);
        if (in < 0 || dup2(in, STDIN_FILENO) < 0) _exit(127);
        if (quiet) {
            int nul = open("/dev/null", O_WRONLY);
            if (nul < 0 || dup2(nul, STDOUT_FILENO) < 0) _exit(127);
        }
        execvp(argv[0], argv);
        fprintf(stderr, "ivo: cannot run %s: %s\n", argv[0], strerror(errno));
        _exit(127);
    }

    int werr = 0;
    if (input) {
        close(pfd[0]);
        size_t len = strlen(input);
        const char *p = input;
        while (len > 0) {
            ssize_t w = write(pfd[1], p, len);
            if (w < 0) {
                if (errno == EINTR) continue;
                werr = 1;
                break;
            }
            p += w;
            len -= (size_t)w;
        }
        close(pfd[1]);
    }

    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && !werr) return 0;
    if (WIFEXITED(status))
        fprintf(stderr, "ivo: %s exited with status %d\n",
                argv[0], WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        fprintf(stderr, "ivo: %s killed by signal %d\n",
                argv[0], WTERMSIG(status));
    return -1;
}

int read_sysfs(const char *path, char *out, size_t out_size)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, out_size - 1);
    close(fd);
    if (n <= 0) return -1;
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == ' ')) out[--n] = '\0';
    return 0;
}

int parse_devnum(const char *s, dev_t *out)
{
    unsigned ma, mi;
    char extra;
    if (sscanf(s, "%u:%u%c", &ma, &mi, &extra) != 2) return -1;
    *out = makedev(ma, mi);
    return 0;
}

int split_disk_part(const char *name, char *disk_out, size_t disk_size,
                    int *part_out)
{
    size_t len = strlen(name);
    size_t i = len;
    while (i > 0 && name[i - 1] >= '0' && name[i - 1] <= '9') i--;
    if (i == len) return -1;

    int part = atoi(name + i);

    size_t disk_len = i;
    if (i > 0 && name[i - 1] == 'p') disk_len = i - 1;
    if (disk_len == 0 || disk_len >= disk_size) return -1;

    memcpy(disk_out, name, disk_len);
    disk_out[disk_len] = '\0';
    *part_out = part;
    return 0;
}

static int esp_device(const char *mount_point, char *disk_out, size_t disk_size,
                      int *part_out)
{
    struct stat st;
    if (stat(mount_point, &st) != 0) {
        fprintf(stderr, "ivo: %s: %s\n", mount_point, strerror(errno));
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        fprintf(stderr, "ivo: %s: not a directory\n", mount_point);
        return -1;
    }

    char sys[PATH_MAX], link[PATH_MAX];
    snprintf(sys, sizeof(sys), "/sys/dev/block/%u:%u",
             major(st.st_dev), minor(st.st_dev));
    ssize_t ln = readlink(sys, link, sizeof(link) - 1);
    if (ln <= 0) {
        fprintf(stderr, "ivo: %s: not a block device (tmpfs?)\n", mount_point);
        return -1;
    }
    link[ln] = '\0';
    const char *base = strrchr(link, '/');
    base = base ? base + 1 : link;

    char disk[NAME_MAX + 1];
    int part_no;
    if (split_disk_part(base, disk, sizeof(disk), &part_no) != 0) {
        fprintf(stderr, "ivo: %s: cannot determine disk/partition from '%s'\n",
                mount_point, base);
        return -1;
    }

    snprintf(disk_out, disk_size, "/dev/%s", disk);
    *part_out = part_no;
    return 0;
}

int confirm(const char *prompt)
{
    fprintf(stderr, "%s [y/N] ", prompt);
    fflush(stderr);
    char line[16];
    if (!fgets(line, sizeof(line), stdin)) return 0;
    return (line[0] == 'y' || line[0] == 'Y') &&
           (line[1] == '\n' || line[1] == '\0');
}

int mkdir_p(const char *path)
{
    char tmp[PATH_MAX];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) { errno = ENAMETOOLONG; return -1; }
    memcpy(tmp, path, len + 1);
    if (len > 0 && tmp[len - 1] == '/') tmp[len - 1] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

int read_efi_file(const char *path, uint8_t **out, size_t *len)
{
    if (ivo_read_file(path, 64u << 20, out, len) != 0) {
        fprintf(stderr, "ivo: %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (*len < 2 || (*out)[0] != 'M' || (*out)[1] != 'Z') {
        fprintf(stderr, "ivo: %s: not a PE/COFF image (no MZ header)\n", path);
        free(*out);
        return -1;
    }
    return 0;
}

static int add_nvram_entry(const char *esp, const char *efi_rel_path)
{
    char disk[NAME_MAX + 8];
    int part_no;
    if (esp_device(esp, disk, sizeof(disk), &part_no) != 0)
        return -1;

    char win_path[PATH_MAX];
    {
        size_t j = 0;
        const char *p = efi_rel_path;
        while (*p == '/') p++;
        win_path[j++] = '\\';
        for (; *p && j + 1 < sizeof(win_path); p++)
            win_path[j++] = (*p == '/') ? '\\' : *p;
        win_path[j] = '\0';
    }

    char part_str[16];
    snprintf(part_str, sizeof(part_str), "%d", part_no);
    {
        FILE *f = popen("efibootmgr 2>/dev/null", "r");
        if (f) {
            char line[512];
            while (fgets(line, sizeof(line), f)) {
                unsigned boot;
                if (sscanf(line, "Boot%04X", &boot) != 1) continue;
                /* "Boot0000* Ivo   HD(...)" or "Boot0000  Ivo ..." —
                 * skip optional '*' and spaces, then take the first
                 * whitespace-delimited token as the label. */
                const char *p = line + 8;
                while (*p == '*' || *p == ' ') p++;
                char label[128];
                size_t n = 0;
                while (p[n] && p[n] != ' ' && p[n] != '\t' && p[n] != '\n' &&
                       n + 1 < sizeof(label)) {
                    label[n] = p[n];
                    n++;
                }
                label[n] = '\0';
                if (strcmp(label, "Ivo") != 0) continue;
                char bnum[8];
                snprintf(bnum, sizeof(bnum), "%04X", boot);
                char *rm[] = { "efibootmgr", "-b", bnum, "-B", NULL };
                run_cmd(rm, NULL, 1);
            }
            pclose(f);
        }
    }

    char *add[] = { "efibootmgr", "-c", "-d", disk, "-p", part_str,
                    "-L", "Ivo", "-l", win_path, NULL };
    if (run_cmd(add, NULL, 1) != 0) {
        fprintf(stderr, "ivo: NVRAM entry was not added (efibootmgr failed)\n");
        fprintf(stderr, "  You can add it from firmware setup:\n");
        fprintf(stderr, "    Boot option: %s on %s partition %d\n",
                win_path, disk, part_no);
        return -1;
    }

    FILE *f = popen("efibootmgr 2>/dev/null", "r");
    if (!f) return -1;
    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "Ivo") != NULL && strncmp(line, "Boot", 4) == 0) {
            found = 1;
            break;
        }
    }
    pclose(f);
    if (!found) {
        fprintf(stderr, "ivo: NVRAM entry written but does not appear in "
                "efibootmgr output; firmware may have rejected it\n");
        return -1;
    }
    return 0;
}

int cmd_install_uefi(int argc, char **argv)
{
    const char *esp = NULL;
    const char *efi = "ivo.efi";
    int force = 0;
    int replace_boot = 0;

    for (int i = 0; i < argc; i++) {
        int v = i + 1 < argc;
        if      (strcmp(argv[i], "--esp") == 0 && v)          esp = argv[++i];
        else if (strcmp(argv[i], "--efi") == 0 && v)          efi = argv[++i];
        else if (strcmp(argv[i], "--force") == 0)             force = 1;
        else if (strcmp(argv[i], "--replace-boot") == 0)      replace_boot = 1;
        else {
            fprintf(stderr,
                "usage: ivo install [--esp DIR] [--efi PATH]\n"
                "                   [--replace-boot] [--force]\n"
                "\n"
                "  --esp DIR         EFI system partition mount point (default: auto)\n"
                "  --efi PATH        ivo.efi to install (default: ivo.efi)\n"
                "  --replace-boot    ALSO replace EFI/BOOT/BOOTX64.EFI.\n"
                "                    Removes the firmware fallback boot path.\n"
                "                    Detects and backs up the original to\n"
                "                    BOOTX64.EFI.bak. Do not use on dual-boot.\n"
                "  --force           overwrite existing ivo.efi\n");
            return 1;
        }
    }

    char esp_buf[PATH_MAX];
    if (!esp) {
        if (ivo_find_esp(esp_buf, sizeof(esp_buf)) != 0) {
            fprintf(stderr, "ivo: no EFI system partition found\n");
            fprintf(stderr, "  pass --esp DIR if the ESP is mounted elsewhere\n");
            return 1;
        }
        esp = esp_buf;
    }

    struct stat st;
    if (stat(esp, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "ivo: %s: not a directory\n", esp);
        return 1;
    }

    uint8_t *src = NULL;
    size_t src_len = 0;
    if (read_efi_file(efi, &src, &src_len) != 0) return 1;

    char flags[256];
    int have_flags = (ivo_read_efi_flags(efi, flags, sizeof(flags)) == 0);
    if (!have_flags) {
        fprintf(stderr, "ivo: warning: %s has no IVO_FLAGS marker\n", efi);
        fprintf(stderr, "  (built by an older tree? rebuild to embed flags)\n");
    } else {
        printf("installing %s\n", efi);
        printf("  flags: %s\n", flags[0] ? flags : "(none)");
    }

    char *ivo_dir = NULL;
    char *ivo_dst = NULL;
    if (asprintf(&ivo_dir, "%s/EFI/ivo", esp) < 0 ||
        asprintf(&ivo_dst, "%s/ivo.efi", ivo_dir) < 0) {
        fprintf(stderr, "ivo: out of memory\n");
        free(ivo_dir);
        free(src);
        return 1;
    }

    struct stat dst_st;
    if (lstat(ivo_dst, &dst_st) == 0 && !force) {
        fprintf(stderr, "ivo: %s exists; use --force to overwrite\n", ivo_dst);
        free(src);
        return 1;
    }

    if (mkdir_p(ivo_dir) != 0) {
        fprintf(stderr, "ivo: %s: cannot create: %s\n",
                ivo_dir, strerror(errno));
        free(src);
        free(ivo_dir);
        free(ivo_dst);
        return 1;
    }

    if (ivo_write_file(ivo_dst, src, src_len, 0644, 0) != 0) {
        fprintf(stderr, "ivo: %s: %s\n", ivo_dst, strerror(errno));
        free(src);
        free(ivo_dir);
        free(ivo_dst);
        return 1;
    }

    printf("  wrote %s (%zu bytes)\n", ivo_dst, src_len);

    int nv_ok = (add_nvram_entry(esp, "/EFI/ivo/ivo.efi") == 0);
    if (nv_ok)
        printf("  added NVRAM entry \"Ivo\"\n");
    else
        printf("  WARNING: no NVRAM entry; add one from firmware setup\n");

    if (has_flag(flags, "SECURE_BOOT")) {
        uint8_t pk[64];
        size_t pklen = 0;
        if (ivo_efivar_read("IvoConfigPubKey", pk, &pklen, sizeof(pk)) != 0 ||
            pklen != 32) {
            printf("  WARNING: IvoConfigPubKey not enrolled; ivo.efi will panic on boot\n");
            printf("           run: ivo update --key KEY.sec --pub KEY.pub\n");
        }
    }

    if (replace_boot) {
        char *boot_dir = NULL;
        char *boot_dst = NULL;
        char *boot_bak = NULL;
        if (asprintf(&boot_dir, "%s/EFI/BOOT", esp) < 0 ||
            asprintf(&boot_dst, "%s/BOOTX64.EFI", boot_dir) < 0 ||
            asprintf(&boot_bak, "%s.bak", boot_dst) < 0) {
            fprintf(stderr, "ivo: out of memory\n");
            free(boot_dir);
            free(boot_dst);
            free(boot_bak);
            free(src);
            return 1;
        }

        if (mkdir_p(boot_dir) != 0) {
            fprintf(stderr, "ivo: %s: cannot create: %s\n",
                    boot_dir, strerror(errno));
        } else {
            struct stat bst;
            int have_existing = (lstat(boot_dst, &bst) == 0);
            int existing_is_ivo = 0;
            if (have_existing) {
                char old_flags[256];
                existing_is_ivo = (ivo_read_efi_flags(boot_dst, old_flags,
                                                     sizeof(old_flags)) == 0);
            }

            if (have_existing && !existing_is_ivo && lstat(boot_bak, &bst) != 0) {
                if (rename(boot_dst, boot_bak) != 0) {
                    fprintf(stderr, "ivo: backup %s -> %s: %s\n",
                            boot_dst, boot_bak, strerror(errno));
                } else {
                    printf("  backed up %s -> %s\n", boot_dst, boot_bak);
                }
            } else if (have_existing && !existing_is_ivo &&
                       lstat(boot_bak, &bst) == 0) {
                printf("  WARNING: %s already has a .bak; not overwriting it\n",
                       boot_dst);
            }

            if (ivo_write_file(boot_dst, src, src_len, 0644, 0) != 0) {
                fprintf(stderr, "ivo: %s: %s\n", boot_dst, strerror(errno));
            } else {
                printf("  wrote %s (fallback path)\n", boot_dst);
            }
        }
        free(boot_dir);
        free(boot_dst);
        free(boot_bak);
    }

    free(src);
    free(ivo_dir);
    free(ivo_dst);

    printf("\ninstalled.\n");
    if (!nv_ok) {
        printf("\nNext step: your firmware has no Ivo boot entry.\n");
        printf("  Enter firmware setup and add a boot option for:\n");
        printf("    %s/EFI/ivo/ivo.efi\n", esp);
        printf("  Or run: efibootmgr -c -L Ivo -l '\\\\EFI\\\\ivo\\\\ivo.efi'\n");
    } else {
        printf("Reboot into Ivo to test.\n");
    }
    return 0;
}