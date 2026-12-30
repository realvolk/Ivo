#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

#include "core.h"
#include "fs/fs.h"
#include "ui/frame.h"
#include "ui/gfx.h"
#include "ui/theme.h"
#include "ui/text.h"
#include "storage/luks.h"
#include "storage/partition.h"
#include "security/secure_boot.h"
#include "security/efivars.h"
#include "security/password.h"

#define CAP_ROWS 24
static char g_row[CAP_ROWS][256];
static char g_2col[CAP_ROWS][128];
static char g_2col_l[CAP_ROWS][128];
static char g_con[4096];
static int  g_con_len;
static int  g_halted;
static jmp_buf g_halt_jmp;

static void cap_reset(void)
{
    memset(g_row, 0, sizeof(g_row));
    memset(g_2col, 0, sizeof(g_2col));
    memset(g_2col_l, 0, sizeof(g_2col_l));
    g_con_len = 0; g_con[0] = '\0';
    g_halted = 0;
}

static int col_is(int r, const char *l)
{
    if (r < 0 || r >= CAP_ROWS) return 0;
    return strcmp(g_2col[r], l) == 0;
}

struct theme theme_current;

void frame_init(void) {}
void frame_begin(const char *title) { (void)title; }
void frame_title(const char *title) { (void)title; }
void frame_content_clear(void) {}
void frame_end(void) {}
void frame_sep(int row) { (void)row; }
void frame_row_clear(int row) { (void)row; }
void frame_row_clear_right(int row, int width) { (void)row; (void)width; }
void frame_row_sel(int row, const char *s, int sel, uint32_t a)
{ (void)row; (void)s; (void)sel; (void)a; }
void frame_row(int row, const char *s, uint32_t fg)
{
    (void)fg;
    if (row >= 0 && row < CAP_ROWS)
        snprintf(g_row[row], sizeof(g_row[row]), "%s", s ? s : "");
}
void frame_row_2col(int row, const char *l, const char *r,
                    uint32_t lfg, uint32_t rfg)
{
    (void)lfg; (void)rfg;
    if (row < 0 || row >= CAP_ROWS) return;
    snprintf(g_2col_l[row], sizeof(g_2col_l[row]), "%s", l ? l : "");
    snprintf(g_2col[row],   sizeof(g_2col[row]),   "%s", r ? r : "");
}
void gfx_flush(void) {}
int  gfx_init(void) { return 0; }
void gfx_force_text_mode(void) {}
int  gfx_text_mode(void) { return 0; }
int  gfx_available(void) { return 1; }
int  gfx_width(void) { return 640; }
int  gfx_height(void) { return 480; }
int  text_height(void) { return 16; }
int  text_width(const char *s) { return (int)strlen(s) * 8; }
void text_draw(int x, int y, const char *s, uint32_t c)
{ (void)x; (void)y; (void)s; (void)c; }
void con_clear(void) {}
void con_puts(const char *s)
{
    size_t n = strlen(s);
    if (g_con_len + (int)n + 1 >= (int)sizeof(g_con)) return;
    memcpy(g_con + g_con_len, s, n);
    g_con_len += (int)n;
    g_con[g_con_len] = '\0';
}
void con_putc(char c) { char b[2] = { c, 0 }; con_puts(b); }

#define ARENA_SIZE (4 * 1024 * 1024)
static uint8_t g_arena[ARENA_SIZE];
static size_t  g_arena_used;
static int     g_alloc_fail;

void *hal_allocate_pages(size_t pages)
{
    return hal_allocate_pages_below(pages, 0xFFFFFFFFull);
}
void *hal_allocate_pages_below(size_t pages, uint64_t max_addr)
{
    (void)max_addr;
    size_t bytes = pages * 4096;
    if (g_alloc_fail || g_arena_used + bytes > ARENA_SIZE) return NULL;
    void *p = g_arena + g_arena_used;
    g_arena_used += bytes;
    return p;
}
void hal_free_pages(void *addr, size_t pages)
{ (void)addr; (void)pages; }

static int g_chainload_rc;
int hal_chainload(void *data, size_t size)
{ (void)data; (void)size; return g_chainload_rc; }

void hal_boot_uefi(const void *k, size_t ks, const char *cmd,
                   const void *ir, size_t irs)
{ (void)k; (void)ks; (void)cmd; (void)ir; (void)irs;
  g_halted = 1; longjmp(g_halt_jmp, 1); }

void halt(void)
{
    g_halted = 1;
    longjmp(g_halt_jmp, 1);
}
void hal_reboot(void) { g_halted = 1; longjmp(g_halt_jmp, 1); }
void hal_puts_serial(const char *s) { (void)s; }

void tpm_measure(uint32_t pcr, const uint8_t *d, size_t n)
{ (void)pcr; (void)d; (void)n; }
void tpm_measure_string(uint32_t pcr, const char *s)
{ (void)pcr; (void)s; }

void luks_wipe_keys(void) {}
void ivo_bootcount_clear(void) {}

void *mm_alloc(size_t n) { return calloc(1, n); }
void  mm_free(void *p)   { free(p); }

int config_entry_hashes_complete(const entry_t *e) { (void)e; return 1; }
int entry_password_check(entry_t *e) { (void)e; return 0; }

static int g_iso_rc;
int partition_find_iso(boot_context_t *ctx, const char *label,
                       uint64_t *iso_lba, uint32_t *iso_count)
{
    (void)ctx; (void)label; (void)iso_lba; (void)iso_count;
    return g_iso_rc;
}

int iso9660_mount(block_device_t *dev) { (void)dev; return 0; }

fs_driver_t *fs_current;
fs_driver_t fs_iso9660;
static fs_driver_t g_fake_fs;
static struct {
    const char *path;
    const uint8_t *data;
    size_t len;
} g_files[8];
static int g_nfiles;

static int fake_stat(const char *path, struct stat *st)
{
    for (int i = 0; i < g_nfiles; i++) {
        if (strcmp(g_files[i].path, path) == 0) {
            st->size = g_files[i].len;
            st->mode = 0;
            return 0;
        }
    }
    return -1;
}

static int fake_read(const char *path, uint8_t *buf, size_t *len)
{
    for (int i = 0; i < g_nfiles; i++) {
        if (strcmp(g_files[i].path, path) == 0) {
            size_t n = g_files[i].len;
            if (n > *len) n = *len;
            memcpy(buf, g_files[i].data, n);
            *len = n;
            return 0;
        }
    }
    return -1;
}

int fs_stat(const char *path, size_t *size)
{
    struct stat st;
    if (fs_current->stat(path, &st) != 0) return -1;
    *size = st.size;
    return 0;
}

int fs_read(const char *path, uint8_t *buf, size_t *len)
{
    return fs_current->read(path, buf, len);
}

static void add_file(const char *path, const uint8_t *data, size_t len)
{
    g_files[g_nfiles].path = path;
    g_files[g_nfiles].data = data;
    g_files[g_nfiles].len  = len;
    g_nfiles++;
}

static void fs_reset(void)
{
    memset(&g_fake_fs, 0, sizeof(g_fake_fs));
    g_fake_fs.stat = fake_stat;
    g_fake_fs.read = fake_read;
    fs_current = &g_fake_fs;
    g_nfiles = 0;
    g_arena_used = 0;
    g_alloc_fail = 0;
    g_chainload_rc = 0;
    g_iso_rc = -1;
}

static uint8_t g_pe[64] = { 'M', 'Z', 0 };
static uint8_t g_notpe[64] = { 'X', 'X', 0 };
static uint8_t g_initrd[64] = { 1, 2, 3 };

static void hash_hex(const uint8_t *data, size_t len, char out[SB_HASH_HEX_BUF])
{
    sb_hash_buffer(data, len, out);
}

static void make_entry(entry_t *e, const char *name)
{
    memset(e, 0, sizeof(*e));
    e->name = (char *)name;
    e->timeout = -1;
    e->hidden = -1;
}

static int run_case(entry_t *e)
{
    boot_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (setjmp(g_halt_jmp) != 0) return 1;
    boot_entry(&ctx, e);
    return 0;
}

static int fail(const char *name, const char *why)
{
    printf("FAIL  %s: %s\n", name, why);
    return 1;
}

static int t_bad_hash_kernel(void)
{
    cap_reset(); fs_reset();
    char good[SB_HASH_HEX_BUF], bad[SB_HASH_HEX_BUF];
    hash_hex(g_pe, sizeof(g_pe), good);
    strcpy(bad, "00");
    add_file("/k", g_pe, sizeof(g_pe));
    entry_t e; make_entry(&e, "badhash");
    e.kernel_path = "/k";
    e.kernel_hash = bad;
    run_case(&e);
    if (!col_is(8, "BAD HASH")) return fail("BAD HASH kernel", "row 8 not BAD HASH");
    if (!col_is(11, "FAILED"))  return fail("BAD HASH kernel", "row 11 not FAILED");
    if (strcmp(g_row[12], "System halted.") != 0)
        return fail("BAD HASH kernel", "row 12 not System halted.");
    if (!g_halted) return fail("BAD HASH kernel", "did not halt");
    return 0;
}

static int t_not_pe(void)
{
    cap_reset(); fs_reset();
    char good[SB_HASH_HEX_BUF];
    hash_hex(g_notpe, sizeof(g_notpe), good);
    add_file("/k", g_notpe, sizeof(g_notpe));
    entry_t e; make_entry(&e, "notpe");
    e.kernel_path = "/k";
    e.kernel_hash = good;
    run_case(&e);
    if (!col_is(8, "NOT PE")) return fail("NOT PE", "row 8 not NOT PE");
    if (!g_halted) return fail("NOT PE", "did not halt");
    return 0;
}

static int t_initrd_bad_hash(void)
{
    cap_reset(); fs_reset();
    char khash[SB_HASH_HEX_BUF], bad[SB_HASH_HEX_BUF];
    hash_hex(g_pe, sizeof(g_pe), khash);
    strcpy(bad, "00");
    add_file("/k", g_pe, sizeof(g_pe));
    add_file("/i", g_initrd, sizeof(g_initrd));
    entry_t e; make_entry(&e, "initrdbad");
    e.kernel_path = "/k";
    e.kernel_hash = khash;
    e.initrd_path = "/i";
    e.initrd_hash = bad;
    run_case(&e);
    if (!col_is(9, "BAD HASH")) return fail("initrd BAD HASH", "row 9 not BAD HASH");
    if (!g_halted) return fail("initrd BAD HASH", "did not halt");
    return 0;
}

static int t_missing_kernel(void)
{
    cap_reset(); fs_reset();
    entry_t e; make_entry(&e, "nokernel");
    e.kernel_path = "/missing";
    e.kernel_hash = "00";
    run_case(&e);
    if (!col_is(8, "FAILED")) return fail("missing kernel", "row 8 not FAILED");
    if (!g_halted) return fail("missing kernel", "did not halt");
    return 0;
}

static int t_iso_mount_fail(void)
{
    cap_reset(); fs_reset();
    entry_t e; make_entry(&e, "isofail");
    e.is_iso_boot = 1;
    e.iso_label = "NOPE";
    e.kernel_path = "/k";
    g_iso_rc = -1;
    run_case(&e);
    if (!strstr(g_2col_l[11], "ISO mount failed"))
        return fail("ISO mount fail", "row 11 label");
    if (!col_is(11, "FAILED"))
        return fail("ISO mount fail", "row 11 not FAILED");
    if (strcmp(g_row[12], "System halted.") != 0)
        return fail("ISO mount fail", "row 12 not System halted.");
    if (!g_halted) return fail("ISO mount fail", "did not halt");
    return 0;
}

static int t_missing_chainload(void)
{
    cap_reset(); fs_reset();
    entry_t e; make_entry(&e, "nochain");
    e.is_chainload = 1;
    e.chainload_path = "/missing.efi";
    e.chainload_hash = "00";
    run_case(&e);
    if (!strstr(g_2col_l[11], "Chainload failed"))
        return fail("chainload missing", "row 11 label");
    if (!col_is(11, "FAILED"))
        return fail("chainload missing", "row 11 not FAILED");
    if (strcmp(g_row[12], "System halted.") != 0)
        return fail("chainload missing", "row 12 not System halted.");
    if (!g_halted) return fail("chainload missing", "did not halt");
    return 0;
}

int main(void)
{
    int failures = 0;
    failures += t_bad_hash_kernel();
    failures += t_not_pe();
    failures += t_initrd_bad_hash();
    failures += t_missing_kernel();
    failures += t_iso_mount_fail();
    failures += t_missing_chainload();
    printf("\n");
    if (failures == 0) { printf("all boot failure tests passed\n"); return 0; }
    printf("%d failure(s)\n", failures);
    return 1;
}