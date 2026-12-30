#include "core.h"
#include "ui/theme.h"
#include "ui/gfx.h"
#include "ui/text.h"
#include "security/wipe.h"
#include "hal/hal.h"

static int g_cx, g_cy;
static uint32_t g_fg;

static int pad(void) { return theme_current.padding; }
static int adv(void) { return text_width(" "); }

static void scroll_up(int pixels)
{
    gfx_scroll_up(pixels, theme_current.bg);
}

void con_clear(void)
{
    if (gfx_text_mode()) {
        for (int i = 0; i < 3; i++) {
            hal_putchar('\r');
            hal_putchar('\n');
        }
        g_cx = 0;
        g_cy = 0;
        return;
    }
    /* Text mode behaves differently.. annoyingly */
    gfx_clear(theme_current.bg);
    g_cx = pad();
    g_cy = pad();
    g_fg = theme_current.fg;
}

void con_set_fg(uint32_t rgba)
{
    g_fg = rgba;
}

void con_set_pos(int x, int y)
{
    g_cx = x;
    g_cy = y;
}

void con_putc(char c)
{
    if (gfx_text_mode()) {
        hal_putchar(c);
        return;
    }
    if (!gfx_available()) return;
    int lh = text_height();
    int W = gfx_width();
    int H = gfx_height();
    int P = pad();
    int A = adv();

    if (c == '\n') {
        g_cx = P;
        g_cy += lh;
        if (g_cy + lh > H - P) scroll_up(lh);
        return;
    }
    if (c == '\r') { g_cx = P; return; }
    if (c == '\b') { g_cx -= A; if (g_cx < P) g_cx = P; return; }

    char buf[2] = { c, 0 };
    uint32_t fg = g_fg ? g_fg : theme_current.fg;
    text_draw(g_cx << 2, g_cy, buf, fg);
    g_cx += A;
    if (g_cx + A > W - P) {
        g_cx = P;
        g_cy += lh;
        if (g_cy + lh > H - P) scroll_up(lh);
    }
}

void con_puts(const char *s)
{
    while (*s) con_putc(*s++);
}

void con_clear_row(void)
{
    if (gfx_text_mode()) {
        hal_putchar('\n');
        return;
    }
    if (!gfx_available()) return;
    int W = gfx_width();
    int P = pad();
    int lh = text_height();
    if (g_cx < P) g_cx = P;
    int w = W - P - g_cx;
    if (w <= 0) return;
    gfx_fill_rect(g_cx, g_cy, w, lh, theme_current.bg);
}

void halt(void)
{
    for (;;) __asm__ volatile("cli; hlt");
}

int con_read_secret(const char *label, char *out, size_t max_len, char echo)
{
    con_puts(label);
    con_puts(": ");
    gfx_flush();

    size_t idx = 0;
    for (;;) {
        char c = hal_getchar_timeout(10);
        if (c == 0) continue;
        if (c == '\r' || c == '\n') {
            out[idx] = '\0';
            con_puts("\n");
            gfx_flush();
            return (int)idx;
        }
        if (c == '\b' || c == 0x7F) {
            if (idx > 0) { idx--; con_puts("\b \b"); gfx_flush(); }
            continue;
        }
        if ((uint8_t)c == HAL_KEY_NON_ASCII) {
            ivo_wipe(out, max_len);
            con_puts("\nNon-ASCII characters are not supported here.\n");
            gfx_flush();
            return -1;
        }
        if (c < 0x20 || c > 0x7E) continue;
        if (idx + 1 >= max_len) {
            ivo_wipe(out, max_len);
            con_puts("\nInput too long.\n");
            gfx_flush();
            return -1;
        }
        out[idx++] = c;
        con_putc(echo);
        gfx_flush();
    }
}