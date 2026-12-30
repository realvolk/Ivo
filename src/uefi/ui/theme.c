#include "ui/theme.h"
#include <stddef.h>
#include <string.h>

#define theme_values theme_default_values
#include "themes/default.h"
#undef theme_values

#define theme_values theme_nord_values
#include "themes/nord.h"
#undef theme_values

#define theme_values theme_solarized_values
#include "themes/solarized.h"
#undef theme_values

#define theme_values theme_gruvbox_values
#include "themes/gruvbox.h"
#undef theme_values

#define theme_values theme_highcontrast_values
#include "themes/highcontrast.h"
#undef theme_values

struct theme theme_current;

void theme_init(void)
{
    theme_current = theme_default_values;
}

int theme_apply(const char *name)
{
    if (!name || !name[0] || strcmp(name, "default") == 0) {
        theme_current = theme_default_values;
        return 0;
    }
    if (strcmp(name, "nord") == 0)         { theme_current = theme_nord_values; return 0; }
    if (strcmp(name, "gruvbox") == 0)      { theme_current = theme_gruvbox_values; return 0; }
    if (strcmp(name, "solarized") == 0)    { theme_current = theme_solarized_values; return 0; }
    if (strcmp(name, "highcontrast") == 0) { theme_current = theme_highcontrast_values; return 0; }
    return -1;
}