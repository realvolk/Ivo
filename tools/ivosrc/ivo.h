#ifndef IVO_TOOL_H
#define IVO_TOOL_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#include "ivo-util.h"

int cmd_status(int argc, char **argv);
int cmd_key_gen(int argc, char **argv);
int cmd_key_password_hash(int argc, char **argv);
int cmd_key_enroll(int argc, char **argv);
int cmd_config_hash(int argc, char **argv);
int cmd_config_check(int argc, char **argv);
int cmd_config_sign(int argc, char **argv);
int cmd_config_verify(int argc, char **argv);
int cmd_config_generate(int argc, char **argv);
int cmd_config_refresh(int argc, char **argv);
int cmd_config_convert(int argc, char **argv);
int cmd_install_uefi(int argc, char **argv);
int cmd_install_usb(int argc, char **argv);

void usage(void);

int  run_cmd(char *const argv[], const char *input, int quiet);
int  read_sysfs(const char *path, char *out, size_t out_size);
int  parse_devnum(const char *s, dev_t *out);
int  split_disk_part(const char *name, char *disk_out, size_t disk_size,
                     int *part_out);
int  mkdir_p(const char *path);
int  read_efi_file(const char *path, uint8_t **out, size_t *len);
int  confirm(const char *prompt);

int has_flag(const char *flags, const char *name);

#endif