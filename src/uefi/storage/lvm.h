#ifndef IVO_LVM_H
#define IVO_LVM_H

#include <stdint.h>
#include <stddef.h>

struct boot_context;

int         lvm_init(struct boot_context *ctx);
int         lvm_active(void);
int         lvm_read_blocks(uint64_t lba, uint32_t count, uint8_t *buf);
int         lvm_lv_count(void);
const char *lvm_lv_name(int index);
int         lvm_lv_select(int index);
int         lvm_lv_select_by_name(const char *name);

#endif