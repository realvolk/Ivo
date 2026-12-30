# ==============================================================
#           DO NOT CHANGE THESE FLAGS
#      (Unless you like reading kernel bailouts)
#
#   It is easy to beat nettles with someone else's dick.
# ==============================================================

# Command-line overrides are refused for anything that defines how
# the code is compiled. config.mk picks from the supported menu; the
# command line does not.
ALLOWED_VARS := SECURE_BOOT TPM ESP CC_EFI ASM_EFI HOST_CC

CMD_LINE_VARS := $(foreach v,$(.VARIABLES),\
    $(if $(filter command line,$(origin $(v))),$(v),))

UNSUPPORTED := $(filter-out $(ALLOWED_VARS),$(CMD_LINE_VARS))

ifneq ($(UNSUPPORTED),)
$(error Unsupported command-line variable(s): $(UNSUPPORTED). Only $(ALLOWED_VARS) may be set on the command line.)
endif

include config.mk

ASM       = nasm
CC_EFI    = x86_64-w64-mingw32-gcc

GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
GIT_DIRTY  := $(shell git diff --quiet 2>/dev/null || echo -dirty)
BUILD_DATE := $(shell date -u +%Y-%m-%d)
ASM_EFI   = nasm
HOST_CC   = cc
TOOLS_DIR = tools
TESTS_DIR = tests
ESP       ?=

TOOLS_BIN = $(TOOLS_DIR)/ivo $(TOOLS_DIR)/ivo-build

IVO_HOST_CRYPTO = src/uefi/crypto/ed25519_verify.c \
                  src/uefi/crypto/ed25519_sign.c \
                  src/uefi/crypto/ed25519_keypair.c \
                  src/uefi/crypto/ed25519_seed.c \
                  src/uefi/crypto/fe.c \
                  src/uefi/crypto/ge.c \
                  src/uefi/crypto/sc.c \
                  src/uefi/crypto/sha512.c \
                  src/uefi/crypto/sha256.c \
                  src/uefi/crypto/sha1.c \
                  src/uefi/crypto/hmac.c \
                  src/uefi/crypto/hmac_sha1.c \
                  src/uefi/crypto/pbkdf2.c
TESTS_BIN = $(TESTS_DIR)/sha512-test $(TESTS_DIR)/ed25519-test \
            $(TESTS_DIR)/sha1-test $(TESTS_DIR)/sha256-test \
            $(TESTS_DIR)/hmac-test $(TESTS_DIR)/pbkdf2-test \
            $(TESTS_DIR)/aes-test $(TESTS_DIR)/xts-test \
            $(TESTS_DIR)/luks1-test $(TESTS_DIR)/luks2-test \
            $(TESTS_DIR)/btrfs-test $(TESTS_DIR)/boot-test

.DEFAULT_GOAL := all

ASMFLAGS_EFI = -f win64 -Isrc/uefi

CFLAGS_EFI = -Wall -Wextra -std=c11 -O2 -ffreestanding -fno-builtin \
             -fstack-protector-strong -mno-red-zone -fshort-wchar \
             -mno-sse -mno-mmx -mno-stack-arg-probe -DIVO_UEFI -MMD -MP \
             -Isrc -Isrc/uefi -Isrc/uefi/hal -Isrc/uefi/fs -Isrc/uefi/include

IVO_BUILD_FLAGS_STR =

ifeq ($(SECURE_BOOT),1)
    CFLAGS_EFI += -DSECURE_BOOT
    IVO_BUILD_FLAGS_STR += SECURE_BOOT
endif

ifeq ($(TPM),1)
    CFLAGS_EFI += -DTPM
    IVO_BUILD_FLAGS_STR += TPM
endif

CFLAGS_EFI += -DIVO_BUILD_FLAGS='"$(strip $(IVO_BUILD_FLAGS_STR))"'
CFLAGS_EFI += -DIVO_GIT_COMMIT='"$(GIT_COMMIT)$(GIT_DIRTY)"'
CFLAGS_EFI += -DIVO_BUILD_DATE='"$(BUILD_DATE)"'

STAGE2_C_SRC  = $(wildcard src/uefi/*.c) \
                $(wildcard src/uefi/boot/*.c) \
                $(wildcard src/uefi/ui/*.c) \
                $(wildcard src/uefi/hal/*.c) \
                $(wildcard src/uefi/fs/*.c) \
                $(wildcard src/uefi/storage/*.c) \
                $(wildcard src/uefi/crypto/*.c) \
                $(wildcard src/uefi/luks/*.c) \
                $(wildcard src/uefi/security/*.c) \
                $(wildcard src/uefi/security/tpm/*.c)

# ed25519_sign / keypair / seed are host-only.
STAGE2_C_SRC := $(filter-out \
    src/uefi/crypto/ed25519_sign.c \
    src/uefi/crypto/ed25519_keypair.c \
    src/uefi/crypto/ed25519_seed.c, $(STAGE2_C_SRC))
STAGE2_ASM_SRC = $(wildcard src/uefi/*.asm) \
                 $(wildcard src/uefi/ui/*.asm) \
                 $(wildcard src/uefi/hal/*.asm) \
                 $(wildcard src/uefi/crypto/*.asm)

STAGE2_OBJS = $(STAGE2_C_SRC:.c=.efi.o) $(STAGE2_ASM_SRC:.asm=.efi.o)

.PHONY: all tools tests install uninstall clean clean-all help

# Host tools. Every tool that reads or writes config.toml links the
# bootloader's own parser (src/uefi/boot/config.c, -DCONFIG_HOST), so the
# tools and the bootloader cannot disagree about what a config means.
TOOL_CFLAGS = -O2 -Wall -Wextra -DCONFIG_HOST \
              -I$(TOOLS_DIR) -I$(TOOLS_DIR)/ivosrc \
              -Isrc/uefi -Isrc/uefi/boot -Isrc/uefi/crypto \
              -Isrc/uefi/fs -Isrc/uefi/security
TOOL_UTIL   = $(TOOLS_DIR)/ivo-util.c $(TOOLS_DIR)/ivo-util.h \
              src/uefi/crypto/sha512.c \
              src/uefi/security/password.c
TOOL_CONFIG = src/uefi/boot/config.c src/uefi/boot/config.h
TOOL_ED25519 = src/uefi/crypto/ed25519.h src/uefi/crypto/fe.c \
               src/uefi/crypto/ge.c src/uefi/crypto/sc.c

IVO_SRC = $(wildcard $(TOOLS_DIR)/ivosrc/*.c)

$(TOOLS_DIR)/ivo: $(IVO_SRC) \
                  $(TOOLS_DIR)/ivosrc/ivo.h \
                  $(TOOLS_DIR)/ivo-util.c \
                  $(TOOLS_DIR)/ivo-util.h \
                  $(TOOLS_DIR)/ivo-sign-host.c \
                  $(TOOL_CONFIG) \
                  src/uefi/security/password.c \
                  src/uefi/fs/iso9660.c \
                  src/uefi/security/ivo_guid.h \
                  $(IVO_HOST_CRYPTO)
	$(HOST_CC) $(TOOL_CFLAGS) -o $@ $(filter %.c,$^)

$(TOOLS_DIR)/ivo-build: $(TOOLS_DIR)/ivo-build.c \
                        $(TOOLS_DIR)/ivo-util.c \
                        $(TOOLS_DIR)/ivo-util.h \
                        $(TOOL_CONFIG) \
                        src/uefi/crypto/sha512.c \
                        src/uefi/security/password.c \
                        $(TOOLS_DIR)/third_party/stb_truetype.h
	$(HOST_CC) $(TOOL_CFLAGS) -I$(TOOLS_DIR) -o $@ \
	    $(filter %.c,$^) -lm

tools: $(TOOLS_BIN)

$(TESTS_DIR)/sha512-test: $(TESTS_DIR)/sha512-test.c \
                          src/uefi/crypto/sha512.c
	$(HOST_CC) -O2 -Wall -Wextra -DCONFIG_HOST \
	    -Isrc/uefi/crypto \
	    -o $@ $^

$(TESTS_DIR)/sha1-test: $(TESTS_DIR)/sha1-test.c \
                        src/uefi/crypto/sha1.c
	$(HOST_CC) -O2 -Wall -Wextra -DCONFIG_HOST \
	    -Isrc/uefi/crypto \
	    -o $@ $^

$(TESTS_DIR)/sha256-test: $(TESTS_DIR)/sha256-test.c \
                          src/uefi/crypto/sha256.c
	$(HOST_CC) -O2 -Wall -Wextra -DCONFIG_HOST \
	    -Isrc/uefi/crypto \
	    -o $@ $^

$(TESTS_DIR)/hmac-test: $(TESTS_DIR)/hmac-test.c \
                        src/uefi/crypto/hmac.c \
                        src/uefi/crypto/hmac_sha1.c \
                        src/uefi/crypto/sha256.c \
                        src/uefi/crypto/sha1.c
	$(HOST_CC) -O2 -Wall -Wextra -DCONFIG_HOST \
	    -Isrc/uefi/crypto \
	    -o $@ $^

$(TESTS_DIR)/pbkdf2-test: $(TESTS_DIR)/pbkdf2-test.c \
                          src/uefi/crypto/pbkdf2.c \
                          src/uefi/crypto/hmac.c \
                          src/uefi/crypto/hmac_sha1.c \
                          src/uefi/crypto/sha256.c \
                          src/uefi/crypto/sha1.c
	$(HOST_CC) -O2 -Wall -Wextra -DCONFIG_HOST \
	    -Isrc/uefi/crypto \
	    -o $@ $^

$(TESTS_DIR)/ed25519-test: $(TESTS_DIR)/ed25519-test.c \
                           src/uefi/crypto/ed25519_verify.c \
                           src/uefi/crypto/fe.c \
                           src/uefi/crypto/ge.c \
                           src/uefi/crypto/sc.c \
                           src/uefi/crypto/sha512.c
	$(HOST_CC) -O2 -Wall -Wextra -DCONFIG_HOST \
	    -Isrc/uefi -Isrc/uefi/crypto \
	    -o $@ \
	    $(TESTS_DIR)/ed25519-test.c \
	    src/uefi/crypto/ed25519_verify.c \
	    src/uefi/crypto/fe.c \
	    src/uefi/crypto/ge.c \
	    src/uefi/crypto/sc.c \
	    src/uefi/crypto/sha512.c

$(TESTS_DIR)/aes-test: $(TESTS_DIR)/aes-test.c \
                       src/uefi/crypto/aes.c
	$(HOST_CC) -O2 -Wall -Wextra -DCONFIG_HOST \
	    -Isrc/uefi/crypto \
	    -o $@ $^

$(TESTS_DIR)/xts-test: $(TESTS_DIR)/xts-test.c \
                       src/uefi/crypto/xts.c \
                       src/uefi/crypto/aes.c
	$(HOST_CC) -O2 -Wall -Wextra -DCONFIG_HOST \
	    -Isrc/uefi/crypto \
	    -o $@ $^


$(TESTS_DIR)/luks1-test: $(TESTS_DIR)/luks1-test.c \
                         src/uefi/storage/luks1.c \
                         src/uefi/storage/luks_common.c \
                         src/uefi/crypto/aes.c \
                         src/uefi/crypto/sha1.c \
                         src/uefi/crypto/hmac.c \
                         src/uefi/crypto/hmac_sha1.c \
                         src/uefi/crypto/sha256.c \
                         src/uefi/crypto/pbkdf2.c \
                         src/uefi/crypto/xts.c
	$(HOST_CC) -O2 -Wall -Wextra -DCONFIG_HOST \
	    -I$(TESTS_DIR) -Isrc/uefi -Isrc/uefi/boot -Isrc/uefi/include \
	    -o $@ \
	    $(TESTS_DIR)/luks1-test.c \
	    src/uefi/storage/luks1.c \
	    src/uefi/storage/luks_common.c \
	    src/uefi/crypto/aes.c \
	    src/uefi/crypto/sha1.c \
	    src/uefi/crypto/hmac.c \
	    src/uefi/crypto/hmac_sha1.c \
	    src/uefi/crypto/sha256.c \
	    src/uefi/crypto/pbkdf2.c \
	    src/uefi/crypto/xts.c

$(TESTS_DIR)/luks2-test: $(TESTS_DIR)/luks2-test.c \
                         src/uefi/storage/luks2.c \
                         src/uefi/storage/luks_common.c \
                         src/uefi/luks/json.c \
                         src/uefi/luks/base64.c \
                         src/uefi/luks/mem.c \
                         src/uefi/crypto/aes.c \
                         src/uefi/crypto/xts.c \
                         src/uefi/crypto/sha1.c \
                         src/uefi/crypto/sha256.c \
                         src/uefi/crypto/hmac.c \
                         src/uefi/crypto/hmac_sha1.c \
                         src/uefi/crypto/pbkdf2.c \
                         src/uefi/crypto/blake2b.c \
                         src/uefi/crypto/argon2.c \
                         src/uefi/crypto/argon2_sse2.c \
                         src/uefi/crypto/argon2id.c
	$(HOST_CC) -O2 -Wall -Wextra -DCONFIG_HOST \
	    -I$(TESTS_DIR) -Isrc/uefi -Isrc/uefi/include \
	    -o $@ \
	    $(TESTS_DIR)/luks2-test.c \
	    src/uefi/storage/luks2.c \
	    src/uefi/storage/luks_common.c \
	    src/uefi/luks/json.c \
	    src/uefi/luks/base64.c \
	    src/uefi/luks/mem.c \
	    src/uefi/crypto/aes.c \
	    src/uefi/crypto/xts.c \
	    src/uefi/crypto/sha1.c \
	    src/uefi/crypto/sha256.c \
	    src/uefi/crypto/hmac.c \
	    src/uefi/crypto/hmac_sha1.c \
	    src/uefi/crypto/pbkdf2.c \
	    src/uefi/crypto/blake2b.c \
	    src/uefi/crypto/argon2.c \
	    src/uefi/crypto/argon2_sse2.c \
	    src/uefi/crypto/argon2id.c

$(TESTS_DIR)/btrfs-test: $(TESTS_DIR)/btrfs-test.c \
                         src/uefi/fs/btrfs.c
	$(HOST_CC) -O2 -Wall -Wextra -DCONFIG_HOST \
	    -I$(TESTS_DIR) -Isrc/uefi -Isrc/uefi/include -Isrc/uefi/hal \
	    -o $@ \
	    $(TESTS_DIR)/btrfs-test.c \
	    src/uefi/fs/btrfs.c

$(TESTS_DIR)/boot-test: $(TESTS_DIR)/boot-test.c \
                        src/uefi/boot/boot.c \
                        src/uefi/security/secure_boot.c \
                        src/uefi/crypto/sha512.c
	$(HOST_CC) -O2 -Wall -Wextra \
	    -Itests -Isrc/uefi -Isrc/uefi/boot -Isrc/uefi/fs \
	    -Isrc/uefi/hal -Isrc/uefi/ui -Isrc/uefi/security \
	    -o $@ $^

tests: $(TESTS_BIN)

all: ivo.efi

ivo.efi: $(STAGE2_OBJS)
	$(CC_EFI) -nostdlib -Wl,-subsystem,10 -Wl,-e,efi_main -Wl,-dll \
	          -Wl,--image-base,0 -Wl,-file-alignment,512 \
	          -o $@ $^

%.efi.o: %.c
	$(CC_EFI) $(CFLAGS_EFI) -c -o $@ $<

src/uefi/crypto/argon2_sse2.efi.o: src/uefi/crypto/argon2_sse2.c
	$(CC_EFI) $(CFLAGS_EFI) -msse2 -c -o $@ $<

src/uefi/security/stack_chk.efi.o: src/uefi/security/stack_chk.c
	$(CC_EFI) $(CFLAGS_EFI) -fno-stack-protector -c -o $@ $<

%.efi.o: %.asm
	$(ASM_EFI) $(ASMFLAGS_EFI) -o $@ $<

install: ivo.efi tools
	@$(TOOLS_DIR)/ivo install --efi ivo.efi $(if $(ESP),--esp "$(ESP)")

uninstall:
	@test -n "$(ESP)" || { echo "usage: make uninstall ESP=/boot/efi" >&2; exit 1; }
	@rm -f "$(ESP)/EFI/ivo/ivo.efi"
	@echo "removed $(ESP)/EFI/ivo/ivo.efi"
	@echo "(NVRAM entry left in place; remove via firmware setup or efibootmgr -b XXXX -B)"

clean:
	rm -f ivo.efi
	find src -name '*.efi.o' -delete
	find src -name '*.efi.d' -delete

clean-all: clean
	rm -f $(TOOLS_BIN) $(TESTS_BIN)

help:
	@echo "Ivo build targets:"
	@echo ""
	@echo "  make [FLAGS]            build ivo.efi"
	@echo "  make tools              build host tools"
	@echo "  make tests              build host tests"
	@echo "  make install ESP=DIR    install ivo.efi (ESP auto-detected if unset)"
	@echo "  make uninstall ESP=DIR  remove it"
	@echo "  make clean              remove build artifacts"
	@echo "  make clean-all          also remove tools and tests"
	@echo ""
	@echo "Flags (override on the command line or set in config.mk):"
	@echo "  TPM=1                   TPM 2.0 measurement and sealed unlock"
	@echo "  SECURE_BOOT=1           Ed25519 config verification"
	@echo ""
	@echo "Always run 'make clean' between flag changes."

-include $(STAGE2_C_SRC:.c=.efi.d)