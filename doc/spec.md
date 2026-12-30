# Ivo Bootloader Specification v1.1.0

## 1. Name

Ivo. Slavic given name, diminutive of Ivan. Named after Ivo Andrić.

## 2. Design Philosophy

- Assembly where it matters, C where it must.
- Compile-time only for binary trust properties (`SECURE_BOOT`,
  `TPM`). Runtime config for everything else.
- Read-only, mostly. One write path: TPM enrollment to the ESP.
- Explicit errors, never silent failure. Failed boot entries halt.
- LUKS and LVM detection unconditional, read-only, auto-detected
  from disk magic.

## 3. Boot Flow

1. Firmware loads `\EFI\BOOT\BOOTX64.EFI`, calls `efi_main`.
2. `hal_init` locates ConIn, ConOut, GOP, loaded-image, block I/O.
   Retargets `g_block_io` to the LUKS partition on magic match.
3. `gfx_init`, `frame_init`, `theme_init`, `con_clear`, `mm_init`,
   `tpm_init`.
4. Rollback check: `IVO_RELEASE` vs TPM NV counter or
   `Ivo/FirmwareVer`.
5. LUKS unlock (TPM seal first, keyboard fallback). Unconditional.
6. LVM init. Fallback to `fs_probe_mount` on non-LVM disks.
7. Filesystem probe and mount.
8. Under `SECURE_BOOT`: check `IvoConfigPubKey` enrolled, then
   `sb_read_config` verifies Ed25519 signature over `/ivo/config.toml`.
9. `config_load`, `theme_apply`, `gfx_set_format`, `frame_init`.
10. Config rollback check (`Ivo/ConfigVer`).
11. Menu selection.
12. `boot_entry`: load kernel/initrd, verify `kver`/`iver`,
    measure PCRs 8 and 9, `hal_boot_uefi`.
13. Failure at any point halts. Does not return to menu.

## 4. Build Flags

`config.mk`:

- `SECURE_BOOT` — Ed25519 config verification, per-entry hash checks.
- `TPM` — TPM 2.0 measurement and sealed unlock.

Everything else is runtime:

- LUKS1/LUKS2, LVM2 — always compiled in, auto-detected.
- Theme — `theme` key in `config.toml`.
- Pixel format — `gfx_fmt` key in `config.toml`.
- LUKS_USE_ARGON2 — removed. Argon2id and PBKDF2 always available.

## 5. Runtime Config Keys

Global (top-level, before `[entries.*]`):

```toml
theme   = "default" | "nord" | "gruvbox" | "solarized" | "highcontrast"
gfx_fmt = "bgrx" | "rgbx"
version = <int>              # rollback counter
timeout = <int>
default = "<entry name>"
```

Per-entry (`[entries.<name>]`):
`kernel`, `initrd`, `options`, `type` (`efi-chainload` or
`iso-boot`), `path`, `iso_label`, `subvol`, `kver`, `iver`, `cver`,
`password_hash`, `if`, `hidden`, `timeout`.

Applied after `config_load` (i.e. after signature verification).

## 6. Secure Boot

`SECURE_BOOT=1`:

- Config verified against Ed25519 pubkey in UEFI variable
  `IvoConfigPubKey` (32 bytes, no slash in name).
- Missing variable → `panic("IvoConfigPubKey not enrolled")` before
  any config read.
- `kver` / `iver` / `cver` SHA-512 hex. Refused when missing.
- Fail-closed. Boot entry failure halts.
- Key rotation: `ivo update --key KEY.sec --pub NEW.pub`. No rebuild
  of `ivo.efi`. PCR 4 unchanged; TPM seal survives.

Six layers:

| Layer | Mechanism | Verified by |
|---|---|---|
| Firmware → Ivo | PE/COFF Authenticode | firmware, X.509 RSA-2048 in `db` |
| Ivo → `config.toml` | Ed25519 | Ivo, pubkey in `IvoConfigPubKey` |
| Ivo → cmdline | inside signed config | Ivo |
| Ivo → kernel | SHA-512 (`kver`) | Ivo |
| Ivo → initrd | SHA-512 (`iver`) | Ivo |
| Ivo → chainload | SHA-512 + Authenticode | Ivo + firmware |

`db` and `IvoConfigPubKey` independent.

## 7. Tooling

Two binaries: `tools/ivo`, `tools/ivo-build`. Sources under
`tools/ivosrc/`.

`ivo` verbs:

- `status` — check installed `ivo.efi`, `IvoConfigPubKey`, config
  version/signature, stale hashes, TPM seal.
- `update` — re-hash and re-sign. `--key`, optional `--pub` (enroll
  then sign). `--hash-only` / `--sign-only` for single steps.
- `make` — `key`, `config` (`--from grub|limine|refind`), `usb`,
  `password-hash`.
- `install` — `ivo.efi` to ESP. `--esp` auto-detected. `usb`
  subcommand for USB sticks.

Defaults: `config = /ivo/config.toml`, `root = /`, `esp =
auto-detected`.

`ivo-build`: `font`, `mkinitivo`.

Tool links the bootloader's own parser (`src/uefi/boot/config.c`,
`-DCONFIG_HOST`).

## 8. UEFI Variable Store

All under GUID `1c934930-1918-4354-a1ba-9d6ef5547cd4`:

- `Ivo/BootCount` — boot counter, cleared on successful handoff.
- `Ivo/LastEntry` — last menu selection.
- `Ivo/ConfigVer` — config version for rollback.
- `Ivo/FirmwareVer` — `IVO_RELEASE` for rollback.
- `IvoConfigPubKey` — Ed25519 config pubkey (no slash; efivarfs
  path constraint).

Host tool writes `IvoConfigPubKey` via efivarfs (4-byte LE attrs
`0x00000007` + 32-byte payload, single `write()`). Clears
`FS_IMMUTABLE_FL` before overwriting.

## 9. Memory Layout

`mm_alloc`: 1 MiB `.bss` heap for small requests, `hal_allocate_pages`
page list for larger. `mm_free` wipes payload and header.

Boot files read into pages from `hal_allocate_pages_below`, capped
`0x7FFFFFFF`.

## 10. Kernel Handoff

Manual PE handoff:

1. Parse PE header, place image.
2. Install `EFI_LOADED_IMAGE_PROTOCOL` on fresh handle with
   `DeviceHandle = g_image`.
3. Install `EFI_LOAD_FILE2_PROTOCOL` for initrd on private GUID and
   `LINUX_EFI_INITRD_MEDIA_GUID`.
4. Call entry as function pointer.

`LoadImage` unused; firmware SB never sees the kernel.

`DeviceHandle = g_image` (not the ESP) prevents the stub's `initrd=`
fallback from reading an unhashed file.

## 11. Crypto

- AES-256, AES-XTS
- SHA-1, SHA-256, SHA-512
- HMAC-SHA1, HMAC-SHA256
- PBKDF2-HMAC-SHA1/SHA256
- BLAKE2b
- Argon2id (SSE2 path, `-msse2`)
- Ed25519 (verify; sign/keygen host-only)

Constant-time not claimed.

## 12. Filesystems

`fs_probe_mount` order: ext4, btrfs, fat32, iso9660.

- **FAT32** — VFAT long names. R/W (TPM enrollment writes
  `/EFI/ivo/sealed.bin`).
- **ext4** — read-only. Extents depth 0–1, 64-bit, flex_bg, htree
  dirs. Refuses `bigalloc`, `meta_bg`, `inline_data`, `encrypt`,
  `casefold`, `verity`.
- **btrfs** — read-only, single-device, uncompressed, subvolumes.
  Refuses compressed extents, RAID.
- **ISO9660** — read-only, Rock Ridge, Joliet, El Torito. Block and
  memory mount modes.

## 13. LUKS

LUKS1: header 592 bytes, big-endian, `keyMaterialOffset` absolute,
AES-XTS 512-byte sectors, TKS1 AF merge, 8 slots.

LUKS2: JSON header, Argon2id/PBKDF2, AF merge, digest verify.
Refuses: external tokens, multiple data segments, AEGIS/MORUS,
non-`aes-xts`.

`luks_enabled(ctx)` probes `LUKS\xba\xbe` at `ctx->boot_lba`.
`luks_wipe_keys()` runs on panic and before handoff.

## 14. LVM

Always compiled in. `lvm_init` reads PV label at sector 1, MDA, text
metadata. Linear extents, single PV. Multiple LVs supported.
`lvm_init` idempotent. On `lvm_init` failure in `main.c`, falls back
to `fs_probe_mount` directly (non-LVM disks).

Wrapped MDAs refused (`RAW_LOCN_WRAPPED`). Ignored MDAs refused.

## 15. TPM

TPM 2.0 via `EFI_TCG2_PROTOCOL`. Measurement extends PCRs 8, 9
(kernel, initrd, cmdline). Firmware measures `ivo.efi` into PCR 4.
After LUKS unlock, `main.c` extends PCR 4 with `ivo: unseal window
closed` unless it was an enrollment boot.

Sealed unlock: `EFI_TCG2_PROTOCOL` unseals a 64-byte LUKS passphrase
bound to PCR 4+7 policy. Optional PIN. Fallback to keyboard prompt
on any failure.

Enrollment: trigger file `/EFI/ivo/seal-request` on ESP. SRK at
`0x81000001`, sealed blob written to `/EFI/ivo/sealed.bin`
(`KNTP`, version 2, flags bit 0 = PIN).

Plain policy session (no salted session, no parameter encryption).
See `devnotes.md`.

## 16. Rollback Protection

`IVO_RELEASE` checked at boot against TPM NV counter `0x01800000`
(authoritative) or `Ivo/FirmwareVer` (fallback). Higher stored
value → refuse.

Config `version` checked against `Ivo/ConfigVer`. Same scheme.
Under `SECURE_BOOT`, `FirmwareVer` set + `ConfigVer` missing →
`panic("config version store missing after prior boot")`. Fail-closed.

## 17. UI

GOP framebuffer, shadow buffer (`g_shadow` + `gfx_flush()`).
Panel: centred, `content_width` 720 px default, 1 px border, 8 px
radius, drop shadow, title gradient.

`theme_apply()` and `gfx_set_format()` run after `config_load()`,
followed by `frame_init()` to re-cache panel geometry.

Flush at `frame_end()` and partial-redraw paths in `menu.c`,
`con.c`, `shell.c`.

Text: Noto Sans Mono Regular, em 24, baseline 19. Pre-rasterized via
`ivo-build font`.

No GOP → `gfx_init` fails, serial message, halt.

## 18. Shell

Read-only. Commands: `ls`, `cat`, `stat`, `check`, `info`,
`entries`, `boot`, `disk`, `store-health`, `clear`, `reboot`,
`halt`, `exit`, `help`. `cat` refuses >32 KB and binary files.
`check` recomputes hashes against config without booting.

## 19. Menu

Title, entry list, countdown footer. Arrows select, Enter boots,
Esc shell, digits 1–9 jump.

`hal_getchar_timeout` polls at 1 ms granularity.

## 20. Source Tree

`src/uefi/`:

- `core.h`, `main.c`, `mm.c`, `string.c`
- `boot/`: `boot.c`, `config.c`, `config.h`, `embedded_config.h`,
  `partition.c`
- `ui/`: `con.c`, `frame.c/h`, `menu.c`, `shell.c`, `theme.c/h`,
  `gfx.c/h`, `text.c/h`, `font.c/h`, `font_data.h`
- `hal/`: `hal.h`, `uefi.c`, `uefi_internal.h`, `uefi_kernel.c`
- `fs/`: `fs.c/h`, `fat32.c`, `ext4.c/h`, `btrfs.c/h`, `iso9660.c`
- `storage/`: `luks.h`, `luks1.c`, `luks2.c`, `luks_common.c`,
  `lvm.c/h`, `partition.h`
- `luks/`: `json.c/h`, `base64.c/h`, `mem.c`, `endian.h`
- `security/`: `secure_boot.c/h`, `efivars.c/h`, `password.c/h`,
  `ivo_guid.h`, `stack_chk.c`, `wipe.h`, `tpm/` (`tpm.c`,
  `tpm_cmd.c`, `tpm_internal.h`, `tpm_nv.c`, `tpm_seal.c`,
  `tpm_seal_create.c`)
- `crypto/`: AES, XTS, SHA-1/256/512, HMAC, PBKDF2, BLAKE2b,
  Argon2id, Ed25519
- `include/string.h`

Outside `src/uefi/`:
- `src/themes/{default,nord,gruvbox,solarized,highcontrast}.h`
- `src/keymaps/{us,de}.h`
- `assets/NotoSansMono-Regular.ttf`

`secure_boot_pubkey.h` removed. Pubkey lives in `IvoConfigPubKey`.

## 21. Build System

Single Makefile. `config.mk` with `SECURE_BOOT`, `TPM` only.

`CFLAGS_EFI` no longer carries `-DIVO_THEME_*`, `-DIVO_GFX_FMT_*`,
`-DLUKS`, `-DLVM`.

`IVO_FLAGS:` marker in `.rodata` carries the compile-time flags
(`SECURE_BOOT`, `TPM`) plus build metadata: `ver=`, `rel=`,
`commit=` (`-dirty` when the tree is dirty), `date=`. `ivo status`
and `ivo install` print it.

`STAGE2_C_SRC` wildcards all bootloader `.c` files. Host-only
`ed25519_sign.c`, `ed25519_keypair.c`, `ed25519_seed.c` filtered
out.

Tools: `tools/ivo`, `tools/ivo-build`. Sources under
`tools/ivosrc/`.

Tests: `sha512-test`, `ed25519-test`, `luks1-test`, `luks2-test`,
`btrfs-test`, `boot-test`.

## 22. Non-Goals

- Networking (PXE, HTTP).
- RAID assembly.
- Advanced LVM (striping, mirroring, thin pools).
- ZFS, NTFS, XFS, ReiserFS.
- Sound, splash.
- GRUB compatibility.
- BIOS support.
- LUKS inside LVM LV. Supported: LVM inside LUKS.
- ISO virtual block device.
- Direct CRB MMIO for TPM.

## 23. Testing

QEMU OVMF, OVMF+SB, OVMF+SB+TPM. Daily driver: H310M/i5-9400F
(AMI Aptio), `SECURE_BOOT=1 TPM=1`, TPM seal not enrolled.
Secondary: Acer N3060 (InsydeH2O).

Test recipes in `devnotes.md`. `doc/trials.md` pending real-hardware
TPM tests.

## 24. License

GPLv3.