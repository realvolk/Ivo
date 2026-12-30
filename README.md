<h1 align="center">Ivo</h1>

<p align="center">
  <strong>A UEFI bootloader in C</strong><br>
  It boots. Good luck if you do something wrong.
</p>

---

## What it is

Boots Linux on UEFI x86_64. Unlocks LUKS volumes, reads the
filesystem inside, verifies the kernel and initrd against a signed
config, hands control to the kernel.

Targets UEFI, GPT, full-disk LUKS2. No BIOS.

Config, kernel, initrd, and chainload target are verified against an
Ed25519 public key in a UEFI variable (`IvoConfigPubKey`). Kernel
loaded via manual PE/COFF handoff; firmware Secure Boot doesn't need
to accept the kernel's signature. Unsigned distribution kernels boot
under Secure Boot.

## Features

- UEFI (PE/COFF) boot path
- GOP framebuffer UI with shadow buffer (no tearing)
- FAT32 r/w with VFAT long names
- ext4 read: extents, 64-bit, htree
- BTRFS read: single-device, subvolumes, uncompressed
- ISO9660 read: Rock Ridge, Joliet, El Torito
- LUKS1 and LUKS2, PBKDF2 and Argon2id, AES-XTS
- LVM2 linear volumes
- GPT partitions
- TOML config, no scripting
- Conditional entries (`if = "exists(/path)"`)
- Per-entry password hashes (PBKDF2-HMAC-SHA256)
- Kernel cmdline editor at boot
- Text-mode fallback when GOP is unavailable
- Ed25519-signed config, SHA-512-verified kernel/initrd/chainload
- Rollback protection: TPM NV counter when present, else UEFI variable
- Firmware Secure Boot (signed PE/COFF, `db`-enrolled)
- Manual PE/COFF kernel handoff that bypasses `LoadImage`
- Live ISO boot from a raw partition
- TPM 2.0 measurement (PCRs 4, 8, 9)
- TPM-sealed LUKS unlock, optional PIN
- Chainload with hash verification
- Read-only recovery shell with hash verification and diagnostics
- Runtime themes and pixel format (`theme`, `gfx_fmt` in `config.toml`)
- Single Makefile

## Tools

`tools/ivo` and `tools/ivo-build`.

### `ivo`

Defaults: config `/ivo/config.toml`, root `/`, ESP auto-detected.

- **`ivo status [--esp DIR] [--efi PATH] [--boot DIR] [--root DIR] [--build-host]`**
  Read-only diagnostic: ESP, `ivo.efi` flags, enrolled config pubkey,
  config version, signature, stale hashes, TPM seal. Exit 0 OK,
  1 inconsistent, 2 unknown. `--build-host` suppresses the "no
  config" inconsistency.
- **`ivo update [--key KEY.sec] [--pub KEY.pub] [--config CFG] [--root DIR] [--subvol-root DIR] [--iso IMG]... [--no-bump] [--hash-only | --sign-only]`**
  Re-hash and re-sign the config. Prompts to bump the config version
  unless `--no-bump` or stdin is not a tty. `--pub` enrolls the pubkey
  first. `--hash-only` / `--sign-only` do one half. `--iso` supplies
  images for `iso-boot` entries, matched by volume label.
- **`ivo make key --out-prefix DIR/NAME [--force]`**
  Ed25519 keypair: `NAME.sec` (0600, `seed[32] || pk[32]`) and
  `NAME.pub`. Refuses overwrite without `--force`.
- **`ivo make config -o FILE [--boot DIR] [--from grub|limine|refind INPUT]`**
  Scan a boot filesystem and write `config.toml`, or convert an
  existing GRUB/Limine/rEFInd config. Bare, prints to stdout.
- **`ivo make password-hash [--iterations N]`**
  Per-entry PBKDF2-HMAC-SHA256 password hash.
- **`ivo make usb --device DEV --iso IMG [--efi PATH] [--yes]`**
  Bootable USB stick from an ISO. Erases the target. Uses
  `EFI/BOOT/BOOTX64.EFI` so it boots on any UEFI firmware.
- **`ivo install [--esp DIR] [--efi PATH] [--replace-boot] [--force]`**
  Install `ivo.efi` to `<esp>/EFI/ivo/ivo.efi` and add an NVRAM boot
  entry. `--replace-boot` also replaces `EFI/BOOT/BOOTX64.EFI` (backs
  up to `.bak`; don't use on dual-boot). Not touching it is deliberate.

### `ivo-build`

- **`ivo-build font INPUT.ttf LINE_HEIGHT BASELINE OUTPUT.h`**
  Regenerate `font_data.h` from a TTF.
- **`ivo-build mkinitivo --config FILE --output FILE`**
  Embed a config at build time.

`contrib/initcpio/`: mkinitcpio post hook. Re-hashes (and signs, if
keyed) the config after kernel or initramfs rebuild.

## Install

### Build

```sh
cp config.mk.example config.mk
# edit config.mk, or override on the command line
make
```

Only `SECURE_BOOT` and `TPM` are compile-time flags. LUKS, LVM,
themes, and pixel format are auto-detected or runtime-configurable.
`config.mk` holds `SECURE_BOOT ?= 0` and `TPM ?= 0`.

```sh
make clean && make SECURE_BOOT=1 TPM=1
make tools
make tests
```

Output: `ivo.efi`. `make clean` after any flag change. `make
clean-all` also removes the tools and tests.

### Install

```sh
sudo make tools
sudo make install ESP=/boot/efi
```

Installs `ivo.efi` to `<esp>/EFI/ivo/ivo.efi` and adds an NVRAM boot
entry. `EFI/BOOT/BOOTX64.EFI` is not touched — `--replace-boot` (via
`ivo install`) is the explicit opt-in, with automatic `.bak` backup.
`sudo make uninstall ESP=/boot/efi` removes `EFI/ivo/ivo.efi`; the
NVRAM entry is left in place.

Generate key, write config, enroll pubkey, hash and sign:

```sh
sudo tools/ivo make key --out-prefix /root/ivo-key
sudo tools/ivo make config -o /ivo/config.toml --boot /boot
sudo tools/ivo update --key /root/ivo-key.sec --pub /root/ivo-key.pub
sudo sbctl sign -s ivo.efi    # if SECURE_BOOT=1
```

The config lives under root (`/ivo/config.toml`). `update` reads it,
re-hashes the files named in it against `--root` (default `/`), signs
it, and writes `config.toml.sig`. Pass `--root` when hashing a
different filesystem (chroot, mounted image). Symlinks and `..` are
refused. `subvol` entries resolve beneath `--subvol-root`. `iso-boot`
entries need `--iso IMAGE`, matched by volume label.

Enroll or rotate the pubkey without rebuilding `ivo.efi`:

```sh
sudo tools/ivo update --pub /root/ivo-key.pub      # enroll
# rotate: edit, then
sudo tools/ivo update --key /root/new-key.sec --pub /root/new-key.pub
```

Key rotation doesn't change PCR 4, so the TPM seal survives. Enroll
the pubkey whose bytes 32..63 match the signing key's
`key.sec[32..63]` — a mismatched `.pub` passes the host self-check
and fails at the bootloader (`config.toml signature invalid`).

`contrib/initcpio/` hook: install
`contrib/initcpio/ivo-sign.hook` to `/etc/initcpio/post/ivo`,
configure `/etc/ivo/sign.conf`, and every initramfs rebuild runs
`ivo update`. Failure prints a boxed error and exits non-zero, so
pacman shows the hook failed. `sign.conf` keys: `IVO_SIGN`, `CONFIG`,
`ROOT`, `SUBVOL_ROOT`, `KEY` (empty = hash-only), `ISO`.

### Install (USB)

```sh
sudo tools/ivo make usb --device /dev/sdX --iso alpine.iso
```

Partitions the device, formats the ESP, extracts kernel and initrd
from the ISO, writes a config, copies the ISO to a raw partition.
Unmounted whole disk only. Boot with Secure Boot off, CSM off.

### Convert an existing config

```sh
sudo tools/ivo make config --from grub   /boot/grub/grub.cfg -o config.toml
sudo tools/ivo make config --from limine /boot/limine.cfg     -o config.toml
sudo tools/ivo make config --from refind /boot/refind.conf    -o config.toml
sudo tools/ivo update --key /root/ivo-key.sec
```

## Configuration

```toml
theme = "default"
gfx_fmt = "bgrx"

timeout = 5
default = "linux"

[entries.linux]
kernel = "/boot/vmlinuz-linux"
initrd = "/boot/initramfs-linux.img"
options = "root=/dev/mapper/vg0-root rw"
subvol = "@"
kver = "<filled by ivo update>"
iver = "<filled by ivo update>"

[entries.Windows]
type = "efi-chainload"
path = "/EFI/Microsoft/Boot/bootmgfw.efi"
cver = "<filled by ivo update>"
```

Strict TOML subset: global keys, then `[entries.<name>]` sections. No
arrays, nested tables, inline tables, multi-line strings, scripting.
Tools and bootloader share the parser.

`version` is managed by `ivo update` (bumped on each `update` unless
`--no-bump`). `kver`, `iver`, and `cver` are SHA-512 hashes, required
with `SECURE_BOOT=1`, checked whenever present.

### Themes

All five themes are compiled in and selected at runtime:

```toml
theme = "nord"
```

Provided: `default`, `nord`, `gruvbox`, `solarized`, `highcontrast`.
The LUKS unlock prompt uses `default`; the theme applies after
`config.toml` is verified.

### Colors look swapped

QEMU/OVMF reports GOP `PixelFormat` one way, lays out the framebuffer
the other. Default (`bgrx`) matches QEMU. If reds and blues are
interchanged on your firmware:

```toml
gfx_fmt = "rgbx"
```

### Keeping hashes fresh

Kernel, initramfs, chainload target, or `ivo.efi` changes invalidate
a hash. The bootloader refuses entries with stale hashes. A
`pacman -Syu` that replaces the kernel leaves the machine unable to
boot until the config is re-hashed. `ivo status` catches stale hashes
before you reboot (exit 1, per-entry `kver`/`iver` warning).

Two mitigations:

1. **Fallback entry.** Second `[entries.<name>-fallback]` pointing
   at the previous kernel.

2. **mkinitcpio post hook.** Install
   `contrib/initcpio/ivo-sign.hook` to `/etc/initcpio/post/ivo` and
   configure `/etc/ivo/sign.conf`. Every initramfs rebuild runs
   `ivo update`. Failure prints a boxed error and exits non-zero, so
   pacman shows the hook failed.

## Requirements

Always:

- `make`
- `nasm`
- `binutils` (`ld`, `objcopy`)
- `x86_64-w64-mingw32-gcc`
- A C compiler for the host tools (`cc`)
- `libm` (for `ivo-build`, from `stb_truetype`)

By feature:

| Feature | Extra tools |
|---|---|
| `SECURE_BOOT=1` | `sbctl` |
| TPM enrollment | `swtpm`, `tpm2-tools` |
| QEMU testing | `qemu-system-x86_64`, OVMF |
| Live ISO boot prep | `xorriso` or loopback mount |
| Enrolling keys in OVMF | `virt-fw-vars` or live-guest efivarfs |

Target: x86_64 UEFI. No BIOS, AArch64, 32-bit UEFI.

## License

GPLv3. See [LICENSE](LICENSE).