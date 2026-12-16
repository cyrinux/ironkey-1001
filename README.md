# ironkey-1001

Native Linux unlocker for the **original IronKey Basic / Personal** encrypted
USB drives, the 2009–2011 models sold by IronKey Inc. before Kingston and
Imation. Runs on any CPU (amd64, arm64, …).

The vendor's Linux unlocker is a 32-bit x86 binary from 2010. It does not run
on ARM machines (Apple Silicon/Asahi, Raspberry Pi…), and it does not run
under `qemu-i386` either, because qemu-user does not translate the `SG_IO`
ioctl it needs. This is a port of its protocol to portable C.

## Supported drives

| | |
|---|---|
| USB ID | `1953:1001` (vendor "IronKey") |
| SCSI units | `IronKey CD-ROM` + `IronKey Secure Drive` |
| Firmware | rev `1.xx`; both key-refresh variants (fw word ≤ `0x113` and > `0x113`) and both password-send layouts are implemented |
| Tested on hardware | fw word `0x0139`, aarch64 (Asahi Linux): `--status` and `--unlock --readonly` |

Check yours with `lsusb` (or `cat /sys/bus/usb/devices/*/idProduct`) and
`lsblk -o NAME,VENDOR,MODEL`.

**Not supported:**
- Kingston IronKey drives (USB vendor `0951`): see
  [triangulatedas/ironkey](https://github.com/triangulatedas/ironkey) or
  [wltechblog/ironkey-unlocker](https://github.com/wltechblog/ironkey-unlocker).
- IronKey S200 (`1953:0202`): see
  [meikster/ironkey-linux](https://github.com/meikster/ironkey-linux).
- Enterprise login policy, initialising a drive, changing the password and
  locking. To lock, eject or unplug the drive.

## ⚠️ Read this first

These drives **erase themselves for good after too many wrong passwords**
(10 on this generation). The drive used for testing reports its remaining
attempts as "unknown" (`0xFF`), so the tool cannot always warn you before the
last one.

- Always run `--status` first. It does the whole handshake but **never sends a
  password**.
- If an unlock is rejected, stop and check the password before trying again.
- If your data matters, consider unlocking once with the vendor tool on an x86
  machine and taking an image first (`dd if=/dev/sdX of=ironkey.img`).

## Usage

Root is needed: the drive's vendor SCSI commands require `CAP_SYS_RAWIO`.

```sh
sudo ironkey1001 --status -v              # handshake, state, attempts; no password sent
sudo ironkey1001 --unlock --readonly      # unlock read-only (recommended for recovery)
sudo ironkey1001 --unlock                 # unlock read-write
```

`--device /dev/sdX` (or `--device=/dev/sdX`) picks a drive when several are
connected. `--password-stdin` reads the password from stdin; the protocol
uses a one-byte length, so passwords are limited to 255 bytes and empty or
longer input is rejected rather than silently truncated. The password is
never accepted as a command-line argument (it would be visible in `ps`).
`ironkey1001 --selftest` runs the protocol against a simulated drive, with no
hardware.

If the volume still shows 0 B after unlocking:
`echo 1 | sudo tee /sys/block/sdX/device/rescan`.

## Rust port

A Rust port of the tool (same protocol, same CLI and self-test) lives in
[`rust/`](rust/). It links against OpenSSL 3 like the C version and is built
with Cargo:

```sh
cd rust
cargo build --release && ./target/release/ironkey1001 --selftest
```

`--status`, `--unlock [--readonly] [--password-stdin]`, `--device` and
`--selftest` work the same way as the C binary. The Rust version is also a
Nix package (`ironkey-1001-rust` in the flake).

## Install

**Prebuilt static binaries** (amd64, arm64) are attached to each
[release](https://github.com/cyrinux/ironkey-1001/releases).

**From source** (needs OpenSSL 3.x headers; no deprecated RSA/SHA APIs used):

```sh
make && make check && sudo make install
```

**Nix:**

```sh
nix run github:cyrinux/ironkey-1001 -- --status
```

or as an overlay in a NixOS / home-manager flake:

```nix
inputs.ironkey-1001.url = "github:cyrinux/ironkey-1001";
# ...
nixpkgs.overlays = [ inputs.ironkey-1001.overlays.default ];
environment.systemPackages = [ pkgs.ironkey-1001 ];
```

## How it works

[PROTOCOL.md](PROTOCOL.md) documents the protocol, recovered by static analysis
of the vendor's 2010 Linux unlocker (radare2, then cross-checked with Ghidra).
In short, the tool:
1. opens a session and sets up an AES-CTR secure channel;
2. refreshes the session key with RSA;
3. sends SHA-256(password) ‖ nonce, encrypted with RSA-2048 to the
   drive's unlock key (the device-key blob is verified against the embedded
   IronKey CA keys before any key material is sent).

## Credits and licence

GPL-2.0-only. The SCSI transport and CRC/AES-CTR helpers (`src/scsi.c`,
`src/utils.c`) come from
[meikster/ironkey-linux](https://github.com/meikster/ironkey-linux) (GPL-2.0).
IronKey is a trademark of its owner. This project is not affiliated with
IronKey, Imation or Kingston.
