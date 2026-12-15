# Original IronKey (USB 1953:1001, firmware rev 1.xx): unlock protocol

Source: the i386 Linux unlocker on the drive's CD (`linux/ironkey`, "version 40151, compiled Nov 30 2010", stripped, OpenSSL 0.9.8e-fips linked statically). All of this comes from static disassembly with radare2. No command was sent to the device.

Confidence legend: **H** = read directly from code; **M** = inferred from data flow; **U** = unverified assumption.

## 0. Target LUN and protocol generation

- **Target LUN: the "Secure Drive" disk** (`/dev/sdX`, or its `/dev/sgN`). The vendor binary walks `/sys/block` and issues SG_IO on the hdd block node. This was confirmed on real hardware (an x86_64 Linux host without the `sr` CD-ROM driver, where `--status` printed "locked" and `--readonly` unlocked). **H** (hardware). An earlier strace under qemu showed it opening `/dev/sr0`; that was the `sr` probing path, not the command target.
- Generation check `fcn.0805b410`: if sysfs `device/rev` starts with `"2."`, the device uses the new protocol. Otherwise standard INQUIRY (0x12, 96 bytes) is used: rev bytes `[32]='1'` and `[33]='.'` give **0x1001 (old)**. This drive reports rev `1.00`, so it is old. **H**
- `fcn.08059e9f` sets the device-struct protocol bytes. For old firmware: `+0x79c=0`, and the class bytes are `+0x79d=E0`, `+0x79e=E1`, `+0x79f=E2`, `+0x7a0=E3`, `+0x7bc=EF`. For new firmware (S200, what meikster implements) the classes are 0x00..0x1F and `+0x79c=1`. **H**

## 1. Generic command sender `fcn.0805bf18`

- The caller builds a CDB of at most 14 bytes: `[0]=0x20`, `[1]=class`, `[2]=op`, …. The CDB is always sent as 16 bytes: cmd_len 16, mx_sb_len 16, timeout 20000 ms. **H**
- Encryption decision (`0x805bf5f..0x805bfeb`):
  - If `[0]==0x20`, class is in `E0..EF`, class ≠ `E3`, and `+0x141==0`:
    - the CDB is sealed when the session is encrypted (`+0x13e`);
    - the data phase is encrypted too, **unless op ∈ {0x26, 0x2B, 0x14 (old only)}**. For those ops only the data phase stays in clear.
  - Otherwise nothing is encrypted. **H**
- Sealing (`fcn.0805be72`):
  1. CRC-16 is computed over bytes 0..13 (reflected poly 0x8408, init 0; CRC-16/KERMIT, `fcn.0805b33f`).
  2. `[14]=crc>>8`, `[15]=crc&0xFF`.
  3. Bytes 2..15 are AES-CTR'd. **H**
- Old protocol only (`0x805c02b`): after sealing, `[0]` is rewritten **0x20 → 0x21**. This requires `(class & 0xE0)==0xE0`. **H**
  - This is why meikster's `20 03 20 …` got sense ASC 0x20 (invalid opcode).
- Data direction:
  - TO: the data is CTR-encrypted (when enabled) and sent.
  - FROM: the reply is CTR-decrypted over the *transferred* length only (`dxfer_len - resid`).
  - A FROM transfer with length 0 means no data phase (`SG_DXFER_NONE`). **H**
- Failure means the ioctl failed or `sb_len_wr != 0`. On failure the sense key, ASC and ASCQ are kept at `+0x658..65a`. **H**
- AES-CTR is OpenSSL `AES_ctr128_encrypt`, one stream shared by CDBs and data (`key +0x20`, `ivec +0x118`, `ecount +0x128`, `num +0x114`). The counter is a 128-bit big-endian increment (`fcn.0805cda0`). **H**

## 2. Sequence

These steps match vendor `main` `0x804ef72..0x804f4f8`. Only step 13 involves the password.

| # | CDB (before the 0x20→0x21 rewrite) | Dir / len | Enc | Meaning | Source |
|---|---|---|---|---|---|
| 1 | `20 E3 2C 00` | FROM 14 | no | fw = `r[3]<<8 \| r[2]` (stored at +0x146) | `fcn.08052fae` **H** |
| 2 | `20 E0 24 01` | FROM 512 | no (no session) | config = LE word at offset 313; abort if the word at 327 is `FFFF` or `(cfg & ~0x3F) != 0`; bit 0 = enterprise | `fcn.08050da6`, `fcn.0804d641`, main `0x804ef7c` **H** |
| 3 | `20 E3 20 00 02 00` | FROM 2 | no | session open, `sess = r[0..1]`. Retried every 250 ms for 5 s, then once with byte 4 = `03`. Sets AES-**128** key `00 01 … 0F`, IV = 0 | `fcn.08059a71` (bits = 0x80 when +0x79c==0, `0x8059b75`), `fcn.08059c84` **H** |
| 4 | `20 E3 20 03 s0 s1 00` | none | no | commit → encryption on, CTR position reset (retry byte 1 after a 5 s timeout) | `fcn.08058fc0` **H** |
| 5 | `20 E0 0A` | FROM 31 | yes | needs >13 bytes and `r[2]==0`; `mode = r[4]<<8 \| r[5]`; **skip step 6 if mode == 1** | `fcn.08053db8`, `fcn.08059939` **H** |
| 6a | `20 E0 2A` + chunked read of 512 bytes | FROM 4, … | yes | device-key blob: RSA_public_decrypt(PKCS#1 type-1 check) with CA#1, else CA#2 (both 4096-bit, embedded). If word0 ≠ 0: TLV at +14 with length = LE word at +4. Otherwise fall back to 7a | `fcn.08056216`, `fcn.0805617b`, `fcn.08056308` **H** |
| 6b | fw ≤ 0x113 ("v1"): `20 E0 2E 00 00 00 s0` TO 32 (r1); `20 E0 2E 00 01 00 s0` FROM 32 (r2); `20 E0 2E 00 02 00 s0` none + bulk write of RSA(r3, 32 bytes) | | yes | material = SHA-256(r1‖r2‖r3) | `fcn.080592f6` `0x8059479..0x8059818` **H** (the digest is EVP_MD NID 672 = sha256) |
| 6b' | fw > 0x113 ("v2"): `20 E0 2E 00 03 00 s0` none + bulk write of RSA(R, 64 bytes) | | yes | material = R[0..31] | `fcn.080592f6` `0x80595f7` **H** |
| 6c | — | | | new AES-**128** key = mat[0..15], counter = mat[16..21] ‖ 0×10, position 0 | `fcn.08059939` `0x80599fb..0x8059a4a` **H** |
| 7 | `20 E0 25 00` | FROM 2 | yes | initialized = `r[0] != 0` | `fcn.0805471f` **H** |
| 8 | `20 E0 2D` | FROM 2 | yes | unlocked = `r[0] != 0` | `fcn.080529ef` **H** |
| 9 | `20 E0 30` | FROM 4 | yes | attempts left = `r[3]<<8 \| r[2]` (0xFF means unknown) | `fcn.08050ab2` **H** |
| 7a | `20 E0 0B 06 01` | FROM 4 (needs `r[2]==0`) + chunked read of 270 bytes | yes | unlock key: TLV, type 2 = e, type 1 = n (len 0xFF → 16-bit BE length follows) | `fcn.08053b12`, `fcn.080526d0` **H** |
| 10 | `20 E0 0D 08 01` | FROM 8 (exactly 8) | yes | nonce | `fcn.08054b74` **H** |
| 11 | — | | | ct = RSA-2048 PKCS#1 v1.5 (SHA-256(pw[0 .. len & 0xFF]) ‖ nonce) = 256 bytes | `fcn.0805acbf` `0x805af8a`, `0x805b081` **H** |
| 12 | chunked if fw ∈ [0x100, 0x131] or fw ≤ 0x0F: `20 E0 0F 06 01 00 10 fh fl FD\|FE` + ≤64 bytes TO each (FE = last). Otherwise one 14-byte CDB `20 E0 0F 06 01 00 10 fh fl FE ro 00 00 00` + 256 bytes TO | TO | yes | send password. Flags: 0 = normal, `0xFFFA` = `--readonly` (ro=1), `0xFFF8` = `--boot` | `fcn.0805aa9a`, `fcn.08055144`, `fcn.0805516f`, `fcn.0804d8e7` `0x804d9e8` **H** |
| 13 | `20 E0 2D` | FROM 2 | yes | success when unlocked; otherwise query step 9 | `fcn.0804d8e7` **H** |

## 3. Chunked read and bulk write (old protocol)

- **Chunked read** (`fcn.08055a5d`):
  - Loop: `n = min(rem, 60)`; send `20 E0 02 n` FROM `rem > 64 ? 64 : rem + 4`.
  - The payload is `reply[4..]`, of size `transferred - 4`. Stop when that size is 0.
  - Then send the terminator `20 E0 02 00`, FROM 4.
  - **H**
- **Bulk write** (`fcn.08055d9b`, used for RSA ciphertexts):
  - While more than 8 bytes remain: `20 E1 d0..d7`.
  - Then `20 E2 n d0..d(n-1)` with `n ≤ 7`.
  - Then `20 E2 00`.
  - Each command has a FROM-4 data phase (`+0x770` is never set). The data bytes sit in the CDB. Because `cdb[2]` is a data byte, the exempt-op rule can randomly apply to an E1 chunk. In that case the CDB is still sealed but its 4-byte reply does not consume keystream. This port reproduces that.
  - **H**

## 4. Error and attempt reporting

- Unlock-send sense, as `key/ASC/ASCQ` at `+0x658`:
  - `09/98/42` → IK error `0xe801005e`
  - `09/98/2E` → `0xe8010057`
  - anything else → `0xe8010024`
  - The meaning of each code is **U**. Probably bad password / locked out.
- After a failure the vendor client queries step 9 and prints "%d more attempts…". When no attempt-count response comes back, the text tells the user to **unplug and replug** (`0x804dcea`). **H**
- The vendor client asks for confirmation on the final attempt. This port refuses to try when 1 or fewer attempts remain.

## 5. Uncertain or not ported

- **U:** device behaviour when one process's encrypted session is still open and the next process starts with the plaintext config query. The vendor client does exactly this and works on hardware, so the port copies it.
- **U:** the `IKUserPrefs` box (`fcn.0804fa68`) can make the vendor client default to the read-only flag (policy byte +0x3e). The port uses flags 0 unless `--readonly` is given.
- **U:** the vendor TLV walker skips long (0xFF-length) entries with an 8-bit length bug. The port uses a correct walker. The results are identical whenever the vendor walker succeeds.
- The port additionally validates every reply length and rejects a device key that is not RSA-2048 with a small non-zero exponent; the vendor client trusts whatever the drive returns.
- Not ported: initialization, change password, lock (`fcn.0805a342`), enterprise login policy (config bit 3).
- **M:** the readonly unlock confirmed on hardware means that whole sequence (steps 1–13 with flags `0xFFFA`) works with the vendor binary on this exact drive. Which fw branch the drive takes is unknown until `--status` prints the firmware word.
