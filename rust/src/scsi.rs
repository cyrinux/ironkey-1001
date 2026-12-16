//! SG_IO transport (INQUIRY), CRC-CCITT-16 and the streaming AES-CTR
//! keystream shared by sealed CDBs and data phases.

use std::os::unix::io::RawFd;

use libc::{c_int, c_uchar, c_uint, c_ulong, c_void, ioctl};

use crate::cleanse;
use openssl_sys::EVP_CIPHER_CTX;
use crate::ffi::{aes_128_ecb, aes_192_ecb, aes_256_ecb, cipher_ctx_free, cipher_ctx_new,
                 cipher_ctx_set_padding, encrypt_init_ex, encrypt_update};

/// SG_IO ioctl request number (`SG_IO` in <scsi/sg.h>).
const SG_IO: c_ulong = 0x2285;

/// SCSI direction flags from <scsi/sg.h>.
pub const SCSI_DIR_NONE: c_int = -1;
pub const SCSI_DIR_TO: c_int = -2;
pub const SCSI_DIR_FROM: c_int = -3;

const SCSI_CDB_LEN: usize = 16;
const SCSI_SB_LEN: usize = 32;
const SCSI_TIMEOUT_MS: c_int = 20000;

/// Upper bound on one SG_IO data transfer (the 512-byte config blob is
/// the protocol's largest payload).
pub const IK_XFER_MAX: usize = 1024;

/// `sg_io_hdr_t` from <scsi/sg.h> (Linux generic SCSI header).
#[repr(C)]
struct SgIoHdr {
    interface_id: c_int,
    dxfer_direction: c_int,
    cmd_len: c_uchar,
    mx_sb_len: c_uchar,
    iovec_count: u16,
    dxfer_len: c_uint,
    dxferp: *mut c_void,
    cmdp: *const c_uchar,
    sbp: *mut c_uchar,
    timeout: c_uint,
    flags: c_uint,
    pack_id: c_int,
    usr_ptr: *mut c_void,
    status: c_uchar,
    masked_status: c_uchar,
    msg_status: c_uchar,
    sb_len_wr: c_uchar,
    host_status: u16,
    driver_status: u16,
    resid: c_int,
    duration: c_uint,
    info: c_uint,
}

impl SgIoHdr {
    fn new() -> Self {
        SgIoHdr {
            interface_id: 'S' as c_int,
            dxfer_direction: SCSI_DIR_NONE,
            cmd_len: 0,
            mx_sb_len: 0,
            iovec_count: 0,
            dxfer_len: 0,
            dxferp: std::ptr::null_mut(),
            cmdp: std::ptr::null(),
            sbp: std::ptr::null_mut(),
            timeout: 0,
            flags: 0,
            pack_id: 0,
            usr_ptr: std::ptr::null_mut(),
            status: 0,
            masked_status: 0,
            msg_status: 0,
            sb_len_wr: 0,
            host_status: 0,
            driver_status: 0,
            resid: 0,
            duration: 0,
            info: 0,
        }
    }
}

/// Run one SG_IO command on a block/char device node. This is also the
/// transport hook the simulated device implements in the self-test.
pub type XferFn = fn(*mut (), c_int, &[u8; 16], &mut [u8], &mut usize,
                    &mut [u8; 32], &mut usize) -> i32;

/// Real SG_IO transport. Mirrors `sg_xfer` in ik1001_xport.c.
pub fn sg_xfer(fd: &mut RawFd, dir: c_int, cdb: &[u8; 16], buf: &mut [u8],
               got: &mut usize, sense: &mut [u8; 32],
               sense_len: &mut usize) -> i32 {
    let len = buf.len();
    if len > IK_XFER_MAX {
        return -1;
    }
    let mut h = SgIoHdr::new();
    h.dxfer_direction = SCSI_DIR_NONE;
    if len != 0 && dir == SCSI_DIR_TO {
        h.dxfer_direction = SCSI_DIR_TO;
    } else if len != 0 && dir == SCSI_DIR_FROM {
        h.dxfer_direction = SCSI_DIR_FROM;
    }
    h.cmd_len = SCSI_CDB_LEN as c_uchar;
    h.mx_sb_len = 16;
    h.dxfer_len = len as c_uint;
    h.dxferp = if len != 0 { buf.as_mut_ptr() as *mut c_void }
               else { std::ptr::null_mut() };
    h.cmdp = cdb.as_ptr();
    h.sbp = sense.as_mut_ptr();
    h.timeout = SCSI_TIMEOUT_MS as c_uint;
    let r = unsafe { ioctl(*fd, SG_IO, &mut h as *mut SgIoHdr) };
    if r < 0 {
        return -1;
    }
    *sense_len = if h.sb_len_wr > 16 { 16 } else { h.sb_len_wr as usize };
    // A reply can come back short (resid); a buggy or malicious device can
    // also report a resid larger than the buffer: clamp both ends.
    if dir == SCSI_DIR_FROM && len != 0 {
        *got = if h.resid > 0 {
            len.saturating_sub(h.resid as usize)
        } else {
            len
        };
    } else {
        *got = len;
    }
    if h.sb_len_wr > 0 || h.status != 0 || h.host_status != 0 {
        return 1;
    }
    0
}

/// Standard INQUIRY (0x12, 96 bytes). Returns Ok(()) or an error code.
pub fn scsi_inquiry(fd: RawFd, out: &mut [u8; 96]) -> i32 {
    let mut cdb = [0u8; SCSI_CDB_LEN];
    cdb[0] = 0x12;
    cdb[4] = 0x60;
    let mut sb = [0u8; SCSI_SB_LEN];
    let mut hdr = SgIoHdr::new();
    hdr.dxfer_direction = SCSI_DIR_FROM;
    hdr.cmd_len = 6;
    hdr.mx_sb_len = SCSI_SB_LEN as c_uchar;
    hdr.dxfer_len = out.len() as c_uint;
    hdr.dxferp = out.as_mut_ptr() as *mut c_void;
    hdr.cmdp = cdb.as_ptr();
    hdr.sbp = sb.as_mut_ptr();
    hdr.timeout = 5000;
    let r = unsafe { ioctl(fd, SG_IO, &mut hdr as *mut SgIoHdr) };
    if r < 0 {
        return -1;
    }
    if hdr.status != 0 || hdr.host_status != 0 || hdr.sb_len_wr > 0 {
        return 1;
    }
    0
}

// ── AES-CTR streaming context ─────────────────────────────────────

/// One streaming AES-CTR context with a keystream shared by CDBs and data
/// (port of t_ctr_ctx / ctr_step). The counter is a 128-bit big-endian
/// increment; the position wraps every 16 bytes.
pub struct CtrCtx {
    cipher: *mut EVP_CIPHER_CTX,
    ctr: [u8; 16],
    ks: [u8; 16],
    ks_pos: usize,
    ready: bool,
}

impl CtrCtx {
    pub fn new() -> Self {
        CtrCtx { cipher: std::ptr::null_mut(), ctr: [0; 16], ks: [0; 16],
                 ks_pos: 0, ready: false }
    }

    /// Set the AES key (16/24/32 bytes). Equivalent to `ctr_set_key`.
    pub fn set_key(&mut self, key: &[u8]) -> bool {
        let alg = match key.len() {
            16 => unsafe { aes_128_ecb() },
            24 => unsafe { aes_192_ecb() },
            32 => unsafe { aes_256_ecb() },
            _ => return false,
        };
        self.free();
        let ctx = unsafe { cipher_ctx_new() };
        if ctx.is_null() {
            return false;
        }
        self.cipher = ctx;
        if !unsafe { encrypt_init_ex(ctx, alg, key) }
            || !unsafe { cipher_ctx_set_padding(ctx, 0) }
        {
            return false;
        }
        self.ctr = [0; 16];
        self.ks = [0; 16];
        self.ks_pos = 0;
        self.ready = true;
        true
    }

    pub fn set_counter(&mut self, counter: &[u8; 16]) {
        self.ctr = *counter;
    }

    pub fn reset_position(&mut self) {
        self.ks_pos = 0;
    }

    /// XOR n bytes of `input` with the keystream into `out`.
    /// `out` may alias `input` (the slices must be same length/offset).
    pub fn step(&mut self, out: &mut [u8], input: &[u8]) {
        debug_assert_eq!(out.len(), input.len());
        let n = out.len();
        let mut off = 0usize;
        while off < n {
            let chunk = (n - off).min(16 * 64);
            let mut whole = 0usize;
            if self.ks_pos == 0 && self.ready && !self.cipher.is_null() {
                whole = (chunk / 16) * 16;
                if whole != 0 {
                    let mut ctrs = [0u8; 16 * 64];
                    let mut blk = [0u8; 16 * 64];
                    ctrs[..16].copy_from_slice(&self.ctr);
                    for start in (16..whole).step_by(16) {
                        incr(&mut self.ctr);
                        ctrs[start..start + 16].copy_from_slice(&self.ctr);
                    }
                    let mut outl: c_int = 0;
                    let ok = unsafe {
                        encrypt_update(self.cipher, blk.as_mut_ptr(), &mut outl,
                                       ctrs.as_ptr(), whole as c_int) == 1
                            && outl as usize == whole
                    };
                    if ok {
                        for i in 0..whole {
                            out[off + i] = input[off + i] ^ blk[i];
                        }
                        // ctr now holds the last block used; advance once so
                        // the next block starts at the following counter.
                        incr(&mut self.ctr);
                    } else {
                        whole = 0;
                    }
                    cleanse(&mut ctrs);
                    cleanse(&mut blk);
                }
            }
            for i in whole..chunk {
                if self.ks_pos == 0 {
                    if !self.regen_block() {
                        self.ks[0] = 0;
                    }
                    self.ks_pos = 1;
                    out[off + i] = input[off + i] ^ self.ks[0];
                } else {
                    out[off + i] = input[off + i] ^ self.ks[self.ks_pos];
                    self.ks_pos = (self.ks_pos + 1) & 0x0F;
                }
            }
            off += chunk;
        }
    }

    fn regen_block(&mut self) -> bool {
        if !self.ready || self.cipher.is_null() {
            return false;
        }
        let mut outl: c_int = 0;
        let ok = unsafe {
            encrypt_update(self.cipher, self.ks.as_mut_ptr(), &mut outl,
                           self.ctr.as_ptr(), 16) == 1
                && outl == 16
        };
        if ok {
            incr(&mut self.ctr);
        }
        ok
    }

    fn free(&mut self) {
        if !self.cipher.is_null() {
            unsafe { cipher_ctx_free(self.cipher) };
            self.cipher = std::ptr::null_mut();
        }
        cleanse(&mut self.ctr);
        cleanse(&mut self.ks);
        self.ks_pos = 0;
        self.ready = false;
    }
}

impl Drop for CtrCtx {
    fn drop(&mut self) {
        self.free();
    }
}

/// 128-bit big-endian counter increment.
fn incr(ctr: &mut [u8; 16]) {
    for b in ctr.iter_mut().rev() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            return;
        }
    }
}

// ── CRC-CCITT-16 (reversed poly 0x8408, init 0) ───────────────────

/// Table-driven CRC-CCITT-16: same reflected polynomial as the vendor's
/// bitwise routine (fcn.0805b33f), ~8x faster per byte.
pub fn crc_ccitt16(data: &[u8]) -> u16 {
    const TABLE: [u16; 256] = build_table();
    let mut crc: u16 = 0;
    for &b in data {
        crc = (crc >> 8) ^ TABLE[((crc ^ b as u16) & 0xFF) as usize];
    }
    crc
}

const fn build_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc: u16 = 0;
        let mut b = i as u8;
        let mut k = 0;
        while k < 8 {
            crc = if (b ^ crc as u8) & 1 != 0 {
                (crc >> 1) ^ 0x8408
            } else {
                crc >> 1
            };
            b >>= 1;
            k += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}
