//! Original IronKey (USB 1953:1001, firmware rev "1.xx") unlock protocol,
//! ported from the hardware-tested C tool and the vendor's 2010 i386 Linux
//! unlocker. All vendor commands go to the "Secure Drive" LUN: opcode 0x20
//! with a class byte 0xE0..0xEF, rewritten to 0x21 on the wire.

use crate::cleanse;
use crate::scsi::{crc_ccitt16, CtrCtx, XferFn, IK_XFER_MAX};

pub const IK_OP: u8 = 0x20;
pub const IK_OP_WIRE: u8 = 0x21;
pub const IK_CLS_BASE: u8 = 0xE0;
pub const IK_CLS_BULK8: u8 = 0xE1;
pub const IK_CLS_BULKN: u8 = 0xE2;
pub const IK_CLS_SESS: u8 = 0xE3;
pub const IK_CLS_MAX: u8 = 0xEF;

pub const IK_CDB_MAX: usize = 14;

pub const IK_DIR_NONE: i32 = 0;
pub const IK_DIR_TO: i32 = 1;
pub const IK_DIR_FROM: i32 = 2;

/// Firmware-version gates (word from CDB 20 E3 2C).
pub const IK_FW_REFRESH_V2_MIN: u16 = 0x114;

pub const IK_FLAGS_READONLY: u16 = 0xFFFA;

static BOOTSTRAP_KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7,
                                  8, 9, 10, 11, 12, 13, 14, 15];

/// Upper bound on chunked reads (the largest blob is 512 bytes).
const IK_CHUNK_MAX: usize = 64;
const IK_CHUNK_READ_MAX: usize = 4096;

/// Device state for one open secure channel.
pub struct Ik {
    pub fd: i32,
    pub path: String,
    pub xfer: Option<XferFn>,
    pub xfer_ctx: *mut (),
    pub fw: u16,
    pub sess: [u8; 2],
    pub enc_on: bool,
    pub ctr: CtrCtx,
    pub sense_key: u8,
    pub asc: u8,
    pub ascq: u8,
}

impl Ik {
    pub fn init() -> Self {
        Ik {
            fd: -1,
            path: String::new(),
            xfer: None,
            xfer_ctx: std::ptr::null_mut(),
            fw: 0,
            sess: [0; 2],
            enc_on: false,
            ctr: CtrCtx::new(),
            sense_key: 0,
            asc: 0,
            ascq: 0,
        }
    }

    /// Release the fd and wipe session/key state. Equivalent to `ik_dispose`.
    pub fn dispose(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
            self.fd = -1;
        }
        cleanse(&mut self.sess);
        self.enc_on = false;
        // CtrCtx's Drop cleanses its key material.
    }
}

impl Drop for Ik {
    fn drop(&mut self) {
        self.dispose();
    }
}

/// The state produced by bring-up + state queries.
#[derive(Clone, Copy, Default)]
pub struct IkState {
    pub config: u16,
    pub info_mode: u16,
    pub initialized: bool,
    pub unlocked: bool,
    pub attempts: i32,
}

impl IkState {
    pub fn new() -> Self {
        IkState { attempts: -1, ..Default::default() }
    }
}

pub fn ik_cdb_is_exempt(op: u8) -> bool {
    op == 0x26 || op == 0x14 || op == 0x2B
}

pub fn ik_unlock_is_chunked(fw: u16) -> bool {
    (0x100..=0x113).contains(&fw) || (0x114..=0x131).contains(&fw) || fw <= 0x0F
}

fn classify(k: &Ik, cdb: &[u8; 16]) -> (bool, bool) {
    if cdb[0] != IK_OP || cdb[1] < IK_CLS_BASE || cdb[1] > IK_CLS_MAX
        || cdb[1] == IK_CLS_SESS
    {
        return (false, false);
    }
    let enc_cdb = k.enc_on;
    let enc_data = if ik_cdb_is_exempt(cdb[2]) { false } else { k.enc_on };
    (enc_cdb, enc_data)
}

fn seal_cdb(k: &mut Ik, cdb: &mut [u8; 16]) {
    let crc = crc_ccitt16(&cdb[..14]);
    cdb[14] = (crc >> 8) as u8;
    cdb[15] = (crc & 0xFF) as u8;
    let mut tmp: [u8; 14] = cdb[2..16].try_into().unwrap();
    k.ctr.step(&mut cdb[2..16], &tmp);
    cleanse(&mut tmp);
}

fn finish(k: &mut Ik, r: i32, sense: &[u8; 32], sl: usize) -> i32 {
    k.sense_key = 0;
    k.asc = 0;
    k.ascq = 0;
    // Fixed-format sense data only: response code 0x70. Descriptor format
    // (0x73) has a different layout and is not decoded.
    if sl >= 14 && sense[0] == 0x70 {
        k.sense_key = sense[2] & 0x0F;
        k.asc = sense[12];
        k.ascq = sense[13];
    }
    if crate::g_ik_verbose() && r != 0 {
        eprintln!("  -> failed (r={} sense {:x}/{:02x}/{:02x})", r,
                  k.sense_key, k.asc, k.ascq);
    }
    r
}

/// Generic vendor command sender (fcn.0805bf18).
/// `dir`: IK_DIR_*; `len` is the data-phase length; `data` receives FROM data
/// or provides TO data. Returns 0 on success, non-zero on error; `got` is
/// the number of bytes moved (0 on failure).
pub fn ik_cmd(k: &mut Ik, cdb_in: &[u8], dir: i32, data: &mut [u8], len: usize,
              got: &mut usize) -> i32 {
    if cdb_in.is_empty() || cdb_in.len() > IK_CDB_MAX {
        return -1;
    }
    if len > IK_XFER_MAX || len > data.len() {
        return -1;
    }
    if dir == IK_DIR_NONE && len != 0 {
        return -1;
    }
    if dir != IK_DIR_NONE && dir != IK_DIR_TO && dir != IK_DIR_FROM {
        return -1;
    }
    let mut cdb = [0u8; 16];
    cdb[..cdb_in.len()].copy_from_slice(cdb_in);
    if crate::g_ik_verbose() {
        let n = cdb_in.len().min(10);
        eprint!("  cdb");
        for b in &cdb[..n] { eprint!(" {:02x}", b); }
        eprintln!();
    }
    let (enc_cdb, enc_data) = classify(k, &cdb);
    if enc_cdb {
        seal_cdb(k, &mut cdb);
    }
    if cdb[0] == IK_OP {
        if cdb[1] & IK_CLS_BASE != IK_CLS_BASE {
            return -1;
        }
        cdb[0] = IK_OP_WIRE;
    }
    let mut tmp = vec![0u8; if len != 0 { len } else { 1 }];
    if dir == IK_DIR_TO && len != 0 {
        tmp[..len].copy_from_slice(&data[..len]);
        if enc_data {
            let src = tmp[..len].to_vec();
            k.ctr.step(&mut tmp[..len], &src);
        }
    } else if len != 0 {
        tmp[..len].fill(0xFF);
    }
    let mut n = 0usize;
    let mut sl = 0usize;
    let mut sense = [0u8; 32];
    let xfer = k.xfer.expect("transport not set");
    let r = xfer(k.xfer_ctx, dir, &cdb, &mut tmp[..len], &mut n, &mut sense, &mut sl);
    // Defensive clamp on whatever the transport reports.
    if n > len {
        n = 0;
    }
    if r == 0 && dir == IK_DIR_FROM && len != 0 {
        if enc_data && n != 0 {
            let src = tmp[..n].to_vec();
            k.ctr.step(&mut data[..n], &src);
        } else {
            data[..n].copy_from_slice(&tmp[..n]);
        }
        if crate::g_ik_verbose() {
            let m = n.min(16);
            eprint!("  rx ");
            for b in &data[..m] { eprint!(" {:02x}", b); }
            eprintln!();
        }
    }
    *got = if r == 0 { n } else { 0 };
    // tmp holds decrypted protocol data and, for password sends, the
    // encrypted password; wipe it before handing it back.
    cleanse(&mut tmp);
    finish(k, r, &sense, sl)
}

// ── individual commands (ik1001_proto.c) ─────────────────────────

/// fcn.08052fae: 20 E3 2C 00, FROM 14, fw = r[3]<<8 | r[2].
pub fn ik_fwver(k: &mut Ik) -> Option<u16> {
    let cdb = [IK_OP, IK_CLS_SESS, 0x2C, 0x00];
    let mut r = [0u8; 14];
    let mut got = 0;
    if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 14, &mut got) != 0 || got < 4 {
        return None;
    }
    let fw = ((r[3] as u16) << 8) | r[2] as u16;
    k.fw = fw;
    Some(fw)
}

/// fcn.08050da6 + fcn.0804d641: 20 E0 24 01, FROM 512, no session.
pub fn ik_config(k: &mut Ik) -> Option<u16> {
    let cdb = [IK_OP, IK_CLS_BASE, 0x24, 0x01];
    let mut r = [0u8; 512];
    let mut got = 0;
    if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 512, &mut got) != 0 {
        return None;
    }
    // Need the config word at 313 and the sentinel word at 327. A short
    // reply must not be read past its delivered bytes.
    if got < 329 || (r[327] as u16 | (r[328] as u16) << 8) == 0xFFFF {
        return None;
    }
    Some(r[313] as u16 | (r[314] as u16) << 8)
}

fn open_once(k: &mut Ik, flag: u8) -> bool {
    let cdb = [IK_OP, IK_CLS_SESS, 0x20, 0x00, flag, 0x00];
    let mut r = [0u8; 2];
    let mut got = 0;
    if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 2, &mut got) != 0 || got < 2 {
        return false;
    }
    k.sess[0] = r[0];
    k.sess[1] = r[1];
    if !k.ctr.set_key(&BOOTSTRAP_KEY) {
        return false;
    }
    k.enc_on = false;
    true
}

/// fcn.08059c84: poll flag 0x02 for 5 s (250 ms steps), then flag 0x03.
pub fn ik_session_open(k: &mut Ik) -> bool {
    let end = now_s() + 5.0;
    while !open_once(k, 0x02) {
        if now_s() >= end {
            return open_once(k, 0x03);
        }
        sleep_ms(250);
    }
    true
}

fn commit_once(k: &mut Ik, retry: u8) -> bool {
    let cdb = [IK_OP, IK_CLS_SESS, 0x20, 0x03, k.sess[0], k.sess[1], retry];
    let mut dummy = [0u8; 1];
    let mut got = 0;
    if ik_cmd(k, &cdb, IK_DIR_NONE, &mut dummy, 0, &mut got) != 0 {
        return false;
    }
    k.enc_on = true;
    k.ctr.reset_position();
    true
}

/// fcn.08058fc0: 20 E3 20 03 s0 s1 retry -> encryption on.
pub fn ik_session_commit(k: &mut Ik) -> bool {
    let end = now_s() + 5.0;
    while !commit_once(k, 0) {
        if now_s() >= end {
            return commit_once(k, 1);
        }
        sleep_ms(250);
    }
    true
}

/// fcn.08053db8: 20 E0 0A, FROM 31; r[2]==0, mode = r[4]<<8 | r[5].
pub fn ik_info(k: &mut Ik) -> Option<u16> {
    let cdb = [IK_OP, IK_CLS_BASE, 0x0A];
    let mut r = [0u8; 31];
    let mut got = 0;
    if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 31, &mut got) != 0
        || got <= 13 || r[2] != 0
    {
        return None;
    }
    Some(((r[4] as u16) << 8) | r[5] as u16)
}

/// fcn.08055a5d: 20 E0 02 n (n<=60), FROM min(64, rem+4); payload =
/// reply+4, count = transferred-4; stop on 0. Terminator 20 E0 02 00, FROM 4.
pub fn ik_chunked_read(k: &mut Ik, out: &mut [u8], want: usize, total: &mut usize) -> i32 {
    if want > IK_CHUNK_READ_MAX || want > out.len() {
        return -1;
    }
    *total = 0;
    let mut rem = want;
    let mut cdb = [IK_OP, IK_CLS_BASE, 0x02, 0x00];
    let mut r = [0u8; IK_CHUNK_MAX + 4];
    while rem > 0 {
        let n = rem.min(60);
        let xfer = if rem > IK_CHUNK_MAX { IK_CHUNK_MAX } else { rem + 4 };
        cdb[3] = n as u8;
        let mut got = 0;
        if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, xfer, &mut got) != 0 {
            return -1;
        }
        if got < 4 {
            return -1;
        }
        if got == 4 {
            break;
        }
        let mut payload = got - 4;
        if payload > rem {
            payload = rem;
        }
        out[*total..*total + payload].copy_from_slice(&r[4..4 + payload]);
        *total += payload;
        rem -= payload;
    }
    cdb[3] = 0x00;
    let mut got = 0;
    let rc = ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 4, &mut got);
    cleanse(&mut r);
    if rc == 0 { 0 } else { -1 }
}

/// fcn.08055d9b: 20 E1 d0..d7 while >8 left; then 20 E2 n d.. (n<=7);
/// terminator 20 E2 00. Each with a 4-byte FROM data phase.
pub fn ik_bulk_write(k: &mut Ik, p: &[u8]) -> i32 {
    let mut cdb = [0u8; 10];
    cdb[0] = IK_OP;
    let mut r = [0u8; 4];
    let mut off = 0usize;
    let mut len = p.len();
    let mut got = 0;
    while len > 8 {
        cdb[1] = IK_CLS_BULK8;
        cdb[2..10].copy_from_slice(&p[off..off + 8]);
        if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 4, &mut got) != 0 {
            cleanse(&mut cdb);
            return -1;
        }
        off += 8;
        len -= 8;
    }
    while len > 0 {
        let n = if len > 6 { 7 } else { len };
        cdb[2..10].fill(0);
        cdb[1] = IK_CLS_BULKN;
        cdb[2] = n as u8;
        cdb[3..3 + n].copy_from_slice(&p[off..off + n]);
        if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 4, &mut got) != 0 {
            cleanse(&mut cdb);
            return -1;
        }
        off += n;
        len -= n;
    }
    cdb[2..10].fill(0);
    cdb[1] = IK_CLS_BULKN;
    if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 4, &mut got) != 0 {
        cleanse(&mut cdb);
        return -1;
    }
    cleanse(&mut cdb);
    0
}

fn query2(k: &mut Ik, op: u8) -> Option<bool> {
    let cdb = [IK_OP, IK_CLS_BASE, op, 0x00];
    let mut r = [0u8; 2];
    let mut got = 0;
    if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 2, &mut got) != 0 || got < 1 {
        return None;
    }
    Some(r[0] != 0)
}

/// fcn.0805471f: 20 E0 25 00, FROM 2.
pub fn ik_initialized(k: &mut Ik) -> Option<bool> { query2(k, 0x25) }

/// fcn.080529ef: 20 E0 2D, FROM 2.
pub fn ik_unlocked(k: &mut Ik) -> Option<bool> { query2(k, 0x2D) }

/// fcn.08050ab2: 20 E0 30, FROM 4, left = r[3]<<8 | r[2] (0xFF: unknown).
pub fn ik_attempts(k: &mut Ik) -> Option<u16> {
    let cdb = [IK_OP, IK_CLS_BASE, 0x30];
    let mut r = [0u8; 4];
    let mut got = 0;
    if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 4, &mut got) != 0 || got < 4 {
        return None;
    }
    Some((r[3] as u16) << 8 | r[2] as u16)
}

/// fcn.08054b74(h, 8, .., 1): 20 E0 0D 08 01, FROM 8, exactly 8.
pub fn ik_nonce(k: &mut Ik, nonce: &mut [u8; 8]) -> bool {
    let cdb = [IK_OP, IK_CLS_BASE, 0x0D, 0x08, 0x01];
    let mut got = 0;
    ik_cmd(k, &cdb, IK_DIR_FROM, nonce, 8, &mut got) == 0 && got == 8
}

/// fcn.0805aa9a, user id 0x0010.
///  chunked: 20 E0 0F 06 01 00 10 fh fl FD|FE + <=64 bytes TO (FE = last)
///  single : 20 E0 0F 06 01 00 10 fh fl FE ro  + 256 bytes TO (14-byte CDB)
pub fn ik_unlock_send(k: &mut Ik, ct: &[u8; 256], flags: u16) -> i32 {
    let mut cdb = [0u8; 14];
    cdb[0] = IK_OP;
    cdb[1] = IK_CLS_BASE;
    cdb[2] = 0x0F;
    cdb[3] = 0x06;
    cdb[4] = 0x01;
    cdb[5] = 0x00;
    cdb[6] = 0x10;
    cdb[7] = (flags >> 8) as u8;
    cdb[8] = (flags & 0xFF) as u8;
    let mut rc = 0;
    if !ik_unlock_is_chunked(k.fw) {
        cdb[9] = 0xFE;
        if flags.wrapping_add(7) <= 1 {
            cdb[10] = 1;
        }
        if flags == 0xFFF9 {
            cdb[7] = 0xFF;
            cdb[8] = 0xFB;
        }
        let mut got = 0;
        let mut ct_mut = *ct;
        rc = ik_cmd(k, &cdb, IK_DIR_TO, &mut ct_mut, 256, &mut got);
        cleanse(&mut ct_mut);
    } else {
        let mut off = 0usize;
        while off < 256 && rc == 0 {
            let n = (256 - off).min(64);
            cdb[9] = if 256 - off > 64 { 0xFD } else { 0xFE };
            let mut chunk = [0u8; 64];
            chunk[..n].copy_from_slice(&ct[off..off + n]);
            let mut got = 0;
            rc = ik_cmd(k, &cdb[..10], IK_DIR_TO, &mut chunk, n, &mut got);
            cleanse(&mut chunk);
            off += n;
        }
    }
    cleanse(&mut cdb);
    rc
}

// ── helpers for the C API / flows ────────────────────────────────

use std::time::{Instant, Duration};
use std::sync::atomic::AtomicBool;

pub static VERBOSE: AtomicBool = AtomicBool::new(false);


fn now_s() -> f64 {
    // Monotonic clock: elapsed wall time since process start.
    thread_local! {
        static START: Instant = Instant::now();
    }
    START.with(|s| s.elapsed().as_secs_f64())
}

fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}
