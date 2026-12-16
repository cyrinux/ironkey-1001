//! Simulated 1953:1001 device for the offline self-test. It keeps its own
//! CTR state, decrypts/CRC-checks every sealed CDB and applies the same
//! exempt-data rule, so any keystream desync on the host side shows up as a
//! CRC failure.

use crate::cleanse;
use crate::ffi::{rand_bytes, sha256, TestRsaKey, RSA_PKCS1_PADDING, RSA_NO_PADDING};
use crate::ik1001::*;
use crate::scsi::{crc_ccitt16, CtrCtx};

pub struct Mock {
    ctr: CtrCtx,
    pub enc: bool,
    fw: u16,
    dev: *mut openssl_sys::EVP_PKEY,
    pw: String,
    blob: [u8; 512],
    key0b: Vec<u8>,
    src: Vec<u8>,
    src_pos: usize,
    bulk: Vec<u8>,
    refresh_mode: u8,
    r1: [u8; 32],
    r2: [u8; 32],
    pending: [u8; 32],
    pending_ok: bool,
    nonce: [u8; 8],
    ulk: Vec<u8>,
    pub last_unlock_cdb9: u8,
    pub unlocked: bool,
    pub attempts: i32,
    pub cmds: i32,
    pub errors: i32,
    pub exempt_seen: i32,
}

fn put_tlv(p: &mut Vec<u8>, t: u8, v: &[u8]) {
    p.push(t);
    if v.len() >= 0xFF {
        p.push(0xFF);
        p.push((v.len() >> 8) as u8);
        p.push((v.len() & 0xFF) as u8);
    } else {
        p.push(v.len() as u8);
    }
    p.extend_from_slice(v);
}

fn dev_tlv(dev: &TestRsaKey) -> Vec<u8> {
    let (nb, eb) = dev.n_and_e().expect("device key params");
    let mut out = Vec::new();
    put_tlv(&mut out, 2, &eb);
    put_tlv(&mut out, 1, &nb);
    out
}

impl Mock {
    pub fn new(fw: u16, ca: &TestRsaKey, dev: &TestRsaKey, pw: &str) -> Self {
        let tlv = dev_tlv(dev);
        let mut plain = vec![0u8; 512];
        plain[14..14 + tlv.len()].copy_from_slice(&tlv);
        plain[0] = 1;
        plain[4] = tlv.len() as u8;
        plain[5] = (tlv.len() >> 8) as u8;
        // Sign the key blob with the CA private key using the PKCS#1 v1.5
        // type-1 block (raw private op).
        let mut block = vec![0u8; 512];
        let mlen = 14 + tlv.len();
        block[0] = 0x00;
        block[1] = 0x01;
        for b in block[2..512 - mlen - 1].iter_mut() { *b = 0xFF; }
        block[512 - mlen - 1] = 0x00;
        block[512 - mlen..].copy_from_slice(&plain[..mlen]);
        let sig = ca.priv_decrypt(RSA_NO_PADDING, &block).expect("CA sign");
        let mut blob = [0u8; 512];
        blob.copy_from_slice(&sig[..512]);
        cleanse(&mut block);
        cleanse(&mut plain);
        let key0b = dev_tlv(dev);
        Mock {
            ctr: CtrCtx::new(),
            enc: false,
            fw,
            dev: dev.pk,
            pw: pw.to_string(),
            blob,
            key0b,
            src: Vec::new(),
            src_pos: 0,
            bulk: Vec::new(),
            refresh_mode: 0,
            r1: [0; 32],
            r2: [0; 32],
            pending: [0; 32],
            pending_ok: false,
            nonce: [0; 8],
            ulk: Vec::new(),
            last_unlock_cdb9: 0,
            unlocked: false,
            attempts: 10,
            cmds: 0,
            errors: 0,
            exempt_seen: 0,
        }
    }

    fn install(&mut self, mat: &[u8]) {
        let mut c = [0u8; 16];
        c[..6].copy_from_slice(&mat[16..22]);
        self.ctr.set_key(&mat[..16]);
        self.ctr.set_counter(&c);
        self.ctr.reset_position();
    }

    fn finish_bulk(&mut self) -> bool {
        let p = match self.dev_priv_dec(&self.bulk) {
            Some(p) => p,
            None => return false,
        };
        self.bulk.clear();
        let mut h = [0u8; 96];
        if self.refresh_mode == 2 && p.len() == 32 {
            h[..32].copy_from_slice(&self.r1);
            h[32..64].copy_from_slice(&self.r2);
            h[64..96].copy_from_slice(&p[..32]);
            match sha256(&h) {
                Some(d) => self.pending = d,
                None => return false,
            }
        } else if self.refresh_mode == 3 && p.len() == 64 {
            self.pending.copy_from_slice(&p[..32]);
        } else {
            return false;
        }
        self.pending_ok = true;
        true
    }

    fn dev_priv_dec(&self, ct: &[u8]) -> Option<Vec<u8>> {
        priv_dec(self.dev, RSA_PKCS1_PADDING, ct)
    }

    fn unlock_done(&mut self) -> bool {
        let p = self.dev_priv_dec(&self.ulk);
        self.ulk.clear();
        let want = sha256(self.pw.as_bytes());
        if let (Some(p), Some(w)) = (p, want) {
            if p.len() == 40 && p[..32] == w[..] && p[32..40] == self.nonce[..] {
                self.unlocked = true;
                return true;
            }
        }
        self.attempts -= 1;
        false
    }

    /// fills reply `d`, returns Some(n) or None for protocol failure.
    fn serve(&mut self, c: &[u8; 16], dir: i32, d: &mut [u8]) -> Option<usize> {
        if c[1] == IK_CLS_SESS && c[2] == 0x2C {
            d[2] = self.fw as u8;
            d[3] = (self.fw >> 8) as u8;
            return Some(14);
        }
        if c[1] == IK_CLS_SESS && c[2] == 0x20 && c[3] == 0x00 {
            d[0] = 0x5A;
            d[1] = 0x01;
            let bk = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
            self.ctr.set_key(&bk);
            self.enc = false;
            return Some(2);
        }
        if c[1] == IK_CLS_SESS && c[2] == 0x20 && c[3] == 0x03 {
            if c[4] == 0x5A {
                self.enc = true;
                self.ctr.reset_position();
                return Some(0);
            }
            return None;
        }
        if c[1] == IK_CLS_BULK8 {
            self.bulk.extend_from_slice(&c[2..10]);
            return Some(4);
        }
        if c[1] == IK_CLS_BULKN && c[2] != 0 {
            self.bulk.extend_from_slice(&c[3..3 + c[2] as usize]);
            return Some(4);
        }
        if c[1] == IK_CLS_BULKN {
            if self.finish_bulk() { return Some(4); }
            return None;
        }
        if c[1] != IK_CLS_BASE {
            return None;
        }
        self.serve_base(c, dir, d)
    }

    fn serve_base(&mut self, c: &[u8; 16], _dir: i32, d: &mut [u8]) -> Option<usize> {
        let len = d.len();
        match c[2] {
            0x24 => {
                d.fill(0);
                d[313] = 0;
                Some(512)
            }
            0x0A => {
                d[2] = 0;
                d[4] = 0;
                d[5] = 0;
                Some(31)
            }
            0x2A | 0x0B if c[2] == 0x2A || c[3] == 0x06 => {
                self.src = if c[2] == 0x2A { self.blob.to_vec() } else { self.key0b.clone() };
                self.src_pos = 0;
                d[2] = 0;
                Some(4)
            }
            0x02 => {
                let mut k = (self.src.len() - self.src_pos).min(c[3] as usize);
                if k + 4 > len { k = len - 4; }
                d[4..4 + k].copy_from_slice(&self.src[self.src_pos..self.src_pos + k]);
                self.src_pos += k;
                Some(k + 4)
            }
            0x2E => {
                self.refresh_mode = c[4];
                if c[6] != 0x5A { return None; }
                match c[4] {
                    0 => { self.r1.copy_from_slice(&d[..32]); Some(0) }
                    1 => {
                        rand_bytes(&mut self.r2);
                        d[..32].copy_from_slice(&self.r2);
                        Some(32)
                    }
                    _ => Some(0),
                }
            }
            0x25 => { d[0] = 1; Some(2) }
            0x2D => { d[0] = if self.unlocked { 1 } else { 0 }; Some(2) }
            0x30 => { d[2] = self.attempts as u8; Some(4) }
            0x0D => {
                rand_bytes(&mut self.nonce);
                d[..8].copy_from_slice(&self.nonce);
                Some(8)
            }
            0x0F => {
                self.last_unlock_cdb9 = c[9];
                self.ulk.extend_from_slice(&d[..len]);
                if c[9] == 0xFE {
                    if self.unlock_done() { Some(0) } else { None }
                } else {
                    Some(0)
                }
            }
            _ => None,
        }
    }
}

/// Transport hook for the simulated device.
pub fn mock_xfer(ctx: *mut (), dir: i32, cdb: &[u8; 16], buf: &mut [u8],
                got: &mut usize, sense: &mut [u8; 32], sl: &mut usize) -> i32 {
    let m = unsafe { &mut *(ctx as *mut Mock) };
    let mut c = *cdb;
    if c[0] != IK_OP_WIRE || c[1] < IK_CLS_BASE {
        m.errors += 1;
        return -1;
    }
    c[0] = IK_OP;
    let sealed = m.enc && c[1] != IK_CLS_SESS;
    if sealed {
        let t = &mut c[2..16];
        let src: [u8; 14] = t.try_into().unwrap();
        m.ctr.step(t, &src);
        let crc = crc_ccitt16(&c[..14]);
        if c[14] != (crc >> 8) as u8 || c[15] != crc as u8 {
            m.errors += 1;
            eprintln!("mock: CRC mismatch");
            return -1;
        }
    }
    m.cmds += 1;
    let enc_data = sealed && !ik_cdb_is_exempt(c[2]);
    let len = buf.len();
    if enc_data && dir == IK_DIR_TO && len != 0 {
        let t = buf.to_vec();
        m.ctr.step(buf, &t);
    }
    if sealed && ik_cdb_is_exempt(c[2]) {
        m.exempt_seen += 1;
    }
    if dir == IK_DIR_FROM && len != 0 {
        buf.fill(0);
    }
    let n = match m.serve(&c, dir, buf) {
        Some(n) => n,
        None => {
            *sl = 14;
            sense[0] = 0x70;
            sense[2] = 0x09;
            sense[12] = 0x98;
            sense[13] = 0x42;
            *got = 0;
            return 1;
        }
    };
    let n = n.min(len);
    if enc_data && dir == IK_DIR_FROM && n != 0 {
        let t = buf[..n].to_vec();
        m.ctr.step(&mut buf[..n], &t);
    }
    *got = if dir == IK_DIR_FROM { n } else { len };
    if m.pending_ok {
        let mat = m.pending;
        m.install(&mat);
        m.pending_ok = false;
    }
    0
}

/// RSA private operation with PKCS#1 v1.5 padding (mock decrypt).
fn priv_dec(pk: *mut openssl_sys::EVP_PKEY, pad: i32, input: &[u8]) -> Option<Vec<u8>> {
    unsafe {
        let mut out = [0u8; 512];
        let mut outl: usize = out.len();
        let ctx = openssl_sys::EVP_PKEY_CTX_new(pk, std::ptr::null_mut());
        if ctx.is_null() { return None; }
        let ok = openssl_sys::EVP_PKEY_decrypt_init(ctx) == 1
            && openssl_sys::EVP_PKEY_CTX_set_rsa_padding(ctx, pad) == 1
            && openssl_sys::EVP_PKEY_decrypt(ctx, out.as_mut_ptr(), &mut outl,
                                             input.as_ptr(), input.len()) == 1;
        openssl_sys::EVP_PKEY_CTX_free(ctx);
        if ok { Some(out[..outl].to_vec()) } else { None }
    }
}
