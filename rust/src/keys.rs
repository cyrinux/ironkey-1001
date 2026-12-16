//! Device public keys, secure-channel key refresh and the password
//! ciphertext (fcn.08056308, fcn.080592f6, fcn.08059939, fcn.0805acbf).

use std::sync::atomic::Ordering;

use openssl_sys::EVP_PKEY;
use openssl_sys::EVP_PKEY_free;

use crate::cleanse;
use crate::ffi::{load_pub_pem, rand_bytes, rsa_encrypt_pkcs1,
                 rsa_verify_recover, sha256};
use crate::ik1001::*;

/// The two 4096-bit CA keys in the vendor binary's .data, tried in order.
const CA1: &str = "-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAxzm+cM3Ama/MxqM6oKuL
GMGSro7+xCnwgrCTxrlqdAgfQqT45eTE9QWcxAYmsDJmNkCDI/Ao3pzb2qB8vtKi
Qsb+cegt0GuBuEF5vDbc1JHMBxSBFQyqppoY65m6RJSU2VJu0P13e6qq5AeMt4k/
FkiyDzdeJ60hd2PySU8gVVsMpUgiZAeXvvf8Ce401QOsNBuSCmM7WcVIOU5mg9EF
M9bqRmXRywLXaZG3HE/oQYCTGv3ygbYBAg5SpePAorngounc2jOUGYIt348oxSjt
hNJOe2UYJbRFk2qZysaTZsz2VnRHPwae9xQ3jsv/lq/xCZqevn+LyFcKbvxWzg+9
xO3FRjsHz0kKsNjl9D0x5SBh0hMyLcQr1iWPTzmI/fg/s3oDgZ/T8znvO137Cr7c
PJh3IXfTFpaIAFsYibwM72bALzmfPWxgnErmqEFdrFwL7cIvXfLjahpe1f3eC5Oi
GdZmpzXIw/4WveW0d+6eG9yY9epf9IVXKIUACXI8wn749qmpuqAgtNXwDOPFcxUP
NMB8bWXR1RMwqTLZNuT+fdgerhIrZWF33DCFq5SMf810MJq2HQDEM3KjK1mi9GGp
L1hiQG+zTSUmufoqUO6muqlni/5QjvdNIH9Tk5KnYUHa766kt8i0uiZV/rkkhF41
CasWG8KcFrQ42eKWuoPIM+0CAwEAAQ==
-----END PUBLIC KEY-----";

const CA2: &str = "-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAykAJFU9VhBBFJy+rrt6i
wjhqp0riJP4Fpr8TxVaH63gBMjcOj6Ey8ImVrQQwq7J3Ce4H4GXuI6llv9lJ1cgo
F1/9WZi3++ptfVjYyfxQnz31zICAi/zt+LK+6deNCm4hLe+UwwIUeT8ScSy2/hdO
Nhas1rapoff2p2mi8ZvH/dWe501mJD9phZLpiTDl7vhxIL54zee4xK/6pKaKpcCo
xmQmy3+HdVDX4HgE50kdz9GQCtWUv/0dZx9HaIbZBfrxyYwvymVbRJCNX8UovNBM
RgEm0cqlxWNzfbsAijspsivwRRJjt7D0s33QumKoJOAq1BFcZDohLr34tmbKjo2t
Zkp2o9zXmbdJMvFuG3k7tiESV2Glv1roMMrhb2YeHy2iShNy5Ss+QW+GIpbVKM8e
K2WpwMu05e5R6UzjOhp9+o2HwB6kyqbzP4n70Cq65OHMXCHO3dPN392lZb4eozw3
TjeOhSpDEsjAlM26XuTpS7ct3oiqbr06vU3pWjjBHkrHeX1eooeXsy34MwyinHjJ
6SspSfrAtQ8LxW6pt9VpCw4v2uI0eJ5smr1NPQ5oDS6p3vt+S87w0HAV0RJfnduj
Eyk3n0+/dfTfH8DHI4uwysdd/2dDHsVmmiTaRx7sLubNUiZsZIvvxA0jkhY0uOVK
0XpVIexq/jyfkyDtJzDj778CAwEAAQ==
-----END PUBLIC KEY-----";

static CA1_KEY: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
static CA2_KEY: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
static CA_OVERRIDE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn ca1() -> *mut EVP_PKEY {
    *CA1_KEY.get_or_init(|| load_pub_pem(CA1).map(|p| p as usize).unwrap_or(0)) as *mut EVP_PKEY
}
fn ca2() -> *mut EVP_PKEY {
    *CA2_KEY.get_or_init(|| load_pub_pem(CA2).map(|p| p as usize).unwrap_or(0)) as *mut EVP_PKEY
}

/// Set the CA override (for the self-test); NULL clears it.
pub fn ik_set_ca_override(pem: Option<&str>) {
    let old = CA_OVERRIDE.swap(0, Ordering::SeqCst) as *mut EVP_PKEY;
    if !old.is_null() {
        unsafe { EVP_PKEY_free(old) };
    }
    if let Some(pem) = pem {
        if let Some(pk) = load_pub_pem(pem) {
            CA_OVERRIDE.store(pk as usize, Ordering::SeqCst);
        }
    }
}

fn ca_override() -> *mut EVP_PKEY {
    CA_OVERRIDE.load(Ordering::SeqCst) as *mut EVP_PKEY
}

// ── TLV: type, len (0xFF -> 16-bit BE len follows), value ────────

/// Find a TLV entry. Returns Some(value slice) or None.
pub fn ik_tlv_find(buf: &[u8], t: u8) -> Option<&[u8]> {
    let mut p = 0usize;
    while p + 2 <= buf.len() {
        let mut l = buf[p + 1] as usize;
        let mut h = 2usize;
        if l == 0xFF {
            if p + 4 > buf.len() {
                return None;
            }
            l = ((buf[p + 2] as usize) << 8) | buf[p + 3] as usize;
            h = 4;
        }
        if l > buf.len() - p - h {
            return None;
        }
        if buf[p] == t {
            return Some(&buf[p + h..p + h + l]);
        }
        p += h + l;
    }
    None
}

/// Public key of the drive's unlock key (RSA-2048, n 256 bytes, e 1..8).
#[derive(Clone)]
pub struct IkPub {
    pub n: [u8; 256],
    pub e: [u8; 8],
    pub e_len: usize,
}

impl IkPub {
    pub fn new() -> Self {
        IkPub { n: [0; 256], e: [0; 8], e_len: 0 }
    }
}

/// Parse and validate a public key from a TLV block.
pub fn ik_pub_from_tlv(tlv: &[u8]) -> Option<IkPub> {
    let e = ik_tlv_find(tlv, 2)?;
    let n = ik_tlv_find(tlv, 1)?;
    // The unlock key is always RSA-2048: n is 256 bytes with the high bit
    // set and e is a small positive integer.
    if n.len() != 256 || e.is_empty() || e.len() > 8 || (n[0] & 0x80) == 0 {
        return None;
    }
    if e.iter().all(|&b| b == 0) {
        return None;
    }
    let mut pub_ = IkPub::new();
    pub_.n.copy_from_slice(n);
    pub_.e[..e.len()].copy_from_slice(e);
    pub_.e_len = e.len();
    Some(pub_)
}

/// fcn.08053b12(h, 6, 1): 20 E0 0B 06 01, FROM 4 (r[2]==0), then chunked 270 B.
pub fn ik_read_unlock_pub(k: &mut Ik) -> Option<IkPub> {
    let cdb = [IK_OP, IK_CLS_BASE, 0x0B, 0x06, 0x01];
    let mut r = [0u8; 4];
    let mut got = 0;
    if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 4, &mut got) != 0 || got < 3 || r[2] != 0 {
        return None;
    }
    let mut raw = [0u8; 270];
    let mut total = 0;
    if ik_chunked_read(k, &mut raw, 270, &mut total) != 0 || total == 0 {
        return None;
    }
    let pub_ = ik_pub_from_tlv(&raw[..total]);
    cleanse(&mut raw);
    pub_
}

fn ca_decrypt(pk: *mut EVP_PKEY, input: &[u8; 512]) -> Option<Vec<u8>> {
    rsa_verify_recover(pk, input)
}

/// fcn.0805617b: verify blob under CA1, else CA2.
fn blob_open(blob: &[u8; 512]) -> Option<Vec<u8>> {
    let v = if !ca_override().is_null() {
        ca_decrypt(ca_override(), blob)?
    } else {
        ca_decrypt(ca1(), blob).or_else(|| {
            if !ca2().is_null() { ca_decrypt(ca2(), blob) } else { None }
        })?
    };
    if v.len() > 512 {
        return None;
    }
    Some(v)
}

/// fcn.08056216 + fcn.08056308: 20 E0 2A (FROM 4) + chunked read of 512 B,
/// CA-verify; if word0 != 0, TLV at +14 with len word at +4. Else fall back
/// to the 0x0B key read.
pub fn ik_read_blob_pub(k: &mut Ik) -> Option<IkPub> {
    let cdb = [IK_OP, IK_CLS_BASE, 0x2A];
    let mut r = [0u8; 4];
    let mut got = 0;
    if ik_cmd(k, &cdb, IK_DIR_FROM, &mut r, 4, &mut got) != 0 {
        return None;
    }
    let mut blob = [0u8; 512];
    let mut total = 0;
    if ik_chunked_read(k, &mut blob, 512, &mut total) != 0 || total != 512 {
        return None;
    }
    let raw = match blob_open(&blob) {
        Some(v) => v,
        None => {
            cleanse(&mut blob);
            return None;
        }
    };
    cleanse(&mut blob);
    if raw.len() < 6 {
        return None;
    }
    if (raw[0] as u16 | (raw[1] as u16) << 8) == 0 {
        return ik_read_unlock_pub(k);
    }
    if raw.len() < 14 {
        return None;
    }
    let mut tl = raw[4] as usize | (raw[5] as usize) << 8;
    let avail = raw.len() - 14;
    if tl > avail { tl = avail; }
    ik_pub_from_tlv(&raw[14..14 + tl])
}

/// fcn.0805389e / fcn.0805acbf: RSA-2048 PKCS#1 v1.5 public encrypt.
pub fn ik_rsa_encrypt(pub_: &IkPub, input: &[u8]) -> Option<[u8; 256]> {
    if pub_.e_len == 0 || pub_.e_len > 8 {
        return None;
    }
    rsa_encrypt_pkcs1(&pub_.n, &pub_.e[..pub_.e_len], input)
}

/// fcn.08059939 tail: AES-128 key = m[0..15], counter = m[16..21] || 0^10.
pub fn ik_install_key(k: &mut Ik, material: &[u8]) -> i32 {
    if material.len() < 22 {
        return -1;
    }
    if !k.ctr.set_key(&material[..16]) {
        return -1;
    }
    let mut ctr = [0u8; 16];
    ctr[..6].copy_from_slice(&material[16..22]);
    k.ctr.set_counter(&ctr);
    k.ctr.reset_position();
    cleanse(&mut ctr);
    0
}

fn refresh_cdb(k: &mut Ik, mode: u8, dir: i32, d: &mut [u8], len: usize) -> bool {
    let cdb = [IK_OP, IK_CLS_BASE, 0x2E, 0x00, mode, 0x00, k.sess[0]];
    let mut got = 0;
    ik_cmd(k, &cdb, dir, d, len, &mut got) == 0
}

/// fcn.080592f6, fw <= 0x113: SHA-256(r1 || r2 || r3), r3 sent RSA'd.
fn refresh_v1(k: &mut Ik, pub_: &IkPub) -> Option<[u8; 32]> {
    let mut r = [0u8; 96];
    let mut ct = [0u8; 256];
    let mut rc = false;
    'outer: {
        if !rand_bytes(&mut r[..32]) || !rand_bytes(&mut r[64..96]) {
            break 'outer;
        }
        let mut r1 = [0u8; 32];
        r1.copy_from_slice(&r[..32]);
        if !refresh_cdb(k, 0, IK_DIR_TO, &mut r1, 32) {
            break 'outer;
        }
        let mut r2 = [0u8; 32];
        if !refresh_cdb(k, 1, IK_DIR_FROM, &mut r2, 32) {
            break 'outer;
        }
        r[32..64].copy_from_slice(&r2);
        let c = match ik_rsa_encrypt(pub_, &r[64..96]) {
            Some(c) => c,
            None => break 'outer,
        };
        ct = c;
        if !refresh_cdb(k, 2, IK_DIR_NONE, &mut [], 0) {
            break 'outer;
        }
        if ik_bulk_write(k, &ct) != 0 {
            break 'outer;
        }
        rc = true;
    }
    let mat = if rc { sha256(&r) } else { None };
    cleanse(&mut r);
    cleanse(&mut ct);
    mat
}

/// fcn.080592f6, fw > 0x113: 64 random bytes sent RSA'd, use first 32.
fn refresh_v2(k: &mut Ik, pub_: &IkPub) -> Option<[u8; 32]> {
    let mut r = [0u8; 64];
    let mut ct = [0u8; 256];
    let mut rc = false;
    if rand_bytes(&mut r) {
        if let Some(c) = ik_rsa_encrypt(pub_, &r) {
            ct = c;
            if refresh_cdb(k, 3, IK_DIR_NONE, &mut [], 0) && ik_bulk_write(k, &ct) == 0 {
                rc = true;
            }
        }
    }
    let mut mat = [0u8; 32];
    if rc {
        mat.copy_from_slice(&r[..32]);
    }
    cleanse(&mut r);
    cleanse(&mut ct);
    if rc { Some(mat) } else { None }
}

pub fn ik_key_refresh(k: &mut Ik) -> i32 {
    let pub_ = match ik_read_blob_pub(k) {
        Some(p) => p,
        None => return -1,
    };
    let mat = if k.fw >= IK_FW_REFRESH_V2_MIN {
        refresh_v2(k, &pub_)
    } else {
        refresh_v1(k, &pub_)
    };
    let mut mat = match mat {
        Some(m) => m,
        None => return -1,
    };
    let rc = ik_install_key(k, &mat);
    cleanse(&mut mat);
    rc
}

/// fcn.0805acbf: RSA(SHA-256(pw[0 .. len & 0xFF]) || nonce8).
pub fn ik_password_ct(pub_: &IkPub, pw: &[u8], nonce: &[u8; 8]) -> Option<[u8; 256]> {
    if pw.len() > 255 {
        return None;
    }
    let h = sha256(pw)?;
    let mut plain = [0u8; 40];
    plain[..32].copy_from_slice(&h);
    plain[32..40].copy_from_slice(nonce);
    let ct = ik_rsa_encrypt(pub_, &plain);
    cleanse(&mut plain);
    ct
}
