//! Offline checks: CRC/CTR primitives and full status/unlock runs against
//! the simulated device for every firmware branch.

use std::os::raw::c_int;
use std::sync::atomic::{AtomicI32, Ordering};

use crate::ffi::{rand_bytes, TestRsaKey};
use crate::flow::{ik_run_status, ik_run_unlock};
use crate::ik1001::*;
use crate::keys::{ik_pub_from_tlv, ik_set_ca_override, ik_tlv_find};
use crate::mock::{mock_xfer, Mock};
use crate::scsi::{crc_ccitt16, CtrCtx};

static G_FAIL: AtomicI32 = AtomicI32::new(0);

fn check(what: &str, ok: bool) {
    println!("  [{}] {}", if ok { "PASS" } else { "FAIL" }, what);
    if !ok {
        G_FAIL.fetch_add(1, Ordering::SeqCst);
    }
}

/// ctr_step must match EVP_aes_128_ctr for arbitrary call boundaries,
/// including partial tails that spill into a batch and odd chunk sizes.
fn test_ctr_chunks() -> bool {
    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];
    let mut input = [0u8; 700];
    rand_bytes(&mut key);
    rand_bytes(&mut iv);
    rand_bytes(&mut input);
    let mut c = CtrCtx::new();
    if !c.set_key(&key) {
        return false;
    }
    c.set_counter(&iv);
    let mut a = [0u8; 700];
    let mut o = 0usize;
    let mut step = 17usize;
    while o < input.len() {
        let n = step.min(input.len() - o);
        let mut t = [0u8; 700];
        t[..n].copy_from_slice(&input[o..o + n]);
        c.step(&mut a[o..o + n], &t[..n]);
        o += n;
        step = (step * 7 + 3) % 97 + 1;
    }
    drop(c);
    let mut b = [0u8; 700];
    crate::ffi::ctr_reference(&key, &iv, &mut b, &input);
    a == b
}

fn test_ctr() -> bool {
    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];
    let mut input = [0u8; 300];
    rand_bytes(&mut key);
    rand_bytes(&mut input);
    rand_bytes(&mut iv[..6]);
    let mut c = CtrCtx::new();
    c.set_key(&key);
    c.set_counter(&iv);
    let mut a = [0u8; 300];
    let mut o = 0usize;
    let mut step = 1usize;
    while o < input.len() {
        let n = step.min(input.len() - o);
        let mut t = [0u8; 300];
        t[..n].copy_from_slice(&input[o..o + n]);
        c.step(&mut a[o..o + n], &t[..n]);
        o += n;
        step = step % 23 + 7;
    }
    drop(c);
    let mut b = [0u8; 300];
    crate::ffi::ctr_reference(&key, &iv, &mut b, &input);
    a == b
}

fn attach(k: &mut Ik, m: &mut Mock) {
    *k = Ik::init();
    m.enc = false;
    k.xfer = Some(mock_xfer);
    k.xfer_ctx = m as *mut Mock as *mut ();
}

static G_EXEMPT: AtomicI32 = AtomicI32::new(0);

fn run_fw(fw: u16, ca: &TestRsaKey, dev: &TestRsaKey, rounds: usize) -> bool {
    let mut ok = rounds > 0;
    for _ in 0..rounds {
        let mut m = Mock::new(fw, ca, dev, "correct horse");
        let mut k = Ik::init();
        attach(&mut k, &mut m);
        ok = ik_run_status(&mut k) == 1 && m.errors == 0;
        k.dispose();
        attach(&mut k, &mut m);
        ok = ok && ik_run_unlock(&mut k, b"wrong", 0) == 1 && !m.unlocked
            && m.attempts == 9 && m.errors == 0;
        k.dispose();
        attach(&mut k, &mut m);
        ok = ok && ik_run_unlock(&mut k, b"correct horse", 0) == 0 && m.unlocked
            && m.errors == 0 && m.last_unlock_cdb9 == 0xFE;
        k.dispose();
        G_EXEMPT.fetch_add(m.exempt_seen, Ordering::SeqCst);
        if !ok {
            break;
        }
    }
    ok
}

pub fn ik_selftest() -> c_int {
    println!("Primitives");
    check("CRC-CCITT (0x8408 reflected) of \"123456789\" == 0x2189",
          crc_ccitt16(b"123456789") == 0x2189);
    check("streaming AES-128-CTR == EVP_aes_128_ctr", test_ctr());
    check("CTR with odd chunk boundaries == EVP_aes_128_ctr", test_ctr_chunks());
    {
        let bad = [1u8, 0xFF, 0x01, 0x00, 0xFF, 0xFF, 0, 0];
        let short_tlv = [2u8, 1, 3, 1];
        check("TLV walker rejects a truncated long entry", ik_tlv_find(&bad, 1).is_none());
        check("pub_from_tlv rejects missing / undersized key material",
              ik_pub_from_tlv(&short_tlv).is_none());
    }
    {
        let mut k = Ik::init();
        let cdb = [0u8; 16];
        let mut d = [0u8; 8];
        let mut got = 0;
        check("ik_cmd rejects a CDB longer than 14 bytes",
              ik_cmd(&mut k, &cdb[..15], IK_DIR_NONE, &mut d[..], 0, &mut got) != 0);
        check("ik_cmd rejects a TO transfer with no buffer",
              ik_cmd(&mut k, &cdb[..4], IK_DIR_TO, &mut [], 4, &mut got) != 0);
    }
    check("unlock send layout by fw (0x110/0x120 chunked, 0x200 single)",
          ik_unlock_is_chunked(0x110) && ik_unlock_is_chunked(0x120)
              && !ik_unlock_is_chunked(0x200) && !ik_unlock_is_chunked(0x140));
    println!("Generating test CA (RSA-4096) and device key (RSA-2048)...");
    let ca = TestRsaKey::generate(4096).expect("CA key");
    let dev = TestRsaKey::generate(2048).expect("device key");
    let pem = String::from_utf8_lossy(&ca.pubkey_pem()).into_owned();
    ik_set_ca_override(Some(&pem));
    println!("Simulated device (vendor flow, stderr shows expected rejections)");
    let ok1 = run_fw(0x0110, &ca, &dev, 8);
    check("fw 0x0110: 8 x (status, wrong pw, right pw) against simulated device", ok1);
    let ok2 = run_fw(0x0120, &ca, &dev, 8);
    check("fw 0x0120: 8 x (status, wrong pw, right pw) against simulated device", ok2);
    let ok3 = run_fw(0x0200, &ca, &dev, 8);
    check("fw 0x0200: 8 x (status, wrong pw, right pw) against simulated device", ok3);
    ik_set_ca_override(None);
    println!("  (exempt-opcode CDBs exercised: {})", G_EXEMPT.load(Ordering::SeqCst));
    let fail = G_FAIL.load(Ordering::SeqCst);
    println!("\n{}", if fail != 0 { "SELFTEST FAILED" } else { "SELFTEST PASSED" });
    if fail != 0 { 1 } else { 0 }
}
