//! Full sequences: bring-up, status-only report and password unlock.

use crate::cleanse;
use crate::ik1001::*;
use crate::keys::*;
use crate::g_ik_verbose;

fn step(what: &str, r: i32) -> i32 {
    if r != 0 {
        eprintln!("Error: {} failed", what);
    } else if g_ik_verbose() {
        eprintln!("ok: {}", what);
    }
    r
}

fn ok_or_err(r: bool) -> i32 { if r { 0 } else { -1 } }

/// Vendor order (main @ 0x804ef72..0x804f18b): fw version, config (no
/// session), session open, commit, info, key refresh unless info == 1.
/// No password is involved anywhere in here.
pub fn ik_bringup(k: &mut Ik, st: &mut IkState) -> i32 {
    *st = IkState::new();
    let mut fw = 0u16;
    if step("firmware version query (20 E3 2C)", ok_or_err(match ik_fwver(k) {
        Some(v) => { fw = v; true }
        None => false,
    })) != 0 {
        return -1;
    }
    println!("Firmware version word : 0x{:04x} ({} key refresh, {} unlock send)",
             fw,
             if fw >= IK_FW_REFRESH_V2_MIN { "v2" } else { "v1" },
             if ik_unlock_is_chunked(fw) { "chunked" } else { "single-CDB" });
    if step("config query (20 E0 24 01)", ok_or_err(match ik_config(k) {
        Some(v) => { st.config = v; true }
        None => false,
    })) != 0 {
        return -1;
    }
    println!("Config word           : 0x{:04x}{}", st.config,
             if st.config & 1 != 0 { " (enterprise)" } else { "" });
    if st.config & !0x3F != 0 {
        eprintln!("Error: config 0x{:04x} not supported by the vendor client either",
                  st.config);
        return -1;
    }
    if step("session open (20 E3 20 00 02)", ok_or_err(ik_session_open(k))) != 0
        || step("session commit (20 E3 20 03)", ok_or_err(ik_session_commit(k))) != 0
    {
        return -1;
    }
    println!("Session               : {:02x} {:02x} (secure channel up)",
             k.sess[0], k.sess[1]);
    if step("device info (20 E0 0A)", ok_or_err(match ik_info(k) {
        Some(v) => { st.info_mode = v; true }
        None => false,
    })) != 0 {
        return -1;
    }
    if st.info_mode != 1 && step("key refresh (20 E0 2A / 2E)", ik_key_refresh(k)) != 0 {
        return -1;
    }
    println!("Info mode             : {} ({})", st.info_mode,
             if st.info_mode == 1 { "no refresh" } else { "key refreshed" });
    0
}

fn read_state(k: &mut Ik, st: &mut IkState) -> i32 {
    if step("initialized query (20 E0 25)", ok_or_err(match ik_initialized(k) {
        Some(v) => { st.initialized = v; true }
        None => false,
    })) != 0
        || step("lock state query (20 E0 2D)", ok_or_err(match ik_unlocked(k) {
            Some(v) => { st.unlocked = v; true }
            None => false,
        })) != 0
    {
        return -1;
    }
    st.attempts = match ik_attempts(k) { Some(v) => v as i32, None => -1 };
    0
}

fn print_state(st: &IkState) {
    println!("Initialized           : {}", if st.initialized { "yes" } else { "NO" });
    println!("State                 : {}", if st.unlocked { "unlocked" } else { "locked" });
    if st.attempts < 0 || st.attempts == 0xFF {
        println!("Attempts remaining    : unknown");
    } else {
        println!("Attempts remaining    : {}", st.attempts);
    }
}

pub fn ik_run_status(k: &mut Ik) -> i32 {
    let mut st = IkState::new();
    if ik_bringup(k, &mut st) != 0 || read_state(k, &mut st) != 0 {
        return 2;
    }
    print_state(&st);
    let mut pub_ = IkPub::new();
    if step("unlock key read (20 E0 0B 06 01)",
            ok_or_err(match ik_read_unlock_pub(k) { Some(p) => { pub_ = p; true } None => false })) != 0
    {
        return 2;
    }
    println!("Unlock key            : RSA-{}, e {} byte(s)", 2048, pub_.e_len);
    println!("\nStatus OK: every pre-password step of the protocol worked.");
    if st.unlocked { 0 } else { 1 }
}

fn report_failure(k: &mut Ik) -> i32 {
    eprintln!("Unlock rejected (sense {:x}/{:02x}/{:02x}).", k.sense_key, k.asc, k.ascq);
    if let Some(left) = ik_attempts(k) {
        let left = left as i32;
        if left != 0xFF {
            eprintln!("Attempts remaining: {}", left);
            if left <= 1 {
                eprintln!("Do NOT retry automatically: the drive erases itself on the next wrong attempt.");
            }
        }
    }
    eprintln!("Unplug and replug the IronKey before trying again.");
    1
}

pub fn ik_run_unlock(k: &mut Ik, password: &[u8], flags: u16) -> i32 {
    let mut st = IkState::new();
    if ik_bringup(k, &mut st) != 0 || read_state(k, &mut st) != 0 {
        eprintln!("Handshake failed: password NOT sent.");
        return 2;
    }
    print_state(&st);
    if st.unlocked {
        println!("This IronKey is already unlocked.");
        return 0;
    }
    if !st.initialized {
        eprintln!("This IronKey is not initialized.");
        return 2;
    }
    if st.attempts >= 0 && st.attempts <= 1 {
        eprintln!("Refusing: final attempt before self-destruct.");
        return 2;
    }
    let mut pub_ = IkPub::new();
    let mut nonce = [0u8; 8];
    let mut ct = [0u8; 256];
    let mut r = 0;
    let mut prepared = false;
    if step("unlock key read (20 E0 0B 06 01)",
            ok_or_err(match ik_read_unlock_pub(k) { Some(p) => { pub_ = p; true } None => false })) == 0
        && step("nonce (20 E0 0D 08 01)", ok_or_err(ik_nonce(k, &mut nonce))) == 0
        && step("password encryption", ok_or_err(match ik_password_ct(&pub_, password, &nonce) {
            Some(c) => { ct = c; true }
            None => false,
        })) == 0
    {
        prepared = true;
    }
    if prepared {
        r = ik_unlock_send(k, &ct, flags);
    }
    cleanse(&mut ct);
    cleanse(&mut nonce);
    if !prepared || r != 0 {
        return report_failure(k);
    }
    let yes = ik_unlocked(k).unwrap_or_default();
    if !yes {
        return report_failure(k);
    }
    println!("\nUnlock successful{}.",
             if flags == IK_FLAGS_READONLY { " (read-only)" } else { "" });
    println!("The secure volume is the IronKey \"Secure Drive\" disk; check lsblk.");
    0
}
