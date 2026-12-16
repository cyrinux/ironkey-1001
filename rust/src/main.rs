//! ironkey1001: native unlocker for the original IronKey (USB 1953:1001,
//! firmware 1.xx). Default action is the password-free --status; unlocking
//! needs an explicit --unlock.

mod ffi;

/// Wipe sensitive bytes (best-effort, volatile writes).
pub fn cleanse(buf: &mut [u8]) {
    ffi::cleanse(buf);
}

pub fn g_ik_verbose() -> bool {
    ik1001::VERBOSE.load(std::sync::atomic::Ordering::Relaxed)
}

mod flow;
mod ik1001;
mod keys;
mod mock;
mod scsi;
mod selftest;
mod utils;
mod xport;

use std::process::exit;
use std::sync::atomic::Ordering;

use crate::flow::{ik_run_status, ik_run_unlock};
use crate::ik1001::{Ik, IK_FLAGS_READONLY, VERBOSE};
use crate::selftest::ik_selftest;
use crate::utils::{prompt_password, read_password_stdin};
use crate::xport::{ik_check_old_protocol, ik_find_device, ik_open_device};

#[derive(Default)]
struct Opts {
    unlock: bool,
    readonly: bool,
    pw_stdin: bool,
    selftest: bool,
    device: Option<String>,
}

fn usage(p: &str) {
    println!("Usage: {} [--status | --unlock [--readonly] [--password-stdin]] [--device /dev/sdX] [-v]\n       {} --selftest\n\nOriginal IronKey (USB 1953:1001, firmware 1.xx) on Linux.\n  --status          handshake + state only, never sends a password (default)\n  --unlock          unlock (prompts for the password)\n  --readonly        unlock read-only (vendor flag 0xFFFA)\n  --password-stdin  read the password from stdin\n  --device PATH     IronKey \"Secure Drive\" node (/dev/sdX or /dev/sgN)\n  --selftest        offline checks against a simulated device\n  -v                trace every CDB (plaintext, before encryption)", p, p);
}

fn parse(args: &[String]) -> Result<Opts, ()> {
    let mut o = Opts::default();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--status" {
            o.unlock = false;
        } else if a == "--unlock" {
            o.unlock = true;
        } else if a == "--readonly" {
            o.readonly = true;
        } else if a == "--password-stdin" {
            o.pw_stdin = true;
        } else if a == "--selftest" {
            o.selftest = true;
        } else if a == "--device" && i + 1 < args.len() {
            i += 1;
            o.device = Some(args[i].clone());
        } else if let Some(rest) = a.strip_prefix("--device=") {
            if rest.is_empty() { return Err(()); }
            o.device = Some(rest.to_string());
        } else if a == "-v" || a == "--verbose" {
            VERBOSE.store(true, Ordering::Relaxed);
        } else {
            return Err(());
        }
        i += 1;
    }
    Ok(o)
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let p = argv.first().map(|s| s.as_str()).unwrap_or("ironkey1001");
    let o = match parse(&argv[1..]) {
        Ok(o) => o,
        Err(()) => {
            usage(p);
            exit(2);
        }
    };
    if o.selftest {
        exit(ik_selftest());
    }
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("Warning: not root; SG_IO will likely be denied.");
    }
    let mut k = Ik::init();
    let path = match &o.device {
        Some(dev) => dev.clone(),
        None => match ik_find_device() {
            Some(found) => found,
            None => {
                eprintln!("Error: no IronKey \"Secure Drive\" disk found (try --device).");
                exit(2);
            }
        },
    };
    if ik_open_device(&mut k, &path) != 0 {
        exit(2);
    }
    let rev = match ik_check_old_protocol(&k) {
        Ok(rev) => rev,
        Err(_) => {
            k.dispose();
            cleanse(&mut k.sess);
            exit(2);
        }
    };
    println!("Device                : {} (IronKey, firmware rev {})", path, rev);
    let r;
    if !o.unlock {
        r = ik_run_status(&mut k);
    } else {
        let pw = if o.pw_stdin {
            match read_password_stdin() {
                Some(pw) => pw,
                None => {
                    eprintln!("Error: empty or over-long password");
                    k.dispose();
                    exit(2);
                }
            }
        } else {
            let pw = prompt_password();
            if pw.is_empty() || pw.len() > 255 {
                eprintln!("Error: empty or over-long password");
                k.dispose();
                exit(2);
            }
            pw
        };
        let mut pw = pw;
        let flags = if o.readonly { IK_FLAGS_READONLY } else { 0 };
        r = ik_run_unlock(&mut k, &pw, flags);
        cleanse(&mut pw);
    }
    k.dispose();
    exit(r);
}
