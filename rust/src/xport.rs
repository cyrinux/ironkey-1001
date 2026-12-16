//! Device discovery, protocol-generation check and opening the block /
//! character device node (port of ik1001_xport.c).

use std::ffi::CString;
use std::fs;
use std::os::raw::c_int;

use libc::{self, O_CLOEXEC, O_NONBLOCK, O_RDWR};

use crate::ik1001::Ik;
use crate::scsi::{scsi_inquiry, sg_xfer};

/// Port of `ik_open_device`: open the device node O_RDWR|O_NONBLOCK|O_CLOEXEC,
/// check that it is a block or char device, and install the real SG_IO
/// transport.
pub fn ik_open_device(k: &mut Ik, path: &str) -> i32 {
    if path.len() > 255 {
        eprintln!("Error: device path too long");
        return -1;
    }
    let cs = match CString::new(path) {
        Ok(c) => c,
        Err(_) => return -1,
    };
    let fd = unsafe { libc::open(cs.as_ptr(), O_RDWR | O_NONBLOCK | O_CLOEXEC) };
    if fd < 0 {
        perror(path);
        return -1;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let r = fstat_fd(fd, &mut st);
    if r != 0 {
        perror(path);
        unsafe { libc::close(fd) };
        return -1;
    }
    let mode = st.st_mode;
    let is_blk = (mode & libc::S_IFMT) == libc::S_IFBLK;
    let is_chr = (mode & libc::S_IFMT) == libc::S_IFCHR;
    if !is_blk && !is_chr {
        eprintln!("Error: {} is not a block or SCSI generic device", path);
        unsafe { libc::close(fd) };
        return -1;
    }
    k.path = path.to_string();
    k.fd = fd;
    k.xfer = Some(sg_xfer_hook);
    k.xfer_ctx = &mut k.fd as *mut i32 as *mut ();
    0
}

fn fstat_fd(fd: i32, st: &mut libc::stat) -> c_int {
    unsafe { libc::fstat(fd, st) }
}

fn perror(path: &str) {
    let err = std::io::Error::last_os_error();
    eprintln!("{}: {}", path, err);
}

/// Discovery: find the IronKey "Secure Drive" LUN under /sys/block, by
/// vendor/model strings.
fn sg_xfer_hook(ctx: *mut (), dir: i32, cdb: &[u8; 16], buf: &mut [u8],
                got: &mut usize, sense: &mut [u8; 32], sl: &mut usize) -> i32 {
    let fd = unsafe { &mut *(ctx as *mut i32) };
    sg_xfer(fd, dir, cdb, buf, got, sense, sl)
}

pub fn ik_find_device() -> Option<String> {
    let entries = fs::read_dir("/sys/block").ok()?;
    let mut names: Vec<String> = Vec::new();
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("sd") && name.len() <= 20 {
            names.push(name);
        }
    }
    names.sort();
    for name in names {
        let vendor_path = format!("/sys/block/{}/device/vendor", name);
        let v = match sysfs_word(&vendor_path) {
            Some(v) => v,
            None => continue,
        };
        if !v.starts_with("IronKey") {
            continue;
        }
        let model_path = format!("/sys/block/{}/device/model", name);
        if let Some(m) = sysfs_word(&model_path) {
            if m.contains("Secure Drive") {
                return Some(format!("/dev/{}", name));
            }
        }
    }
    None
}

fn sysfs_word(path: &str) -> Option<String> {
    let mut bytes = fs::read(path).ok()?;
    // Trim trailing newline / spaces like the C helper.
    while let Some(&b) = bytes.last() {
        if b == b'\n' || b == b' ' {
            bytes.pop();
        } else {
            break;
        }
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Port of `ik_check_old_protocol` (fcn.0805b410): INQUIRY rev "X.YY" with
/// X != '1' and Y == '.' is the newer (S200) protocol.
/// Returns (old_protocol_ok, rev_string).
pub fn ik_check_old_protocol(k: &Ik) -> Result<String, i32> {
    let mut inq = [0u8; 96];
    if scsi_inquiry(k.fd, &mut inq) != 0 {
        eprintln!("Error: INQUIRY failed on {}", k.path);
        return Err(-1);
    }
    let rev = String::from_utf8_lossy(&inq[32..36]).trim_end().to_string();
    let vendor = String::from_utf8_lossy(&inq[8..15]);
    if vendor != "IronKey" {
        eprintln!("Error: {} is not an IronKey", k.path);
        return Err(-1);
    }
    if inq[33] == b'.' && inq[32] != b'1' {
        eprintln!("Error: firmware rev {} uses the newer (S200) protocol; \
                  use ironkey_unlock instead.", rev);
        return Err(-1);
    }
    Ok(rev)
}
