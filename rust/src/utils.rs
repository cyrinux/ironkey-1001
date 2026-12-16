//! Small helpers (password prompt).

use std::io::{self, BufRead, Write};
use std::os::raw::c_int;

use libc::{tcgetattr, tcsetattr, termios, ECHO, SIGINT, SIGTERM, TCSANOW};

extern "C" {
    fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
}

extern "C" fn prompt_signal(_sig: c_int) {
    unsafe { libc::_exit(130) };
}

/// Prompt on stderr with ECHO off; read one line (trailing newline stripped)
/// into buf. The terminal is restored on every path, including EOF and
/// SIGINT/SIGTERM, so Ctrl-C at the prompt does not leave the shell with
/// echo disabled.
pub fn prompt_password() -> Vec<u8> {
    eprint!("IronKey password: ");
    let _ = io::stderr().flush();
    unsafe {
        let mut old: termios = std::mem::zeroed();
        let mut changed = false;
        if tcgetattr(libc::STDIN_FILENO, &mut old) == 0 {
            let mut new = old;
            new.c_lflag &= !ECHO;
            if tcsetattr(libc::STDIN_FILENO, TCSANOW, &new) == 0 {
                changed = true;
            }
        }
        signal(SIGINT, prompt_signal);
        signal(SIGTERM, prompt_signal);
        let mut line = Vec::new();
        let stdin = io::stdin();
        let mut handle = stdin.lock();
        let _ = handle.read_until(b'\n', &mut line);
        if changed {
            tcsetattr(libc::STDIN_FILENO, TCSANOW, &old);
        }
        eprintln!();
        let _ = io::stderr().flush();
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        line
    }
}

/// Read a password line from stdin (<= 255 bytes, trailing newline
/// stripped). The protocol hashes only (length & 0xFF) bytes, so a longer
/// or truncated line is rejected instead of silently authenticating a
/// prefix. The rest of an over-long line is drained so it does not become
/// a shell command.
pub fn read_password_stdin() -> Option<Vec<u8>> {
    let stdin = io::stdin();
    let mut handle = stdin.lock();
    let mut buf: Vec<u8> = Vec::new();
    let mut overlong = false;
    let mut eof = false;
    let mut b = [0u8; 1];
    loop {
        match io::Read::read(&mut handle, &mut b) {
            Ok(0) => { eof = true; break; }
            Ok(_) => {
                if b[0] == b'\n' { break; }
                if buf.len() < 255 {
                    buf.push(b[0]);
                } else {
                    overlong = true;
                }
            }
            Err(_) => { eof = true; break; }
        }
    }
    // Drain the rest of an over-long line.
    if overlong && !eof {
        loop {
            match io::Read::read(&mut handle, &mut b) {
                Ok(0) | Err(_) => break,
                Ok(_) => { if b[0] == b'\n' { break; } }
            }
        }
    }
    if overlong || buf.is_empty() || buf.len() > 255 {
        return None;
    }
    Some(buf)
}
