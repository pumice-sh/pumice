//! Linux PTY allocation, controlling-terminal setup, and window-size helpers (`musl`-clean).

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::transport::set_nonblock_cloexec;

const DEFAULT_PTY_COLS: u16 = 80;
const DEFAULT_PTY_ROWS: u16 = 24;

/// Allocated master/slave pseudo-terminal pair.
#[derive(Debug)]
pub struct PtyPair {
    pub master: OwnedFd,
    pub slave: OwnedFd,
}

/// Allocate and unlock a Linux PTY pair (`/dev/ptmx` + `/dev/pts/<N>`) and configure initial
/// window dimensions (`80x24` when `cols == 0` or `rows == 0`).
pub fn open_pty(cols: u16, rows: u16) -> Result<PtyPair, String> {
    let master = open_ptmx()?;
    set_nonblock_cloexec(master.as_raw_fd())
        .map_err(|e| format!("failed to set PTY master nonblock/cloexec: {e}"))?;

    let unlock: libc::c_int = 0;
    // SAFETY: `master` is a valid ptmx fd and `unlock` is a valid stack `c_int`.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK as _, &raw const unlock) } != 0 {
        return Err(format!(
            "ioctl(TIOCSPTLCK) failed: {}",
            io::Error::last_os_error()
        ));
    }

    let mut pty_num: libc::c_uint = 0;
    // SAFETY: `master` is a valid ptmx fd and `pty_num` is a valid mutable `c_uint`.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN as _, &raw mut pty_num) } != 0 {
        return Err(format!(
            "ioctl(TIOCGPTN) failed: {}",
            io::Error::last_os_error()
        ));
    }

    let slave_path = CString::new(format!("/dev/pts/{pty_num}"))
        .map_err(|_| "slave pty path contained NUL".to_string())?;
    // SAFETY: `slave_path` is a valid NUL-terminated path string.
    let slave_raw = unsafe {
        libc::open(
            slave_path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_raw < 0 {
        return Err(format!(
            "failed to open {}: {}",
            slave_path.to_string_lossy(),
            io::Error::last_os_error()
        ));
    }
    // SAFETY: `slave_raw` is a newly opened valid fd returned by `open`.
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    let eff_cols = if cols == 0 { DEFAULT_PTY_COLS } else { cols };
    let eff_rows = if rows == 0 { DEFAULT_PTY_ROWS } else { rows };
    set_winsize(master.as_raw_fd(), eff_cols, eff_rows)
        .map_err(|e| format!("failed to set initial PTY winsize: {e}"))?;

    Ok(PtyPair { master, slave })
}

/// Update the PTY window size (`TIOCSWINSZ`), which automatically delivers `SIGWINCH` to the
/// foreground process group.
pub fn set_winsize(master_fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `master_fd` is an open PTY fd and `ws` is a valid `libc::winsize` struct.
    if unsafe { libc::ioctl(master_fd, libc::TIOCSWINSZ as _, &raw const ws) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Read the current PTY window size (`(cols, rows)`).
#[cfg(test)]
pub fn get_winsize(fd: RawFd) -> io::Result<(u16, u16)> {
    // SAFETY: `winsize` is a plain-old-data C struct.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open PTY fd and `ws` is a valid mutable `libc::winsize`.
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &raw mut ws) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((ws.ws_col, ws.ws_row))
}

/// Returns `true` if the PTY line discipline is currently in canonical (`ICANON`) mode.
pub fn is_canonical_mode(fd: RawFd) -> bool {
    // SAFETY: `termios` is a plain-old-data C struct.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open PTY fd and `t` is a valid mutable `libc::termios`.
    if unsafe { libc::tcgetattr(fd, &raw mut t) } != 0 {
        return false;
    }
    (t.c_lflag & libc::ICANON) != 0
}

/// Returns the configured `VEOF` control byte for the PTY (default `0x04` = Ctrl-D).
pub fn veof_byte(fd: RawFd) -> u8 {
    // SAFETY: `termios` is a plain-old-data C struct.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open PTY fd and `t` is a valid mutable `libc::termios`.
    if unsafe { libc::tcgetattr(fd, &raw mut t) } != 0 {
        return 0x04;
    }
    let ch = t.c_cc[libc::VEOF];
    if ch == 0 { 0x04 } else { ch }
}

fn open_ptmx() -> Result<OwnedFd, String> {
    // SAFETY: static C string literal `/dev/ptmx`.
    let raw = unsafe {
        libc::open(
            c"/dev/ptmx".as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if raw >= 0 {
        // SAFETY: `raw` is a newly opened valid fd.
        return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
    }

    let first_err = io::Error::last_os_error();
    // SAFETY: valid POSIX flags for `posix_openpt`.
    let pt = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    if pt < 0 {
        return Err(format!(
            "failed to open /dev/ptmx ({first_err}) or posix_openpt ({})",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: `pt` is a newly opened valid fd.
    Ok(unsafe { OwnedFd::from_raw_fd(pt) })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[test]
    fn open_pty_and_resize_updates_winsize() {
        let pair = open_pty(0, 0).expect("open_pty should succeed");
        assert_eq!(get_winsize(pair.master.as_raw_fd()).unwrap(), (80, 24));
        assert_eq!(get_winsize(pair.slave.as_raw_fd()).unwrap(), (80, 24));

        set_winsize(pair.master.as_raw_fd(), 132, 48).unwrap();
        assert_eq!(get_winsize(pair.slave.as_raw_fd()).unwrap(), (132, 48));

        let mut master = std::fs::File::from(pair.master);
        let mut slave = std::fs::File::from(pair.slave);
        master.write_all(b"ping\n").unwrap();
        let mut buf = [0u8; 16];
        let n = slave.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping\n");
    }
}
