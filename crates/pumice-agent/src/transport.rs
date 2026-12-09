//! Non-blocking framed transport over `VirtioConsole` ports (or Unix sockets/FDs in host tests).
//!
//! Port 0 (`ctrl`, `/dev/vport0p0`) and Port 1 (`data`, `/dev/vport0p1`) are completely
//! independent channels with separate queues and `epoll` registrations so Port 1 traffic
//! can never head-of-line block Port 0 control messages.

use std::collections::VecDeque;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{io, thread};

use pumice_proto::wire::{Frame, HEADER_LEN, MAX_FRAME_LEN, WIRE_MAGIC, WireError};

const MAX_RX_BUFFER: usize = MAX_FRAME_LEN * 2;

/// Non-blocking framed byte-stream channel backed by a file descriptor.
#[derive(Debug)]
pub struct PortChannel {
    fd: OwnedFd,
    rx_buf: Vec<u8>,
    tx_queue: VecDeque<Vec<u8>>,
    tx_offset: usize,
    tx_queued_bytes: usize,
    peer_eof: bool,
}

impl PortChannel {
    /// Open a named Linux `virtio_console` port (e.g. `"pumice.ctrl"` -> `/dev/vport<N>p0`)
    /// by resolving `/sys/class/virtio-ports/*/name`, falling back to `fallback_path`.
    ///
    /// Linux assigns the `virtio` device index `N` dynamically based on probe order across all
    /// virtio devices (e.g., `pmem0` = `virtio0`, `rng` = `virtio1`, `console` = `virtio2` ->
    /// `/dev/vport2p0`), so scanning sysfs by port name is authoritative.
    pub fn open_virtio_port(
        port_name: &str,
        fallback_path: &Path,
        wait_for_device: bool,
    ) -> io::Result<Self> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(dev_path) = discover_virtio_port_in(
                Path::new("/sys/class/virtio-ports"),
                Path::new("/dev"),
                port_name,
            ) {
                match open_nonblock_rw(&dev_path) {
                    Ok(fd) => return Ok(Self::from_owned_fd(fd)),
                    Err(e)
                        if wait_for_device
                            && e.kind() == io::ErrorKind::NotFound
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }

            match std::fs::metadata(fallback_path) {
                Ok(_) => return Self::open_path(fallback_path, wait_for_device),
                Err(e)
                    if wait_for_device
                        && e.kind() == io::ErrorKind::NotFound
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Open a `VirtioConsole` character device (or connect to a Unix domain socket for host tests).
    ///
    /// When `wait_for_device` is `true`, retries briefly on `ENOENT` while `devtmpfs` finishes
    /// creating `/dev/vport0p*` during early boot.
    pub fn open_path(path: &Path, wait_for_device: bool) -> io::Result<Self> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match std::fs::metadata(path) {
                Ok(meta) if meta.file_type().is_socket() => {
                    let stream = UnixStream::connect(path)?;
                    stream.set_nonblocking(true)?;
                    let fd: OwnedFd = stream.into();
                    set_nonblock_cloexec(fd.as_raw_fd())?;
                    return Ok(Self::from_owned_fd(fd));
                }
                Ok(_) => {
                    let fd = open_nonblock_rw(path)?;
                    return Ok(Self::from_owned_fd(fd));
                }
                Err(e)
                    if wait_for_device
                        && e.kind() == io::ErrorKind::NotFound
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Adopt a pre-opened file descriptor (e.g., an inherited `socketpair` FD in host tests).
    ///
    /// # Safety
    /// Caller guarantees `raw_fd` is a valid, open file descriptor owned exclusively by this
    /// channel.
    pub unsafe fn from_raw_fd(raw_fd: RawFd) -> io::Result<Self> {
        set_nonblock_cloexec(raw_fd)?;
        // SAFETY: ownership transferred by caller contract.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        Ok(Self::from_owned_fd(fd))
    }

    fn from_owned_fd(fd: OwnedFd) -> Self {
        Self {
            fd,
            rx_buf: Vec::with_capacity(8192),
            tx_queue: VecDeque::new(),
            tx_offset: 0,
            tx_queued_bytes: 0,
            peer_eof: false,
        }
    }

    /// Underlying raw file descriptor for `epoll` registration.
    #[must_use]
    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Returns `true` when there are unsent bytes waiting for `EPOLLOUT`.
    #[must_use]
    pub fn has_pending_tx(&self) -> bool {
        !self.tx_queue.is_empty()
    }

    /// Total queued outbound bytes not yet accepted by the kernel.
    #[must_use]
    pub fn queued_tx_bytes(&self) -> usize {
        self.tx_queued_bytes
    }

    /// Returns `true` if a read returned EOF (socket closed by peer).
    #[must_use]
    pub const fn peer_eof(&self) -> bool {
        self.peer_eof
    }

    /// Clear `peer_eof` flag (used if a char device port reopens).
    pub fn clear_eof(&mut self) {
        self.peer_eof = false;
    }

    /// Enqueue a frame for transmission and eagerly flush without blocking.
    pub fn send_frame(&mut self, frame: &Frame) -> Result<(), WireError> {
        let encoded = frame.encode()?;
        self.tx_queued_bytes = self.tx_queued_bytes.saturating_add(encoded.len());
        self.tx_queue.push_back(encoded);
        let _ = self.flush_tx();
        Ok(())
    }

    /// Flush queued outbound bytes until the queue drains or the kernel returns `EAGAIN`.
    pub fn flush_tx(&mut self) -> io::Result<()> {
        while let Some(front) = self.tx_queue.front() {
            let slice = &front[self.tx_offset..];
            // SAFETY: valid open fd and initialized byte slice.
            let n = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    slice.as_ptr().cast::<libc::c_void>(),
                    slice.len(),
                )
            };
            if n > 0 {
                let written = usize::try_from(n).unwrap_or(0);
                self.tx_offset += written;
                self.tx_queued_bytes = self.tx_queued_bytes.saturating_sub(written);
                if self.tx_offset >= front.len() {
                    self.tx_queue.pop_front();
                    self.tx_offset = 0;
                }
            } else if n == 0 {
                break;
            } else {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EAGAIN | libc::EINTR) => break,
                    Some(libc::EPIPE | libc::ECONNRESET) => {
                        self.peer_eof = true;
                        return Err(err);
                    }
                    _ => return Err(err),
                }
            }
        }
        Ok(())
    }

    /// Read all currently available bytes without blocking and decode complete frames.
    ///
    /// Invalid frames are recorded in `errors` and resynchronized cleanly without panicking.
    pub fn read_frames(&mut self) -> (Vec<Frame>, Vec<WireError>) {
        let mut scratch = [0u8; 16 * 1024];
        loop {
            let avail = MAX_RX_BUFFER.saturating_sub(self.rx_buf.len());
            if avail == 0 {
                // Leave excess buffered in the kernel until complete frames above are drained;
                // under level-triggered EPOLLIN the next turn finishes draining cleanly.
                break;
            }
            let to_read = scratch.len().min(avail);
            // SAFETY: valid open fd and writable stack buffer up to `to_read <= scratch.len()`.
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    scratch.as_mut_ptr().cast::<libc::c_void>(),
                    to_read,
                )
            };
            if n > 0 {
                let count = usize::try_from(n).unwrap_or(0);
                self.rx_buf.extend_from_slice(&scratch[..count]);
            } else if n == 0 {
                self.peer_eof = true;
                break;
            } else {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EAGAIN) => break,
                    Some(libc::EINTR) => continue,
                    _ => {
                        self.peer_eof = true;
                        break;
                    }
                }
            }
        }

        let mut frames = Vec::new();
        let mut errors = Vec::new();
        let mut offset = 0usize;

        while offset < self.rx_buf.len() {
            match Frame::decode_stream(&self.rx_buf[offset..]) {
                Ok(Some((frame, consumed))) => {
                    frames.push(frame);
                    offset += consumed;
                }
                Ok(None) => break,
                Err(err) => {
                    errors.push(err);
                    offset += 1;
                    if let Some(next_magic) = find_magic(&self.rx_buf[offset..]) {
                        offset += next_magic;
                    } else {
                        let keep = usize::from(!self.rx_buf.is_empty());
                        offset = self.rx_buf.len().saturating_sub(keep);
                        break;
                    }
                }
            }
        }

        if offset > 0 {
            self.rx_buf.drain(..offset);
        }
        if self.rx_buf.is_empty() && self.rx_buf.capacity() > HEADER_LEN * 1024 {
            self.rx_buf.shrink_to(8192);
        }

        (frames, errors)
    }
}

fn discover_virtio_port_in(sysfs_dir: &Path, dev_dir: &Path, port_name: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(sysfs_dir).ok()?;
    for entry in entries.flatten() {
        let name_path = entry.path().join("name");
        if let Ok(raw) = std::fs::read_to_string(&name_path)
            && raw.trim_matches(['\n', '\r', '\0']) == port_name
        {
            return Some(dev_dir.join(entry.file_name()));
        }
    }
    None
}

fn find_magic(buf: &[u8]) -> Option<usize> {
    let needle = WIRE_MAGIC.to_le_bytes();
    buf.windows(2).position(|w| w == needle)
}

fn open_nonblock_rw(path: &Path) -> io::Result<OwnedFd> {
    let s = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF8 path"))?;
    let c_path = CString::new(s)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL byte"))?;
    // SAFETY: valid NUL-terminated path with standard flags.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was just returned by libc::open and is owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn set_nonblock_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl F_GETFL/F_SETFL/F_GETFD/F_SETFD on valid fd.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd_flags = libc::fcntl(fd, libc::F_GETFD);
        if fd_flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use pumice_proto::wire::{FLAG_NONE, MsgType, Ping};

    use super::*;

    #[test]
    fn partial_read_and_malformed_resync() {
        let (mut host, guest_sock) = UnixStream::pair().unwrap();
        let guest_fd: OwnedFd = guest_sock.into();
        set_nonblock_cloexec(guest_fd.as_raw_fd()).unwrap();
        let mut ch = PortChannel::from_owned_fd(guest_fd);

        let f1 = Frame::new(MsgType::Ping, FLAG_NONE, 2, 9, Ping { nonce: 123 }.encode()).unwrap();
        let f2 = Frame::new(
            MsgType::Ping,
            FLAG_NONE,
            2,
            10,
            Ping { nonce: 456 }.encode(),
        )
        .unwrap();
        let b1 = f1.encode().unwrap();
        let b2 = f2.encode().unwrap();

        host.write_all(&b1[..10]).unwrap();
        let (frames, errs) = ch.read_frames();
        assert!(frames.is_empty());
        assert!(errs.is_empty());

        host.write_all(&b1[10..]).unwrap();
        host.write_all(&[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        host.write_all(&b2).unwrap();

        let (frames, errs) = ch.read_frames();
        assert_eq!(frames, vec![f1, f2]);
        assert!(!errs.is_empty());
    }

    #[test]
    fn discovers_virtio_port_by_sysfs_name() {
        let base =
            std::env::temp_dir().join(format!("pumice-agent-sysfs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let sysfs = base.join("sys");
        let dev = base.join("dev");
        std::fs::create_dir_all(sysfs.join("vport2p0")).unwrap();
        std::fs::create_dir_all(sysfs.join("vport2p1")).unwrap();
        std::fs::write(sysfs.join("vport2p0/name"), "pumice.ctrl\n").unwrap();
        std::fs::write(sysfs.join("vport2p1/name"), "pumice.data\n").unwrap();

        assert_eq!(
            discover_virtio_port_in(&sysfs, &dev, "pumice.ctrl"),
            Some(dev.join("vport2p0"))
        );
        assert_eq!(
            discover_virtio_port_in(&sysfs, &dev, "pumice.data"),
            Some(dev.join("vport2p1"))
        );
        assert_eq!(discover_virtio_port_in(&sysfs, &dev, "missing"), None);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn burst_larger_than_max_rx_buffer_decodes_without_dropping_frames() {
        let (mut host, guest_sock) = UnixStream::pair().unwrap();
        let guest_fd: OwnedFd = guest_sock.into();
        set_nonblock_cloexec(guest_fd.as_raw_fd()).unwrap();
        let mut ch = PortChannel::from_owned_fd(guest_fd);

        let payload = vec![0x42u8; 200 * 1024];
        let writer = std::thread::spawn(move || {
            for seq in 0..6u64 {
                let f = Frame::new(MsgType::ExecStdin, FLAG_NONE, 1, 900 + seq, payload.clone())
                    .unwrap();
                host.write_all(&f.encode().unwrap()).unwrap();
            }
        });

        let mut decoded = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while decoded.len() < 6 && Instant::now() < deadline {
            let (frames, errs) = ch.read_frames();
            assert!(errs.is_empty(), "unexpected wire errors: {errs:?}");
            decoded.extend(frames);
            if decoded.len() < 6 {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        writer.join().unwrap();
        assert_eq!(decoded.len(), 6);
        for (i, frame) in decoded.iter().enumerate() {
            assert_eq!(frame.header.req_id, 900 + i as u64);
            assert_eq!(frame.payload.len(), 200 * 1024);
        }
    }
}
