use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pumice_proto::v1::{RunInteractiveRequest, run_interactive_request};
use tokio::sync::mpsc;

pub(super) struct RawTerminalGuard {
    fd: RawFd,
    original: libc::termios,
}

impl RawTerminalGuard {
    pub(super) fn enter(fd: RawFd) -> io::Result<Self> {
        let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `fd` is a valid open terminal file descriptor and `original` is a writable
        // pointer to `libc::termios`.
        if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `tcgetattr` succeeded and fully initialized `original`.
        let original = unsafe { original.assume_init() };
        let mut raw = original;
        // SAFETY: `raw` is a valid initialized `libc::termios`.
        unsafe { libc::cfmakeraw(&mut raw) };
        // SAFETY: `fd` is valid and `raw` is an initialized `libc::termios`.
        if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, original })
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        // SAFETY: `self.fd` remains open for the process lifetime and `self.original` was
        // captured by `tcgetattr`. Use `TCSANOW` so `Drop` never blocks.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

pub(super) struct StdinPumpGuard {
    stop: Arc<AtomicBool>,
    wake_wr: Option<OwnedFd>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn send_interactive_interruptible(
    tx: &mpsc::Sender<RunInteractiveRequest>,
    stop: &AtomicBool,
    req: RunInteractiveRequest,
) -> bool {
    let mut pending = Some(req);
    loop {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        let item = pending.take().expect("pending RunInteractiveRequest");
        match tx.try_send(item) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
            Err(mpsc::error::TrySendError::Full(returned)) => {
                pending = Some(returned);
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn create_cloexec_pipe() -> io::Result<[RawFd; 2]> {
    let mut pipe_fds = [0 as RawFd; 2];
    // SAFETY: `pipe_fds` points to a 2-element `RawFd` array.
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pipe_fds)
}

#[cfg(not(target_os = "linux"))]
fn create_cloexec_pipe() -> io::Result<[RawFd; 2]> {
    let mut pipe_fds = [0 as RawFd; 2];
    // SAFETY: `pipe_fds` points to a 2-element `RawFd` array.
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for fd in pipe_fds {
        // SAFETY: `fd` is an open pipe descriptor returned by `libc::pipe`.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            let err = io::Error::last_os_error();
            // SAFETY: close both open pipe descriptors on failure.
            unsafe {
                libc::close(pipe_fds[0]);
                libc::close(pipe_fds[1]);
            }
            return Err(err);
        }
    }
    Ok(pipe_fds)
}

impl StdinPumpGuard {
    pub(super) fn spawn(
        stdin_fd: RawFd,
        tx: mpsc::Sender<RunInteractiveRequest>,
    ) -> io::Result<Self> {
        let pipe_fds = create_cloexec_pipe()?;
        // SAFETY: `create_cloexec_pipe` succeeded and initialized both file descriptors exclusively.
        let wake_rd = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        // SAFETY: `create_cloexec_pipe` succeeded and initialized both file descriptors exclusively.
        let wake_wr = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);

        let handle = std::thread::Builder::new()
            .name("pumice-stdin-pump".to_string())
            .spawn(move || {
                let mut buf = [0u8; 8192];
                while !stop_thread.load(Ordering::Acquire) {
                    let mut fds = [
                        libc::pollfd {
                            fd: stdin_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: wake_rd.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    // SAFETY: `fds` points to a valid 2-element `pollfd` array with open
                    // descriptors.
                    let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        let _ = send_interactive_interruptible(
                            &tx,
                            &stop_thread,
                            RunInteractiveRequest {
                                input: Some(run_interactive_request::Input::StdinEof(true)),
                            },
                        );
                        break;
                    }
                    if fds[1].revents != 0 || stop_thread.load(Ordering::Acquire) {
                        break;
                    }
                    if fds[0].revents
                        & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)
                        != 0
                    {
                        // SAFETY: `stdin_fd` is valid fd 0 and `buf` is a writable byte buffer.
                        let n = unsafe { libc::read(stdin_fd, buf.as_mut_ptr().cast(), buf.len()) };
                        if n < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            let _ = send_interactive_interruptible(
                                &tx,
                                &stop_thread,
                                RunInteractiveRequest {
                                    input: Some(run_interactive_request::Input::StdinEof(true)),
                                },
                            );
                            break;
                        }
                        if n == 0 {
                            let _ = send_interactive_interruptible(
                                &tx,
                                &stop_thread,
                                RunInteractiveRequest {
                                    input: Some(run_interactive_request::Input::StdinEof(true)),
                                },
                            );
                            break;
                        }
                        let len = usize::try_from(n).unwrap_or(0);
                        if !send_interactive_interruptible(
                            &tx,
                            &stop_thread,
                            RunInteractiveRequest {
                                input: Some(run_interactive_request::Input::Stdin(
                                    buf[..len].to_vec(),
                                )),
                            },
                        ) {
                            break;
                        }
                    }
                }
            })?;

        Ok(Self {
            stop,
            wake_wr: Some(wake_wr),
            handle: Some(handle),
        })
    }
}

impl Drop for StdinPumpGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        drop(self.wake_wr.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub(super) fn query_terminal_winsize(fd: RawFd) -> Option<(u32, u32)> {
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `ws` is a valid mutable `libc::winsize` pointer for `TIOCGWINSZ`.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        Some((u32::from(ws.ws_col), u32::from(ws.ws_row)))
    } else {
        None
    }
}
