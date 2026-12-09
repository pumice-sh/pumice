//! Pumice minimal static PID 1 guest agent.
//!
//! Single-threaded `epoll` + `signalfd(SIGCHLD)` event loop with zero async runtime bloat.
//! Connects to `/dev/vport0p0` (Port 0 control) and `/dev/vport0p1` (Port 1 data), or
//! host-test overrides (`--no-init`, `--ctrl-path`/`--data-path`, `--ctrl-fd`/`--data-fd`).

mod copy;
mod exec;
mod init;
mod pty;
mod transport;
mod tunnel;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::time::Duration;
use std::{io, ptr};

use pumice_proto::wire::{
    AgentReady, CopyStart, DEFAULT_PROXY_LISTEN_PORT, ErrorCode, ErrorPayload, ExecCancel,
    ExecStart, ExecStdin, FLAG_NONE, FlowCredit, Frame, MsgType, NetClose, NetData, NetOpenAck,
    PROTOCOL_VERSION, Ping, Pong, PtyResize,
};

use crate::copy::CopyManager;
use crate::exec::{ExecManager, epoll_add};
use crate::transport::PortChannel;
use crate::tunnel::{TunnelManager, parse_ipv4_socket_addr};

const DEFAULT_CTRL_PATH: &str = "/dev/vport0p0";
const DEFAULT_DATA_PATH: &str = "/dev/vport0p1";
const CTRL_PORT_NAME: &str = "pumice.ctrl";
const DATA_PORT_NAME: &str = "pumice.data";

#[derive(Debug, Default)]
struct Config {
    no_init: bool,
    subreaper: bool,
    ctrl_path: Option<PathBuf>,
    data_path: Option<PathBuf>,
    ctrl_fd: Option<RawFd>,
    data_fd: Option<RawFd>,
    proxy_listen: Option<SocketAddrV4>,
    proxy_fd: Option<RawFd>,
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--no-init" => cfg.no_init = true,
            "--subreaper" => cfg.subreaper = true,
            "--ctrl-path" => {
                let v = args.next().ok_or("--ctrl-path requires a value")?;
                cfg.ctrl_path = Some(PathBuf::from(v));
            }
            "--data-path" => {
                let v = args.next().ok_or("--data-path requires a value")?;
                cfg.data_path = Some(PathBuf::from(v));
            }
            "--ctrl-fd" => {
                let v = args.next().ok_or("--ctrl-fd requires an integer fd")?;
                let fd: RawFd = v.parse().map_err(|_| "invalid --ctrl-fd")?;
                cfg.ctrl_fd = Some(fd);
            }
            "--data-fd" => {
                let v = args.next().ok_or("--data-fd requires an integer fd")?;
                let fd: RawFd = v.parse().map_err(|_| "invalid --data-fd")?;
                cfg.data_fd = Some(fd);
            }
            "--proxy-listen" => {
                let v = args
                    .next()
                    .ok_or("--proxy-listen requires an IPv4 socket address")?;
                cfg.proxy_listen = Some(parse_ipv4_socket_addr(&v)?);
            }
            "--proxy-fd" => {
                let v = args.next().ok_or("--proxy-fd requires an integer fd")?;
                let fd: RawFd = v.parse().map_err(|_| "invalid --proxy-fd")?;
                cfg.proxy_fd = Some(fd);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(cfg)
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pumice-agent: {e}");
            std::process::exit(2);
        }
    };

    let is_pid1 = std::process::id() == 1;
    if is_pid1
        && !cfg.no_init
        && let Err(e) = init::bootstrap_rootfs()
    {
        eprintln!("pumice-agent: rootfs init failed: {e}");
        std::process::exit(1);
    }

    if cfg.subreaper {
        // SAFETY: PR_SET_CHILD_SUBREAPER enables host tests to verify orphan zombie reaping.
        unsafe {
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
        }
    }

    if let Err(e) = run_agent(&cfg, is_pid1) {
        eprintln!("pumice-agent: fatal error: {e}");
        std::process::exit(1);
    }
}

fn run_agent(cfg: &Config, is_pid1: bool) -> io::Result<()> {
    // SAFETY: standard POSIX signal ignore.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let sig_fd = setup_sigchld_signalfd()?;
    let epoll_fd = create_epoll()?;

    let mut ctrl = match cfg.ctrl_fd {
        Some(fd) => {
            // SAFETY: caller passed an open inherited fd via --ctrl-fd.
            unsafe { PortChannel::from_raw_fd(fd)? }
        }
        None => match cfg.ctrl_path.as_deref() {
            Some(path) => PortChannel::open_path(path, is_pid1)?,
            None => PortChannel::open_virtio_port(
                CTRL_PORT_NAME,
                std::path::Path::new(DEFAULT_CTRL_PATH),
                is_pid1,
            )?,
        },
    };
    let mut data = match cfg.data_fd {
        Some(fd) => {
            // SAFETY: caller passed an open inherited fd via --data-fd.
            unsafe { PortChannel::from_raw_fd(fd)? }
        }
        None => match cfg.data_path.as_deref() {
            Some(path) => PortChannel::open_path(path, is_pid1)?,
            None => PortChannel::open_virtio_port(
                DATA_PORT_NAME,
                std::path::Path::new(DEFAULT_DATA_PATH),
                is_pid1,
            )?,
        },
    };

    let sig_raw = sig_fd.as_raw_fd();
    let ctrl_raw = ctrl.fd();
    let data_raw = data.fd();
    let ep_raw = epoll_fd.as_raw_fd();

    epoll_add(ep_raw, sig_raw, libc::EPOLLIN as u32)?;
    epoll_add(ep_raw, ctrl_raw, libc::EPOLLIN as u32)?;
    epoll_add(ep_raw, data_raw, libc::EPOLLIN as u32)?;

    let mut ctrl_want_out = false;
    let mut data_want_out = false;

    let ready = AgentReady {
        protocol_version: u32::from(PROTOCOL_VERSION),
        pid: std::process::id(),
        flags: 0,
    };
    if let Ok(frame) = Frame::new(MsgType::AgentReady, FLAG_NONE, 0, 0, ready.encode()) {
        let _ = ctrl.send_frame(&frame);
    }

    let mut exec_mgr = ExecManager::new();
    let mut copy_mgr = CopyManager::new();
    let mut tunnel_mgr = match cfg.proxy_fd {
        Some(fd) => {
            // SAFETY: caller passed an open listening IPv4 TCP socket FD via --proxy-fd.
            unsafe { TunnelManager::from_listener_fd(ep_raw, fd)? }
        }
        None => match cfg.proxy_listen {
            Some(addr) => TunnelManager::bind_ipv4(ep_raw, addr)?,
            None if !cfg.no_init => TunnelManager::bind_ipv4(
                ep_raw,
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, DEFAULT_PROXY_LISTEN_PORT),
            )?,
            None => TunnelManager::disabled(),
        },
    };
    let mut current_epoch: u64 = 0;
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];

    loop {
        sync_epoll_out(ep_raw, ctrl_raw, ctrl.has_pending_tx(), &mut ctrl_want_out);
        sync_epoll_out(ep_raw, data_raw, data.has_pending_tx(), &mut data_want_out);

        let next_exec_timeout = exec_mgr.tick(ep_raw, &mut ctrl, &mut data);
        let timeout_ms: libc::c_int = if copy_mgr.has_runnable_outbound(&data) {
            0
        } else if let Some(dur) = next_exec_timeout {
            duration_to_epoll_ms(dur)
        } else {
            -1
        };

        // Block directly in `epoll_wait` instead of user-space spinning: KVM's kernel
        // `kvm_vcpu_block()` halt-polling (`halt_poll_ns`) absorbs bursty wakes on dedicated
        // cores and yields immediately via `!single_task_running()` when co-located with the VMM.
        // SAFETY: valid epoll fd and initialized events array.
        let n = unsafe {
            libc::epoll_wait(
                ep_raw,
                events.as_mut_ptr(),
                i32::try_from(events.len()).unwrap_or(64),
                timeout_ms,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }

        let count = usize::try_from(n).unwrap_or(0);

        for ev in &events[..count] {
            let fd = RawFd::try_from(ev.u64).unwrap_or(-1);
            if fd == ctrl_raw {
                if (ev.events & (libc::EPOLLOUT as u32)) != 0 {
                    let _ = ctrl.flush_tx();
                }
                if (ev.events & ((libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLERR) as u32)) != 0 {
                    let (frames, errors) = ctrl.read_frames();
                    for err in errors {
                        send_wire_error(
                            &mut ctrl,
                            current_epoch,
                            0,
                            ErrorCode::InvalidFrame,
                            &err.to_string(),
                        );
                    }
                    for frame in frames {
                        if frame.header.epoch_id > current_epoch {
                            tunnel_mgr.close_stale_epoch(ep_raw, frame.header.epoch_id);
                        }
                        current_epoch = frame.header.epoch_id;
                        dispatch_control_frame(
                            ep_raw,
                            &mut ctrl,
                            &mut data,
                            &mut exec_mgr,
                            &mut copy_mgr,
                            frame,
                        );
                    }
                }
            }
        }

        for ev in &events[..count] {
            let fd = RawFd::try_from(ev.u64).unwrap_or(-1);
            if fd == ctrl_raw {
                continue;
            }
            if fd == sig_raw {
                drain_signalfd(sig_raw);
                exec_mgr.reap_children(ep_raw, &mut ctrl, &mut data);
            } else if fd == data_raw {
                if (ev.events & (libc::EPOLLOUT as u32)) != 0 {
                    let _ = data.flush_tx();
                    exec_mgr.maybe_resume_pipes(ep_raw, &data);
                    tunnel_mgr.maybe_resume_tunnels(ep_raw, &data);
                }
                if (ev.events & ((libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLERR) as u32)) != 0 {
                    let (frames, errors) = data.read_frames();
                    for err in errors {
                        send_wire_error(
                            &mut ctrl,
                            current_epoch,
                            0,
                            ErrorCode::InvalidFrame,
                            &err.to_string(),
                        );
                    }
                    for frame in frames {
                        dispatch_data_frame(
                            ep_raw,
                            &mut ctrl,
                            &mut data,
                            &mut exec_mgr,
                            &mut copy_mgr,
                            &mut tunnel_mgr,
                            current_epoch,
                            frame,
                        );
                    }
                }
            } else if tunnel_mgr.listener_fd() == Some(fd) {
                tunnel_mgr.handle_accept(ep_raw, &mut data, current_epoch);
            } else if let Some((req_id, kind)) = exec_mgr.lookup_pipe_fd(fd) {
                exec_mgr.handle_pipe_event(ep_raw, &mut ctrl, &mut data, req_id, kind, ev.events);
            } else if let Some(conn_id) = tunnel_mgr.lookup_conn_fd(fd) {
                tunnel_mgr.handle_conn_event(ep_raw, &mut data, conn_id, ev.events);
            }
        }

        copy_mgr.pump_outbound(&mut ctrl, &mut data);
        let _ = ctrl.flush_tx();
        let _ = data.flush_tx();
        exec_mgr.maybe_resume_pipes(ep_raw, &data);
        tunnel_mgr.maybe_resume_tunnels(ep_raw, &data);

        if !is_pid1 && ctrl.peer_eof() {
            break;
        }
        // As PID 1, never exit on transient port EOF/HUP (kernel panics if PID 1 exits).
        if is_pid1 {
            let mut saw_hup = false;
            if ctrl.peer_eof() {
                ctrl.clear_eof();
                saw_hup = true;
            }
            if data.peer_eof() {
                data.clear_eof();
                saw_hup = true;
            }
            if saw_hup {
                // Avoid hot-spinning on level-triggered EPOLLHUP while host port is disconnected.
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    Ok(())
}

fn dispatch_control_frame(
    epoll_fd: RawFd,
    ctrl: &mut PortChannel,
    data: &mut PortChannel,
    exec_mgr: &mut ExecManager,
    copy_mgr: &mut CopyManager,
    frame: Frame,
) {
    let epoch_id = frame.header.epoch_id;
    let req_id = frame.header.req_id;

    match frame.header.msg_type {
        MsgType::Ping => match Ping::decode(&frame.payload) {
            Ok(ping) => {
                let pong = Pong { nonce: ping.nonce };
                if let Ok(reply) =
                    Frame::new(MsgType::Pong, FLAG_NONE, epoch_id, req_id, pong.encode())
                {
                    let _ = ctrl.send_frame(&reply);
                }
            }
            Err(e) => send_wire_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::InvalidFrame,
                &e.to_string(),
            ),
        },
        MsgType::ExecStart => match ExecStart::decode(&frame.payload) {
            Ok(req) => exec_mgr.start_exec(epoll_fd, ctrl, epoch_id, req_id, req),
            Err(e) => send_wire_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::InvalidFrame,
                &e.to_string(),
            ),
        },
        MsgType::ExecCancel => match ExecCancel::decode(&frame.payload) {
            Ok(cancel) => exec_mgr.cancel_exec(epoll_fd, ctrl, data, epoch_id, req_id, cancel),
            Err(e) => send_wire_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::InvalidFrame,
                &e.to_string(),
            ),
        },
        MsgType::CopyStart => match CopyStart::decode(&frame.payload) {
            Ok(req) => copy_mgr.handle_start(ctrl, epoch_id, req_id, req),
            Err(e) => send_wire_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::InvalidFrame,
                &e.to_string(),
            ),
        },
        MsgType::PtyResize => match PtyResize::decode(&frame.payload) {
            Ok(resize) => exec_mgr.resize_pty(ctrl, epoch_id, req_id, resize),
            Err(e) => send_wire_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::InvalidFrame,
                &e.to_string(),
            ),
        },
        other => send_wire_error(
            ctrl,
            epoch_id,
            req_id,
            ErrorCode::Unsupported,
            &format!("unexpected control message type: {other:?}"),
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "central data-frame dispatcher borrows all per-subsystem managers directly"
)]
fn dispatch_data_frame(
    epoll_fd: RawFd,
    ctrl: &mut PortChannel,
    data: &mut PortChannel,
    exec_mgr: &mut ExecManager,
    copy_mgr: &mut CopyManager,
    tunnel_mgr: &mut TunnelManager,
    current_epoch: u64,
    frame: Frame,
) {
    let epoch_id = frame.header.epoch_id;
    let req_id = frame.header.req_id;
    let is_eof = frame.header.is_eof();

    match frame.header.msg_type {
        MsgType::CopyChunk => copy_mgr.handle_chunk(ctrl, data, frame),
        MsgType::ExecStdin => match ExecStdin::decode(&frame.payload) {
            Ok(mut msg) => {
                if is_eof {
                    msg.eof = true;
                }
                exec_mgr.handle_stdin(epoll_fd, ctrl, epoch_id, req_id, msg);
            }
            Err(e) => send_wire_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::InvalidFrame,
                &e.to_string(),
            ),
        },
        MsgType::FlowCredit => match FlowCredit::decode(&frame.payload) {
            Ok(fc) => {
                exec_mgr.add_flow_credit(epoll_fd, data, req_id, fc.credit_bytes);
                copy_mgr.add_flow_credit(req_id, fc.credit_bytes);
            }
            Err(e) => send_wire_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::InvalidFrame,
                &e.to_string(),
            ),
        },
        MsgType::NetOpenAck => match NetOpenAck::decode(&frame.payload) {
            Ok(ack) => {
                tunnel_mgr.handle_net_open_ack(epoll_fd, data, current_epoch, epoch_id, ack);
            }
            Err(e) => send_wire_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::InvalidFrame,
                &e.to_string(),
            ),
        },
        MsgType::NetData => match NetData::decode(&frame.payload) {
            Ok(msg) => {
                tunnel_mgr.handle_net_data(epoll_fd, data, current_epoch, epoch_id, is_eof, msg);
            }
            Err(e) => send_wire_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::InvalidFrame,
                &e.to_string(),
            ),
        },
        MsgType::NetClose => match NetClose::decode(&frame.payload) {
            Ok(msg) => {
                tunnel_mgr.handle_net_close(epoll_fd, data, current_epoch, epoch_id, msg);
            }
            Err(e) => send_wire_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::InvalidFrame,
                &e.to_string(),
            ),
        },
        other => send_wire_error(
            ctrl,
            epoch_id,
            req_id,
            ErrorCode::Unsupported,
            &format!("unexpected data message type: {other:?}"),
        ),
    }
}

fn send_wire_error(ctrl: &mut PortChannel, epoch_id: u64, req_id: u64, code: ErrorCode, msg: &str) {
    let err = ErrorPayload {
        code,
        message: msg.to_owned(),
    };
    if let Ok(payload) = err.encode()
        && let Ok(frame) = Frame::new(MsgType::Error, FLAG_NONE, epoch_id, req_id, payload)
    {
        let _ = ctrl.send_frame(&frame);
    }
}

fn setup_sigchld_signalfd() -> io::Result<OwnedFd> {
    // SAFETY: standard sigprocmask + Linux signalfd setup.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut mask);
        libc::sigaddset(&raw mut mask, libc::SIGCHLD);
        if libc::sigprocmask(libc::SIG_BLOCK, &raw const mask, ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::signalfd(-1, &raw const mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn drain_signalfd(fd: RawFd) {
    // SAFETY: signalfd_siginfo is a plain C struct where all-zero is valid.
    let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::signalfd_siginfo>();
    loop {
        // SAFETY: valid non-blocking signalfd and properly sized struct buffer.
        let n = unsafe { libc::read(fd, (&raw mut info).cast::<libc::c_void>(), size) };
        if n <= 0 {
            break;
        }
    }
}

fn create_epoll() -> io::Result<OwnedFd> {
    // SAFETY: standard Linux epoll_create1.
    let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: newly created epoll fd owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn sync_epoll_out(epoll_fd: RawFd, fd: RawFd, want_out: bool, current: &mut bool) {
    if want_out == *current {
        return;
    }
    let mut events = libc::EPOLLIN as u32;
    if want_out {
        events |= libc::EPOLLOUT as u32;
    }
    let mut ev = libc::epoll_event {
        events,
        u64: u64::try_from(fd).unwrap_or(0),
    };
    // SAFETY: valid epoll_fd and already-registered fd.
    if unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_MOD, fd, &raw mut ev) } == 0 {
        *current = want_out;
    }
}

fn duration_to_epoll_ms(dur: Duration) -> libc::c_int {
    let ms = dur.as_millis();
    if ms == 0 && !dur.is_zero() {
        1
    } else {
        libc::c_int::try_from(ms).unwrap_or(libc::c_int::MAX)
    }
}
