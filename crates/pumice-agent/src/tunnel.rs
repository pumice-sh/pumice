//! Non-blocking loopback TCP proxy tunnel multiplexed over `VirtioConsole` Port 1 (`pumice.data`).
//!
//! When running inside a microVM (`127.0.0.1:3128`), guest processes connect to the local
//! loopback listener over `lo`. Each accepted TCP stream is assigned a `conn_id: u32` and relayed
//! through Port 1 (`NetOpen` / `NetOpenAck` / `NetData` / `NetClose`) to the host daemon's
//! per-sandbox `pumice-proxy` listener with bounded per-connection flow control.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddrV4;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use pumice_proto::wire::{
    DEFAULT_NET_CREDIT, FLAG_EOF, FLAG_NONE, Frame, MAX_NET_DATA_CHUNK, MsgType, NetClose,
    NetCloseReason, NetData, NetOpen, NetOpenAck,
};

use crate::exec::{DATA_TX_HIGH_WATER, DATA_TX_LOW_WATER, epoll_add, epoll_del};
use crate::transport::{PortChannel, set_nonblock_cloexec};

const GUEST_NET_INITIAL_CREDIT: u32 = DEFAULT_NET_CREDIT;

const NET_CREDIT_REPLENISH_THRESHOLD: u32 = 64 * 1024;

const MAX_CONCURRENT_TUNNELS: usize = 256;

const MAX_CONN_RX_BUFFER: usize = (DEFAULT_NET_CREDIT as usize) * 2;

const LISTEN_BACKLOG: libc::c_int = 128;

#[derive(Debug)]
struct TunnelConn {
    conn_id: u32,
    epoch_id: u64,
    fd: OwnedFd,
    open: bool,
    tx_credit: u32,
    rx_uncredited: u32,
    rx_queue: VecDeque<Vec<u8>>,
    rx_offset: usize,
    rx_queued_bytes: usize,
    rx_eof: bool,
    tx_eof: bool,
    shutdown_wr_done: bool,
    peer_closed: bool,
    epoll_events: u32,
}

/// Manages the non-blocking loopback proxy listener and multiplexed Port 1 TCP tunnel streams.
#[derive(Debug)]
pub struct TunnelManager {
    listener_fd: Option<OwnedFd>,
    listen_port: u16,
    next_conn_id: u32,
    conns: HashMap<u32, TunnelConn>,
    fd_to_conn: HashMap<RawFd, u32>,
}

impl TunnelManager {
    /// Create a disabled tunnel manager (used in `--no-init` host tests that do not test tunnels).
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            listener_fd: None,
            listen_port: 0,
            next_conn_id: 1,
            conns: HashMap::new(),
            fd_to_conn: HashMap::new(),
        }
    }

    /// Bind an `AF_INET` non-blocking TCP listener on `addr` and register it with `epoll_fd`.
    pub fn bind_ipv4(epoll_fd: RawFd, addr: SocketAddrV4) -> io::Result<Self> {
        // SAFETY: standard non-blocking IPv4 stream socket creation.
        let raw = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created valid socket FD owned exclusively here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let reuse: libc::c_int = 1;
        // SAFETY: `fd` is a valid socket and `reuse` is a valid `c_int`.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&raw const reuse).cast::<libc::c_void>(),
                libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4),
            );
        }

        let octets = addr.ip().octets();
        let sin = libc::sockaddr_in {
            sin_family: u16::try_from(libc::AF_INET).unwrap_or(2),
            sin_port: addr.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(octets),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: `sin` is a properly initialized `sockaddr_in` for `bind`.
        if unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const sin).cast::<libc::sockaddr>(),
                libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_in>()).unwrap_or(16),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `fd` is a bound socket.
        if unsafe { libc::listen(fd.as_raw_fd(), LISTEN_BACKLOG) } < 0 {
            return Err(io::Error::last_os_error());
        }

        let listen_port = query_socket_port(fd.as_raw_fd()).unwrap_or_else(|_| addr.port());
        epoll_add(epoll_fd, fd.as_raw_fd(), libc::EPOLLIN as u32)?;

        Ok(Self {
            listener_fd: Some(fd),
            listen_port,
            next_conn_id: 1,
            conns: HashMap::new(),
            fd_to_conn: HashMap::new(),
        })
    }

    /// Adopt a pre-bound listener file descriptor (used in host integration tests).
    ///
    /// # Safety
    /// Caller guarantees `raw_fd` is a valid listening IPv4 TCP socket owned exclusively here.
    pub unsafe fn from_listener_fd(epoll_fd: RawFd, raw_fd: RawFd) -> io::Result<Self> {
        set_nonblock_cloexec(raw_fd)?;
        // SAFETY: ownership transferred by caller contract.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let listen_port = query_socket_port(fd.as_raw_fd())?;
        epoll_add(epoll_fd, fd.as_raw_fd(), libc::EPOLLIN as u32)?;
        Ok(Self {
            listener_fd: Some(fd),
            listen_port,
            next_conn_id: 1,
            conns: HashMap::new(),
            fd_to_conn: HashMap::new(),
        })
    }

    /// Listener raw FD, if enabled.
    #[must_use]
    pub fn listener_fd(&self) -> Option<RawFd> {
        self.listener_fd.as_ref().map(AsRawFd::as_raw_fd)
    }

    /// Look up which active tunnel connection owns `fd`.
    #[must_use]
    pub fn lookup_conn_fd(&self, fd: RawFd) -> Option<u32> {
        self.fd_to_conn.get(&fd).copied()
    }

    /// Accept all pending loopback connections and emit `NetOpen` on Port 1.
    pub fn handle_accept(&mut self, epoll_fd: RawFd, data: &mut PortChannel, current_epoch: u64) {
        let Some(listen_fd) = self.listener_fd.as_ref().map(AsRawFd::as_raw_fd) else {
            return;
        };

        loop {
            // SAFETY: valid listening socket FD with null peer addr output pointers.
            let client_raw = unsafe {
                libc::accept4(
                    listen_fd,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            };
            if client_raw < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EAGAIN) => break,
                    Some(libc::EINTR) => continue,
                    _ => break,
                }
            }

            // SAFETY: `client_raw` is a newly accepted socket owned exclusively here.
            let client_fd = unsafe { OwnedFd::from_raw_fd(client_raw) };

            if self.conns.len() >= MAX_CONCURRENT_TUNNELS {
                drop(client_fd);
                continue;
            }

            set_tcp_nodelay(client_fd.as_raw_fd());
            let conn_id = self.alloc_conn_id();
            let raw_fd = client_fd.as_raw_fd();

            // Register with 0 events initially (`EPOLLERR | EPOLLHUP` are always implicit) and
            // arm `EPOLLIN` once `NetOpenAck` grants send credit.
            if epoll_add(epoll_fd, raw_fd, 0).is_err() {
                drop(client_fd);
                continue;
            }

            let conn = TunnelConn {
                conn_id,
                epoch_id: current_epoch,
                fd: client_fd,
                open: false,
                tx_credit: 0,
                rx_uncredited: 0,
                rx_queue: VecDeque::new(),
                rx_offset: 0,
                rx_queued_bytes: 0,
                rx_eof: false,
                tx_eof: false,
                shutdown_wr_done: false,
                peer_closed: false,
                epoll_events: 0,
            };
            self.fd_to_conn.insert(raw_fd, conn_id);
            self.conns.insert(conn_id, conn);

            let open = NetOpen {
                conn_id,
                dst_port: self.listen_port,
                initial_credit: GUEST_NET_INITIAL_CREDIT,
            };
            if let Ok(frame) = Frame::new(
                MsgType::NetOpen,
                FLAG_NONE,
                current_epoch,
                u64::from(conn_id),
                open.encode(),
            ) {
                let _ = data.send_frame(&frame);
            }
        }
    }

    /// Handle `MsgType::NetOpenAck` from host, arming `EPOLLIN` on the guest socket.
    pub fn handle_net_open_ack(
        &mut self,
        epoll_fd: RawFd,
        data: &PortChannel,
        current_epoch: u64,
        frame_epoch: u64,
        ack: NetOpenAck,
    ) {
        if frame_epoch < current_epoch {
            return;
        }
        let Some(conn) = self.conns.get_mut(&ack.conn_id) else {
            return;
        };
        if frame_epoch < conn.epoch_id {
            return;
        }
        conn.open = true;
        conn.tx_credit = if ack.initial_credit == 0 {
            DEFAULT_NET_CREDIT
        } else {
            ack.initial_credit
        };
        sync_conn_epoll(epoll_fd, conn, data);
    }

    /// Handle `MsgType::NetData` from host, writing bytes to the guest TCP socket and tracking
    /// credit.
    pub fn handle_net_data(
        &mut self,
        epoll_fd: RawFd,
        data: &mut PortChannel,
        current_epoch: u64,
        frame_epoch: u64,
        is_eof: bool,
        msg: NetData,
    ) {
        if frame_epoch < current_epoch {
            return;
        }
        let conn_id = msg.conn_id;
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };
        if frame_epoch < conn.epoch_id {
            return;
        }

        conn.tx_credit = conn.tx_credit.saturating_add(msg.credit_bytes);

        if conn.rx_queued_bytes.saturating_add(msg.data.len()) > MAX_CONN_RX_BUFFER {
            let epoch = conn.epoch_id;
            self.remove_conn(epoll_fd, conn_id);
            send_net_close(
                data,
                epoch,
                conn_id,
                NetCloseReason::ResourceExhausted,
                "rx buffer overflow",
            );
            return;
        }

        if !msg.data.is_empty() {
            conn.rx_queued_bytes = conn.rx_queued_bytes.saturating_add(msg.data.len());
            conn.rx_queue.push_back(msg.data);
        }
        if is_eof {
            conn.rx_eof = true;
        }

        let flush_err = flush_conn_rx(conn);
        if flush_err.is_err() {
            let epoch = conn.epoch_id;
            self.remove_conn(epoll_fd, conn_id);
            send_net_close(
                data,
                epoch,
                conn_id,
                NetCloseReason::Reset,
                "guest socket write failed",
            );
            return;
        }

        maybe_send_credit(conn, data);

        if conn.rx_queue.is_empty() && conn.rx_eof && !conn.shutdown_wr_done {
            // SAFETY: valid TCP socket FD; half-close write side after all bytes flushed.
            unsafe {
                libc::shutdown(conn.fd.as_raw_fd(), libc::SHUT_WR);
            }
            conn.shutdown_wr_done = true;
        }

        if conn.rx_queue.is_empty() && (conn.peer_closed || (conn.tx_eof && conn.rx_eof)) {
            let epoch = conn.epoch_id;
            let already_peer_closed = conn.peer_closed;
            self.remove_conn(epoll_fd, conn_id);
            if !already_peer_closed {
                send_net_close(data, epoch, conn_id, NetCloseReason::Normal, "");
            }
            return;
        }

        sync_conn_epoll(epoll_fd, conn, data);
    }

    /// Handle `MsgType::NetClose` from host.
    pub fn handle_net_close(
        &mut self,
        epoll_fd: RawFd,
        data: &PortChannel,
        current_epoch: u64,
        frame_epoch: u64,
        msg: NetClose,
    ) {
        if frame_epoch < current_epoch {
            return;
        }
        let Some(conn) = self.conns.get_mut(&msg.conn_id) else {
            return;
        };
        if frame_epoch < conn.epoch_id {
            return;
        }

        if msg.reason == NetCloseReason::Normal && !conn.rx_queue.is_empty() {
            conn.peer_closed = true;
            conn.rx_eof = true;
            conn.tx_eof = true;
            sync_conn_epoll(epoll_fd, conn, data);
            return;
        }

        self.remove_conn(epoll_fd, msg.conn_id);
    }

    /// Handle an `epoll` readiness event for an active guest TCP tunnel socket.
    pub fn handle_conn_event(
        &mut self,
        epoll_fd: RawFd,
        data: &mut PortChannel,
        conn_id: u32,
        events: u32,
    ) {
        let Some(conn) = self.conns.get_mut(&conn_id) else {
            return;
        };

        if (events & (libc::EPOLLOUT as u32)) != 0 {
            if flush_conn_rx(conn).is_err() {
                let epoch = conn.epoch_id;
                let already_peer_closed = conn.peer_closed;
                self.remove_conn(epoll_fd, conn_id);
                if !already_peer_closed {
                    send_net_close(
                        data,
                        epoch,
                        conn_id,
                        NetCloseReason::Reset,
                        "guest socket write failed",
                    );
                }
                return;
            }
            maybe_send_credit(conn, data);

            if conn.rx_queue.is_empty() && conn.rx_eof && !conn.shutdown_wr_done {
                // SAFETY: valid TCP socket FD; half-close write side after all bytes flushed.
                unsafe {
                    libc::shutdown(conn.fd.as_raw_fd(), libc::SHUT_WR);
                }
                conn.shutdown_wr_done = true;
            }

            if conn.rx_queue.is_empty() && (conn.peer_closed || (conn.tx_eof && conn.rx_eof)) {
                let epoch = conn.epoch_id;
                let already_peer_closed = conn.peer_closed;
                self.remove_conn(epoll_fd, conn_id);
                if !already_peer_closed {
                    send_net_close(data, epoch, conn_id, NetCloseReason::Normal, "");
                }
                return;
            }
        }

        if (events & ((libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLERR) as u32)) != 0 {
            if !conn.open {
                if (events & ((libc::EPOLLERR | libc::EPOLLHUP) as u32)) != 0 {
                    let epoch = conn.epoch_id;
                    self.remove_conn(epoll_fd, conn_id);
                    send_net_close(
                        data,
                        epoch,
                        conn_id,
                        NetCloseReason::Reset,
                        "guest closed before NetOpenAck",
                    );
                }
                return;
            }

            let mut read_blocked =
                conn.tx_eof || conn.tx_credit == 0 || data.queued_tx_bytes() >= DATA_TX_HIGH_WATER;

            if !read_blocked {
                let mut buf = [0u8; MAX_NET_DATA_CHUNK];
                for _ in 0..2 {
                    if conn.tx_credit == 0 || data.queued_tx_bytes() >= DATA_TX_HIGH_WATER {
                        read_blocked = true;
                        break;
                    }
                    let max_read = usize::try_from(conn.tx_credit)
                        .unwrap_or(MAX_NET_DATA_CHUNK)
                        .min(MAX_NET_DATA_CHUNK);
                    // SAFETY: valid non-blocking socket FD and stack buffer.
                    let n = unsafe {
                        libc::read(
                            conn.fd.as_raw_fd(),
                            buf.as_mut_ptr().cast::<libc::c_void>(),
                            max_read,
                        )
                    };
                    if n > 0 {
                        let count = usize::try_from(n).unwrap_or(0);
                        let count_u32 = u32::try_from(count).unwrap_or(u32::MAX);
                        conn.tx_credit = conn.tx_credit.saturating_sub(count_u32);
                        let credit_bytes = std::mem::take(&mut conn.rx_uncredited);
                        let payload = NetData {
                            conn_id,
                            credit_bytes,
                            data: buf[..count].to_vec(),
                        };
                        if let Ok(encoded) = payload.encode()
                            && let Ok(frame) = Frame::new(
                                MsgType::NetData,
                                FLAG_NONE,
                                conn.epoch_id,
                                u64::from(conn_id),
                                encoded,
                            )
                        {
                            let _ = data.send_frame(&frame);
                        }
                    } else if n == 0 {
                        conn.tx_eof = true;
                        read_blocked = true;
                        let credit_bytes = std::mem::take(&mut conn.rx_uncredited);
                        let payload = NetData {
                            conn_id,
                            credit_bytes,
                            data: Vec::new(),
                        };
                        if let Ok(encoded) = payload.encode()
                            && let Ok(frame) = Frame::new(
                                MsgType::NetData,
                                FLAG_EOF,
                                conn.epoch_id,
                                u64::from(conn_id),
                                encoded,
                            )
                        {
                            let _ = data.send_frame(&frame);
                        }
                        break;
                    } else {
                        let err = io::Error::last_os_error();
                        match err.raw_os_error() {
                            Some(libc::EAGAIN) => {
                                read_blocked = true;
                                break;
                            }
                            Some(libc::EINTR) => continue,
                            _ => {
                                let epoch = conn.epoch_id;
                                self.remove_conn(epoll_fd, conn_id);
                                send_net_close(
                                    data,
                                    epoch,
                                    conn_id,
                                    NetCloseReason::Reset,
                                    "guest socket read failed",
                                );
                                return;
                            }
                        }
                    }
                }
            }

            // Reap EPOLLERR/EPOLLHUP whenever no further reads can proceed (including when
            // `tx_credit == 0` or `DATA_TX_HIGH_WATER` is reached) so epoll never spins.
            if (events & ((libc::EPOLLERR | libc::EPOLLHUP) as u32)) != 0
                && conn.rx_queue.is_empty()
                && (conn.tx_eof || read_blocked)
            {
                let epoch = conn.epoch_id;
                let already_peer_closed = conn.peer_closed;
                let reason = if (events & (libc::EPOLLERR as u32)) != 0 || !conn.tx_eof {
                    NetCloseReason::Reset
                } else {
                    NetCloseReason::Normal
                };
                let msg = if reason == NetCloseReason::Reset {
                    "guest socket closed or reset"
                } else {
                    ""
                };
                self.remove_conn(epoll_fd, conn_id);
                if !already_peer_closed {
                    send_net_close(data, epoch, conn_id, reason, msg);
                }
                return;
            }
        }

        if let Some(conn) = self.conns.get_mut(&conn_id) {
            if conn.rx_queue.is_empty() && (conn.peer_closed || (conn.tx_eof && conn.rx_eof)) {
                let epoch = conn.epoch_id;
                let already_peer_closed = conn.peer_closed;
                self.remove_conn(epoll_fd, conn_id);
                if !already_peer_closed {
                    send_net_close(data, epoch, conn_id, NetCloseReason::Normal, "");
                }
                return;
            }
            sync_conn_epoll(epoll_fd, conn, data);
        }
    }

    /// Re-arm `EPOLLIN` on paused tunnel sockets once Port 1 TX drains below `DATA_TX_LOW_WATER`.
    pub fn maybe_resume_tunnels(&mut self, epoll_fd: RawFd, data: &PortChannel) {
        if data.queued_tx_bytes() > DATA_TX_LOW_WATER {
            return;
        }
        for conn in self.conns.values_mut() {
            if conn.open && !conn.tx_eof && conn.tx_credit > 0 {
                sync_conn_epoll(epoll_fd, conn, data);
            }
        }
    }

    /// Close any lingering guest-side tunnels belonging to older epochs when Port 0 advances.
    pub fn close_stale_epoch(&mut self, epoll_fd: RawFd, new_epoch: u64) {
        let stale: Vec<u32> = self
            .conns
            .iter()
            .filter_map(|(&id, c)| (c.epoch_id < new_epoch).then_some(id))
            .collect();
        for conn_id in stale {
            self.remove_conn(epoll_fd, conn_id);
        }
    }

    fn remove_conn(&mut self, epoll_fd: RawFd, conn_id: u32) {
        if let Some(conn) = self.conns.remove(&conn_id) {
            let raw_fd = conn.fd.as_raw_fd();
            self.fd_to_conn.remove(&raw_fd);
            let _ = epoll_del(epoll_fd, raw_fd);
        }
    }

    fn alloc_conn_id(&mut self) -> u32 {
        loop {
            let id = self.next_conn_id;
            self.next_conn_id = self.next_conn_id.wrapping_add(1);
            if self.next_conn_id == 0 {
                self.next_conn_id = 1;
            }
            if id != 0 && !self.conns.contains_key(&id) {
                return id;
            }
        }
    }
}

fn flush_conn_rx(conn: &mut TunnelConn) -> io::Result<()> {
    while let Some(front) = conn.rx_queue.front() {
        let slice = &front[conn.rx_offset..];
        // SAFETY: valid non-blocking socket FD and initialized byte slice.
        let n = unsafe {
            libc::write(
                conn.fd.as_raw_fd(),
                slice.as_ptr().cast::<libc::c_void>(),
                slice.len(),
            )
        };
        if n > 0 {
            let written = usize::try_from(n).unwrap_or(0);
            conn.rx_offset += written;
            conn.rx_queued_bytes = conn.rx_queued_bytes.saturating_sub(written);
            conn.rx_uncredited = conn
                .rx_uncredited
                .saturating_add(u32::try_from(written).unwrap_or(u32::MAX));
            if conn.rx_offset >= front.len() {
                conn.rx_queue.pop_front();
                conn.rx_offset = 0;
            }
        } else if n == 0 {
            break;
        } else {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN | libc::EINTR) => break,
                _ => return Err(err),
            }
        }
    }
    Ok(())
}

fn maybe_send_credit(conn: &mut TunnelConn, data: &mut PortChannel) {
    if conn.rx_uncredited < NET_CREDIT_REPLENISH_THRESHOLD || conn.rx_eof {
        return;
    }
    let credit_bytes = std::mem::take(&mut conn.rx_uncredited);
    let payload = NetData {
        conn_id: conn.conn_id,
        credit_bytes,
        data: Vec::new(),
    };
    if let Ok(encoded) = payload.encode()
        && let Ok(frame) = Frame::new(
            MsgType::NetData,
            FLAG_NONE,
            conn.epoch_id,
            u64::from(conn.conn_id),
            encoded,
        )
    {
        let _ = data.send_frame(&frame);
    }
}

fn send_net_close(
    data: &mut PortChannel,
    epoch_id: u64,
    conn_id: u32,
    reason: NetCloseReason,
    message: &str,
) {
    let payload = NetClose {
        conn_id,
        reason,
        message: message.to_owned(),
    };
    if let Ok(encoded) = payload.encode()
        && let Ok(frame) = Frame::new(
            MsgType::NetClose,
            FLAG_NONE,
            epoch_id,
            u64::from(conn_id),
            encoded,
        )
    {
        let _ = data.send_frame(&frame);
    }
}

fn sync_conn_epoll(epoll_fd: RawFd, conn: &mut TunnelConn, data: &PortChannel) {
    let want_in = conn.open
        && !conn.tx_eof
        && conn.tx_credit > 0
        && data.queued_tx_bytes() < DATA_TX_HIGH_WATER;
    let want_out = !conn.rx_queue.is_empty();

    let mut desired = 0u32;
    if want_in {
        desired |= libc::EPOLLIN as u32;
    }
    if want_out {
        desired |= libc::EPOLLOUT as u32;
    }
    if desired == conn.epoll_events {
        return;
    }
    let raw_fd = conn.fd.as_raw_fd();
    let mut ev = libc::epoll_event {
        events: desired,
        u64: u64::try_from(raw_fd).unwrap_or(0),
    };
    // SAFETY: valid epoll_fd and already-registered socket FD.
    if unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_MOD, raw_fd, &raw mut ev) } == 0 {
        conn.epoll_events = desired;
    }
}

fn set_tcp_nodelay(fd: RawFd) {
    let one: libc::c_int = 1;
    // SAFETY: valid TCP socket FD and initialized c_int option.
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&raw const one).cast::<libc::c_void>(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4),
        );
    }
}

fn query_socket_port(fd: RawFd) -> io::Result<u16> {
    // SAFETY: zero-initialized sockaddr_in output buffer for getsockname.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_in>()).unwrap_or(16);
    // SAFETY: valid bound socket FD and properly sized sockaddr_in buffer.
    if unsafe { libc::getsockname(fd, (&raw mut addr).cast::<libc::sockaddr>(), &raw mut len) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(u16::from_be(addr.sin_port))
}

/// Parse an IPv4 socket address string like `127.0.0.1:3128` without pulling in extra crates.
pub fn parse_ipv4_socket_addr(raw: &str) -> Result<SocketAddrV4, String> {
    raw.parse::<SocketAddrV4>()
        .map_err(|e| format!("invalid IPv4 socket address '{raw}': {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn parses_ipv4_socket_addr() {
        assert_eq!(
            parse_ipv4_socket_addr("127.0.0.1:3128").unwrap(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3128)
        );
        parse_ipv4_socket_addr("not-an-addr").unwrap_err();
    }
}
