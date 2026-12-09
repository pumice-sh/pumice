use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use pumice_proto::wire::{
    AgentReady, CopyAck, CopyDone, DEFAULT_NET_CREDIT, ErrorCode, ErrorPayload, ExecExit, FLAG_EOF,
    FLAG_NONE, FlowCredit, Frame, MAX_NET_DATA_CHUNK, MsgType, NetClose, NetCloseReason, NetData,
    NetOpen, NetOpenAck, Pong,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::AbortHandle;
use tracing::{debug, trace, warn};

pub(crate) const CREDIT_REPLENISH_THRESHOLD: u32 = 64 * 1024;
const MAX_CONCURRENT_TUNNELS: usize = 256;
const HOST_NET_INITIAL_CREDIT: u32 = DEFAULT_NET_CREDIT;
const TUNNEL_EVENT_QUEUE_CAP: usize = 1024;
const NET_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Callback resolving the host `pumice-proxy` listener address for `NetOpen` (fail-closed `None`
/// when networking is disabled or revoked).
pub type NetOpenHandler = Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync>;

/// Structured error returned by the guest agent or transport layer.
#[derive(Debug, thiserror::Error)]
pub enum ConsoleClientError {
    #[error("guest error ({code:?}): {message}")]
    Guest { code: ErrorCode, message: String },
    #[error("console transport closed: {0}")]
    TransportClosed(String),
    #[error("console request timed out: {0}")]
    TimedOut(String),
    #[error("wire protocol error: {0}")]
    Wire(#[from] pumice_proto::wire::WireError),
    #[error("{0}")]
    Other(String),
}

/// Stream event produced by an active `Exec` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecWireEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    StdoutEof,
    StderrEof,
    Exit(ExecExit),
    Error(ErrorCode, String),
}

#[derive(Debug)]
pub(crate) enum CopyWireEvent {
    Ack(CopyAck),
    Chunk { data: Vec<u8>, eof: bool },
    FlowCredit(u32),
    Done(CopyDone),
    Error(ErrorCode, String),
}

#[derive(Debug)]
pub(crate) enum TunnelWireEvent {
    Data {
        credit_bytes: u32,
        data: Vec<u8>,
        eof: bool,
    },
}

#[derive(Debug)]
pub(crate) struct ActiveTunnel {
    pub(crate) epoch_id: u64,
    pub(crate) tx: mpsc::Sender<TunnelWireEvent>,
    pub(crate) abort_handle: AbortHandle,
}

#[derive(Debug, Default)]
pub(crate) struct PendingTables {
    pub(crate) pings: HashMap<u64, oneshot::Sender<Result<u64, ConsoleClientError>>>,
    pub(crate) execs: HashMap<u64, mpsc::Sender<ExecWireEvent>>,
    pub(crate) copies: HashMap<u64, mpsc::Sender<CopyWireEvent>>,
}

pub(crate) struct SharedState {
    pub(crate) epoch_id: AtomicU64,
    pub(crate) next_req_id: AtomicU64,
    pub(crate) pending: Mutex<PendingTables>,
    pub(crate) tunnels: std::sync::Mutex<HashMap<u32, ActiveTunnel>>,
    pub(crate) net_open_handler: std::sync::RwLock<Option<NetOpenHandler>>,
    pub(crate) closed_reason: Mutex<Option<String>>,
    pub(crate) closed_tx: watch::Sender<bool>,
    pub(crate) ready_tx: watch::Sender<Option<AgentReady>>,
}

impl std::fmt::Debug for SharedState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tunnel_count = self.tunnels.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("SharedState")
            .field("epoch_id", &self.epoch_id)
            .field("next_req_id", &self.next_req_id)
            .field("active_tunnels", &tunnel_count)
            .finish_non_exhaustive()
    }
}

impl SharedState {
    pub(crate) fn abort_all_tunnels(&self) {
        if let Ok(mut guard) = self.tunnels.lock() {
            for (_, entry) in guard.drain() {
                entry.abort_handle.abort();
            }
        }
    }
}

pub(crate) async fn run_writer(
    mut write_half: tokio::net::unix::OwnedWriteHalf,
    mut ctrl_rx: mpsc::Receiver<Vec<u8>>,
    mut data_rx: mpsc::Receiver<Vec<u8>>,
    shared: Arc<SharedState>,
) {
    loop {
        let next_bytes = tokio::select! {
            biased;
            ctrl = ctrl_rx.recv() => match ctrl {
                Some(b) => Some(b),
                None => data_rx.recv().await,
            },
            data = data_rx.recv() => match data {
                Some(b) => Some(b),
                None => ctrl_rx.recv().await,
            },
        };
        let Some(bytes) = next_bytes else {
            break;
        };
        if let Err(err) = write_half.write_all(&bytes).await {
            record_transport_close(&shared, format!("write failed: {err}")).await;
            break;
        }
    }
}

pub(crate) async fn run_reader(
    mut read_half: tokio::net::unix::OwnedReadHalf,
    shared: Arc<SharedState>,
    data_tx: mpsc::Sender<Vec<u8>>,
) {
    let mut buf = Vec::with_capacity(64 * 1024);
    let mut tmp = [0u8; 32 * 1024];
    let mut exec_uncredited: HashMap<u64, u32> = HashMap::new();

    loop {
        match read_half.read(&mut tmp).await {
            Ok(0) => {
                record_transport_close(&shared, "peer closed ctrl.sock (EOF)".to_string()).await;
                break;
            }
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                loop {
                    match Frame::decode_stream(&buf) {
                        Ok(Some((frame, consumed))) => {
                            buf.drain(..consumed);
                            dispatch_frame(&shared, &data_tx, &mut exec_uncredited, frame).await;
                        }
                        Ok(None) => break,
                        Err(err) => {
                            warn!(error = %err, "malformed wire frame from VirtioConsole");
                            record_transport_close(
                                &shared,
                                format!("wire frame decode error: {err}"),
                            )
                            .await;
                            return;
                        }
                    }
                }
            }
            Err(err) => {
                record_transport_close(&shared, format!("read failed: {err}")).await;
                break;
            }
        }
    }
}

async fn dispatch_frame(
    shared: &Arc<SharedState>,
    data_tx: &mpsc::Sender<Vec<u8>>,
    exec_uncredited: &mut HashMap<u64, u32>,
    frame: Frame,
) {
    let current_epoch = shared.epoch_id.load(Ordering::Acquire);
    let msg_type = frame.header.msg_type;
    let req_id = frame.header.req_id;

    if frame.header.epoch_id < current_epoch {
        trace!(
            msg_type = ?msg_type,
            frame_epoch = frame.header.epoch_id,
            current_epoch,
            req_id,
            "discarding stale-epoch frame"
        );
        return;
    }

    match msg_type {
        MsgType::AgentReady => match AgentReady::decode(&frame.payload) {
            Ok(ready) => {
                debug!(?ready, "received AgentReady");
                let _ = shared.ready_tx.send(Some(ready));
            }
            Err(err) => warn!(error = %err, "failed to decode AgentReady"),
        },
        MsgType::Pong => match Pong::decode(&frame.payload) {
            Ok(pong) => {
                if let Some(tx) = shared.pending.lock().await.pings.remove(&req_id) {
                    let _ = tx.send(Ok(pong.nonce));
                }
            }
            Err(err) => warn!(error = %err, "failed to decode Pong"),
        },
        MsgType::ExecStdout | MsgType::ExecStderr => {
            let chunk_len = u32::try_from(frame.payload.len()).unwrap_or(u32::MAX);
            let is_empty = frame.payload.is_empty();
            let is_eof = frame.header.is_eof();
            let ev = if msg_type == MsgType::ExecStdout {
                ExecWireEvent::Stdout(frame.payload)
            } else {
                ExecWireEvent::Stderr(frame.payload)
            };
            let tx_opt = shared.pending.lock().await.execs.get(&req_id).cloned();
            if let Some(tx) = tx_opt {
                if !is_empty {
                    let _ = tx.send(ev).await;
                }
                if is_eof {
                    let eof_ev = if msg_type == MsgType::ExecStdout {
                        ExecWireEvent::StdoutEof
                    } else {
                        ExecWireEvent::StderrEof
                    };
                    let _ = tx.send(eof_ev).await;
                } else {
                    let acc = exec_uncredited.entry(req_id).or_insert(0);
                    *acc = acc.saturating_add(chunk_len);
                    if *acc >= CREDIT_REPLENISH_THRESHOLD {
                        let grant = std::mem::take(acc);
                        if let Ok(credit_frame) = Frame::new(
                            MsgType::FlowCredit,
                            FLAG_NONE,
                            current_epoch,
                            req_id,
                            FlowCredit {
                                credit_bytes: grant,
                            }
                            .encode(),
                        ) && let Ok(encoded) = credit_frame.encode()
                        {
                            let _ = data_tx.try_send(encoded);
                        }
                    }
                }
            }
        }
        MsgType::ExecExit => match ExecExit::decode(&frame.payload) {
            Ok(exit) => {
                exec_uncredited.remove(&req_id);
                // Keep the exec entry registered until `sandbox_io` unregisters it so Port 1
                // stdout/stderr chunks that arrive slightly after Port 0 `ExecExit` are never
                // dropped across the two VirtioConsole queues.
                if let Some(tx) = shared.pending.lock().await.execs.get(&req_id).cloned() {
                    let _ = tx.send(ExecWireEvent::Exit(exit)).await;
                }
            }
            Err(err) => warn!(error = %err, "failed to decode ExecExit"),
        },
        MsgType::CopyAck => match CopyAck::decode(&frame.payload) {
            Ok(ack) => {
                if let Some(tx) = shared.pending.lock().await.copies.get(&req_id).cloned() {
                    let _ = tx.send(CopyWireEvent::Ack(ack)).await;
                }
            }
            Err(err) => warn!(error = %err, "failed to decode CopyAck"),
        },
        MsgType::CopyChunk => {
            if let Some(tx) = shared.pending.lock().await.copies.get(&req_id).cloned() {
                let _ = tx
                    .send(CopyWireEvent::Chunk {
                        data: frame.payload,
                        eof: frame.header.is_eof(),
                    })
                    .await;
            }
        }
        MsgType::FlowCredit => match FlowCredit::decode(&frame.payload) {
            Ok(fc) => {
                if let Some(tx) = shared.pending.lock().await.copies.get(&req_id).cloned() {
                    let _ = tx.send(CopyWireEvent::FlowCredit(fc.credit_bytes)).await;
                }
            }
            Err(err) => warn!(error = %err, "failed to decode FlowCredit"),
        },
        MsgType::CopyDone => match CopyDone::decode(&frame.payload) {
            Ok(done) => {
                // Keep the copy entry registered until `copy_to_guest`/`copy_from_guest` removes
                // it on completion so Port 1 `CopyChunk` frames arriving behind Port 0 `CopyDone`
                // are delivered cleanly.
                if let Some(tx) = shared.pending.lock().await.copies.get(&req_id).cloned() {
                    let _ = tx.send(CopyWireEvent::Done(done)).await;
                }
            }
            Err(err) => warn!(error = %err, "failed to decode CopyDone"),
        },
        MsgType::Error => match ErrorPayload::decode(&frame.payload) {
            Ok(err) => {
                exec_uncredited.remove(&req_id);
                let mut pending = shared.pending.lock().await;
                if let Some(tx) = pending.pings.remove(&req_id) {
                    let _ = tx.send(Err(ConsoleClientError::Guest {
                        code: err.code,
                        message: err.message,
                    }));
                } else if let Some(tx) = pending.execs.remove(&req_id) {
                    drop(pending);
                    let _ = tx.send(ExecWireEvent::Error(err.code, err.message)).await;
                } else if let Some(tx) = pending.copies.remove(&req_id) {
                    drop(pending);
                    let _ = tx.send(CopyWireEvent::Error(err.code, err.message)).await;
                }
            }
            Err(err) => warn!(error = %err, "failed to decode ErrorPayload"),
        },
        MsgType::NetOpen => match NetOpen::decode(&frame.payload) {
            Ok(open) => {
                let frame_epoch = frame.header.epoch_id;
                let conn_id = open.conn_id;
                let handler = shared.net_open_handler.read().ok().and_then(|g| g.clone());
                let Some(proxy_addr) = handler.and_then(|f| f()) else {
                    send_net_close_try(
                        data_tx,
                        frame_epoch,
                        conn_id,
                        NetCloseReason::PolicyDenied,
                        "egress networking disabled or revoked",
                    );
                    return;
                };

                let (tx, rx) = mpsc::channel(TUNNEL_EVENT_QUEUE_CAP);
                let mut tunnels = shared.tunnels.lock().expect("tunnels lock poisoned");
                if shared.epoch_id.load(Ordering::Acquire) > frame_epoch {
                    return;
                }
                if conn_id == 0 || tunnels.contains_key(&conn_id) {
                    drop(tunnels);
                    send_net_close_try(
                        data_tx,
                        frame_epoch,
                        conn_id,
                        NetCloseReason::Reset,
                        "invalid or duplicate conn_id",
                    );
                    return;
                }
                if tunnels.len() >= MAX_CONCURRENT_TUNNELS {
                    drop(tunnels);
                    send_net_close_try(
                        data_tx,
                        frame_epoch,
                        conn_id,
                        NetCloseReason::ResourceExhausted,
                        "concurrent tunnel limit reached",
                    );
                    return;
                }

                let join_handle = tokio::spawn(run_host_tunnel(
                    Arc::clone(shared),
                    data_tx.clone(),
                    conn_id,
                    frame_epoch,
                    open.initial_credit,
                    proxy_addr,
                    rx,
                ));
                tunnels.insert(
                    conn_id,
                    ActiveTunnel {
                        epoch_id: frame_epoch,
                        tx,
                        abort_handle: join_handle.abort_handle(),
                    },
                );
            }
            Err(err) => warn!(error = %err, "failed to decode NetOpen"),
        },
        MsgType::NetData => match NetData::decode(&frame.payload) {
            Ok(msg) => {
                let frame_epoch = frame.header.epoch_id;
                let is_eof = frame.header.is_eof();
                let conn_id = msg.conn_id;
                let tx_opt = {
                    let tunnels = shared.tunnels.lock().expect("tunnels lock poisoned");
                    tunnels
                        .get(&conn_id)
                        .and_then(|entry| (frame_epoch >= entry.epoch_id).then(|| entry.tx.clone()))
                };
                if let Some(tx) = tx_opt
                    && let Err(mpsc::error::TrySendError::Full(_)) =
                        tx.try_send(TunnelWireEvent::Data {
                            credit_bytes: msg.credit_bytes,
                            data: msg.data,
                            eof: is_eof,
                        })
                {
                    let removed = shared
                        .tunnels
                        .lock()
                        .expect("tunnels lock poisoned")
                        .remove(&conn_id);
                    if let Some(entry) = removed {
                        entry.abort_handle.abort();
                    }
                    send_net_close_try(
                        data_tx,
                        frame_epoch,
                        conn_id,
                        NetCloseReason::ResourceExhausted,
                        "host tunnel inbound queue overflow",
                    );
                }
            }
            Err(err) => warn!(error = %err, "failed to decode NetData"),
        },
        MsgType::NetClose => match NetClose::decode(&frame.payload) {
            Ok(msg) => {
                let frame_epoch = frame.header.epoch_id;
                let removed = {
                    let mut tunnels = shared.tunnels.lock().expect("tunnels lock poisoned");
                    if tunnels
                        .get(&msg.conn_id)
                        .is_some_and(|e| frame_epoch >= e.epoch_id)
                    {
                        tunnels.remove(&msg.conn_id)
                    } else {
                        None
                    }
                };
                if let Some(entry) = removed
                    && msg.reason != NetCloseReason::Normal
                {
                    entry.abort_handle.abort();
                }
            }
            Err(err) => warn!(error = %err, "failed to decode NetClose"),
        },
        other => trace!(?other, req_id, "ignoring host-originated frame type on RX"),
    }
}

async fn run_host_tunnel(
    shared: Arc<SharedState>,
    data_tx: mpsc::Sender<Vec<u8>>,
    conn_id: u32,
    epoch_id: u64,
    guest_initial_credit: u32,
    proxy_addr: SocketAddr,
    mut rx: mpsc::Receiver<TunnelWireEvent>,
) {
    let mut closed_rx = shared.closed_tx.subscribe();
    let stream =
        match tokio::time::timeout(NET_CONNECT_TIMEOUT, TcpStream::connect(proxy_addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                cleanup_tunnel_entry(&shared, conn_id, epoch_id);
                let _ = send_net_close_async(
                    &data_tx,
                    epoch_id,
                    conn_id,
                    NetCloseReason::ConnectFailed,
                    &err.to_string(),
                )
                .await;
                return;
            }
            Err(_) => {
                cleanup_tunnel_entry(&shared, conn_id, epoch_id);
                let _ = send_net_close_async(
                    &data_tx,
                    epoch_id,
                    conn_id,
                    NetCloseReason::ConnectFailed,
                    "host proxy connect timed out",
                )
                .await;
                return;
            }
        };
    let _ = stream.set_nodelay(true);

    if *closed_rx.borrow() || shared.epoch_id.load(Ordering::Acquire) > epoch_id {
        cleanup_tunnel_entry(&shared, conn_id, epoch_id);
        return;
    }

    let ack = NetOpenAck {
        conn_id,
        initial_credit: HOST_NET_INITIAL_CREDIT,
    };
    if !send_frame_async(
        &data_tx,
        MsgType::NetOpenAck,
        FLAG_NONE,
        epoch_id,
        u64::from(conn_id),
        ack.encode(),
    )
    .await
    {
        cleanup_tunnel_entry(&shared, conn_id, epoch_id);
        return;
    }

    let (mut tcp_read, mut tcp_write) = stream.into_split();
    let mut peer_credit: u32 = if guest_initial_credit == 0 {
        DEFAULT_NET_CREDIT
    } else {
        guest_initial_credit.min(DEFAULT_NET_CREDIT.saturating_mul(2))
    };
    let mut host_uncredited: u32 = 0;
    let mut tcp_read_eof = false;
    let mut guest_write_eof = false;
    let mut read_buf = vec![0u8; MAX_NET_DATA_CHUNK];

    loop {
        if tcp_read_eof && guest_write_eof {
            let _ =
                send_net_close_async(&data_tx, epoch_id, conn_id, NetCloseReason::Normal, "").await;
            break;
        }
        if shared.epoch_id.load(Ordering::Acquire) > epoch_id {
            break;
        }

        tokio::select! {
            biased;
            changed = closed_rx.changed() => {
                if changed.is_err() || *closed_rx.borrow() {
                    break;
                }
            }
            ev = rx.recv() => {
                match ev {
                    Some(TunnelWireEvent::Data { credit_bytes, data, eof }) => {
                        peer_credit = peer_credit.saturating_add(credit_bytes);
                        if !guest_write_eof && !data.is_empty() {
                            let len_u32 = u32::try_from(data.len()).unwrap_or(u32::MAX);
                            if tcp_write.write_all(&data).await.is_err() {
                                guest_write_eof = true;
                                let _ = tcp_write.shutdown().await;
                                continue;
                            }
                            host_uncredited = host_uncredited.saturating_add(len_u32);
                            if !eof && host_uncredited >= CREDIT_REPLENISH_THRESHOLD {
                                let grant = std::mem::take(&mut host_uncredited);
                                let payload = NetData {
                                    conn_id,
                                    credit_bytes: grant,
                                    data: Vec::new(),
                                };
                                if let Ok(encoded) = payload.encode()
                                    && !send_frame_async(
                                        &data_tx,
                                        MsgType::NetData,
                                        FLAG_NONE,
                                        epoch_id,
                                        u64::from(conn_id),
                                        encoded,
                                    )
                                    .await
                                {
                                    break;
                                }
                            }
                        }
                        if eof && !guest_write_eof {
                            guest_write_eof = true;
                            let _ = tcp_write.shutdown().await;
                        }
                    }
                    None => break,
                }
            }
            read_res = async {
                let max_read = usize::try_from(peer_credit)
                    .unwrap_or(MAX_NET_DATA_CHUNK)
                    .min(MAX_NET_DATA_CHUNK);
                tcp_read.read(&mut read_buf[..max_read]).await
            }, if !tcp_read_eof && peer_credit > 0 => {
                match read_res {
                    Ok(0) => {
                        tcp_read_eof = true;
                        let credit_bytes = std::mem::take(&mut host_uncredited);
                        let payload = NetData {
                            conn_id,
                            credit_bytes,
                            data: Vec::new(),
                        };
                        if let Ok(encoded) = payload.encode()
                            && !send_frame_async(
                                &data_tx,
                                MsgType::NetData,
                                FLAG_EOF,
                                epoch_id,
                                u64::from(conn_id),
                                encoded,
                            )
                            .await
                        {
                            break;
                        }
                    }
                    Ok(n) => {
                        let n_u32 = u32::try_from(n).unwrap_or(u32::MAX);
                        peer_credit = peer_credit.saturating_sub(n_u32);
                        let credit_bytes = std::mem::take(&mut host_uncredited);
                        let payload = NetData {
                            conn_id,
                            credit_bytes,
                            data: read_buf[..n].to_vec(),
                        };
                        if let Ok(encoded) = payload.encode()
                            && !send_frame_async(
                                &data_tx,
                                MsgType::NetData,
                                FLAG_NONE,
                                epoch_id,
                                u64::from(conn_id),
                                encoded,
                            )
                            .await
                        {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = send_net_close_async(
                            &data_tx,
                            epoch_id,
                            conn_id,
                            NetCloseReason::Reset,
                            &err.to_string(),
                        )
                        .await;
                        break;
                    }
                }
            }
        }
    }

    cleanup_tunnel_entry(&shared, conn_id, epoch_id);
}

fn cleanup_tunnel_entry(shared: &SharedState, conn_id: u32, epoch_id: u64) {
    if let Ok(mut guard) = shared.tunnels.lock()
        && guard.get(&conn_id).is_some_and(|e| e.epoch_id == epoch_id)
    {
        guard.remove(&conn_id);
    }
}

async fn send_frame_async(
    data_tx: &mpsc::Sender<Vec<u8>>,
    msg_type: MsgType,
    flags: u16,
    epoch_id: u64,
    req_id: u64,
    payload: Vec<u8>,
) -> bool {
    let Ok(frame) = Frame::new(msg_type, flags, epoch_id, req_id, payload) else {
        return false;
    };
    let Ok(encoded) = frame.encode() else {
        return false;
    };
    data_tx.send(encoded).await.is_ok()
}

async fn send_net_close_async(
    data_tx: &mpsc::Sender<Vec<u8>>,
    epoch_id: u64,
    conn_id: u32,
    reason: NetCloseReason,
    message: &str,
) -> bool {
    let payload = NetClose {
        conn_id,
        reason,
        message: message.to_owned(),
    };
    let Ok(encoded) = payload.encode() else {
        return false;
    };
    send_frame_async(
        data_tx,
        MsgType::NetClose,
        FLAG_NONE,
        epoch_id,
        u64::from(conn_id),
        encoded,
    )
    .await
}

fn send_net_close_try(
    data_tx: &mpsc::Sender<Vec<u8>>,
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
        && let Ok(raw) = frame.encode()
    {
        match data_tx.try_send(raw) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(raw)) => {
                let tx = data_tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(raw).await;
                });
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }
}

async fn record_transport_close(shared: &SharedState, reason: String) {
    let _ = shared.closed_tx.send(true);
    shared.abort_all_tunnels();
    {
        let mut slot = shared.closed_reason.lock().await;
        if slot.is_none() {
            *slot = Some(reason.clone());
        }
    }
    let mut pending = shared.pending.lock().await;
    for (_, tx) in pending.pings.drain() {
        let _ = tx.send(Err(ConsoleClientError::TransportClosed(reason.clone())));
    }
    pending.execs.clear();
    pending.copies.clear();
}
