#![allow(
    dead_code,
    reason = "shared integration test helpers are not all used by every test binary"
)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pumice_proto::v1::sandbox_service_server::{SandboxService, SandboxServiceServer};
use pumice_proto::v1::{
    CacheBaseInfo, CapabilityFlags, CheckpointInfo, CloneDiskRequest, CloneDiskResponse,
    ClosePtySessionRequest, ClosePtySessionResponse, CommandExit, CommandExitStatus, CopyFormat,
    CopyFromSandboxHeader, CopyFromSandboxRequest, CopyFromSandboxResponse, CopyFromSandboxTrailer,
    CopyToSandboxRequest, CopyToSandboxResponse, CreateCheckpointRequest, CreateCheckpointResponse,
    CreateDiskRequest, CreateDiskResponse, CreateSandboxRequest, CreateSandboxResponse,
    DeleteCacheBaseRequest, DeleteCacheBaseResponse, DeleteDiskRequest, DeleteDiskResponse,
    DeleteWorkspaceBranchRequest, DeleteWorkspaceBranchResponse, DiffWorkspaceRequest,
    DiffWorkspaceResponse, DiskCloneMethod, DiskInfo, ForkSandboxRequest, ForkSandboxResponse,
    ForkWorkspaceBranchRequest, ForkWorkspaceBranchResponse, GetCapabilitiesRequest,
    GetCapabilitiesResponse, GetDiskRequest, GetDiskResponse, GetSandboxRequest,
    GetSandboxResponse, ListCacheBasesRequest, ListCacheBasesResponse, ListCheckpointsRequest,
    ListCheckpointsResponse, ListDisksRequest, ListDisksResponse, ListPtySessionsRequest,
    ListPtySessionsResponse, ListSandboxesRequest, ListSandboxesResponse,
    ListWorkspaceBranchesRequest, ListWorkspaceBranchesResponse, MergeBackWorkspaceRequest,
    MergeBackWorkspaceResponse, NetworkConfig, PersistentDiskConfig, PromoteCacheBaseRequest,
    PromoteCacheBaseResponse, PtySessionInfo, PtySessionState, ReloadSecretsRequest,
    ReloadSecretsResponse, RemoveCheckpointRequest, RemoveCheckpointResponse, RemoveSandboxRequest,
    RemoveSandboxResponse, RollbackDiskRequest, RollbackDiskResponse, RollbackSandboxRequest,
    RollbackSandboxResponse, RunCommandEvent, RunCommandRequest, RunInteractiveRequest,
    SandboxDiskInfo, SandboxInfo, SandboxNetworkInfo, SandboxState, SandboxWorkspaceInfo,
    SnapshotDiskRequest, SnapshotDiskResponse, SnapshotWorkspaceRequest, SnapshotWorkspaceResponse,
    SyncWorkspaceFromSandboxRequest, SyncWorkspaceFromSandboxResponse,
    SyncWorkspaceToSandboxRequest, SyncWorkspaceToSandboxResponse, UpdateSandboxNetworkRequest,
    UpdateSandboxNetworkResponse, copy_from_sandbox_response, copy_to_sandbox_request,
    run_command_event, run_interactive_request,
};
use tempfile::TempDir;
use tokio::net::UnixListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

#[derive(Debug, Clone)]
pub struct StoredEntry {
    pub format: CopyFormat,
    pub mode: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
struct SandboxRecord {
    info: SandboxInfo,
    files: HashMap<String, StoredEntry>,
}

#[derive(Debug, Clone)]
struct CheckpointRecord {
    info: CheckpointInfo,
    files: HashMap<String, StoredEntry>,
}

#[derive(Debug, Clone)]
struct MockPtySession {
    info: PtySessionInfo,
    scrollback: Vec<u8>,
    alive: bool,
}

#[derive(Debug, Default)]
struct MockDb {
    sandboxes: HashMap<String, SandboxRecord>,
    checkpoints: HashMap<String, CheckpointRecord>,
    disks: HashMap<String, DiskInfo>,
    caches: HashMap<String, CacheBaseInfo>,
    pty_sessions: HashMap<(String, String), MockPtySession>,
    next_sandbox_id: u64,
    next_checkpoint_id: u64,
}

#[derive(Debug, Default)]
pub struct MockState {
    db: Mutex<MockDb>,
    pub active_runs: AtomicUsize,
    pub cancelled_runs: AtomicUsize,
    pub run_started_notify: Notify,
    pub run_cancelled_notify: Notify,
    pub last_run_env: Mutex<HashMap<String, String>>,
    pub last_run_cwd: Mutex<String>,
    pub last_interactive_start: Mutex<Option<RunCommandRequest>>,
    pub last_interactive_stdin: Mutex<Vec<u8>>,
    pub last_interactive_eof: AtomicBool,
    pub last_interactive_resizes: Mutex<Vec<(u32, u32)>>,
    pub total_rpcs: AtomicU64,
}

impl MockState {
    pub async fn wait_for_cancelled(&self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while self.cancelled_runs.load(Ordering::SeqCst) == 0 {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for mock server to observe gRPC stream cancellation"
            );
            let _ = tokio::time::timeout(
                Duration::from_millis(50),
                self.run_cancelled_notify.notified(),
            )
            .await;
        }
    }

    pub async fn wait_for_active_run(&self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while self.active_runs.load(Ordering::SeqCst) == 0 {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for mock server to observe active RunCommand"
            );
            let _ = tokio::time::timeout(
                Duration::from_millis(50),
                self.run_started_notify.notified(),
            )
            .await;
        }
    }
}

pub struct MockServer {
    _dir: TempDir,
    pub socket_path: PathBuf,
    pub state: Arc<MockState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl MockServer {
    pub async fn start() -> Self {
        let dir = tempfile::tempdir().expect("create tempdir for mock UDS");
        let socket_path = dir.path().join("pumiced.sock");
        let listener = UnixListener::bind(&socket_path).expect("bind mock UDS listener");
        let incoming = UnixListenerStream::new(listener);

        let state = Arc::new(MockState::default());
        let service = MockSandboxService {
            state: Arc::clone(&state),
        };
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(SandboxServiceServer::new(service))
                .serve_with_incoming_shutdown(incoming, async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        tokio::task::yield_now().await;

        Self {
            _dir: dir,
            socket_path,
            state,
            shutdown_tx: Some(shutdown_tx),
        }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

struct MockSandboxService {
    state: Arc<MockState>,
}

type RunStream = Pin<Box<dyn Stream<Item = Result<RunCommandEvent, Status>> + Send + 'static>>;
type CopyFromStream =
    Pin<Box<dyn Stream<Item = Result<CopyFromSandboxResponse, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl SandboxService for MockSandboxService {
    type RunCommandStream = RunStream;
    type CopyFromSandboxStream = CopyFromStream;
    type RunInteractiveStream = RunStream;

    async fn get_capabilities(
        &self,
        _request: Request<GetCapabilitiesRequest>,
    ) -> Result<Response<GetCapabilitiesResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        Ok(Response::new(GetCapabilitiesResponse {
            daemon_version: "0.1.0-mock".to_string(),
            wire_protocol_version: 1,
            api_version: "pumice.v1".to_string(),
            host_arch: std::env::consts::ARCH.to_string(),
            kvm_available: true,
            asset_version: "test-assets-v1".to_string(),
            assets_ready: true,
            default_vcpu_count: 1,
            default_mem_size_mib: 256,
            default_command_timeout_ms: 60_000,
            capabilities: Some(CapabilityFlags {
                warm_base_fork: true,
                in_place_rollback: true,
                virtio_console_shm: true,
                pure_ram_overlay: true,
                file_copy: true,
                mcp_server: true,
                user_space_network: true,
                interactive_pty: true,
                workspace_cow: true,
            }),
        }))
    }

    async fn create_sandbox(
        &self,
        request: Request<CreateSandboxRequest>,
    ) -> Result<Response<CreateSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        db.next_sandbox_id += 1;
        let id = format!("sb-{}", db.next_sandbox_id);
        let info = SandboxInfo {
            id: id.clone(),
            name: req.name,
            state: SandboxState::Ready as i32,
            parent_checkpoint_id: String::new(),
            epoch_id: 0,
            vcpu_count: if req.vcpu_count == 0 {
                1
            } else {
                req.vcpu_count
            },
            mem_size_mib: if req.mem_size_mib == 0 {
                256
            } else {
                req.mem_size_mib
            },
            created_at_unix_ms: 1_700_000_000_000,
            labels: req.labels,
            vmm_pid: 4242,
            exit_reason: String::new(),
            serial_log_tail: String::new(),
            rollback_count: 0,
            last_rollback_us: 0,
            network: req
                .network
                .and_then(|n| mock_network_info(n, db.next_sandbox_id)),
            workspace: req.workspace.and_then(|w| {
                (!w.branch.is_empty() || !w.host_repo_path.is_empty()).then(|| {
                    SandboxWorkspaceInfo {
                        branch: if w.branch.is_empty() {
                            format!("ws-{id}")
                        } else {
                            w.branch
                        },
                        mount_path: if w.mount_path.is_empty() {
                            "/workspace".to_string()
                        } else {
                            w.mount_path
                        },
                        base_commit:
                            "0000000000000000000000000000000000000000000000000000000000000000"
                                .to_string(),
                        head_commit:
                            "0000000000000000000000000000000000000000000000000000000000000000"
                                .to_string(),
                        tree_id: "0000000000000000000000000000000000000000000000000000000000000000"
                            .to_string(),
                        host_repo_path: w.host_repo_path,
                    }
                })
            }),
            disk: req.disk.map(|d| {
                if let Some(disk_rec) = db.disks.get_mut(&d.disk_id) {
                    disk_rec.attached_sandbox_id = id.clone();
                }
                mock_disk_info(d)
            }),
        };
        db.sandboxes.insert(
            id,
            SandboxRecord {
                info: info.clone(),
                files: HashMap::new(),
            },
        );
        Ok(Response::new(CreateSandboxResponse {
            sandbox: Some(info),
            boot_us: 12_500,
        }))
    }

    async fn get_sandbox(
        &self,
        request: Request<GetSandboxRequest>,
    ) -> Result<Response<GetSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let id = request.into_inner().sandbox_id;
        let db = self.state.db.lock().unwrap();
        let rec = db
            .sandboxes
            .get(&id)
            .ok_or_else(|| Status::not_found(format!("sandbox {id} not found")))?;
        Ok(Response::new(GetSandboxResponse {
            sandbox: Some(rec.info.clone()),
        }))
    }

    async fn list_sandboxes(
        &self,
        request: Request<ListSandboxesRequest>,
    ) -> Result<Response<ListSandboxesResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let db = self.state.db.lock().unwrap();
        let mut sandboxes: Vec<SandboxInfo> = db
            .sandboxes
            .values()
            .map(|r| r.info.clone())
            .filter(|sb| req.states.is_empty() || req.states.contains(&sb.state))
            .filter(|sb| {
                req.parent_checkpoint_id.is_empty()
                    || sb.parent_checkpoint_id == req.parent_checkpoint_id
            })
            .filter(|sb| {
                req.label_selector
                    .iter()
                    .all(|(k, v)| sb.labels.get(k) == Some(v))
            })
            .collect();
        sandboxes.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(Response::new(ListSandboxesResponse { sandboxes }))
    }

    async fn remove_sandbox(
        &self,
        request: Request<RemoveSandboxRequest>,
    ) -> Result<Response<RemoveSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let rec = db
            .sandboxes
            .remove(&req.sandbox_id)
            .ok_or_else(|| Status::not_found(format!("sandbox {} not found", req.sandbox_id)))?;
        if let Some(ref attached) = rec.info.disk
            && let Some(disk) = db.disks.get_mut(&attached.disk_id)
            && disk.attached_sandbox_id == req.sandbox_id
        {
            disk.attached_sandbox_id.clear();
        }
        if !rec.info.parent_checkpoint_id.is_empty()
            && let Some(cp) = db.checkpoints.get_mut(&rec.info.parent_checkpoint_id)
        {
            cp.info.ref_count = cp.info.ref_count.saturating_sub(1);
            let mut ancestor = cp.info.parent_checkpoint_id.clone();
            while !ancestor.is_empty() {
                if let Some(p) = db.checkpoints.get_mut(&ancestor) {
                    p.info.descendant_ref_count = p.info.descendant_ref_count.saturating_sub(1);
                    ancestor = p.info.parent_checkpoint_id.clone();
                } else {
                    break;
                }
            }
        }
        Ok(Response::new(RemoveSandboxResponse {
            sandbox_id: req.sandbox_id,
        }))
    }

    async fn run_command(
        &self,
        request: Request<RunCommandRequest>,
    ) -> Result<Response<Self::RunCommandStream>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();

        {
            let db = self.state.db.lock().unwrap();
            if !db.sandboxes.contains_key(&req.sandbox_id) {
                return Err(Status::not_found(format!(
                    "sandbox {} not found",
                    req.sandbox_id
                )));
            }
        }
        *self.state.last_run_env.lock().unwrap() = req.env.clone();
        *self.state.last_run_cwd.lock().unwrap() = req.cwd.clone();

        let (tx, rx) = mpsc::channel::<Result<RunCommandEvent, Status>>(32);
        let state = Arc::clone(&self.state);

        tokio::spawn(async move {
            let cmd = req.argv.first().map(String::as_str).unwrap_or("");
            match cmd {
                "echo" => {
                    let msg = format!("{}\n", req.argv[1..].join(" "));
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 1,
                            event: Some(run_command_event::Event::Stdout(msg.into_bytes())),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 2,
                            event: Some(run_command_event::Event::Exit(CommandExit {
                                exit_code: 0,
                                signal: 0,
                                status: CommandExitStatus::Exited as i32,
                                duration_ms: 4,
                                error_message: String::new(),
                            })),
                        }))
                        .await;
                }
                "stderr-and-fail" => {
                    let code: i32 = req.argv.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 1,
                            event: Some(run_command_event::Event::Stdout(
                                b"stdout line 1\n".to_vec(),
                            )),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 2,
                            event: Some(run_command_event::Event::Stderr(
                                b"stderr failure detail\n".to_vec(),
                            )),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 3,
                            event: Some(run_command_event::Event::Exit(CommandExit {
                                exit_code: code,
                                signal: 0,
                                status: CommandExitStatus::Exited as i32,
                                duration_ms: 9,
                                error_message: String::new(),
                            })),
                        }))
                        .await;
                }
                "big-output" => {
                    let total: usize = req
                        .argv
                        .get(1)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(80 * 1024);
                    let mut seq = 1u64;
                    let mut out = vec![b'A'; total];
                    if total >= 16 {
                        out[..8].copy_from_slice(b"HEADOUT:");
                        let start = total - 8;
                        out[start..].copy_from_slice(b":TAILOUT");
                    }
                    let mut err = vec![b'E'; total];
                    if total >= 16 {
                        err[..8].copy_from_slice(b"HEADERR:");
                        let start = total - 8;
                        err[start..].copy_from_slice(b":TAILERR");
                    }
                    for chunk in out.chunks(4096) {
                        if tx
                            .send(Ok(RunCommandEvent {
                                seq,
                                event: Some(run_command_event::Event::Stdout(chunk.to_vec())),
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        seq += 1;
                    }
                    for chunk in err.chunks(4096) {
                        if tx
                            .send(Ok(RunCommandEvent {
                                seq,
                                event: Some(run_command_event::Event::Stderr(chunk.to_vec())),
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        seq += 1;
                    }
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq,
                            event: Some(run_command_event::Event::Exit(CommandExit {
                                exit_code: 0,
                                signal: 0,
                                status: CommandExitStatus::Exited as i32,
                                duration_ms: 15,
                                error_message: String::new(),
                            })),
                        }))
                        .await;
                }
                "sleep" => {
                    let ms: u64 = req
                        .argv
                        .get(1)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(10_000);
                    state.active_runs.fetch_add(1, Ordering::SeqCst);
                    state.run_started_notify.notify_waiters();

                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 1,
                            event: Some(run_command_event::Event::Stdout(b"sleeping\n".to_vec())),
                        }))
                        .await;

                    tokio::select! {
                        () = tx.closed() => {
                            state.cancelled_runs.fetch_add(1, Ordering::SeqCst);
                            state.run_cancelled_notify.notify_waiters();
                        }
                        () = tokio::time::sleep(Duration::from_millis(ms)) => {
                            let _ = tx
                                .send(Ok(RunCommandEvent {
                                    seq: 2,
                                    event: Some(run_command_event::Event::Exit(CommandExit {
                                        exit_code: 0,
                                        signal: 0,
                                        status: CommandExitStatus::Exited as i32,
                                        duration_ms: ms,
                                        error_message: String::new(),
                                    })),
                                }))
                                .await;
                        }
                    }
                    state.active_runs.fetch_sub(1, Ordering::SeqCst);
                }
                "write-file" => {
                    let path = req.argv.get(1).cloned().unwrap_or_default();
                    let body = req.argv.get(2).cloned().unwrap_or_default();
                    {
                        let mut db = state.db.lock().unwrap();
                        if let Some(sb) = db.sandboxes.get_mut(&req.sandbox_id) {
                            sb.files.insert(
                                path.clone(),
                                StoredEntry {
                                    format: CopyFormat::SingleFile,
                                    mode: 0o644,
                                    data: body.into_bytes(),
                                },
                            );
                        }
                    }
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 1,
                            event: Some(run_command_event::Event::Stdout(
                                format!("wrote {path}\n").into_bytes(),
                            )),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 2,
                            event: Some(run_command_event::Event::Exit(CommandExit {
                                exit_code: 0,
                                signal: 0,
                                status: CommandExitStatus::Exited as i32,
                                duration_ms: 2,
                                error_message: String::new(),
                            })),
                        }))
                        .await;
                }
                "read-file" => {
                    let path = req.argv.get(1).cloned().unwrap_or_default();
                    let found = {
                        let db = state.db.lock().unwrap();
                        db.sandboxes
                            .get(&req.sandbox_id)
                            .and_then(|sb| sb.files.get(&path))
                            .map(|e| e.data.clone())
                    };
                    match found {
                        Some(bytes) => {
                            let _ = tx
                                .send(Ok(RunCommandEvent {
                                    seq: 1,
                                    event: Some(run_command_event::Event::Stdout(bytes)),
                                }))
                                .await;
                            let _ = tx
                                .send(Ok(RunCommandEvent {
                                    seq: 2,
                                    event: Some(run_command_event::Event::Exit(CommandExit {
                                        exit_code: 0,
                                        signal: 0,
                                        status: CommandExitStatus::Exited as i32,
                                        duration_ms: 1,
                                        error_message: String::new(),
                                    })),
                                }))
                                .await;
                        }
                        None => {
                            let _ = tx
                                .send(Ok(RunCommandEvent {
                                    seq: 1,
                                    event: Some(run_command_event::Event::Stderr(
                                        format!("missing {path}\n").into_bytes(),
                                    )),
                                }))
                                .await;
                            let _ = tx
                                .send(Ok(RunCommandEvent {
                                    seq: 2,
                                    event: Some(run_command_event::Event::Exit(CommandExit {
                                        exit_code: 1,
                                        signal: 0,
                                        status: CommandExitStatus::Exited as i32,
                                        duration_ms: 1,
                                        error_message: String::new(),
                                    })),
                                }))
                                .await;
                        }
                    }
                }
                _ => {
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 1,
                            event: Some(run_command_event::Event::Stdout(
                                format!("ran: {}\n", req.argv.join(" ")).into_bytes(),
                            )),
                        }))
                        .await;
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq: 2,
                            event: Some(run_command_event::Event::Exit(CommandExit {
                                exit_code: 0,
                                signal: 0,
                                status: CommandExitStatus::Exited as i32,
                                duration_ms: 3,
                                error_message: String::new(),
                            })),
                        }))
                        .await;
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn copy_to_sandbox(
        &self,
        request: Request<Streaming<CopyToSandboxRequest>>,
    ) -> Result<Response<CopyToSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let mut stream = request.into_inner();
        let mut header = None;
        let mut data = Vec::new();

        while let Some(msg) = stream.next().await {
            let msg = msg?;
            match msg.payload {
                Some(copy_to_sandbox_request::Payload::Header(h)) => {
                    header = Some(h);
                }
                Some(copy_to_sandbox_request::Payload::Chunk(c)) => {
                    data.extend_from_slice(&c);
                }
                None => {}
            }
        }

        let hdr = header.ok_or_else(|| Status::invalid_argument("missing CopyToSandbox header"))?;
        let format = CopyFormat::try_from(hdr.format).unwrap_or(CopyFormat::SingleFile);
        let bytes_transferred = u64::try_from(data.len()).unwrap_or(u64::MAX);

        let mut db = self.state.db.lock().unwrap();
        let sb = db
            .sandboxes
            .get_mut(&hdr.sandbox_id)
            .ok_or_else(|| Status::not_found(format!("sandbox {} not found", hdr.sandbox_id)))?;

        sb.files.insert(
            hdr.guest_path,
            StoredEntry {
                format,
                mode: hdr.mode,
                data,
            },
        );

        Ok(Response::new(CopyToSandboxResponse {
            bytes_transferred,
            files_transferred: 1,
        }))
    }

    async fn copy_from_sandbox(
        &self,
        request: Request<CopyFromSandboxRequest>,
    ) -> Result<Response<Self::CopyFromSandboxStream>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let entry = {
            let db = self.state.db.lock().unwrap();
            let sb = db.sandboxes.get(&req.sandbox_id).ok_or_else(|| {
                Status::not_found(format!("sandbox {} not found", req.sandbox_id))
            })?;
            sb.files.get(&req.guest_path).cloned().ok_or_else(|| {
                Status::not_found(format!("guest path {} not found", req.guest_path))
            })?
        };

        let (tx, rx) = mpsc::channel::<Result<CopyFromSandboxResponse, Status>>(16);
        tokio::spawn(async move {
            let total_bytes = u64::try_from(entry.data.len()).unwrap_or(u64::MAX);
            let _ = tx
                .send(Ok(CopyFromSandboxResponse {
                    payload: Some(copy_from_sandbox_response::Payload::Header(
                        CopyFromSandboxHeader {
                            format: entry.format as i32,
                            total_bytes,
                            mode: entry.mode,
                        },
                    )),
                }))
                .await;
            for chunk in entry.data.chunks(4096) {
                if tx
                    .send(Ok(CopyFromSandboxResponse {
                        payload: Some(copy_from_sandbox_response::Payload::Chunk(chunk.to_vec())),
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            let _ = tx
                .send(Ok(CopyFromSandboxResponse {
                    payload: Some(copy_from_sandbox_response::Payload::Trailer(
                        CopyFromSandboxTrailer {
                            bytes_transferred: total_bytes,
                            files_transferred: 1,
                        },
                    )),
                }))
                .await;
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn create_checkpoint(
        &self,
        request: Request<CreateCheckpointRequest>,
    ) -> Result<Response<CreateCheckpointResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let sb =
            db.sandboxes.get(&req.sandbox_id).cloned().ok_or_else(|| {
                Status::not_found(format!("sandbox {} not found", req.sandbox_id))
            })?;
        db.next_checkpoint_id += 1;
        let id = format!("ckpt-{}", db.next_checkpoint_id);
        let parent_checkpoint_id = sb.info.parent_checkpoint_id.clone();
        let depth = if !parent_checkpoint_id.is_empty() {
            if let Some(parent) = db.checkpoints.get_mut(&parent_checkpoint_id) {
                parent.info.child_count += 1;
                parent.info.depth + 1
            } else {
                0
            }
        } else {
            0
        };
        let info = CheckpointInfo {
            id: id.clone(),
            name: req.name,
            source_sandbox_id: req.sandbox_id,
            vcpu_count: sb.info.vcpu_count,
            mem_size_mib: sb.info.mem_size_mib,
            memory_file_bytes: u64::from(sb.info.mem_size_mib) * 1024 * 1024,
            created_at_unix_ms: 1_700_000_001_000 + db.next_checkpoint_id,
            ref_count: 0,
            labels: req.labels,
            asset_version: "test-assets-v1".to_string(),
            parent_checkpoint_id,
            depth,
            child_count: 0,
            descendant_ref_count: 0,
        };
        db.checkpoints.insert(
            id,
            CheckpointRecord {
                info: info.clone(),
                files: sb.files,
            },
        );
        Ok(Response::new(CreateCheckpointResponse {
            checkpoint: Some(info),
            checkpoint_us: 45_000,
        }))
    }

    async fn list_checkpoints(
        &self,
        request: Request<ListCheckpointsRequest>,
    ) -> Result<Response<ListCheckpointsResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let db = self.state.db.lock().unwrap();

        let subtree: Option<std::collections::HashSet<String>> =
            if !req.ancestor_checkpoint_id.is_empty() {
                let mut set = std::collections::HashSet::new();
                if db.checkpoints.contains_key(&req.ancestor_checkpoint_id) {
                    set.insert(req.ancestor_checkpoint_id.clone());
                    let mut changed = true;
                    while changed {
                        changed = false;
                        for r in db.checkpoints.values() {
                            if set.contains(&r.info.parent_checkpoint_id)
                                && set.insert(r.info.id.clone())
                            {
                                changed = true;
                            }
                        }
                    }
                }
                Some(set)
            } else {
                None
            };

        let mut checkpoints: Vec<CheckpointInfo> = db
            .checkpoints
            .values()
            .map(|r| r.info.clone())
            .filter(|cp| {
                let labels_ok = req
                    .label_selector
                    .iter()
                    .all(|(k, v)| cp.labels.get(k) == Some(v));
                let parent_ok = req.parent_checkpoint_id.is_empty()
                    || cp.parent_checkpoint_id == req.parent_checkpoint_id;
                let ancestor_ok = subtree.as_ref().is_none_or(|s| s.contains(&cp.id));
                labels_ok && parent_ok && ancestor_ok
            })
            .collect();
        checkpoints.sort_by(|a, b| a.depth.cmp(&b.depth).then_with(|| a.id.cmp(&b.id)));
        Ok(Response::new(ListCheckpointsResponse { checkpoints }))
    }

    async fn remove_checkpoint(
        &self,
        request: Request<RemoveCheckpointRequest>,
    ) -> Result<Response<RemoveCheckpointResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let cp = db.checkpoints.get(&req.checkpoint_id).ok_or_else(|| {
            Status::not_found(format!("checkpoint {} not found", req.checkpoint_id))
        })?;
        if cp.info.ref_count > 0 {
            return Err(Status::failed_precondition(format!(
                "checkpoint {} still referenced by {} active fork(s)",
                req.checkpoint_id, cp.info.ref_count
            )));
        }
        let parent_id = cp.info.parent_checkpoint_id.clone();

        let removed_ids = if req.recursive {
            let mut order = Vec::new();
            let mut queue = std::collections::VecDeque::from([req.checkpoint_id.clone()]);
            let mut seen = std::collections::HashSet::from([req.checkpoint_id.clone()]);
            while let Some(cur) = queue.pop_front() {
                order.push(cur.clone());
                let mut kids: Vec<String> = db
                    .checkpoints
                    .values()
                    .filter(|r| r.info.parent_checkpoint_id == cur)
                    .map(|r| r.info.id.clone())
                    .collect();
                kids.sort();
                for kid in kids {
                    if seen.insert(kid.clone()) {
                        queue.push_back(kid);
                    }
                }
            }
            order.reverse();
            for id in &order {
                if let Some(rec) = db.checkpoints.get(id)
                    && rec.info.ref_count > 0
                {
                    return Err(Status::failed_precondition(format!(
                        "checkpoint {} subtree still referenced by active fork(s)",
                        req.checkpoint_id
                    )));
                }
            }
            for id in &order {
                db.checkpoints.remove(id);
            }
            order
        } else {
            if cp.info.child_count > 0 {
                return Err(Status::failed_precondition(format!(
                    "checkpoint {} has {} child checkpoint(s)",
                    req.checkpoint_id, cp.info.child_count
                )));
            }
            db.checkpoints.remove(&req.checkpoint_id);
            vec![req.checkpoint_id.clone()]
        };

        if !parent_id.is_empty()
            && let Some(parent) = db.checkpoints.get_mut(&parent_id)
        {
            parent.info.child_count = parent.info.child_count.saturating_sub(1);
        }

        Ok(Response::new(RemoveCheckpointResponse {
            checkpoint_id: req.checkpoint_id,
            removed_checkpoint_ids: removed_ids,
        }))
    }

    async fn fork_sandbox(
        &self,
        request: Request<ForkSandboxRequest>,
    ) -> Result<Response<ForkSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let (vcpu_count, mem_size_mib, files, mut ancestor) = {
            let cp = db.checkpoints.get_mut(&req.checkpoint_id).ok_or_else(|| {
                Status::not_found(format!("checkpoint {} not found", req.checkpoint_id))
            })?;
            cp.info.ref_count += 1;
            (
                cp.info.vcpu_count,
                cp.info.mem_size_mib,
                cp.files.clone(),
                cp.info.parent_checkpoint_id.clone(),
            )
        };
        while !ancestor.is_empty() {
            if let Some(p) = db.checkpoints.get_mut(&ancestor) {
                p.info.descendant_ref_count += 1;
                ancestor = p.info.parent_checkpoint_id.clone();
            } else {
                break;
            }
        }
        db.next_sandbox_id += 1;
        let id = format!("sb-{}", db.next_sandbox_id);
        let info = SandboxInfo {
            id: id.clone(),
            name: req.name,
            state: SandboxState::Ready as i32,
            parent_checkpoint_id: req.checkpoint_id,
            epoch_id: 1,
            vcpu_count,
            mem_size_mib,
            created_at_unix_ms: 1_700_000_002_000,
            labels: req.labels,
            vmm_pid: 5151,
            exit_reason: String::new(),
            serial_log_tail: String::new(),
            rollback_count: 0,
            last_rollback_us: 0,
            network: req
                .network
                .and_then(|n| mock_network_info(n, db.next_sandbox_id)),
            workspace: req.workspace.and_then(|w| {
                (!w.branch.is_empty() || !w.host_repo_path.is_empty()).then(|| {
                    SandboxWorkspaceInfo {
                        branch: if w.branch.is_empty() {
                            format!("ws-{id}")
                        } else {
                            w.branch
                        },
                        mount_path: if w.mount_path.is_empty() {
                            "/workspace".to_string()
                        } else {
                            w.mount_path
                        },
                        base_commit:
                            "0000000000000000000000000000000000000000000000000000000000000000"
                                .to_string(),
                        head_commit:
                            "0000000000000000000000000000000000000000000000000000000000000000"
                                .to_string(),
                        tree_id: "0000000000000000000000000000000000000000000000000000000000000000"
                            .to_string(),
                        host_repo_path: w.host_repo_path,
                    }
                })
            }),
            disk: req.disk.map(|d| {
                if let Some(disk_rec) = db.disks.get_mut(&d.disk_id) {
                    disk_rec.attached_sandbox_id = id.clone();
                }
                mock_disk_info(d)
            }),
        };
        db.sandboxes.insert(
            id,
            SandboxRecord {
                info: info.clone(),
                files,
            },
        );
        Ok(Response::new(ForkSandboxResponse {
            sandbox: Some(info),
            fork_us: 8_200,
        }))
    }

    async fn rollback_sandbox(
        &self,
        request: Request<RollbackSandboxRequest>,
    ) -> Result<Response<RollbackSandboxResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let parent_ckpt = db
            .sandboxes
            .get(&req.sandbox_id)
            .ok_or_else(|| Status::not_found(format!("sandbox {} not found", req.sandbox_id)))?
            .info
            .parent_checkpoint_id
            .clone();
        if parent_ckpt.is_empty() {
            return Err(Status::failed_precondition(
                "cannot rollback a cold-booted sandbox without a parent checkpoint",
            ));
        }
        let baseline_files = db
            .checkpoints
            .get(&parent_ckpt)
            .ok_or_else(|| Status::not_found(format!("parent checkpoint {parent_ckpt} not found")))?
            .files
            .clone();
        let sb = db.sandboxes.get_mut(&req.sandbox_id).unwrap();
        sb.files = baseline_files;
        sb.info.epoch_id += 1;
        sb.info.rollback_count += 1;
        sb.info.last_rollback_us = 350;
        let epoch_id = sb.info.epoch_id;
        let info = sb.info.clone();
        Ok(Response::new(RollbackSandboxResponse {
            sandbox: Some(info),
            epoch_id,
            dirty_pages_discarded: 128,
            rollback_us: 350,
        }))
    }

    async fn snapshot_workspace(
        &self,
        _request: Request<SnapshotWorkspaceRequest>,
    ) -> Result<Response<SnapshotWorkspaceResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn list_workspace_branches(
        &self,
        _request: Request<ListWorkspaceBranchesRequest>,
    ) -> Result<Response<ListWorkspaceBranchesResponse>, Status> {
        Ok(Response::new(ListWorkspaceBranchesResponse {
            branches: Vec::new(),
        }))
    }

    async fn fork_workspace_branch(
        &self,
        _request: Request<ForkWorkspaceBranchRequest>,
    ) -> Result<Response<ForkWorkspaceBranchResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn delete_workspace_branch(
        &self,
        _request: Request<DeleteWorkspaceBranchRequest>,
    ) -> Result<Response<DeleteWorkspaceBranchResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn diff_workspace(
        &self,
        _request: Request<DiffWorkspaceRequest>,
    ) -> Result<Response<DiffWorkspaceResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn sync_workspace_to_sandbox(
        &self,
        _request: Request<SyncWorkspaceToSandboxRequest>,
    ) -> Result<Response<SyncWorkspaceToSandboxResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn sync_workspace_from_sandbox(
        &self,
        _request: Request<SyncWorkspaceFromSandboxRequest>,
    ) -> Result<Response<SyncWorkspaceFromSandboxResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn merge_back_workspace(
        &self,
        _request: Request<MergeBackWorkspaceRequest>,
    ) -> Result<Response<MergeBackWorkspaceResponse>, Status> {
        Err(Status::unimplemented(
            "mock server does not emulate CAS store",
        ))
    }

    async fn run_interactive(
        &self,
        request: Request<Streaming<RunInteractiveRequest>>,
    ) -> Result<Response<Self::RunInteractiveStream>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let mut inbound = request.into_inner();
        let first = inbound
            .next()
            .await
            .ok_or_else(|| Status::invalid_argument("missing initial RunInteractiveRequest"))??;
        let start_req = match first.input {
            Some(run_interactive_request::Input::Start(req)) => req,
            _ => {
                return Err(Status::invalid_argument(
                    "first RunInteractiveRequest must be `start`",
                ));
            }
        };

        {
            let db = self.state.db.lock().unwrap();
            if !db.sandboxes.contains_key(&start_req.sandbox_id) {
                return Err(Status::not_found(format!(
                    "sandbox {} not found",
                    start_req.sandbox_id
                )));
            }
        }

        *self.state.last_interactive_start.lock().unwrap() = Some(start_req.clone());
        self.state.last_interactive_stdin.lock().unwrap().clear();
        self.state
            .last_interactive_eof
            .store(false, Ordering::SeqCst);
        self.state.last_interactive_resizes.lock().unwrap().clear();

        let pty_cfg = start_req.pty.clone().unwrap_or_default();
        let named_session = if !pty_cfg.session_id.is_empty() {
            if !pty_cfg.enabled {
                return Err(Status::invalid_argument(
                    "pty.session_id requires pty.enabled = true",
                ));
            }
            let sid = &pty_cfg.session_id;
            if sid.len() > 64
                || sid == "."
                || sid == ".."
                || !sid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(Status::invalid_argument(format!(
                    "invalid pty.session_id '{sid}'"
                )));
            }
            Some(sid.clone())
        } else {
            if pty_cfg.detach_on_disconnect {
                return Err(Status::invalid_argument(
                    "pty.detach_on_disconnect requires pty.session_id",
                ));
            }
            None
        };

        let mut replay_on_attach: Option<(Vec<u8>, bool, Option<CommandExit>)> = None;
        let mut effective_detach = pty_cfg.detach_on_disconnect;
        if let Some(ref sid) = named_session {
            let mut db = self.state.db.lock().unwrap();
            let key = (start_req.sandbox_id.clone(), sid.clone());
            if let Some(existing) = db.pty_sessions.get_mut(&key)
                && (existing.alive || start_req.argv.is_empty())
            {
                existing.info.state = if existing.alive {
                    PtySessionState::Attached as i32
                } else {
                    PtySessionState::Exited as i32
                };
                existing.info.last_attached_unix_ms = 1_700_000_004_500;
                if existing.alive && (pty_cfg.cols > 0 || pty_cfg.rows > 0) {
                    if pty_cfg.cols > 0 {
                        existing.info.cols = pty_cfg.cols;
                    }
                    if pty_cfg.rows > 0 {
                        existing.info.rows = pty_cfg.rows;
                    }
                    self.state
                        .last_interactive_resizes
                        .lock()
                        .unwrap()
                        .push((existing.info.cols, existing.info.rows));
                }
                effective_detach = existing.info.detach_on_disconnect;
                let max_replay = if pty_cfg.replay_bytes == 0 {
                    256 * 1024
                } else {
                    usize::try_from(pty_cfg.replay_bytes).unwrap_or(usize::MAX)
                };
                let start_idx = existing.scrollback.len().saturating_sub(max_replay);
                replay_on_attach = Some((
                    existing.scrollback[start_idx..].to_vec(),
                    existing.alive,
                    existing.info.exit.clone(),
                ));
            } else {
                if start_req.argv.is_empty() {
                    return Err(Status::not_found(format!(
                        "PTY session '{sid}' not found in sandbox {}",
                        start_req.sandbox_id
                    )));
                }
                db.pty_sessions.insert(
                    key,
                    MockPtySession {
                        info: PtySessionInfo {
                            session_id: sid.clone(),
                            sandbox_id: start_req.sandbox_id.clone(),
                            state: PtySessionState::Attached as i32,
                            argv: start_req.argv.clone(),
                            cols: if pty_cfg.cols == 0 { 80 } else { pty_cfg.cols },
                            rows: if pty_cfg.rows == 0 { 24 } else { pty_cfg.rows },
                            term: pty_cfg.term.clone(),
                            created_at_unix_ms: 1_700_000_004_000,
                            last_attached_unix_ms: 1_700_000_004_000,
                            buffered_bytes: 0,
                            exit: None,
                            detach_on_disconnect: pty_cfg.detach_on_disconnect,
                        },
                        scrollback: Vec::new(),
                        alive: true,
                    },
                );
            }
        }

        let state = Arc::clone(&self.state);
        let (tx, rx) = mpsc::channel(32);

        tokio::spawn(async move {
            let mut seq = 1u64;

            if let Some((replay_bytes, alive, maybe_exit)) = replay_on_attach {
                if !replay_bytes.is_empty() {
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq,
                            event: Some(run_command_event::Event::Stdout(replay_bytes)),
                        }))
                        .await;
                    seq += 1;
                }
                if !alive {
                    if let Some(exit) = maybe_exit {
                        let _ = tx
                            .send(Ok(RunCommandEvent {
                                seq,
                                event: Some(run_command_event::Event::Exit(exit)),
                            }))
                            .await;
                    }
                    return;
                }
            } else {
                if start_req.argv.first().map(String::as_str) == Some("exit-code") {
                    let code: i32 = start_req
                        .argv
                        .get(1)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(1);
                    let exit = CommandExit {
                        exit_code: code,
                        signal: 0,
                        status: CommandExitStatus::Exited as i32,
                        duration_ms: 1,
                        error_message: String::new(),
                    };
                    if let Some(ref sid) = named_session {
                        let mut db = state.db.lock().unwrap();
                        if let Some(s) = db
                            .pty_sessions
                            .get_mut(&(start_req.sandbox_id.clone(), sid.clone()))
                        {
                            s.alive = false;
                            s.info.state = PtySessionState::Exited as i32;
                            s.info.exit = Some(exit.clone());
                        }
                    }
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq,
                            event: Some(run_command_event::Event::Exit(exit)),
                        }))
                        .await;
                    return;
                }

                if start_req.argv.first().map(String::as_str) == Some("echo-pty") {
                    let pty = start_req.pty.clone().unwrap_or_default();
                    let banner = format!(
                        "pty={} cols={} rows={} term={}\n",
                        pty.enabled, pty.cols, pty.rows, pty.term
                    );
                    if let Some(ref sid) = named_session {
                        let mut db = state.db.lock().unwrap();
                        if let Some(s) = db
                            .pty_sessions
                            .get_mut(&(start_req.sandbox_id.clone(), sid.clone()))
                        {
                            s.scrollback.extend_from_slice(banner.as_bytes());
                            s.info.buffered_bytes = s.scrollback.len() as u64;
                        }
                    }
                    let _ = tx
                        .send(Ok(RunCommandEvent {
                            seq,
                            event: Some(run_command_event::Event::Stdout(banner.into_bytes())),
                        }))
                        .await;
                    seq += 1;
                }
            }

            let mut explicit_exit = false;
            while let Some(msg) = inbound.next().await {
                let Ok(frame) = msg else {
                    break;
                };
                match frame.input {
                    Some(run_interactive_request::Input::Stdin(bytes)) => {
                        state
                            .last_interactive_stdin
                            .lock()
                            .unwrap()
                            .extend_from_slice(&bytes);
                        if let Some(ref sid) = named_session {
                            let mut db = state.db.lock().unwrap();
                            if let Some(s) = db
                                .pty_sessions
                                .get_mut(&(start_req.sandbox_id.clone(), sid.clone()))
                            {
                                s.scrollback.extend_from_slice(&bytes);
                                s.info.buffered_bytes = s.scrollback.len() as u64;
                            }
                        }
                        let should_exit = (start_req.argv.first().map(String::as_str)
                            == Some("echo-pty")
                            || named_session.is_some())
                            && bytes.windows(8).any(|w| w == b"__EXIT__");
                        let _ = tx
                            .send(Ok(RunCommandEvent {
                                seq,
                                event: Some(run_command_event::Event::Stdout(bytes)),
                            }))
                            .await;
                        seq += 1;
                        if should_exit {
                            explicit_exit = true;
                            break;
                        }
                    }
                    Some(run_interactive_request::Input::StdinEof(true)) => {
                        state.last_interactive_eof.store(true, Ordering::SeqCst);
                        explicit_exit = true;
                        break;
                    }
                    Some(run_interactive_request::Input::Resize(r)) => {
                        state
                            .last_interactive_resizes
                            .lock()
                            .unwrap()
                            .push((r.cols, r.rows));
                        if let Some(ref sid) = named_session {
                            let mut db = state.db.lock().unwrap();
                            if let Some(s) = db
                                .pty_sessions
                                .get_mut(&(start_req.sandbox_id.clone(), sid.clone()))
                            {
                                s.info.cols = r.cols;
                                s.info.rows = r.rows;
                            }
                        }
                        if start_req.argv.first().map(String::as_str) == Some("echo-pty") {
                            let msg = format!("[resize:{}x{}]\n", r.cols, r.rows);
                            let _ = tx
                                .send(Ok(RunCommandEvent {
                                    seq,
                                    event: Some(run_command_event::Event::Stdout(msg.into_bytes())),
                                }))
                                .await;
                            seq += 1;
                        }
                    }
                    Some(run_interactive_request::Input::StdinEof(false))
                    | Some(run_interactive_request::Input::Start(_))
                    | None => {}
                }
            }

            if let Some(ref sid) = named_session
                && effective_detach
                && !explicit_exit
            {
                let mut db = state.db.lock().unwrap();
                if let Some(s) = db
                    .pty_sessions
                    .get_mut(&(start_req.sandbox_id.clone(), sid.clone()))
                {
                    s.info.state = PtySessionState::Detached as i32;
                }
                return;
            }

            let exit_code = if start_req.argv.first().map(String::as_str) == Some("exit-code")
                || start_req.argv.first().map(String::as_str) == Some("exit-after-eof")
            {
                start_req
                    .argv
                    .get(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0)
            } else {
                0
            };

            let exit = CommandExit {
                exit_code,
                signal: 0,
                status: CommandExitStatus::Exited as i32,
                duration_ms: 2,
                error_message: String::new(),
            };
            if let Some(ref sid) = named_session {
                let mut db = state.db.lock().unwrap();
                if let Some(s) = db
                    .pty_sessions
                    .get_mut(&(start_req.sandbox_id.clone(), sid.clone()))
                {
                    s.alive = false;
                    s.info.state = PtySessionState::Exited as i32;
                    s.info.exit = Some(exit.clone());
                }
            }
            let _ = tx
                .send(Ok(RunCommandEvent {
                    seq,
                    event: Some(run_command_event::Event::Exit(exit)),
                }))
                .await;
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn list_pty_sessions(
        &self,
        request: Request<ListPtySessionsRequest>,
    ) -> Result<Response<ListPtySessionsResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let db = self.state.db.lock().unwrap();
        if !db.sandboxes.contains_key(&req.sandbox_id) {
            return Err(Status::not_found(format!(
                "sandbox {} not found",
                req.sandbox_id
            )));
        }
        let mut sessions: Vec<PtySessionInfo> = db
            .pty_sessions
            .iter()
            .filter(|((sb_id, _), _)| sb_id == &req.sandbox_id)
            .map(|(_, s)| s.info.clone())
            .collect();
        sessions.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        Ok(Response::new(ListPtySessionsResponse { sessions }))
    }

    async fn close_pty_session(
        &self,
        request: Request<ClosePtySessionRequest>,
    ) -> Result<Response<ClosePtySessionResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        if req.session_id.is_empty()
            || req.session_id.len() > 64
            || req.session_id == "."
            || req.session_id == ".."
            || !req
                .session_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(Status::invalid_argument(format!(
                "invalid session_id '{}'",
                req.session_id
            )));
        }
        let mut db = self.state.db.lock().unwrap();
        if !db.sandboxes.contains_key(&req.sandbox_id) {
            return Err(Status::not_found(format!(
                "sandbox {} not found",
                req.sandbox_id
            )));
        }
        let removed = db
            .pty_sessions
            .remove(&(req.sandbox_id.clone(), req.session_id.clone()));
        if removed.is_none() {
            return Err(Status::not_found(format!(
                "PTY session '{}' not found in sandbox {}",
                req.session_id, req.sandbox_id
            )));
        }
        Ok(Response::new(ClosePtySessionResponse {
            sandbox_id: req.sandbox_id,
            session_id: req.session_id,
            closed: true,
        }))
    }

    async fn create_disk(
        &self,
        request: Request<CreateDiskRequest>,
    ) -> Result<Response<CreateDiskResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        if req.id.trim().is_empty() || req.size_bytes == 0 {
            return Err(Status::invalid_argument(
                "disk id and positive size_bytes are required",
            ));
        }
        let mut db = self.state.db.lock().unwrap();
        if db.disks.contains_key(&req.id) {
            return Err(Status::already_exists(format!(
                "disk {} already exists",
                req.id
            )));
        }
        let info = DiskInfo {
            id: req.id.clone(),
            logical_bytes: req.size_bytes,
            allocated_bytes: 4096,
            created_at_unix_ms: 1_700_000_005_000,
            label: req.label,
            attached_sandbox_id: String::new(),
            snapshots: Vec::new(),
        };
        db.disks.insert(req.id, info.clone());
        Ok(Response::new(CreateDiskResponse { disk: Some(info) }))
    }

    async fn get_disk(
        &self,
        request: Request<GetDiskRequest>,
    ) -> Result<Response<GetDiskResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let id = request.into_inner().disk_id;
        let db = self.state.db.lock().unwrap();
        let disk = db
            .disks
            .get(&id)
            .cloned()
            .ok_or_else(|| Status::not_found(format!("disk {id} not found")))?;
        Ok(Response::new(GetDiskResponse { disk: Some(disk) }))
    }

    async fn list_disks(
        &self,
        _request: Request<ListDisksRequest>,
    ) -> Result<Response<ListDisksResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let db = self.state.db.lock().unwrap();
        let mut disks: Vec<DiskInfo> = db.disks.values().cloned().collect();
        disks.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(Response::new(ListDisksResponse { disks }))
    }

    async fn delete_disk(
        &self,
        request: Request<DeleteDiskRequest>,
    ) -> Result<Response<DeleteDiskResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let id = request.into_inner().disk_id;
        let mut db = self.state.db.lock().unwrap();
        let Some(existing) = db.disks.get(&id) else {
            return Err(Status::not_found(format!("disk {id} not found")));
        };
        if !existing.attached_sandbox_id.is_empty() {
            return Err(Status::failed_precondition(format!(
                "disk {id} is attached to sandbox {}",
                existing.attached_sandbox_id
            )));
        }
        db.disks.remove(&id);
        Ok(Response::new(DeleteDiskResponse { disk_id: id }))
    }

    async fn snapshot_disk(
        &self,
        request: Request<SnapshotDiskRequest>,
    ) -> Result<Response<SnapshotDiskResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        if req.snapshot_id.trim().is_empty() {
            return Err(Status::invalid_argument("snapshot_id must not be empty"));
        }
        let mut db = self.state.db.lock().unwrap();
        let disk = db
            .disks
            .get_mut(&req.disk_id)
            .ok_or_else(|| Status::not_found(format!("disk {} not found", req.disk_id)))?;
        if disk.snapshots.contains(&req.snapshot_id) {
            return Err(Status::already_exists(format!(
                "snapshot {} already exists on disk {}",
                req.snapshot_id, req.disk_id
            )));
        }
        disk.snapshots.push(req.snapshot_id.clone());
        Ok(Response::new(SnapshotDiskResponse {
            disk_id: req.disk_id,
            snapshot_id: req.snapshot_id,
            clone_method: DiskCloneMethod::Reflink as i32,
            logical_bytes: disk.logical_bytes,
            allocated_bytes: disk.allocated_bytes,
        }))
    }

    async fn clone_disk(
        &self,
        request: Request<CloneDiskRequest>,
    ) -> Result<Response<CloneDiskResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        if db.disks.contains_key(&req.new_disk_id) {
            return Err(Status::already_exists(format!(
                "disk {} already exists",
                req.new_disk_id
            )));
        }
        let src =
            db.disks.get(&req.source_disk_id).cloned().ok_or_else(|| {
                Status::not_found(format!("disk {} not found", req.source_disk_id))
            })?;
        if !req.source_snapshot_id.is_empty() && !src.snapshots.contains(&req.source_snapshot_id) {
            return Err(Status::not_found(format!(
                "snapshot {} not found on disk {}",
                req.source_snapshot_id, req.source_disk_id
            )));
        }
        let cloned = DiskInfo {
            id: req.new_disk_id.clone(),
            logical_bytes: src.logical_bytes,
            allocated_bytes: src.allocated_bytes,
            created_at_unix_ms: 1_700_000_006_000,
            label: src.label,
            attached_sandbox_id: String::new(),
            snapshots: Vec::new(),
        };
        db.disks.insert(req.new_disk_id, cloned.clone());
        Ok(Response::new(CloneDiskResponse {
            disk: Some(cloned),
            clone_method: DiskCloneMethod::Reflink as i32,
        }))
    }

    async fn rollback_disk(
        &self,
        request: Request<RollbackDiskRequest>,
    ) -> Result<Response<RollbackDiskResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let db = self.state.db.lock().unwrap();
        let disk = db
            .disks
            .get(&req.disk_id)
            .cloned()
            .ok_or_else(|| Status::not_found(format!("disk {} not found", req.disk_id)))?;
        if !disk.snapshots.contains(&req.snapshot_id) {
            return Err(Status::not_found(format!(
                "snapshot {} not found on disk {}",
                req.snapshot_id, req.disk_id
            )));
        }
        Ok(Response::new(RollbackDiskResponse {
            disk: Some(disk),
            clone_method: DiskCloneMethod::Reflink as i32,
        }))
    }

    async fn promote_cache_base(
        &self,
        request: Request<PromoteCacheBaseRequest>,
    ) -> Result<Response<PromoteCacheBaseResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let src =
            db.disks.get(&req.source_disk_id).cloned().ok_or_else(|| {
                Status::not_found(format!("disk {} not found", req.source_disk_id))
            })?;
        if db.caches.contains_key(&req.cache_key) {
            return Err(Status::failed_precondition(format!(
                "cache {} already exists",
                req.cache_key
            )));
        }
        let info = CacheBaseInfo {
            key: req.cache_key.clone(),
            digest_sha256: "deadbeef".repeat(8),
            logical_bytes: src.logical_bytes,
            allocated_bytes: src.allocated_bytes,
            block_size: 4096,
        };
        db.caches.insert(req.cache_key, info.clone());
        Ok(Response::new(PromoteCacheBaseResponse {
            cache: Some(info),
        }))
    }

    async fn list_cache_bases(
        &self,
        _request: Request<ListCacheBasesRequest>,
    ) -> Result<Response<ListCacheBasesResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let db = self.state.db.lock().unwrap();
        let mut caches: Vec<_> = db.caches.values().cloned().collect();
        caches.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(Response::new(ListCacheBasesResponse { caches }))
    }

    async fn delete_cache_base(
        &self,
        request: Request<DeleteCacheBaseRequest>,
    ) -> Result<Response<DeleteCacheBaseResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        db.caches
            .remove(&req.cache_key)
            .ok_or_else(|| Status::not_found(format!("cache {} not found", req.cache_key)))?;
        Ok(Response::new(DeleteCacheBaseResponse {
            cache_key: req.cache_key,
            deleted: true,
        }))
    }

    async fn update_sandbox_network(
        &self,
        request: Request<UpdateSandboxNetworkRequest>,
    ) -> Result<Response<UpdateSandboxNetworkResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let next_idx = db.next_sandbox_id.max(1);
        let sb = db
            .sandboxes
            .get_mut(&req.sandbox_id)
            .ok_or_else(|| Status::not_found(format!("sandbox {} not found", req.sandbox_id)))?;
        let network = req.network.and_then(|n| mock_network_info(n, next_idx));
        sb.info.network = network.clone();
        Ok(Response::new(UpdateSandboxNetworkResponse {
            sandbox: Some(sb.info.clone()),
            network,
        }))
    }

    async fn reload_secrets(
        &self,
        request: Request<ReloadSecretsRequest>,
    ) -> Result<Response<ReloadSecretsResponse>, Status> {
        self.state.total_rpcs.fetch_add(1, Ordering::Relaxed);
        let req = request.into_inner();
        let mut db = self.state.db.lock().unwrap();
        let sb = db
            .sandboxes
            .get_mut(&req.sandbox_id)
            .ok_or_else(|| Status::not_found(format!("sandbox {} not found", req.sandbox_id)))?;
        let mut net = sb.info.network.clone().ok_or_else(|| {
            Status::failed_precondition(format!(
                "sandbox {} does not have networking enabled",
                req.sandbox_id
            ))
        })?;
        let reloaded_secret_names = if req.secrets.is_empty() {
            net.secret_names.clone()
        } else {
            let names: Vec<String> = req.secrets.iter().map(|s| s.name.clone()).collect();
            net.secret_names = names.clone();
            net.secret_placeholders = req
                .secrets
                .iter()
                .map(|s| {
                    let tok = if s.placeholder.is_empty() {
                        format!("pumice_secret_mock_{}", s.name)
                    } else {
                        s.placeholder.clone()
                    };
                    (s.name.clone(), tok)
                })
                .collect();
            names
        };
        sb.info.network = Some(net.clone());
        Ok(Response::new(ReloadSecretsResponse {
            sandbox: Some(sb.info.clone()),
            network: Some(net),
            reloaded_secret_names,
        }))
    }
}

fn mock_network_info(n: NetworkConfig, idx: u64) -> Option<SandboxNetworkInfo> {
    n.enabled.then(|| SandboxNetworkInfo {
        enabled: true,
        proxy_url: format!("http://127.0.0.1:{}", 30000 + idx),
        allowed_hosts: n.allowed_hosts,
        secret_names: n.secrets.iter().map(|s| s.name.clone()).collect(),
        secret_placeholders: n
            .secrets
            .iter()
            .map(|s| {
                let tok = if s.placeholder.is_empty() {
                    format!("pumice_secret_mock_{}", s.name)
                } else {
                    s.placeholder.clone()
                };
                (s.name.clone(), tok)
            })
            .collect(),
        deny_connect: n.deny_connect,
        upstream_tls_mode: n.upstream_tls_mode,
        mitm_enabled: n.enable_mitm,
        mitm_ca_cert_pem: if n.enable_mitm {
            "-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n".to_string()
        } else {
            String::new()
        },
        mitm_ca_guest_path: n.mitm_ca_guest_path,
        mitm_hosts: n.mitm_hosts,
    })
}

fn mock_disk_info(d: PersistentDiskConfig) -> SandboxDiskInfo {
    let ephemeral = !d.cache_key.is_empty();
    let disk_id = if d.disk_id.is_empty() && ephemeral {
        "cache-sb-mock".to_string()
    } else {
        d.disk_id
    };
    SandboxDiskInfo {
        disk_id,
        mount_path: if d.mount_path.is_empty() {
            "/mnt/disk".to_string()
        } else {
            d.mount_path
        },
        read_only: d.read_only,
        device_path: "/dev/vdb".to_string(),
        cache_key: d.cache_key,
        ephemeral,
    }
}
