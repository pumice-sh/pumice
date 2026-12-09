use std::path::PathBuf;

use pumice_proto::v1::sandbox_service_server::SandboxService;
use pumice_proto::v1::{
    CapabilityFlags, CloneDiskRequest, CloneDiskResponse, ClosePtySessionRequest,
    ClosePtySessionResponse, CopyFromSandboxRequest, CopyFromSandboxResponse, CopyToSandboxRequest,
    CopyToSandboxResponse, CreateCheckpointRequest, CreateCheckpointResponse, CreateDiskRequest,
    CreateDiskResponse, CreateSandboxRequest, CreateSandboxResponse, DeleteCacheBaseRequest,
    DeleteCacheBaseResponse, DeleteDiskRequest, DeleteDiskResponse, DeleteWorkspaceBranchRequest,
    DeleteWorkspaceBranchResponse, DiffWorkspaceRequest, DiffWorkspaceResponse, ForkSandboxRequest,
    ForkSandboxResponse, ForkWorkspaceBranchRequest, ForkWorkspaceBranchResponse,
    GetCapabilitiesRequest, GetCapabilitiesResponse, GetDiskRequest, GetDiskResponse,
    GetSandboxRequest, GetSandboxResponse, ListCacheBasesRequest, ListCacheBasesResponse,
    ListCheckpointsRequest, ListCheckpointsResponse, ListDisksRequest, ListDisksResponse,
    ListPtySessionsRequest, ListPtySessionsResponse, ListSandboxesRequest, ListSandboxesResponse,
    ListWorkspaceBranchesRequest, ListWorkspaceBranchesResponse, MergeBackWorkspaceRequest,
    MergeBackWorkspaceResponse, PromoteCacheBaseRequest, PromoteCacheBaseResponse,
    ReloadSecretsRequest, ReloadSecretsResponse, RemoveCheckpointRequest, RemoveCheckpointResponse,
    RemoveSandboxRequest, RemoveSandboxResponse, RollbackDiskRequest, RollbackDiskResponse,
    RollbackSandboxRequest, RollbackSandboxResponse, RunCommandEvent, RunCommandRequest,
    RunInteractiveRequest, SnapshotDiskRequest, SnapshotDiskResponse, SnapshotWorkspaceRequest,
    SnapshotWorkspaceResponse, SyncWorkspaceFromSandboxRequest, SyncWorkspaceFromSandboxResponse,
    SyncWorkspaceToSandboxRequest, SyncWorkspaceToSandboxResponse, UpdateSandboxNetworkRequest,
    UpdateSandboxNetworkResponse,
};
use pumice_proto::wire::PROTOCOL_VERSION;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use super::error::map_sandbox_error;
use super::{BoxStream, SandboxServiceImpl};
use crate::baseline::RemoveOptions;
use crate::sandbox::{CreateSandboxParams, ForkSandboxParams, RunCommandParams, SandboxError};

#[tonic::async_trait]
impl SandboxService for SandboxServiceImpl {
    type RunCommandStream = BoxStream<RunCommandEvent>;
    type CopyFromSandboxStream = BoxStream<CopyFromSandboxResponse>;
    type RunInteractiveStream = BoxStream<RunCommandEvent>;

    async fn get_capabilities(
        &self,
        _request: Request<GetCapabilitiesRequest>,
    ) -> Result<Response<GetCapabilitiesResponse>, Status> {
        let host = self.manager.host_status();
        let cfg = self.manager.config();

        Ok(Response::new(GetCapabilitiesResponse {
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            wire_protocol_version: u32::from(PROTOCOL_VERSION),
            api_version: "pumice.v1".to_string(),
            host_arch: std::env::consts::ARCH.to_string(),
            kvm_available: host.kvm_available,
            asset_version: host.asset_version,
            assets_ready: host.assets_ready,
            default_vcpu_count: cfg.default_vcpu_count,
            default_mem_size_mib: cfg.default_mem_size_mib,
            default_command_timeout_ms: cfg.default_command_timeout_ms,
            capabilities: Some(CapabilityFlags {
                warm_base_fork: true,
                in_place_rollback: true,
                virtio_console_shm: true,
                pure_ram_overlay: true,
                file_copy: true,
                mcp_server: false,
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
        let req = request.into_inner();
        let assets_dir = (!req.assets_dir.is_empty()).then(|| PathBuf::from(req.assets_dir));
        let (sandbox, boot_us) = self
            .manager
            .create_sandbox(CreateSandboxParams {
                name: req.name,
                vcpu_count: req.vcpu_count,
                mem_size_mib: req.mem_size_mib,
                env: req.env,
                labels: req.labels,
                assets_dir,
                boot_timeout_ms: req.boot_timeout_ms,
                network: req.network,
                workspace: req.workspace,
                disk: req.disk,
            })
            .await
            .map_err(map_sandbox_error)?;

        Ok(Response::new(CreateSandboxResponse {
            sandbox: Some(sandbox),
            boot_us,
        }))
    }

    async fn get_sandbox(
        &self,
        request: Request<GetSandboxRequest>,
    ) -> Result<Response<GetSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let sandbox = self
            .manager
            .get_sandbox(&req.sandbox_id)
            .map_err(map_sandbox_error)?;
        Ok(Response::new(GetSandboxResponse {
            sandbox: Some(sandbox),
        }))
    }

    async fn list_sandboxes(
        &self,
        request: Request<ListSandboxesRequest>,
    ) -> Result<Response<ListSandboxesResponse>, Status> {
        let req = request.into_inner();
        let sandboxes = self.manager.list_sandboxes(
            &req.states,
            &req.label_selector,
            &req.parent_checkpoint_id,
        );
        Ok(Response::new(ListSandboxesResponse { sandboxes }))
    }

    async fn remove_sandbox(
        &self,
        request: Request<RemoveSandboxRequest>,
    ) -> Result<Response<RemoveSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let sandbox_id = self
            .manager
            .remove_sandbox(&req.sandbox_id, req.force)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(RemoveSandboxResponse { sandbox_id }))
    }

    async fn run_command(
        &self,
        request: Request<RunCommandRequest>,
    ) -> Result<Response<Self::RunCommandStream>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }

        let rx = self
            .manager
            .run_command(RunCommandParams {
                sandbox_id: req.sandbox_id,
                argv: req.argv,
                env: req.env,
                cwd: req.cwd,
                timeout_ms: req.timeout_ms,
                pty: req.pty,
            })
            .await
            .map_err(map_sandbox_error)?;

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn copy_to_sandbox(
        &self,
        request: Request<Streaming<CopyToSandboxRequest>>,
    ) -> Result<Response<CopyToSandboxResponse>, Status> {
        self.handle_copy_to_sandbox(request).await
    }

    async fn copy_from_sandbox(
        &self,
        request: Request<CopyFromSandboxRequest>,
    ) -> Result<Response<Self::CopyFromSandboxStream>, Status> {
        self.handle_copy_from_sandbox(request).await
    }

    async fn create_checkpoint(
        &self,
        request: Request<CreateCheckpointRequest>,
    ) -> Result<Response<CreateCheckpointResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let (rec, checkpoint_us) = self
            .manager
            .create_checkpoint(&req.sandbox_id, req.name, req.labels)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(CreateCheckpointResponse {
            checkpoint: Some(rec.to_proto()),
            checkpoint_us,
        }))
    }

    async fn list_checkpoints(
        &self,
        request: Request<ListCheckpointsRequest>,
    ) -> Result<Response<ListCheckpointsResponse>, Status> {
        let req = request.into_inner();
        let checkpoints = self
            .manager
            .checkpoints()
            .list_filtered(
                &req.label_selector,
                &req.parent_checkpoint_id,
                &req.ancestor_checkpoint_id,
            )
            .into_iter()
            .map(|c| c.to_proto())
            .collect();
        Ok(Response::new(ListCheckpointsResponse { checkpoints }))
    }

    async fn remove_checkpoint(
        &self,
        request: Request<RemoveCheckpointRequest>,
    ) -> Result<Response<RemoveCheckpointResponse>, Status> {
        let req = request.into_inner();
        if req.checkpoint_id.is_empty() {
            return Err(Status::invalid_argument("checkpoint_id must not be empty"));
        }
        let removed_checkpoint_ids = self
            .manager
            .checkpoints()
            .remove_with_options(
                &req.checkpoint_id,
                RemoveOptions {
                    force: req.force,
                    recursive: req.recursive,
                },
            )
            .map_err(|e| map_sandbox_error(SandboxError::Checkpoint(e)))?;
        for removed_id in &removed_checkpoint_ids {
            self.manager.spare_pool().evict_checkpoint(removed_id).await;
        }
        Ok(Response::new(RemoveCheckpointResponse {
            checkpoint_id: req.checkpoint_id,
            removed_checkpoint_ids,
        }))
    }

    async fn fork_sandbox(
        &self,
        request: Request<ForkSandboxRequest>,
    ) -> Result<Response<ForkSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.checkpoint_id.is_empty() {
            return Err(Status::invalid_argument("checkpoint_id must not be empty"));
        }

        let (sandbox, fork_us) = self
            .manager
            .fork_sandbox(ForkSandboxParams {
                checkpoint_id: req.checkpoint_id,
                name: req.name,
                labels: req.labels,
                prewarm_hot_pages: req.prewarm_hot_pages,
                network: req.network,
                workspace: req.workspace,
                disk: req.disk,
            })
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(ForkSandboxResponse {
            sandbox: Some(sandbox),
            fork_us,
        }))
    }

    async fn rollback_sandbox(
        &self,
        request: Request<RollbackSandboxRequest>,
    ) -> Result<Response<RollbackSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let outcome = self
            .manager
            .rollback_sandbox(&req.sandbox_id)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(RollbackSandboxResponse {
            sandbox: Some(outcome.sandbox),
            epoch_id: outcome.epoch_id,
            dirty_pages_discarded: outcome.dirty_pages_discarded,
            rollback_us: outcome.rollback_us,
        }))
    }

    async fn snapshot_workspace(
        &self,
        request: Request<SnapshotWorkspaceRequest>,
    ) -> Result<Response<SnapshotWorkspaceResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .snapshot_workspace(request.into_inner())
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn list_workspace_branches(
        &self,
        _request: Request<ListWorkspaceBranchesRequest>,
    ) -> Result<Response<ListWorkspaceBranchesResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .list_branches()
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn fork_workspace_branch(
        &self,
        request: Request<ForkWorkspaceBranchRequest>,
    ) -> Result<Response<ForkWorkspaceBranchResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .fork_branch(request.into_inner())
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn delete_workspace_branch(
        &self,
        request: Request<DeleteWorkspaceBranchRequest>,
    ) -> Result<Response<DeleteWorkspaceBranchResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .delete_branch(request.into_inner())
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn diff_workspace(
        &self,
        request: Request<DiffWorkspaceRequest>,
    ) -> Result<Response<DiffWorkspaceResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .diff_workspace(request.into_inner())
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn sync_workspace_to_sandbox(
        &self,
        request: Request<SyncWorkspaceToSandboxRequest>,
    ) -> Result<Response<SyncWorkspaceToSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let resp = self
            .manager
            .sync_workspace_to_sandbox(
                &req.sandbox_id,
                &req.branch,
                &req.guest_path,
                req.full_sync,
                None,
            )
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn sync_workspace_from_sandbox(
        &self,
        request: Request<SyncWorkspaceFromSandboxRequest>,
    ) -> Result<Response<SyncWorkspaceFromSandboxResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let resp = self
            .manager
            .sync_workspace_from_sandbox(
                &req.sandbox_id,
                &req.branch,
                &req.guest_path,
                req.message,
                req.author,
            )
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn merge_back_workspace(
        &self,
        request: Request<MergeBackWorkspaceRequest>,
    ) -> Result<Response<MergeBackWorkspaceResponse>, Status> {
        let resp = self
            .manager
            .workspaces()
            .merge_back(request.into_inner())
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn run_interactive(
        &self,
        request: Request<Streaming<RunInteractiveRequest>>,
    ) -> Result<Response<Self::RunInteractiveStream>, Status> {
        self.handle_run_interactive(request).await
    }

    async fn list_pty_sessions(
        &self,
        request: Request<ListPtySessionsRequest>,
    ) -> Result<Response<ListPtySessionsResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let sessions = self
            .manager
            .list_pty_sessions(&req.sandbox_id)
            .map_err(map_sandbox_error)?;
        Ok(Response::new(ListPtySessionsResponse { sessions }))
    }

    async fn close_pty_session(
        &self,
        request: Request<ClosePtySessionRequest>,
    ) -> Result<Response<ClosePtySessionResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        if req.session_id.is_empty() {
            return Err(Status::invalid_argument("session_id must not be empty"));
        }
        let closed = self
            .manager
            .close_pty_session(&req.sandbox_id, &req.session_id, req.signal)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(ClosePtySessionResponse {
            sandbox_id: req.sandbox_id,
            session_id: req.session_id,
            closed,
        }))
    }

    async fn create_disk(
        &self,
        request: Request<CreateDiskRequest>,
    ) -> Result<Response<CreateDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .create_disk(&req.id, req.size_bytes, req.label)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn get_disk(
        &self,
        request: Request<GetDiskRequest>,
    ) -> Result<Response<GetDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .get_disk(&req.disk_id)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn list_disks(
        &self,
        _request: Request<ListDisksRequest>,
    ) -> Result<Response<ListDisksResponse>, Status> {
        let resp = self
            .manager
            .disks()
            .list_disks()
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn delete_disk(
        &self,
        request: Request<DeleteDiskRequest>,
    ) -> Result<Response<DeleteDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .delete_disk(&req.disk_id)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn snapshot_disk(
        &self,
        request: Request<SnapshotDiskRequest>,
    ) -> Result<Response<SnapshotDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .snapshot_disk(&req.disk_id, &req.snapshot_id)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn clone_disk(
        &self,
        request: Request<CloneDiskRequest>,
    ) -> Result<Response<CloneDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .clone_disk(
                &req.source_disk_id,
                &req.source_snapshot_id,
                &req.new_disk_id,
            )
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn rollback_disk(
        &self,
        request: Request<RollbackDiskRequest>,
    ) -> Result<Response<RollbackDiskResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .rollback_disk(&req.disk_id, &req.snapshot_id)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn promote_cache_base(
        &self,
        request: Request<PromoteCacheBaseRequest>,
    ) -> Result<Response<PromoteCacheBaseResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .promote_cache_base(&req.source_disk_id, &req.cache_key)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn list_cache_bases(
        &self,
        _request: Request<ListCacheBasesRequest>,
    ) -> Result<Response<ListCacheBasesResponse>, Status> {
        let resp = self
            .manager
            .disks()
            .list_cache_bases()
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn delete_cache_base(
        &self,
        request: Request<DeleteCacheBaseRequest>,
    ) -> Result<Response<DeleteCacheBaseResponse>, Status> {
        let req = request.into_inner();
        let resp = self
            .manager
            .disks()
            .delete_cache_base(&req.cache_key)
            .await
            .map_err(map_sandbox_error)?;
        Ok(Response::new(resp))
    }

    async fn update_sandbox_network(
        &self,
        request: Request<UpdateSandboxNetworkRequest>,
    ) -> Result<Response<UpdateSandboxNetworkResponse>, Status> {
        self.handle_update_sandbox_network(request).await
    }

    async fn reload_secrets(
        &self,
        request: Request<ReloadSecretsRequest>,
    ) -> Result<Response<ReloadSecretsResponse>, Status> {
        self.handle_reload_secrets(request).await
    }
}
