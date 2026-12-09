use std::collections::HashMap;
use std::path::PathBuf;

use pumice_proto::v1::{
    CommandExitStatus, CopyFormat as ProtoCopyFormat, NetworkConfig, PersistentDiskConfig,
    PtyConfig, SandboxInfo, SandboxState, WorkspaceConfig,
};
use pumice_proto::wire::{ErrorCode, ExecExitStatus};
use uuid::Uuid;

use crate::baseline::CheckpointError;
use crate::console_client::ConsoleClientError;

/// Explicit sandbox lifecycle phase with checked state transitions (Plan Section 3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SandboxPhase {
    Starting,
    Ready,
    Running,
    Checkpointing,
    RollingBack,
    Stopping,
    Stopped,
    Failed,
}

impl SandboxPhase {
    /// Convert to protobuf [`SandboxState`].
    #[must_use]
    pub const fn to_proto(self) -> SandboxState {
        match self {
            Self::Starting => SandboxState::Starting,
            Self::Ready => SandboxState::Ready,
            Self::Running => SandboxState::Running,
            Self::Checkpointing => SandboxState::Checkpointing,
            Self::RollingBack => SandboxState::RollingBack,
            Self::Stopping => SandboxState::Stopping,
            Self::Stopped => SandboxState::Stopped,
            Self::Failed => SandboxState::Failed,
        }
    }

    /// Return `true` iff transitioning from `self` to `next` is permitted by the state machine.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Starting, Self::Ready | Self::Stopping | Self::Failed)
                | (
                    Self::Ready,
                    Self::Running
                        | Self::Checkpointing
                        | Self::RollingBack
                        | Self::Stopping
                        | Self::Failed
                )
                | (
                    Self::Running,
                    Self::Ready | Self::RollingBack | Self::Stopping | Self::Failed
                )
                | (
                    Self::Checkpointing,
                    Self::Ready | Self::Stopping | Self::Failed
                )
                | (
                    Self::RollingBack,
                    Self::Ready | Self::Stopping | Self::Failed
                )
                | (Self::Stopping, Self::Stopped | Self::Failed)
                | (Self::Failed, Self::Stopping)
        )
    }

    /// Attempt to transition `self` to `next`, returning `FailedPrecondition` on illegal jumps.
    pub fn transition_to(self, next: Self, sandbox_id: &str) -> Result<Self, SandboxError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(SandboxError::FailedPrecondition(format!(
                "sandbox '{sandbox_id}' cannot transition from {self:?} to {next:?}"
            )))
        }
    }
}

/// Domain errors returned by [`crate::sandbox::SandboxManager`].
#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("sandbox '{0}' not found")]
    NotFound(String),
    #[error("{0}")]
    FailedPrecondition(String),
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    ResourceExhausted(String),
    #[error("{0}")]
    DeadlineExceeded(String),
    #[error("{0}")]
    Internal(String),
    #[error(transparent)]
    Checkpoint(#[from] CheckpointError),
}

/// Parameters for creating a sandbox.
#[derive(Debug, Clone)]
pub struct CreateSandboxParams {
    pub name: String,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub env: HashMap<String, String>,
    pub labels: HashMap<String, String>,
    pub assets_dir: Option<PathBuf>,
    pub boot_timeout_ms: u64,
    pub network: Option<NetworkConfig>,
    pub workspace: Option<WorkspaceConfig>,
    pub disk: Option<PersistentDiskConfig>,
}

/// Parameters for forking a sandbox from an existing checkpoint.
#[derive(Debug, Clone)]
pub struct ForkSandboxParams {
    pub checkpoint_id: String,
    pub name: String,
    pub labels: HashMap<String, String>,
    pub prewarm_hot_pages: bool,
    pub network: Option<NetworkConfig>,
    pub workspace: Option<WorkspaceConfig>,
    pub disk: Option<PersistentDiskConfig>,
}

/// Parameters for executing a command inside a sandbox.
#[derive(Debug, Clone)]
pub struct RunCommandParams {
    pub sandbox_id: String,
    pub argv: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: String,
    pub timeout_ms: u64,
    pub pty: Option<PtyConfig>,
}

/// Result of a `RollbackSandbox` operation.
#[derive(Debug, Clone)]
pub struct RollbackOutcome {
    pub sandbox: SandboxInfo,
    pub epoch_id: u64,
    pub dirty_pages_discarded: u64,
    pub rollback_us: u64,
}

/// Result of a `CopyFromSandbox` operation after Invariant I7 validation.
#[derive(Debug, Clone)]
pub struct CopyFromOutcome {
    pub format: ProtoCopyFormat,
    pub total_bytes: u64,
    pub mode: u32,
    pub bytes: Vec<u8>,
    pub bytes_transferred: u64,
    pub files_transferred: u64,
}

pub(crate) fn short_uuid() -> String {
    let raw = Uuid::new_v4().simple().to_string();
    raw[..12].to_string()
}

pub(crate) const fn map_exit_status(status: ExecExitStatus) -> CommandExitStatus {
    match status {
        ExecExitStatus::Exited => CommandExitStatus::Exited,
        ExecExitStatus::Signaled => CommandExitStatus::Signaled,
        ExecExitStatus::Cancelled => CommandExitStatus::Cancelled,
        ExecExitStatus::TimedOut => CommandExitStatus::TimedOut,
        ExecExitStatus::SpawnError => CommandExitStatus::SpawnError,
    }
}

pub(crate) fn map_console_err(err: ConsoleClientError) -> SandboxError {
    match err {
        ConsoleClientError::Guest { code, message } => match code {
            ErrorCode::NotFound => SandboxError::NotFound(message),
            ErrorCode::InvalidArgument | ErrorCode::PathTraversal | ErrorCode::InvalidFrame => {
                SandboxError::InvalidArgument(message)
            }
            ErrorCode::ResourceExhausted => SandboxError::ResourceExhausted(message),
            ErrorCode::Busy => SandboxError::FailedPrecondition(message),
            ErrorCode::PermissionDenied
            | ErrorCode::IoError
            | ErrorCode::Internal
            | ErrorCode::Unsupported => SandboxError::Internal(message),
        },
        ConsoleClientError::TimedOut(msg) => SandboxError::DeadlineExceeded(msg),
        ConsoleClientError::TransportClosed(msg) | ConsoleClientError::Other(msg) => {
            SandboxError::Internal(msg)
        }
        ConsoleClientError::Wire(w) => SandboxError::Internal(w.to_string()),
    }
}

pub(crate) fn map_wire_error_to_status(code: ErrorCode, msg: String) -> tonic::Status {
    match code {
        ErrorCode::NotFound => tonic::Status::not_found(msg),
        ErrorCode::InvalidArgument | ErrorCode::PathTraversal | ErrorCode::InvalidFrame => {
            tonic::Status::invalid_argument(msg)
        }
        ErrorCode::ResourceExhausted => tonic::Status::resource_exhausted(msg),
        ErrorCode::Busy => tonic::Status::failed_precondition(msg),
        ErrorCode::PermissionDenied => tonic::Status::permission_denied(msg),
        ErrorCode::Unsupported => tonic::Status::unimplemented(msg),
        ErrorCode::IoError | ErrorCode::Internal => tonic::Status::internal(msg),
    }
}

pub(crate) async fn wait_optional_vmm_exit(
    rx: &mut Option<tokio::sync::watch::Receiver<Option<crate::vmm_proc::VmmExitEvent>>>,
) {
    match rx {
        Some(watch_rx) => loop {
            if watch_rx.borrow().is_some() {
                return;
            }
            if watch_rx.changed().await.is_err() {
                return;
            }
        },
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_transition_matrix_enforces_exact_plan_rules() {
        use SandboxPhase::*;

        let allowed = [
            (Starting, Ready),
            (Starting, Stopping),
            (Starting, Failed),
            (Ready, Running),
            (Ready, Checkpointing),
            (Ready, RollingBack),
            (Ready, Stopping),
            (Ready, Failed),
            (Running, Ready),
            (Running, RollingBack),
            (Running, Stopping),
            (Running, Failed),
            (Checkpointing, Ready),
            (Checkpointing, Stopping),
            (Checkpointing, Failed),
            (RollingBack, Ready),
            (RollingBack, Stopping),
            (RollingBack, Failed),
            (Stopping, Stopped),
            (Stopping, Failed),
            (Failed, Stopping),
        ];

        let all = [
            Starting,
            Ready,
            Running,
            Checkpointing,
            RollingBack,
            Stopping,
            Stopped,
            Failed,
        ];

        for from in all {
            for to in all {
                let expected = allowed.contains(&(from, to));
                assert_eq!(
                    from.can_transition_to(to),
                    expected,
                    "unexpected transition result for {from:?} -> {to:?}"
                );
            }
        }
    }
}
