use tonic::Status;

use crate::baseline::CheckpointError;
use crate::sandbox::SandboxError;

pub(crate) fn map_sandbox_error(err: SandboxError) -> Status {
    match err {
        SandboxError::NotFound(m) => Status::not_found(m),
        SandboxError::FailedPrecondition(m) => Status::failed_precondition(m),
        SandboxError::InvalidArgument(m) => Status::invalid_argument(m),
        SandboxError::ResourceExhausted(m) => Status::resource_exhausted(m),
        SandboxError::DeadlineExceeded(m) => Status::deadline_exceeded(m),
        SandboxError::Internal(m) => Status::internal(m),
        SandboxError::Checkpoint(cp_err) => match cp_err {
            CheckpointError::NotFound(id) => {
                Status::not_found(format!("checkpoint '{id}' not found"))
            }
            CheckpointError::InUse { id, ref_count } => Status::failed_precondition(format!(
                "checkpoint '{id}' is still referenced by {ref_count} live sandbox(es)"
            )),
            CheckpointError::HasChildren { id, child_count } => {
                Status::failed_precondition(format!(
                    "checkpoint '{id}' has {child_count} child checkpoint(s) (remove children \
                     first or pass recursive=true)"
                ))
            }
            CheckpointError::SubtreeInUse {
                id,
                descendant_ref_count,
            } => Status::failed_precondition(format!(
                "checkpoint '{id}' has {descendant_ref_count} live sandbox(es) referencing \
                 descendant checkpoint(s)"
            )),
            CheckpointError::ActiveBaseline(id) => Status::failed_precondition(format!(
                "checkpoint '{id}' is the active warm baseline C0 (pass force=true to remove)"
            )),
            CheckpointError::Internal(m) => Status::internal(m),
        },
    }
}
