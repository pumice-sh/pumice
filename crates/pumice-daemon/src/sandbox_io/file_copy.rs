use std::time::Duration;

use pumice_proto::v1::CopyFormat as ProtoCopyFormat;
use pumice_proto::wire::{CopyDone, CopyFormat as WireCopyFormat, ErrorCode};
use tokio::sync::mpsc;

use crate::archive::{Compression, ExtractLimits, validate_guest_path, validate_tar_bytes};
use crate::console_client::ConsoleClientError;
use crate::sandbox::SandboxManager;
use crate::sandbox_state::{CopyFromOutcome, SandboxError, map_console_err};

const DEFAULT_COPY_TIMEOUT: Duration = Duration::from_secs(60);

impl SandboxManager {
    /// Stream a file or archive from the host into a `Ready` sandbox.
    pub async fn copy_to_sandbox(
        &self,
        sandbox_id: &str,
        guest_path: String,
        format: WireCopyFormat,
        mode: u32,
        total_bytes: u64,
        chunks_rx: mpsc::Receiver<Vec<u8>>,
    ) -> Result<CopyDone, SandboxError> {
        validate_guest_path(&guest_path)
            .map_err(|e| SandboxError::InvalidArgument(e.to_string()))?;
        let console = self.require_ready_console(sandbox_id)?;
        console
            .copy_to_guest(
                guest_path,
                format,
                mode,
                total_bytes,
                chunks_rx,
                DEFAULT_COPY_TIMEOUT,
            )
            .await
            .map_err(map_console_err)
    }

    /// Copy a file or directory archive from a `Ready` sandbox, validating untrusted tar streams
    /// against Invariant I7 before returning any bytes.
    pub async fn copy_from_sandbox(
        &self,
        sandbox_id: &str,
        guest_path: String,
        requested_format: ProtoCopyFormat,
        limits: ExtractLimits,
    ) -> Result<CopyFromOutcome, SandboxError> {
        validate_guest_path(&guest_path)
            .map_err(|e| SandboxError::InvalidArgument(e.to_string()))?;
        let console = self.require_ready_console(sandbox_id)?;

        let (resolved_proto_fmt, ack, payload, done) = match requested_format {
            ProtoCopyFormat::Unspecified => {
                match console
                    .copy_from_guest(
                        guest_path.clone(),
                        WireCopyFormat::SingleFile,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                {
                    Ok((ack, data, done)) => (ProtoCopyFormat::SingleFile, ack, data, done),
                    Err(ConsoleClientError::Guest {
                        code: ErrorCode::InvalidArgument,
                        ..
                    }) => {
                        let (ack, data, done) = console
                            .copy_from_guest(
                                guest_path,
                                WireCopyFormat::TarGz,
                                limits.max_bytes,
                                DEFAULT_COPY_TIMEOUT,
                            )
                            .await
                            .map_err(map_console_err)?;
                        (ProtoCopyFormat::TarGz, ack, data, done)
                    }
                    Err(err) => return Err(map_console_err(err)),
                }
            }
            ProtoCopyFormat::SingleFile => {
                let (ack, data, done) = console
                    .copy_from_guest(
                        guest_path,
                        WireCopyFormat::SingleFile,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                    .map_err(map_console_err)?;
                (ProtoCopyFormat::SingleFile, ack, data, done)
            }
            ProtoCopyFormat::Tar => {
                let (ack, data, done) = console
                    .copy_from_guest(
                        guest_path,
                        WireCopyFormat::Tar,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                    .map_err(map_console_err)?;
                (ProtoCopyFormat::Tar, ack, data, done)
            }
            ProtoCopyFormat::TarGz => {
                let (ack, data, done) = console
                    .copy_from_guest(
                        guest_path,
                        WireCopyFormat::TarGz,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                    .map_err(map_console_err)?;
                (ProtoCopyFormat::TarGz, ack, data, done)
            }
        };

        let mut files_transferred = done.files_transferred;
        if matches!(
            resolved_proto_fmt,
            ProtoCopyFormat::Tar | ProtoCopyFormat::TarGz
        ) {
            let compression = if resolved_proto_fmt == ProtoCopyFormat::TarGz {
                Compression::Gzip
            } else {
                Compression::None
            };
            let stats = validate_tar_bytes(&payload, compression, limits).map_err(|e| {
                let msg = e.to_string();
                if msg.contains("limit") {
                    SandboxError::ResourceExhausted(msg)
                } else {
                    SandboxError::InvalidArgument(msg)
                }
            })?;
            if files_transferred == 0 {
                files_transferred = stats.total_files;
            }
        }

        let total_bytes = u64::try_from(payload.len()).unwrap_or(ack.accepted_size);
        let bytes_transferred = if done.bytes_transferred == 0 {
            total_bytes
        } else {
            done.bytes_transferred
        };
        Ok(CopyFromOutcome {
            format: resolved_proto_fmt,
            total_bytes,
            mode: ack.mode,
            bytes: payload,
            bytes_transferred,
            files_transferred,
        })
    }
}
