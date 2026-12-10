use pumice_proto::v1::{
    CopyFormat as ProtoCopyFormat, CopyFromSandboxHeader, CopyFromSandboxRequest,
    CopyFromSandboxResponse, CopyFromSandboxTrailer, CopyToSandboxRequest, CopyToSandboxResponse,
    RunCommandEvent, RunInteractiveRequest, copy_from_sandbox_response, copy_to_sandbox_request,
};
use pumice_proto::wire::CopyFormat as WireCopyFormat;
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use super::error::map_sandbox_error;
use super::{BoxStream, SandboxServiceImpl};
use crate::archive::{ExtractLimits, validate_guest_path};
use crate::console_client::COPY_CHUNK_SIZE;
use crate::sandbox::RunCommandParams;
use crate::sandbox_io::InteractiveInput;

impl SandboxServiceImpl {
    pub(super) async fn handle_copy_to_sandbox(
        &self,
        request: Request<Streaming<CopyToSandboxRequest>>,
    ) -> Result<Response<CopyToSandboxResponse>, Status> {
        let mut inbound = request.into_inner();
        let first = inbound
            .next()
            .await
            .ok_or_else(|| Status::invalid_argument("empty CopyToSandbox stream"))??;

        let header = match first.payload {
            Some(copy_to_sandbox_request::Payload::Header(h)) => h,
            _ => {
                return Err(Status::invalid_argument(
                    "first CopyToSandbox message must be CopyToSandboxHeader",
                ));
            }
        };

        if header.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        validate_guest_path(&header.guest_path)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let wire_format = match ProtoCopyFormat::try_from(header.format)
            .unwrap_or(ProtoCopyFormat::Unspecified)
        {
            ProtoCopyFormat::SingleFile => WireCopyFormat::SingleFile,
            ProtoCopyFormat::Tar => WireCopyFormat::Tar,
            ProtoCopyFormat::TarGz => WireCopyFormat::TarGz,
            ProtoCopyFormat::Unspecified => {
                return Err(Status::invalid_argument(
                    "CopyToSandboxHeader.format must be specified",
                ));
            }
        };

        let (chunk_tx, chunk_rx) = mpsc::channel::<Vec<u8>>(32);
        let pump = tokio::spawn(async move {
            while let Some(item) = inbound.next().await {
                match item {
                    Ok(msg) => match msg.payload {
                        Some(copy_to_sandbox_request::Payload::Chunk(data)) => {
                            if chunk_tx.send(data).await.is_err() {
                                return Ok(());
                            }
                        }
                        Some(copy_to_sandbox_request::Payload::Header(_)) => {
                            return Err(Status::invalid_argument(
                                "unexpected duplicate CopyToSandboxHeader",
                            ));
                        }
                        None => {}
                    },
                    Err(status) => return Err(status),
                }
            }
            Ok(())
        });

        let copy_res = self
            .manager
            .copy_to_sandbox(
                &header.sandbox_id,
                header.guest_path,
                wire_format,
                header.mode,
                header.total_bytes,
                chunk_rx,
            )
            .await;

        let pump_res = pump
            .await
            .map_err(|e| Status::internal(format!("upload stream task failed: {e}")))?;
        pump_res?;
        let done = copy_res.map_err(map_sandbox_error)?;

        Ok(Response::new(CopyToSandboxResponse {
            bytes_transferred: done.bytes_transferred,
            files_transferred: done.files_transferred,
        }))
    }

    pub(super) async fn handle_copy_from_sandbox(
        &self,
        request: Request<CopyFromSandboxRequest>,
    ) -> Result<Response<BoxStream<CopyFromSandboxResponse>>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        validate_guest_path(&req.guest_path)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        let requested_format =
            ProtoCopyFormat::try_from(req.format).unwrap_or(ProtoCopyFormat::Unspecified);
        let limits = ExtractLimits::from_request(req.max_bytes, req.max_files);

        let outcome = self
            .manager
            .copy_from_sandbox(&req.sandbox_id, req.guest_path, requested_format, limits)
            .await
            .map_err(map_sandbox_error)?;

        let (tx, rx) = mpsc::channel::<Result<CopyFromSandboxResponse, Status>>(32);
        tokio::spawn(async move {
            let header = CopyFromSandboxResponse {
                payload: Some(copy_from_sandbox_response::Payload::Header(
                    CopyFromSandboxHeader {
                        format: outcome.format as i32,
                        total_bytes: outcome.total_bytes,
                        mode: outcome.mode,
                    },
                )),
            };
            if tx.send(Ok(header)).await.is_err() {
                return;
            }

            for chunk in outcome.bytes.chunks(COPY_CHUNK_SIZE) {
                let msg = CopyFromSandboxResponse {
                    payload: Some(copy_from_sandbox_response::Payload::Chunk(chunk.to_vec())),
                };
                if tx.send(Ok(msg)).await.is_err() {
                    return;
                }
            }

            let trailer = CopyFromSandboxResponse {
                payload: Some(copy_from_sandbox_response::Payload::Trailer(
                    CopyFromSandboxTrailer {
                        bytes_transferred: outcome.bytes_transferred,
                        files_transferred: outcome.files_transferred,
                    },
                )),
            };
            let _ = tx.send(Ok(trailer)).await;
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    pub(super) async fn handle_run_interactive(
        &self,
        request: Request<Streaming<RunInteractiveRequest>>,
    ) -> Result<Response<BoxStream<RunCommandEvent>>, Status> {
        let mut inbound = request.into_inner();
        let first = inbound
            .next()
            .await
            .ok_or_else(|| {
                Status::invalid_argument("RunInteractive stream ended before `start` frame")
            })?
            .map_err(|e| Status::aborted(format!("RunInteractive stream error: {e}")))?;
        let start = match first.input {
            Some(pumice_proto::v1::run_interactive_request::Input::Start(req)) => req,
            _ => {
                return Err(Status::invalid_argument(
                    "first RunInteractive frame must be `start`",
                ));
            }
        };
        if start.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }

        let (in_tx, in_rx) = mpsc::channel::<InteractiveInput>(32);
        let rx = self
            .manager
            .run_interactive(
                RunCommandParams {
                    sandbox_id: start.sandbox_id,
                    argv: start.argv,
                    env: start.env,
                    cwd: start.cwd,
                    timeout_ms: start.timeout_ms,
                    pty: start.pty,
                },
                in_rx,
            )
            .await
            .map_err(map_sandbox_error)?;

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = in_tx.closed() => break,
                    item = inbound.next() => match item {
                        Some(Ok(req)) => {
                            if in_tx.send(InteractiveInput::Frame(req)).await.is_err() {
                                break;
                            }
                        }
                        Some(Err(_status)) => {
                            let _ = in_tx.send(InteractiveInput::StreamError).await;
                            break;
                        }
                        None => break,
                    },
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}
