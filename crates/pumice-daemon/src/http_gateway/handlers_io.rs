use std::convert::Infallible;
use std::fmt::Write as _;
use std::io;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Path, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::Response;
use pumice_proto::v1::sandbox_service_server::SandboxService;
use pumice_proto::v1::{
    CommandExitStatus, CopyFormat as ProtoCopyFormat, CopyFromSandboxRequest, RunCommandRequest,
    copy_from_sandbox_response, run_command_event,
};
use pumice_proto::wire::CopyFormat as WireCopyFormat;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Request as TonicRequest;

use crate::archive::validate_guest_path;
use crate::console_client::COPY_CHUNK_SIZE;
use crate::service::map_sandbox_error;

use super::GatewayState;
use super::convert::command_exit_status_from_i32;
use super::types::{
    CommandExitStatusJson, CopyToSandboxResponseJson, HttpGatewayError, JsonBody, JsonResponse,
    RunCommandRequestJson, encode_base64, parse_query_pairs,
};

/// Maximum accepted raw upload body size for `PUT /v1/sandboxes/{id}/files` (64 MiB).
pub const MAX_FILE_COPY_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

const HEADER_COPY_FORMAT: HeaderName = HeaderName::from_static("x-pumice-copy-format");
const HEADER_FILE_MODE: HeaderName = HeaderName::from_static("x-pumice-file-mode");
const HEADER_TOTAL_BYTES: HeaderName = HeaderName::from_static("x-pumice-total-bytes");
const NDJSON_CONTENT_TYPE: &str = "application/x-ndjson; charset=utf-8";

#[derive(Serialize)]
struct StreamOutputEvent<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    data_b64: String,
    data: &'a str,
}

#[derive(Serialize)]
struct StreamExitEvent {
    #[serde(rename = "type")]
    event_type: &'static str,
    exit_code: i32,
    signal: i32,
    status: CommandExitStatusJson,
    timed_out: bool,
    cancelled: bool,
    error_message: String,
    duration_ms: u64,
}

#[derive(Serialize)]
struct StreamErrorEvent {
    #[serde(rename = "type")]
    event_type: &'static str,
    code: &'static str,
    message: String,
}

fn ndjson_line<T: Serialize>(value: &T) -> Bytes {
    let mut line = serde_json::to_string(value).unwrap_or_else(|err| {
        format!(
            "{{\"type\":\"error\",\"code\":\"internal\",\"message\":\"serialization error: {err}\"}}"
        )
    });
    line.push('\n');
    Bytes::from(line)
}

fn format_sha256_hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn parse_upload_copy_format(raw: &str) -> Result<WireCopyFormat, HttpGatewayError> {
    match raw.to_ascii_lowercase().as_str() {
        "" | "single_file" => Ok(WireCopyFormat::SingleFile),
        "tar" => Ok(WireCopyFormat::Tar),
        "tar_gz" => Ok(WireCopyFormat::TarGz),
        _ => Err(HttpGatewayError::invalid_argument(format!(
            "query parameter `format` must be `single_file`, `tar`, or `tar_gz`, got `{raw}`"
        ))),
    }
}

fn parse_download_copy_format(raw: &str) -> Result<ProtoCopyFormat, HttpGatewayError> {
    match raw.to_ascii_lowercase().as_str() {
        "" => Ok(ProtoCopyFormat::Unspecified),
        "single_file" => Ok(ProtoCopyFormat::SingleFile),
        "tar" => Ok(ProtoCopyFormat::Tar),
        "tar_gz" => Ok(ProtoCopyFormat::TarGz),
        _ => Err(HttpGatewayError::invalid_argument(format!(
            "query parameter `format` must be `single_file`, `tar`, or `tar_gz`, got `{raw}`"
        ))),
    }
}

fn parse_copy_to_query(
    query: Option<&str>,
) -> Result<(String, WireCopyFormat, u32), HttpGatewayError> {
    let mut path: Option<String> = None;
    let mut format = WireCopyFormat::SingleFile;
    let mut mode = 0u32;

    for (k, v) in parse_query_pairs(query)? {
        match k.as_str() {
            "path" => path = Some(v),
            "format" => format = parse_upload_copy_format(&v)?,
            "mode" => {
                if v.is_empty() {
                    mode = 0;
                } else {
                    mode = v.parse::<u32>().map_err(|_| {
                        HttpGatewayError::invalid_argument(format!(
                            "query parameter `mode` must be an unsigned 32-bit integer, got `{v}`"
                        ))
                    })?;
                }
            }
            _ => {}
        }
    }

    let guest_path = path
        .filter(|p| !p.is_empty())
        .ok_or_else(|| HttpGatewayError::invalid_argument("query parameter `path` is required"))?;
    validate_guest_path(&guest_path)
        .map_err(|err| HttpGatewayError::invalid_argument(err.to_string()))?;
    Ok((guest_path, format, mode))
}

fn parse_copy_from_query(
    query: Option<&str>,
) -> Result<(String, ProtoCopyFormat), HttpGatewayError> {
    let mut path: Option<String> = None;
    let mut format = ProtoCopyFormat::Unspecified;

    for (k, v) in parse_query_pairs(query)? {
        match k.as_str() {
            "path" => path = Some(v),
            "format" => format = parse_download_copy_format(&v)?,
            _ => {}
        }
    }

    let guest_path = path
        .filter(|p| !p.is_empty())
        .ok_or_else(|| HttpGatewayError::invalid_argument("query parameter `path` is required"))?;
    validate_guest_path(&guest_path)
        .map_err(|err| HttpGatewayError::invalid_argument(err.to_string()))?;
    Ok((guest_path, format))
}

pub(super) async fn handle_run_command_stream(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    JsonBody(body): JsonBody<RunCommandRequestJson>,
) -> Result<Response, HttpGatewayError> {
    let mut grpc_stream = state
        .service
        .run_command(TonicRequest::new(RunCommandRequest {
            sandbox_id: id,
            argv: body.argv,
            env: body.env.into_iter().collect(),
            cwd: body.cwd,
            timeout_ms: body.timeout_ms,
            pty: None,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();

    let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(64);
    tokio::spawn(async move {
        while let Some(item) = grpc_stream.next().await {
            match item {
                Ok(ev) => match ev.event {
                    Some(run_command_event::Event::Stdout(chunk)) => {
                        if !chunk.is_empty() {
                            let text = String::from_utf8_lossy(&chunk);
                            let line = ndjson_line(&StreamOutputEvent {
                                event_type: "stdout",
                                data_b64: encode_base64(&chunk),
                                data: text.as_ref(),
                            });
                            if tx.send(Ok(line)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Some(run_command_event::Event::Stderr(chunk)) => {
                        if !chunk.is_empty() {
                            let text = String::from_utf8_lossy(&chunk);
                            let line = ndjson_line(&StreamOutputEvent {
                                event_type: "stderr",
                                data_b64: encode_base64(&chunk),
                                data: text.as_ref(),
                            });
                            if tx.send(Ok(line)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Some(run_command_event::Event::Exit(exit)) => {
                        let status = command_exit_status_from_i32(exit.status);
                        let timed_out = exit.status == CommandExitStatus::TimedOut as i32;
                        let cancelled = exit.status == CommandExitStatus::Cancelled as i32;
                        let line = ndjson_line(&StreamExitEvent {
                            event_type: "exit",
                            exit_code: exit.exit_code,
                            signal: exit.signal,
                            status,
                            timed_out,
                            cancelled,
                            error_message: exit.error_message,
                            duration_ms: exit.duration_ms,
                        });
                        let _ = tx.send(Ok(line)).await;
                        return;
                    }
                    None => {}
                },
                Err(status) => {
                    let gw_err = HttpGatewayError::from(status);
                    let line = ndjson_line(&StreamErrorEvent {
                        event_type: "error",
                        code: gw_err.code,
                        message: gw_err.message,
                    });
                    let _ = tx.send(Ok(line)).await;
                    return;
                }
            }
        }

        let line = ndjson_line(&StreamErrorEvent {
            event_type: "error",
            code: "internal",
            message: "command stream ended without exit status".to_string(),
        });
        let _ = tx.send(Ok(line)).await;
    });

    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(NDJSON_CONTENT_TYPE));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Ok(resp)
}

pub(super) async fn handle_copy_to_sandbox(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    req: Request,
) -> Result<JsonResponse<CopyToSandboxResponseJson>, HttpGatewayError> {
    if id.is_empty() {
        return Err(HttpGatewayError::invalid_argument(
            "sandbox_id must not be empty",
        ));
    }
    let (guest_path, wire_format, mode) = parse_copy_to_query(req.uri().query())?;

    let content_length = match req.headers().get(CONTENT_LENGTH) {
        Some(val) => {
            let s = val
                .to_str()
                .map_err(|_| HttpGatewayError::invalid_argument("invalid Content-Length header"))?;
            let len = s
                .trim()
                .parse::<u64>()
                .map_err(|_| HttpGatewayError::invalid_argument("invalid Content-Length header"))?;
            if len > MAX_FILE_COPY_UPLOAD_BYTES as u64 {
                return Err(HttpGatewayError::payload_too_large(format!(
                    "upload body size {len} exceeds {} byte limit",
                    MAX_FILE_COPY_UPLOAD_BYTES
                )));
            }
            len
        }
        None => 0,
    };

    let (chunk_tx, chunk_rx) = mpsc::channel::<Vec<u8>>(32);
    let mut data_stream = req.into_body().into_data_stream();

    let mut pump_handle = tokio::spawn(async move {
        let mut total_bytes = 0usize;
        let mut hasher = Sha256::new();
        let mut buf = Vec::with_capacity(COPY_CHUNK_SIZE);

        while let Some(frame_res) = data_stream.next().await {
            let frame = frame_res.map_err(|err| {
                HttpGatewayError::invalid_argument(format!("failed to read request body: {err}"))
            })?;
            if frame.is_empty() {
                continue;
            }
            let next_total = total_bytes.checked_add(frame.len()).ok_or_else(|| {
                HttpGatewayError::payload_too_large(format!(
                    "upload body exceeds {} byte limit",
                    MAX_FILE_COPY_UPLOAD_BYTES
                ))
            })?;
            if next_total > MAX_FILE_COPY_UPLOAD_BYTES {
                return Err(HttpGatewayError::payload_too_large(format!(
                    "upload body exceeds {} byte limit",
                    MAX_FILE_COPY_UPLOAD_BYTES
                )));
            }
            total_bytes = next_total;
            hasher.update(&frame);

            let mut slice = frame.as_ref();
            while !slice.is_empty() {
                let take = (COPY_CHUNK_SIZE - buf.len()).min(slice.len());
                buf.extend_from_slice(&slice[..take]);
                slice = &slice[take..];
                if buf.len() == COPY_CHUNK_SIZE {
                    let out = std::mem::replace(&mut buf, Vec::with_capacity(COPY_CHUNK_SIZE));
                    if chunk_tx.send(out).await.is_err() {
                        return Ok(format_sha256_hex(&hasher.finalize()));
                    }
                }
            }
        }

        if !buf.is_empty() {
            let _ = chunk_tx.send(buf).await;
        }
        Ok(format_sha256_hex(&hasher.finalize()))
    });

    let copy_fut =
        state
            .manager
            .copy_to_sandbox(&id, guest_path, wire_format, mode, content_length, chunk_rx);
    tokio::pin!(copy_fut);

    let (done, sha256) = tokio::select! {
        biased;
        copy_res = &mut copy_fut => {
            match copy_res {
                Ok(done) => {
                    let sha256 = pump_handle
                        .await
                        .map_err(|e| HttpGatewayError::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal",
                            format!("upload stream task failed: {e}"),
                        ))??;
                    (done, sha256)
                }
                Err(err) => {
                    pump_handle.abort();
                    return Err(HttpGatewayError::from(map_sandbox_error(err)));
                }
            }
        }
        pump_join = &mut pump_handle => {
            let sha256 = match pump_join {
                Ok(Ok(sha)) => sha,
                Ok(Err(gw_err)) => {
                    let _ = tokio::time::timeout(Duration::from_secs(2), copy_fut).await;
                    return Err(gw_err);
                }
                Err(join_err) => {
                    let _ = tokio::time::timeout(Duration::from_secs(2), copy_fut).await;
                    return Err(HttpGatewayError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal",
                        format!("upload stream task failed: {join_err}"),
                    ));
                }
            };
            let done = copy_fut
                .await
                .map_err(map_sandbox_error)
                .map_err(HttpGatewayError::from)?;
            (done, sha256)
        }
    };

    Ok(JsonResponse(CopyToSandboxResponseJson {
        bytes_transferred: done.bytes_transferred,
        files_transferred: done.files_transferred,
        bytes_written: done.bytes_transferred,
        sha256,
    }))
}

pub(super) async fn handle_copy_from_sandbox(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<Response, HttpGatewayError> {
    let (guest_path, requested_format) = parse_copy_from_query(uri.query())?;

    let mut grpc_stream = state
        .service
        .copy_from_sandbox(TonicRequest::new(CopyFromSandboxRequest {
            sandbox_id: id,
            guest_path,
            format: requested_format as i32,
            max_bytes: 0,
            max_files: 0,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();

    let first = grpc_stream
        .next()
        .await
        .ok_or_else(|| {
            HttpGatewayError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "copy_from_sandbox stream ended before header",
            )
        })?
        .map_err(HttpGatewayError::from)?;

    let header = match first.payload {
        Some(copy_from_sandbox_response::Payload::Header(h)) => h,
        other => {
            return Err(HttpGatewayError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                format!("expected CopyFromSandboxHeader, got {other:?}"),
            ));
        }
    };

    let (content_type, format_label) = match ProtoCopyFormat::try_from(header.format) {
        Ok(ProtoCopyFormat::SingleFile) => ("application/octet-stream", "SINGLE_FILE"),
        Ok(ProtoCopyFormat::Tar) => ("application/x-tar", "TAR"),
        Ok(ProtoCopyFormat::TarGz) => ("application/gzip", "TAR_GZ"),
        _ => {
            return Err(HttpGatewayError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                format!("unexpected CopyFromSandboxHeader format {}", header.format),
            ));
        }
    };

    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(32);
    tokio::spawn(async move {
        while let Some(item) = grpc_stream.next().await {
            match item {
                Ok(msg) => match msg.payload {
                    Some(copy_from_sandbox_response::Payload::Chunk(bytes)) => {
                        if !bytes.is_empty() && tx.send(Ok(Bytes::from(bytes))).await.is_err() {
                            return;
                        }
                    }
                    Some(copy_from_sandbox_response::Payload::Trailer(_)) => return,
                    Some(copy_from_sandbox_response::Payload::Header(_)) | None => {}
                },
                Err(status) => {
                    let _ = tx
                        .send(Err(io::Error::other(format!(
                            "copy_from_sandbox stream error: {status}"
                        ))))
                        .await;
                    return;
                }
            }
        }
        let _ = tx
            .send(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "copy_from_sandbox stream ended without trailer",
            )))
            .await;
    });

    let mode_header = HeaderValue::from_str(&header.mode.to_string()).map_err(|err| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("invalid file mode header: {err}"),
        )
    })?;
    let total_bytes_header =
        HeaderValue::from_str(&header.total_bytes.to_string()).map_err(|err| {
            HttpGatewayError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                format!("invalid total bytes header: {err}"),
            )
        })?;

    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut()
        .insert(HEADER_COPY_FORMAT, HeaderValue::from_static(format_label));
    resp.headers_mut().insert(HEADER_FILE_MODE, mode_header);
    resp.headers_mut()
        .insert(HEADER_TOTAL_BYTES, total_bytes_header);
    Ok(resp)
}
