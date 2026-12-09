//! Streaming file and tar(.gz) copy over Port 1 with flow-control credits and safe path checks.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use pumice_proto::wire::{
    CopyAck, CopyDirection, CopyDone, CopyFormat, CopyStart, DEFAULT_FLOW_CREDIT, ErrorCode,
    ErrorPayload, FLAG_EOF, FLAG_NONE, FlowCredit, Frame, MsgType,
};

use crate::exec::DATA_TX_HIGH_WATER;
use crate::transport::PortChannel;

const INBOUND_INITIAL_CREDIT: u32 = 256 * 1024;

const CREDIT_REPLENISH_THRESHOLD: u32 = 64 * 1024;

const OUTBOUND_CHUNK_SIZE: usize = 64 * 1024;

const MAX_EXTRACT_FILES: u64 = 100_000;
const MAX_EXTRACT_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug)]
enum CopyOp {
    InboundSingleFile {
        epoch_id: u64,
        dest_path: PathBuf,
        mode: u32,
        file: File,
        bytes_received: u64,
        unacked_credit: u32,
    },
    InboundArchive {
        epoch_id: u64,
        dest_dir: PathBuf,
        compressed: bool,
        spool: File,
        bytes_received: u64,
        unacked_credit: u32,
    },
    OutboundStream {
        epoch_id: u64,
        file: File,
        files_count: u64,
        bytes_sent: u64,
        send_credit: u64,
    },
}

/// Manages active host-to-guest and guest-to-host streaming file transfers.
#[derive(Debug)]
pub struct CopyManager {
    ops: HashMap<u64, CopyOp>,
}

impl CopyManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            ops: HashMap::new(),
        }
    }

    /// Returns `true` if any outbound transfer can send immediately on Port 1.
    #[must_use]
    pub fn has_runnable_outbound(&self, data: &PortChannel) -> bool {
        if data.queued_tx_bytes() >= DATA_TX_HIGH_WATER {
            return false;
        }
        self.ops.values().any(|op| {
            matches!(
                op,
                CopyOp::OutboundStream { send_credit, .. } if *send_credit > 0
            )
        })
    }

    /// Handle a `CopyStart` control frame on Port 0.
    pub fn handle_start(
        &mut self,
        ctrl: &mut PortChannel,
        epoch_id: u64,
        req_id: u64,
        req: CopyStart,
    ) {
        if self.ops.contains_key(&req_id) {
            send_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::Busy,
                "duplicate copy req_id",
            );
            return;
        }

        let guest_path = match validate_guest_path(&req.guest_path) {
            Ok(p) => p,
            Err((code, msg)) => {
                send_error(ctrl, epoch_id, req_id, code, &msg);
                return;
            }
        };

        match req.direction {
            CopyDirection::HostToGuest => {
                self.start_inbound(ctrl, epoch_id, req_id, guest_path, req.format, req.mode);
            }
            CopyDirection::GuestToHost => {
                self.start_outbound(
                    ctrl,
                    epoch_id,
                    req_id,
                    guest_path,
                    req.format,
                    req.initial_credit,
                );
            }
        }
    }

    fn start_inbound(
        &mut self,
        ctrl: &mut PortChannel,
        epoch_id: u64,
        req_id: u64,
        guest_path: PathBuf,
        format: CopyFormat,
        mode: u32,
    ) {
        match format {
            CopyFormat::SingleFile => {
                if let Some(parent) = guest_path.parent()
                    && !parent.as_os_str().is_empty()
                    && let Err(e) = fs::create_dir_all(parent)
                {
                    send_error(
                        ctrl,
                        epoch_id,
                        req_id,
                        ErrorCode::IoError,
                        &format!("failed to create parent directory: {e}"),
                    );
                    return;
                }
                let file = match OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&guest_path)
                {
                    Ok(f) => f,
                    Err(e) => {
                        send_error(
                            ctrl,
                            epoch_id,
                            req_id,
                            io_error_code(&e),
                            &format!("failed to open destination file: {e}"),
                        );
                        return;
                    }
                };
                self.ops.insert(
                    req_id,
                    CopyOp::InboundSingleFile {
                        epoch_id,
                        dest_path: guest_path,
                        mode,
                        file,
                        bytes_received: 0,
                        unacked_credit: 0,
                    },
                );
            }
            CopyFormat::Tar | CopyFormat::TarGz => {
                if let Err(e) = fs::create_dir_all(&guest_path) {
                    send_error(
                        ctrl,
                        epoch_id,
                        req_id,
                        io_error_code(&e),
                        &format!("failed to create extraction directory: {e}"),
                    );
                    return;
                }
                let spool = match create_unlinked_tempfile() {
                    Ok(f) => f,
                    Err(e) => {
                        send_error(
                            ctrl,
                            epoch_id,
                            req_id,
                            ErrorCode::IoError,
                            &format!("failed to create spool file: {e}"),
                        );
                        return;
                    }
                };
                self.ops.insert(
                    req_id,
                    CopyOp::InboundArchive {
                        epoch_id,
                        dest_dir: guest_path,
                        compressed: format == CopyFormat::TarGz,
                        spool,
                        bytes_received: 0,
                        unacked_credit: 0,
                    },
                );
            }
        }

        let ack = CopyAck {
            initial_credit: INBOUND_INITIAL_CREDIT,
            accepted_size: 0,
            mode: 0,
        };
        if let Ok(frame) = Frame::new(MsgType::CopyAck, FLAG_NONE, epoch_id, req_id, ack.encode()) {
            let _ = ctrl.send_frame(&frame);
        }
    }

    fn start_outbound(
        &mut self,
        ctrl: &mut PortChannel,
        epoch_id: u64,
        req_id: u64,
        guest_path: PathBuf,
        format: CopyFormat,
        initial_credit: u32,
    ) {
        let credit = if initial_credit == 0 {
            u64::from(DEFAULT_FLOW_CREDIT)
        } else {
            u64::from(initial_credit)
        };

        let (file, accepted_size, mode, files_count) = match format {
            CopyFormat::SingleFile => {
                let file = match File::open(&guest_path) {
                    Ok(f) => f,
                    Err(e) => {
                        send_error(
                            ctrl,
                            epoch_id,
                            req_id,
                            io_error_code(&e),
                            &format!("failed to open {}: {e}", guest_path.display()),
                        );
                        return;
                    }
                };
                let meta = match file.metadata() {
                    Ok(m) => m,
                    Err(e) => {
                        send_error(
                            ctrl,
                            epoch_id,
                            req_id,
                            io_error_code(&e),
                            &format!("failed to stat {}: {e}", guest_path.display()),
                        );
                        return;
                    }
                };
                if !meta.is_file() {
                    send_error(
                        ctrl,
                        epoch_id,
                        req_id,
                        ErrorCode::InvalidArgument,
                        "guest_path is not a regular file",
                    );
                    return;
                }
                (file, meta.len(), meta.mode() & 0o7777, 1u64)
            }
            CopyFormat::Tar | CopyFormat::TarGz => {
                match build_archive_spool(&guest_path, format == CopyFormat::TarGz) {
                    Ok((spool, size, count)) => (spool, size, 0u32, count),
                    Err((code, msg)) => {
                        send_error(ctrl, epoch_id, req_id, code, &msg);
                        return;
                    }
                }
            }
        };

        self.ops.insert(
            req_id,
            CopyOp::OutboundStream {
                epoch_id,
                file,
                files_count,
                bytes_sent: 0,
                send_credit: credit,
            },
        );

        let ack = CopyAck {
            initial_credit: 0,
            accepted_size,
            mode,
        };
        if let Ok(frame) = Frame::new(MsgType::CopyAck, FLAG_NONE, epoch_id, req_id, ack.encode()) {
            let _ = ctrl.send_frame(&frame);
        }
    }

    /// Handle an incoming `CopyChunk` frame on Port 1 (`CopyToSandbox`).
    pub fn handle_chunk(&mut self, ctrl: &mut PortChannel, data: &mut PortChannel, frame: Frame) {
        let req_id = frame.header.req_id;
        let epoch_id = frame.header.epoch_id;
        let is_eof = frame.header.is_eof();

        let Some(op) = self.ops.get_mut(&req_id) else {
            send_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::NotFound,
                "no active copy transfer for req_id",
            );
            return;
        };

        let write_result = match op {
            CopyOp::InboundSingleFile {
                file: sink,
                bytes_received,
                unacked_credit,
                ..
            }
            | CopyOp::InboundArchive {
                spool: sink,
                bytes_received,
                unacked_credit,
                ..
            } => write_inbound_chunk(sink, bytes_received, unacked_credit, &frame.payload, is_eof),
            CopyOp::OutboundStream { .. } => {
                send_error(
                    ctrl,
                    epoch_id,
                    req_id,
                    ErrorCode::InvalidArgument,
                    "unexpected CopyChunk for outbound transfer",
                );
                return;
            }
        };

        let credit_to_send = match write_result {
            Ok(credit) => credit,
            Err(e) => {
                self.ops.remove(&req_id);
                send_error(
                    ctrl,
                    epoch_id,
                    req_id,
                    io_error_code(&e),
                    &format!("copy write failed: {e}"),
                );
                return;
            }
        };

        if credit_to_send > 0 {
            let fc = FlowCredit {
                credit_bytes: credit_to_send,
            };
            if let Ok(fc_frame) = Frame::new(
                MsgType::FlowCredit,
                FLAG_NONE,
                epoch_id,
                req_id,
                fc.encode(),
            ) {
                let _ = data.send_frame(&fc_frame);
            }
        }

        if is_eof {
            self.finish_inbound(ctrl, req_id);
        }
    }

    fn finish_inbound(&mut self, ctrl: &mut PortChannel, req_id: u64) {
        let Some(op) = self.ops.remove(&req_id) else {
            return;
        };
        match op {
            CopyOp::InboundSingleFile {
                epoch_id,
                dest_path,
                mode,
                mut file,
                bytes_received,
                ..
            } => {
                if let Err(e) = file.flush() {
                    send_error(
                        ctrl,
                        epoch_id,
                        req_id,
                        io_error_code(&e),
                        &format!("flush failed: {e}"),
                    );
                    return;
                }
                drop(file);
                if mode != 0 {
                    let _ =
                        fs::set_permissions(&dest_path, fs::Permissions::from_mode(mode & 0o7777));
                }
                send_copy_done(ctrl, epoch_id, req_id, bytes_received, 1);
            }
            CopyOp::InboundArchive {
                epoch_id,
                dest_dir,
                compressed,
                mut spool,
                bytes_received,
                ..
            } => {
                if let Err(e) = spool.flush().and_then(|()| spool.seek(SeekFrom::Start(0))) {
                    send_error(
                        ctrl,
                        epoch_id,
                        req_id,
                        ErrorCode::IoError,
                        &format!("spool rewind failed: {e}"),
                    );
                    return;
                }
                match extract_tar_safely(spool, &dest_dir, compressed) {
                    Ok(files_extracted) => {
                        send_copy_done(ctrl, epoch_id, req_id, bytes_received, files_extracted);
                    }
                    Err((code, msg)) => {
                        send_error(ctrl, epoch_id, req_id, code, &msg);
                    }
                }
            }
            CopyOp::OutboundStream { .. } => {}
        }
    }

    /// Add flow-control credit from host for an active outbound `CopyFromSandbox`.
    pub fn add_flow_credit(&mut self, req_id: u64, credit_bytes: u32) {
        if let Some(CopyOp::OutboundStream { send_credit, .. }) = self.ops.get_mut(&req_id) {
            *send_credit = send_credit.saturating_add(u64::from(credit_bytes));
        }
    }

    /// Send at most one bounded chunk per active outbound transfer per event-loop turn,
    /// respecting `send_credit` and Port 1 high-water backpressure so Port 0 is never blocked.
    pub fn pump_outbound(&mut self, ctrl: &mut PortChannel, data: &mut PortChannel) {
        if data.queued_tx_bytes() >= DATA_TX_HIGH_WATER {
            return;
        }

        let req_ids: Vec<u64> = self
            .ops
            .iter()
            .filter_map(|(&id, op)| match op {
                CopyOp::OutboundStream { send_credit, .. } if *send_credit > 0 => Some(id),
                _ => None,
            })
            .collect();

        let mut finished: Vec<(u64, u64, u64, u64)> = Vec::new();
        let mut failed: Vec<(u64, u64, ErrorCode, String)> = Vec::new();
        let mut buf = [0u8; OUTBOUND_CHUNK_SIZE];

        for req_id in req_ids {
            if data.queued_tx_bytes() >= DATA_TX_HIGH_WATER {
                break;
            }
            let Some(CopyOp::OutboundStream {
                epoch_id,
                file,
                files_count,
                bytes_sent,
                send_credit,
            }) = self.ops.get_mut(&req_id)
            else {
                continue;
            };

            let max_chunk = usize::try_from(*send_credit)
                .unwrap_or(OUTBOUND_CHUNK_SIZE)
                .min(OUTBOUND_CHUNK_SIZE);
            if max_chunk == 0 {
                continue;
            }

            match file.read(&mut buf[..max_chunk]) {
                Ok(0) => {
                    if let Ok(frame) =
                        Frame::new(MsgType::CopyChunk, FLAG_EOF, *epoch_id, req_id, Vec::new())
                    {
                        let _ = data.send_frame(&frame);
                    }
                    finished.push((req_id, *epoch_id, *bytes_sent, *files_count));
                }
                Ok(n) => {
                    *bytes_sent = bytes_sent.saturating_add(n as u64);
                    *send_credit = send_credit.saturating_sub(n as u64);
                    if let Ok(frame) = Frame::new(
                        MsgType::CopyChunk,
                        FLAG_NONE,
                        *epoch_id,
                        req_id,
                        buf[..n].to_vec(),
                    ) {
                        let _ = data.send_frame(&frame);
                    }
                }
                Err(e) => {
                    failed.push((
                        req_id,
                        *epoch_id,
                        io_error_code(&e),
                        format!("read failed: {e}"),
                    ));
                }
            }
        }

        for (req_id, epoch_id, bytes_sent, files_count) in finished {
            self.ops.remove(&req_id);
            send_copy_done(ctrl, epoch_id, req_id, bytes_sent, files_count);
        }
        for (req_id, epoch_id, code, msg) in failed {
            self.ops.remove(&req_id);
            send_error(ctrl, epoch_id, req_id, code, &msg);
        }
    }
}

fn write_inbound_chunk(
    sink: &mut File,
    bytes_received: &mut u64,
    unacked_credit: &mut u32,
    payload: &[u8],
    is_eof: bool,
) -> io::Result<u32> {
    if !payload.is_empty() {
        sink.write_all(payload)?;
    }
    let n = payload.len();
    *bytes_received = bytes_received.saturating_add(n as u64);
    *unacked_credit = unacked_credit.saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
    if !is_eof && *unacked_credit >= CREDIT_REPLENISH_THRESHOLD {
        let credit = *unacked_credit;
        *unacked_credit = 0;
        return Ok(credit);
    }
    Ok(0)
}

/// Validate a guest filesystem path (must be non-empty, NUL-free, absolute, and free of `..`).
pub fn validate_guest_path(raw: &str) -> Result<PathBuf, (ErrorCode, String)> {
    if raw.is_empty() {
        return Err((
            ErrorCode::InvalidArgument,
            "guest_path must not be empty".to_string(),
        ));
    }
    if raw.contains('\0') {
        return Err((
            ErrorCode::InvalidArgument,
            "guest_path contains NUL byte".to_string(),
        ));
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err((
            ErrorCode::InvalidArgument,
            "guest_path must be an absolute path".to_string(),
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err((
                ErrorCode::PathTraversal,
                "guest_path must not contain '..' components".to_string(),
            ));
        }
    }
    Ok(path.to_path_buf())
}

/// Safely validate a relative archive entry path so it cannot escape `dest_dir`.
pub fn sanitize_archive_entry_path(entry_path: &Path) -> Result<PathBuf, (ErrorCode, String)> {
    let mut clean = PathBuf::new();
    for comp in entry_path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err((
                    ErrorCode::PathTraversal,
                    format!("tar entry contains '..': {}", entry_path.display()),
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err((
                    ErrorCode::PathTraversal,
                    format!("tar entry must be relative: {}", entry_path.display()),
                ));
            }
        }
    }
    Ok(clean)
}

fn validate_symlink_target(entry_rel: &Path, target: &Path) -> Result<(), (ErrorCode, String)> {
    if target.is_absolute() {
        return Err((
            ErrorCode::PathTraversal,
            format!("absolute symlink target rejected: {}", target.display()),
        ));
    }
    let mut depth: isize = 0;
    if let Some(parent) = entry_rel.parent() {
        for comp in parent.components() {
            if matches!(comp, Component::Normal(_)) {
                depth += 1;
            }
        }
    }
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err((
                        ErrorCode::PathTraversal,
                        format!(
                            "symlink {} -> {} escapes destination root",
                            entry_rel.display(),
                            target.display()
                        ),
                    ));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err((
                    ErrorCode::PathTraversal,
                    format!("symlink target escapes root: {}", target.display()),
                ));
            }
        }
    }
    Ok(())
}

fn extract_tar_safely(
    spool: File,
    dest_dir: &Path,
    compressed: bool,
) -> Result<u64, (ErrorCode, String)> {
    if compressed {
        let dec = GzDecoder::new(spool);
        extract_tar_reader(dec, dest_dir)
    } else {
        extract_tar_reader(spool, dest_dir)
    }
}

fn extract_tar_reader<R: Read>(reader: R, dest_dir: &Path) -> Result<u64, (ErrorCode, String)> {
    let mut archive = tar::Archive::new(reader);
    let mut files_extracted: u64 = 0;
    let mut total_bytes: u64 = 0;

    let entries = archive.entries().map_err(|e| {
        (
            ErrorCode::InvalidArgument,
            format!("invalid tar archive: {e}"),
        )
    })?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| {
            (
                ErrorCode::InvalidArgument,
                format!("corrupt tar entry: {e}"),
            )
        })?;
        let raw_path = entry
            .path()
            .map_err(|e| {
                (
                    ErrorCode::InvalidArgument,
                    format!("invalid tar entry path: {e}"),
                )
            })?
            .into_owned();
        let rel_path = sanitize_archive_entry_path(&raw_path)?;
        if rel_path.as_os_str().is_empty() {
            continue;
        }

        let entry_type = entry.header().entry_type();
        let out_path = dest_dir.join(&rel_path);

        files_extracted = files_extracted.saturating_add(1);
        if files_extracted > MAX_EXTRACT_FILES {
            return Err((
                ErrorCode::ResourceExhausted,
                format!("tar exceeds max file count ({MAX_EXTRACT_FILES})"),
            ));
        }

        match entry_type {
            tar::EntryType::Directory => {
                fs::create_dir_all(&out_path)
                    .map_err(|e| (io_error_code(&e), format!("mkdir failed: {e}")))?;
                if let Ok(mode) = entry.header().mode() {
                    let _ =
                        fs::set_permissions(&out_path, fs::Permissions::from_mode(mode & 0o7777));
                }
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let entry_size = entry.header().size().unwrap_or(0);
                total_bytes = total_bytes.saturating_add(entry_size);
                if total_bytes > MAX_EXTRACT_BYTES {
                    return Err((
                        ErrorCode::ResourceExhausted,
                        format!("tar exceeds max byte limit ({MAX_EXTRACT_BYTES})"),
                    ));
                }
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| (io_error_code(&e), format!("mkdir parent failed: {e}")))?;
                }
                let mut out_file = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&out_path)
                    .map_err(|e| (io_error_code(&e), format!("create file failed: {e}")))?;
                io::copy(&mut entry, &mut out_file)
                    .map_err(|e| (io_error_code(&e), format!("write file failed: {e}")))?;
                if let Ok(mode) = entry.header().mode() {
                    let _ =
                        fs::set_permissions(&out_path, fs::Permissions::from_mode(mode & 0o7777));
                }
            }
            tar::EntryType::Symlink => {
                let target = entry
                    .link_name()
                    .map_err(|e| {
                        (
                            ErrorCode::InvalidArgument,
                            format!("invalid symlink target: {e}"),
                        )
                    })?
                    .ok_or_else(|| {
                        (
                            ErrorCode::InvalidArgument,
                            "symlink entry missing target".to_string(),
                        )
                    })?
                    .into_owned();
                validate_symlink_target(&rel_path, &target)?;
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| (io_error_code(&e), format!("mkdir parent failed: {e}")))?;
                }
                let _ = fs::remove_file(&out_path);
                symlink(&target, &out_path)
                    .map_err(|e| (io_error_code(&e), format!("symlink failed: {e}")))?;
            }
            tar::EntryType::Block
            | tar::EntryType::Char
            | tar::EntryType::Fifo
            | tar::EntryType::Link => {
                return Err((
                    ErrorCode::PathTraversal,
                    format!(
                        "disallowed tar entry type ({entry_type:?}): {}",
                        rel_path.display()
                    ),
                ));
            }
            _ => {
                // Skip benign metadata headers (GNU/PAX extended headers are handled internally by tar).
            }
        }
    }

    Ok(files_extracted)
}

fn build_archive_spool(
    src_path: &Path,
    compressed: bool,
) -> Result<(File, u64, u64), (ErrorCode, String)> {
    let meta = fs::symlink_metadata(src_path).map_err(|e| {
        (
            io_error_code(&e),
            format!("cannot access {}: {e}", src_path.display()),
        )
    })?;

    let mut spool = create_unlinked_tempfile()
        .map_err(|e| (ErrorCode::IoError, format!("create spool failed: {e}")))?;

    let files_count = if compressed {
        let enc = GzEncoder::new(&mut spool, Compression::fast());
        let mut builder = tar::Builder::new(enc);
        builder.follow_symlinks(false);
        let count = append_to_tar(&mut builder, src_path, &meta)?;
        let enc = builder
            .into_inner()
            .map_err(|e| (ErrorCode::IoError, format!("tar finish failed: {e}")))?;
        enc.finish()
            .map_err(|e| (ErrorCode::IoError, format!("gzip finish failed: {e}")))?;
        count
    } else {
        let mut builder = tar::Builder::new(&mut spool);
        builder.follow_symlinks(false);
        let count = append_to_tar(&mut builder, src_path, &meta)?;
        builder
            .finish()
            .map_err(|e| (ErrorCode::IoError, format!("tar finish failed: {e}")))?;
        count
    };

    spool
        .flush()
        .map_err(|e| (ErrorCode::IoError, format!("spool flush failed: {e}")))?;
    let size = spool
        .seek(SeekFrom::End(0))
        .map_err(|e| (ErrorCode::IoError, format!("spool size failed: {e}")))?;
    spool
        .seek(SeekFrom::Start(0))
        .map_err(|e| (ErrorCode::IoError, format!("spool seek failed: {e}")))?;

    Ok((spool, size, files_count))
}

fn append_to_tar<W: Write>(
    builder: &mut tar::Builder<W>,
    src_path: &Path,
    meta: &fs::Metadata,
) -> Result<u64, (ErrorCode, String)> {
    if meta.is_dir() {
        let mut count = 0u64;
        append_dir_recursive(builder, src_path, Path::new(""), &mut count)?;
        Ok(count)
    } else if meta.is_file() {
        let name = src_path.file_name().ok_or_else(|| {
            (
                ErrorCode::InvalidArgument,
                "source path has no filename".to_string(),
            )
        })?;
        builder
            .append_path_with_name(src_path, Path::new(name))
            .map_err(|e| (io_error_code(&e), format!("tar append file failed: {e}")))?;
        Ok(1)
    } else {
        Err((
            ErrorCode::InvalidArgument,
            "source path must be a regular file or directory".to_string(),
        ))
    }
}

fn append_dir_recursive<W: Write>(
    builder: &mut tar::Builder<W>,
    root: &Path,
    rel: &Path,
    count: &mut u64,
) -> Result<(), (ErrorCode, String)> {
    let dir_path = if rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let entries = fs::read_dir(&dir_path)
        .map_err(|e| (io_error_code(&e), format!("read_dir failed: {e}")))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| (io_error_code(&e), format!("dir entry failed: {e}")))?;
        let child_rel = rel.join(entry.file_name());
        let child_abs = entry.path();
        let meta = fs::symlink_metadata(&child_abs)
            .map_err(|e| (io_error_code(&e), format!("stat failed: {e}")))?;
        if meta.is_dir() {
            builder
                .append_dir(&child_rel, &child_abs)
                .map_err(|e| (io_error_code(&e), format!("tar append dir failed: {e}")))?;
            *count = count.saturating_add(1);
            append_dir_recursive(builder, root, &child_rel, count)?;
        } else if meta.is_file() || meta.file_type().is_symlink() {
            builder
                .append_path_with_name(&child_abs, &child_rel)
                .map_err(|e| (io_error_code(&e), format!("tar append entry failed: {e}")))?;
            *count = count.saturating_add(1);
        }
    }
    Ok(())
}

fn create_unlinked_tempfile() -> io::Result<File> {
    use std::os::fd::FromRawFd;

    // SAFETY: valid NUL-terminated path and O_TMPFILE flags.
    let fd = unsafe {
        libc::open(
            c"/tmp".as_ptr(),
            libc::O_RDWR | libc::O_TMPFILE | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd >= 0 {
        // SAFETY: newly opened owned file descriptor.
        return Ok(unsafe { File::from_raw_fd(fd) });
    }

    let pid = std::process::id();
    for attempt in 0u32..1024 {
        let path = format!("/tmp/.pumice-copy-{pid}-{attempt}");
        match OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
        {
            Ok(file) => {
                let _ = fs::remove_file(&path);
                return Ok(file);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate temporary copy spool file",
    ))
}

fn send_copy_done(
    ctrl: &mut PortChannel,
    epoch_id: u64,
    req_id: u64,
    bytes_transferred: u64,
    files_transferred: u64,
) {
    let done = CopyDone {
        bytes_transferred,
        files_transferred,
    };
    if let Ok(frame) = Frame::new(
        MsgType::CopyDone,
        FLAG_NONE,
        epoch_id,
        req_id,
        done.encode(),
    ) {
        let _ = ctrl.send_frame(&frame);
    }
}

fn send_error(ctrl: &mut PortChannel, epoch_id: u64, req_id: u64, code: ErrorCode, msg: &str) {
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

fn io_error_code(err: &io::Error) -> ErrorCode {
    match err.kind() {
        io::ErrorKind::NotFound => ErrorCode::NotFound,
        io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
        io::ErrorKind::InvalidInput => ErrorCode::InvalidArgument,
        _ => ErrorCode::IoError,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_guest_paths() {
        validate_guest_path("/tmp/hello.txt").unwrap();
        assert_eq!(
            validate_guest_path("").unwrap_err().0,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            validate_guest_path("relative/path").unwrap_err().0,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            validate_guest_path("/tmp/../etc/passwd").unwrap_err().0,
            ErrorCode::PathTraversal
        );
        assert_eq!(
            validate_guest_path("/tmp/a\0b").unwrap_err().0,
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn archive_path_and_symlink_escape_rejected() {
        sanitize_archive_entry_path(Path::new("a/b/c.txt")).unwrap();
        sanitize_archive_entry_path(Path::new("../escape")).unwrap_err();
        sanitize_archive_entry_path(Path::new("/abs/path")).unwrap_err();

        validate_symlink_target(Path::new("dir/link"), Path::new("../ok.txt")).unwrap();
        validate_symlink_target(Path::new("dir/link"), Path::new("../../escape")).unwrap_err();
        validate_symlink_target(Path::new("link"), Path::new("/etc/passwd")).unwrap_err();
    }
}
