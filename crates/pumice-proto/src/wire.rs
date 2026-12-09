//! Canonical little-endian binary wire protocol for the Pumice `VirtioConsole`
//! shared-memory control plane.
//!
//! Frame layout (28-byte header + payload):
//! ```text
//! [0..2]   magic:       u16 = 0x504D
//! [2]      version:     u8  = 1
//! [3]      msg_type:    u8  (0x01..0x1F = Port 0 ctrl, 0x20..0x3F = Port 1 data)
//! [4..6]   flags:       u16 (FLAG_EOF = 1<<0, FLAG_COMPRESSED = 1<<1)
//! [6..8]   reserved:    u16 = 0
//! [8..16]  epoch_id:    u64
//! [16..24] req_id:      u64
//! [24..28] payload_len: u32 (<= MAX_FRAME_PAYLOAD = 256 KiB)
//! [28..]   payload:     [u8; payload_len]
//! ```

use std::fmt;

/// Magic number (`0x504D` LE) marking every Pumice wire frame.
pub const WIRE_MAGIC: u16 = 0x504D;

/// Wire protocol version for MVP 1.
pub const PROTOCOL_VERSION: u8 = 1;

/// Fixed size of the serialized binary frame header in bytes.
pub const HEADER_LEN: usize = 28;

/// Hard upper bound on any single frame's payload length (256 KiB).
pub const MAX_FRAME_PAYLOAD: u32 = 256 * 1024;

/// Maximum serialized frame size including header.
pub const MAX_FRAME_LEN: usize = HEADER_LEN + MAX_FRAME_PAYLOAD as usize;

/// No frame flags set.
pub const FLAG_NONE: u16 = 0;

/// Marks the final frame of a stream (`ExecStdout`, `ExecStderr`, `CopyChunk`).
pub const FLAG_EOF: u16 = 1 << 0;

/// Marks a compressed stream payload (e.g., gzipped tar).
pub const FLAG_COMPRESSED: u16 = 1 << 1;

/// Port 0: low-latency control channel (`/dev/vport0p0`, `pumice.ctrl`).
pub const PORT_CTRL: u8 = 0;

/// Port 1: high-throughput data channel (`/dev/vport0p1`, `pumice.data`).
pub const PORT_DATA: u8 = 1;

/// Default initial Port 1 byte credit when a sender passes `0`.
pub const DEFAULT_FLOW_CREDIT: u32 = 512 * 1024;

/// Default per-connection credit for Port 1 proxy tunnel streams (256 KiB).
pub const DEFAULT_NET_CREDIT: u32 = 256 * 1024;

/// Maximum `NetData` payload data slice per frame (64 KiB, well under 256 KiB frame cap).
pub const MAX_NET_DATA_CHUNK: usize = 64 * 1024;

/// Default guest loopback HTTP proxy port (`127.0.0.1:3128`).
pub const DEFAULT_PROXY_LISTEN_PORT: u16 = 3128;

const MAX_COLLECTION_LEN: usize = 4096;

/// Errors produced when encoding, decoding, or validating wire frames and payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Header magic did not match [`WIRE_MAGIC`].
    InvalidMagic(u16),
    /// Header version did not match [`PROTOCOL_VERSION`].
    UnsupportedVersion(u8),
    /// `msg_type` byte is not a recognized [`MsgType`].
    UnknownMsgType(u8),
    /// `payload_len` exceeded [`MAX_FRAME_PAYLOAD`].
    PayloadTooLarge(u32),
    /// Input buffer ended before a complete header or payload field could be read.
    UnexpectedEof,
    /// A string field contained invalid UTF-8.
    InvalidUtf8,
    /// An encoded discriminant was not valid for the target enum.
    InvalidEnumValue(&'static str, u32),
    /// Payload contained unconsumed trailing bytes after decoding.
    TrailingBytes(usize),
    /// Decoded collection count exceeded defensive limit.
    CollectionTooLarge(usize),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "invalid wire magic: 0x{m:04X}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported wire protocol version: {v}"),
            Self::UnknownMsgType(t) => write!(f, "unknown wire message type: 0x{t:02X}"),
            Self::PayloadTooLarge(len) => {
                write!(
                    f,
                    "frame payload length {len} exceeds maximum {MAX_FRAME_PAYLOAD}"
                )
            }
            Self::UnexpectedEof => write!(f, "unexpected end of wire buffer"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in wire string"),
            Self::InvalidEnumValue(name, val) => {
                write!(f, "invalid discriminant {val} for {name}")
            }
            Self::TrailingBytes(n) => write!(f, "{n} trailing unconsumed bytes in payload"),
            Self::CollectionTooLarge(n) => {
                write!(f, "collection count {n} exceeds limit {MAX_COLLECTION_LEN}")
            }
        }
    }
}

impl std::error::Error for WireError {}

/// Wire message type discriminant, partitioned by `VirtioConsole` port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MsgType {
    AgentReady = 0x01,
    Ping = 0x02,
    Pong = 0x03,
    ExecStart = 0x04,
    ExecCancel = 0x05,
    ExecExit = 0x06,
    CopyStart = 0x07,
    CopyAck = 0x08,
    CopyDone = 0x09,
    PtyResize = 0x0A,
    Error = 0x0F,

    ExecStdout = 0x20,
    ExecStderr = 0x21,
    CopyChunk = 0x22,
    FlowCredit = 0x23,
    NetOpen = 0x24,
    NetOpenAck = 0x25,
    NetData = 0x26,
    NetClose = 0x27,
    ExecStdin = 0x28,
}

impl MsgType {
    /// Returns the `VirtioConsole` port (`0` for control, `1` for data).
    #[must_use]
    pub const fn port(self) -> u8 {
        if (self as u8) < 0x20 {
            PORT_CTRL
        } else {
            PORT_DATA
        }
    }

    /// Returns `true` if this message belongs on Port 0 (`pumice.ctrl`).
    #[must_use]
    pub const fn is_control(self) -> bool {
        self.port() == PORT_CTRL
    }

    /// Returns `true` if this message belongs on Port 1 (`pumice.data`).
    #[must_use]
    pub const fn is_data(self) -> bool {
        self.port() == PORT_DATA
    }
}

impl TryFrom<u8> for MsgType {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, WireError> {
        match value {
            0x01 => Ok(Self::AgentReady),
            0x02 => Ok(Self::Ping),
            0x03 => Ok(Self::Pong),
            0x04 => Ok(Self::ExecStart),
            0x05 => Ok(Self::ExecCancel),
            0x06 => Ok(Self::ExecExit),
            0x07 => Ok(Self::CopyStart),
            0x08 => Ok(Self::CopyAck),
            0x09 => Ok(Self::CopyDone),
            0x0A => Ok(Self::PtyResize),
            0x0F => Ok(Self::Error),
            0x20 => Ok(Self::ExecStdout),
            0x21 => Ok(Self::ExecStderr),
            0x22 => Ok(Self::CopyChunk),
            0x23 => Ok(Self::FlowCredit),
            0x24 => Ok(Self::NetOpen),
            0x25 => Ok(Self::NetOpenAck),
            0x26 => Ok(Self::NetData),
            0x27 => Ok(Self::NetClose),
            0x28 => Ok(Self::ExecStdin),
            other => Err(WireError::UnknownMsgType(other)),
        }
    }
}

/// 28-byte little-endian frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub magic: u16,
    pub version: u8,
    pub msg_type: MsgType,
    pub flags: u16,
    pub reserved: u16,
    pub epoch_id: u64,
    pub req_id: u64,
    pub payload_len: u32,
}

impl FrameHeader {
    /// Construct a valid v1 header with `WIRE_MAGIC` and `reserved = 0`.
    #[must_use]
    pub const fn new(
        msg_type: MsgType,
        flags: u16,
        epoch_id: u64,
        req_id: u64,
        payload_len: u32,
    ) -> Self {
        Self {
            magic: WIRE_MAGIC,
            version: PROTOCOL_VERSION,
            msg_type,
            flags,
            reserved: 0,
            epoch_id,
            req_id,
            payload_len,
        }
    }

    /// Returns `true` if [`FLAG_EOF`] is set in `flags`.
    #[must_use]
    pub const fn is_eof(self) -> bool {
        (self.flags & FLAG_EOF) != 0
    }

    /// Returns the target port (`PORT_CTRL` or `PORT_DATA`).
    #[must_use]
    pub const fn port(self) -> u8 {
        self.msg_type.port()
    }

    /// Validate header invariants (`magic`, `version`, `payload_len`).
    pub const fn validate(&self) -> Result<(), WireError> {
        if self.magic != WIRE_MAGIC {
            return Err(WireError::InvalidMagic(self.magic));
        }
        if self.version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(self.version));
        }
        if self.payload_len > MAX_FRAME_PAYLOAD {
            return Err(WireError::PayloadTooLarge(self.payload_len));
        }
        Ok(())
    }

    /// Encode this header into a 28-byte little-endian array.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        self.encode_into(&mut out);
        out
    }

    /// Encode this header into an existing 28-byte buffer.
    pub fn encode_into(&self, dst: &mut [u8; HEADER_LEN]) {
        dst[0..2].copy_from_slice(&self.magic.to_le_bytes());
        dst[2] = self.version;
        dst[3] = self.msg_type as u8;
        dst[4..6].copy_from_slice(&self.flags.to_le_bytes());
        dst[6..8].copy_from_slice(&self.reserved.to_le_bytes());
        dst[8..16].copy_from_slice(&self.epoch_id.to_le_bytes());
        dst[16..24].copy_from_slice(&self.req_id.to_le_bytes());
        dst[24..28].copy_from_slice(&self.payload_len.to_le_bytes());
    }

    /// Decode and validate a 28-byte little-endian header from `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < HEADER_LEN {
            return Err(WireError::UnexpectedEof);
        }
        let magic = u16::from_le_bytes([bytes[0], bytes[1]]);
        if magic != WIRE_MAGIC {
            return Err(WireError::InvalidMagic(magic));
        }
        let version = bytes[2];
        if version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        let msg_type = MsgType::try_from(bytes[3])?;
        let flags = u16::from_le_bytes([bytes[4], bytes[5]]);
        let reserved = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch_id = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let req_id = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let payload_len = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(WireError::PayloadTooLarge(payload_len));
        }
        Ok(Self {
            magic,
            version,
            msg_type,
            flags,
            reserved,
            epoch_id,
            req_id,
            payload_len,
        })
    }
}

/// Complete decoded or ready-to-send binary frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub header: FrameHeader,
    pub payload: Vec<u8>,
}

impl Frame {
    /// Construct a new frame, checking that `payload.len() <= MAX_FRAME_PAYLOAD`.
    pub fn new(
        msg_type: MsgType,
        flags: u16,
        epoch_id: u64,
        req_id: u64,
        payload: Vec<u8>,
    ) -> Result<Self, WireError> {
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| WireError::PayloadTooLarge(u32::MAX))?;
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(WireError::PayloadTooLarge(payload_len));
        }
        Ok(Self {
            header: FrameHeader::new(msg_type, flags, epoch_id, req_id, payload_len),
            payload,
        })
    }

    /// Serialize the frame into a newly allocated byte vector.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut buf = Vec::with_capacity(HEADER_LEN + self.payload.len());
        self.encode_into(&mut buf)?;
        Ok(buf)
    }

    /// Append the serialized frame onto `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        let payload_len =
            u32::try_from(self.payload.len()).map_err(|_| WireError::PayloadTooLarge(u32::MAX))?;
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(WireError::PayloadTooLarge(payload_len));
        }
        let mut hdr = self.header;
        hdr.payload_len = payload_len;
        hdr.validate()?;
        out.extend_from_slice(&hdr.encode());
        out.extend_from_slice(&self.payload);
        Ok(())
    }

    /// Attempt to decode one complete frame from the start of `buf`.
    ///
    /// Returns:
    /// - `Ok(Some((frame, bytes_consumed)))` when a full valid frame is present.
    /// - `Ok(None)` when more bytes are required (valid header or `< HEADER_LEN` bytes).
    /// - `Err(WireError)` immediately when the header is invalid or oversized.
    pub fn decode_stream(buf: &[u8]) -> Result<Option<(Self, usize)>, WireError> {
        if buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let header = FrameHeader::decode(&buf[..HEADER_LEN])?;
        let total_len = HEADER_LEN + header.payload_len as usize;
        if buf.len() < total_len {
            return Ok(None);
        }
        let payload = buf[HEADER_LEN..total_len].to_vec();
        Ok(Some((Self { header, payload }, total_len)))
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(WireError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32(&mut self) -> Result<i32, WireError> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, WireError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_string(&mut self) -> Result<String, WireError> {
        let len = self.read_u32()? as usize;
        let bytes = self.take(len)?;
        let s = std::str::from_utf8(bytes).map_err(|_| WireError::InvalidUtf8)?;
        Ok(s.to_owned())
    }

    fn read_count(&mut self) -> Result<usize, WireError> {
        let n = self.read_u32()? as usize;
        if n > MAX_COLLECTION_LEN {
            return Err(WireError::CollectionTooLarge(n));
        }
        Ok(n)
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn finish(self) -> Result<(), WireError> {
        let rem = self.buf.len().saturating_sub(self.pos);
        if rem != 0 {
            return Err(WireError::TrailingBytes(rem));
        }
        Ok(())
    }
}

fn write_string(out: &mut Vec<u8>, s: &str) -> Result<(), WireError> {
    let len = u32::try_from(s.len()).map_err(|_| WireError::PayloadTooLarge(u32::MAX))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn write_count(out: &mut Vec<u8>, count: usize) -> Result<(), WireError> {
    if count > MAX_COLLECTION_LEN {
        return Err(WireError::CollectionTooLarge(count));
    }
    let len = u32::try_from(count).map_err(|_| WireError::CollectionTooLarge(count))?;
    out.extend_from_slice(&len.to_le_bytes());
    Ok(())
}

/// `MsgType::AgentReady` (guest -> host)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentReady {
    pub protocol_version: u32,
    pub pid: u32,
    pub flags: u32,
}

impl AgentReady {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12);
        out.extend_from_slice(&self.protocol_version.to_le_bytes());
        out.extend_from_slice(&self.pid.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let protocol_version = r.read_u32()?;
        let pid = r.read_u32()?;
        let flags = r.read_u32()?;
        r.finish()?;
        Ok(Self {
            protocol_version,
            pid,
            flags,
        })
    }
}

/// `MsgType::Ping` (host -> guest)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ping {
    pub nonce: u64,
}

impl Ping {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.nonce.to_le_bytes().to_vec()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let nonce = r.read_u64()?;
        r.finish()?;
        Ok(Self { nonce })
    }
}

/// `MsgType::Pong` (guest -> host)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pong {
    pub nonce: u64,
}

impl Pong {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.nonce.to_le_bytes().to_vec()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let nonce = r.read_u64()?;
        r.finish()?;
        Ok(Self { nonce })
    }
}

/// `MsgType::ExecStart` (host -> guest)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecStart {
    pub timeout_ms: u64,
    pub cwd: String,
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub initial_data_credit: u32,
    pub tty: bool,
    pub cols: u16,
    pub rows: u16,
}

impl ExecStart {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.timeout_ms.to_le_bytes());
        write_string(&mut out, &self.cwd)?;
        write_count(&mut out, self.argv.len())?;
        for arg in &self.argv {
            write_string(&mut out, arg)?;
        }
        write_count(&mut out, self.env.len())?;
        for (k, v) in &self.env {
            write_string(&mut out, k)?;
            write_string(&mut out, v)?;
        }
        out.extend_from_slice(&self.initial_data_credit.to_le_bytes());
        if self.tty || self.cols != 0 || self.rows != 0 {
            out.push(u8::from(self.tty));
            out.extend_from_slice(&self.cols.to_le_bytes());
            out.extend_from_slice(&self.rows.to_le_bytes());
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let timeout_ms = r.read_u64()?;
        let cwd = r.read_string()?;
        let argv_len = r.read_count()?;
        let mut argv = Vec::with_capacity(argv_len);
        for _ in 0..argv_len {
            argv.push(r.read_string()?);
        }
        let env_len = r.read_count()?;
        let mut env = Vec::with_capacity(env_len);
        for _ in 0..env_len {
            let k = r.read_string()?;
            let v = r.read_string()?;
            env.push((k, v));
        }
        let initial_data_credit = r.read_u32()?;
        let (tty, cols, rows) = if r.remaining() == 0 {
            (false, 0, 0)
        } else {
            let tty = match r.read_u8()? {
                0 => false,
                1 => true,
                other => {
                    return Err(WireError::InvalidEnumValue(
                        "ExecStart.tty",
                        u32::from(other),
                    ));
                }
            };
            let cols = r.read_u16()?;
            let rows = r.read_u16()?;
            (tty, cols, rows)
        };
        r.finish()?;
        Ok(Self {
            timeout_ms,
            cwd,
            argv,
            env,
            initial_data_credit,
            tty,
            cols,
            rows,
        })
    }
}

/// `MsgType::PtyResize` (host -> guest on Port 0)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtyResize {
    pub exec_id: u64,
    pub cols: u16,
    pub rows: u16,
}

impl PtyResize {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12);
        out.extend_from_slice(&self.exec_id.to_le_bytes());
        out.extend_from_slice(&self.cols.to_le_bytes());
        out.extend_from_slice(&self.rows.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let exec_id = r.read_u64()?;
        let cols = r.read_u16()?;
        let rows = r.read_u16()?;
        r.finish()?;
        Ok(Self {
            exec_id,
            cols,
            rows,
        })
    }
}

/// Reason attached to an [`ExecCancel`] frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CancelReason {
    UserCancelled = 0,
    TimedOut = 1,
}

impl TryFrom<u8> for CancelReason {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, WireError> {
        match value {
            0 => Ok(Self::UserCancelled),
            1 => Ok(Self::TimedOut),
            other => Err(WireError::InvalidEnumValue(
                "CancelReason",
                u32::from(other),
            )),
        }
    }
}

/// `MsgType::ExecCancel` (host -> guest)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecCancel {
    /// Signal number (`0` or `9` = `SIGKILL` to `-pgid`).
    pub signal: i32,
    pub reason: CancelReason,
}

impl ExecCancel {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5);
        out.extend_from_slice(&self.signal.to_le_bytes());
        out.push(self.reason as u8);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let signal = r.read_i32()?;
        let reason = CancelReason::try_from(r.read_u8()?)?;
        r.finish()?;
        Ok(Self { signal, reason })
    }
}

/// Terminal status of a guest command execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExecExitStatus {
    Exited = 0,
    Signaled = 1,
    Cancelled = 2,
    TimedOut = 3,
    SpawnError = 4,
}

impl TryFrom<u8> for ExecExitStatus {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, WireError> {
        match value {
            0 => Ok(Self::Exited),
            1 => Ok(Self::Signaled),
            2 => Ok(Self::Cancelled),
            3 => Ok(Self::TimedOut),
            4 => Ok(Self::SpawnError),
            other => Err(WireError::InvalidEnumValue(
                "ExecExitStatus",
                u32::from(other),
            )),
        }
    }
}

/// `MsgType::ExecExit` (guest -> host)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecExit {
    pub exit_code: i32,
    pub signal: i32,
    pub status: ExecExitStatus,
    pub duration_ms: u64,
    pub error_message: String,
}

impl ExecExit {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::with_capacity(21 + self.error_message.len());
        out.extend_from_slice(&self.exit_code.to_le_bytes());
        out.extend_from_slice(&self.signal.to_le_bytes());
        out.push(self.status as u8);
        out.extend_from_slice(&self.duration_ms.to_le_bytes());
        write_string(&mut out, &self.error_message)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let exit_code = r.read_i32()?;
        let signal = r.read_i32()?;
        let status = ExecExitStatus::try_from(r.read_u8()?)?;
        let duration_ms = r.read_u64()?;
        let error_message = r.read_string()?;
        r.finish()?;
        Ok(Self {
            exit_code,
            signal,
            status,
            duration_ms,
            error_message,
        })
    }
}

/// Direction of a file or archive copy request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CopyDirection {
    HostToGuest = 0,
    GuestToHost = 1,
}

impl TryFrom<u8> for CopyDirection {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, WireError> {
        match value {
            0 => Ok(Self::HostToGuest),
            1 => Ok(Self::GuestToHost),
            other => Err(WireError::InvalidEnumValue(
                "CopyDirection",
                u32::from(other),
            )),
        }
    }
}

/// Payload format for file transfer streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CopyFormat {
    SingleFile = 0,
    Tar = 1,
    TarGz = 2,
}

impl TryFrom<u8> for CopyFormat {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, WireError> {
        match value {
            0 => Ok(Self::SingleFile),
            1 => Ok(Self::Tar),
            2 => Ok(Self::TarGz),
            other => Err(WireError::InvalidEnumValue("CopyFormat", u32::from(other))),
        }
    }
}

/// `MsgType::CopyStart` (host -> guest)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyStart {
    pub direction: CopyDirection,
    pub format: CopyFormat,
    pub mode: u32,
    pub total_bytes: u64,
    pub initial_credit: u32,
    pub guest_path: String,
}

impl CopyStart {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::with_capacity(22 + self.guest_path.len());
        out.push(self.direction as u8);
        out.push(self.format as u8);
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.extend_from_slice(&self.total_bytes.to_le_bytes());
        out.extend_from_slice(&self.initial_credit.to_le_bytes());
        write_string(&mut out, &self.guest_path)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let direction = CopyDirection::try_from(r.read_u8()?)?;
        let format = CopyFormat::try_from(r.read_u8()?)?;
        let mode = r.read_u32()?;
        let total_bytes = r.read_u64()?;
        let initial_credit = r.read_u32()?;
        let guest_path = r.read_string()?;
        r.finish()?;
        Ok(Self {
            direction,
            format,
            mode,
            total_bytes,
            initial_credit,
            guest_path,
        })
    }
}

/// `MsgType::CopyAck` (guest -> host)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyAck {
    pub initial_credit: u32,
    pub accepted_size: u64,
    pub mode: u32,
}

impl CopyAck {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&self.initial_credit.to_le_bytes());
        out.extend_from_slice(&self.accepted_size.to_le_bytes());
        out.extend_from_slice(&self.mode.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let initial_credit = r.read_u32()?;
        let accepted_size = r.read_u64()?;
        let mode = r.read_u32()?;
        r.finish()?;
        Ok(Self {
            initial_credit,
            accepted_size,
            mode,
        })
    }
}

/// `MsgType::CopyDone` (guest -> host or host -> guest)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyDone {
    pub bytes_transferred: u64,
    pub files_transferred: u64,
}

impl CopyDone {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&self.bytes_transferred.to_le_bytes());
        out.extend_from_slice(&self.files_transferred.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let bytes_transferred = r.read_u64()?;
        let files_transferred = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            bytes_transferred,
            files_transferred,
        })
    }
}

/// Structured wire error codes returned in [`ErrorPayload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ErrorCode {
    InvalidFrame = 1,
    InvalidArgument = 2,
    NotFound = 3,
    PermissionDenied = 4,
    Busy = 5,
    PathTraversal = 6,
    IoError = 7,
    ResourceExhausted = 8,
    Internal = 9,
    Unsupported = 10,
}

impl TryFrom<u32> for ErrorCode {
    type Error = WireError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::InvalidFrame),
            2 => Ok(Self::InvalidArgument),
            3 => Ok(Self::NotFound),
            4 => Ok(Self::PermissionDenied),
            5 => Ok(Self::Busy),
            6 => Ok(Self::PathTraversal),
            7 => Ok(Self::IoError),
            8 => Ok(Self::ResourceExhausted),
            9 => Ok(Self::Internal),
            10 => Ok(Self::Unsupported),
            other => Err(WireError::InvalidEnumValue("ErrorCode", other)),
        }
    }
}

/// `MsgType::Error` (bidirectional)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorPayload {
    pub code: ErrorCode,
    pub message: String,
}

impl ErrorPayload {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::with_capacity(8 + self.message.len());
        out.extend_from_slice(&(self.code as u32).to_le_bytes());
        write_string(&mut out, &self.message)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let code = ErrorCode::try_from(r.read_u32()?)?;
        let message = r.read_string()?;
        r.finish()?;
        Ok(Self { code, message })
    }
}

/// `MsgType::FlowCredit` (bidirectional on Port 1)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowCredit {
    pub credit_bytes: u32,
}

impl FlowCredit {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.credit_bytes.to_le_bytes().to_vec()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let credit_bytes = r.read_u32()?;
        r.finish()?;
        Ok(Self { credit_bytes })
    }
}

/// `MsgType::NetOpen` (guest -> host on Port 1)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetOpen {
    pub conn_id: u32,
    pub dst_port: u16,
    pub initial_credit: u32,
}

impl NetOpen {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(10);
        out.extend_from_slice(&self.conn_id.to_le_bytes());
        out.extend_from_slice(&self.dst_port.to_le_bytes());
        out.extend_from_slice(&self.initial_credit.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let conn_id = r.read_u32()?;
        let dst_port = r.read_u16()?;
        let initial_credit = r.read_u32()?;
        r.finish()?;
        Ok(Self {
            conn_id,
            dst_port,
            initial_credit,
        })
    }
}

/// `MsgType::NetOpenAck` (host -> guest on Port 1)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetOpenAck {
    pub conn_id: u32,
    pub initial_credit: u32,
}

impl NetOpenAck {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8);
        out.extend_from_slice(&self.conn_id.to_le_bytes());
        out.extend_from_slice(&self.initial_credit.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let conn_id = r.read_u32()?;
        let initial_credit = r.read_u32()?;
        r.finish()?;
        Ok(Self {
            conn_id,
            initial_credit,
        })
    }
}

/// `MsgType::NetData` (bidirectional on Port 1)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetData {
    pub conn_id: u32,
    pub credit_bytes: u32,
    pub data: Vec<u8>,
}

impl NetData {
    /// Fixed header prefix size inside a `NetData` payload (`conn_id` + `credit_bytes`).
    pub const PREFIX_LEN: usize = 8;

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let total = Self::PREFIX_LEN.saturating_add(self.data.len());
        let total_u32 = u32::try_from(total).map_err(|_| WireError::PayloadTooLarge(u32::MAX))?;
        if total_u32 > MAX_FRAME_PAYLOAD {
            return Err(WireError::PayloadTooLarge(total_u32));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.conn_id.to_le_bytes());
        out.extend_from_slice(&self.credit_bytes.to_le_bytes());
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let conn_id = r.read_u32()?;
        let credit_bytes = r.read_u32()?;
        let data = bytes[Self::PREFIX_LEN..].to_vec();
        Ok(Self {
            conn_id,
            credit_bytes,
            data,
        })
    }
}

/// Reason attached to a [`NetClose`] tunnel teardown frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NetCloseReason {
    Normal = 0,
    Reset = 1,
    PolicyDenied = 2,
    ConnectFailed = 3,
    ResourceExhausted = 4,
    EpochMismatch = 5,
}

impl TryFrom<u8> for NetCloseReason {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, WireError> {
        match value {
            0 => Ok(Self::Normal),
            1 => Ok(Self::Reset),
            2 => Ok(Self::PolicyDenied),
            3 => Ok(Self::ConnectFailed),
            4 => Ok(Self::ResourceExhausted),
            5 => Ok(Self::EpochMismatch),
            other => Err(WireError::InvalidEnumValue(
                "NetCloseReason",
                u32::from(other),
            )),
        }
    }
}

/// `MsgType::NetClose` (bidirectional on Port 1)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetClose {
    pub conn_id: u32,
    pub reason: NetCloseReason,
    pub message: String,
}

impl NetClose {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let total = 9usize.saturating_add(self.message.len());
        let total_u32 = u32::try_from(total).map_err(|_| WireError::PayloadTooLarge(u32::MAX))?;
        if total_u32 > MAX_FRAME_PAYLOAD {
            return Err(WireError::PayloadTooLarge(total_u32));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.conn_id.to_le_bytes());
        out.push(self.reason as u8);
        write_string(&mut out, &self.message)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let conn_id = r.read_u32()?;
        let reason = NetCloseReason::try_from(r.read_u8()?)?;
        let message = r.read_string()?;
        r.finish()?;
        Ok(Self {
            conn_id,
            reason,
            message,
        })
    }
}

/// `MsgType::ExecStdin` (host -> guest on Port 1)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecStdin {
    pub exec_id: u64,
    pub data: Vec<u8>,
    pub eof: bool,
}

impl ExecStdin {
    /// Fixed header prefix size inside an `ExecStdin` payload (`exec_id` + `eof`).
    pub const PREFIX_LEN: usize = 9;

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let total = Self::PREFIX_LEN.saturating_add(self.data.len());
        let total_u32 = u32::try_from(total).map_err(|_| WireError::PayloadTooLarge(u32::MAX))?;
        if total_u32 > MAX_FRAME_PAYLOAD {
            return Err(WireError::PayloadTooLarge(total_u32));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.exec_id.to_le_bytes());
        out.push(u8::from(self.eof));
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let exec_id = r.read_u64()?;
        let eof = match r.read_u8()? {
            0 => false,
            1 => true,
            other => {
                return Err(WireError::InvalidEnumValue(
                    "ExecStdin.eof",
                    u32::from(other),
                ));
            }
        };
        let data = bytes[Self::PREFIX_LEN..].to_vec();
        Ok(Self { exec_id, data, eof })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_layout_matches_28_byte_le_contract() {
        let hdr = FrameHeader::new(
            MsgType::ExecStart,
            FLAG_EOF,
            0x0102_0304_0506_0708,
            42,
            1024,
        );
        let raw = hdr.encode();
        assert_eq!(raw.len(), 28);
        assert_eq!(&raw[0..2], &WIRE_MAGIC.to_le_bytes());
        assert_eq!(raw[2], PROTOCOL_VERSION);
        assert_eq!(raw[3], 0x04);
        assert_eq!(&raw[4..6], &FLAG_EOF.to_le_bytes());
        assert_eq!(&raw[6..8], &0u16.to_le_bytes());
        assert_eq!(&raw[8..16], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&raw[16..24], &42u64.to_le_bytes());
        assert_eq!(&raw[24..28], &1024u32.to_le_bytes());

        let decoded = FrameHeader::decode(&raw).unwrap();
        assert_eq!(decoded, hdr);
        assert!(decoded.is_eof());
        assert_eq!(decoded.port(), PORT_CTRL);
    }

    #[test]
    fn msg_type_port_partitioning() {
        let ctrl = [
            MsgType::AgentReady,
            MsgType::Ping,
            MsgType::Pong,
            MsgType::ExecStart,
            MsgType::ExecCancel,
            MsgType::ExecExit,
            MsgType::CopyStart,
            MsgType::CopyAck,
            MsgType::CopyDone,
            MsgType::PtyResize,
            MsgType::Error,
        ];
        for mt in ctrl {
            assert!(mt.is_control());
            assert!(!mt.is_data());
            assert_eq!(mt.port(), PORT_CTRL);
            assert_eq!(MsgType::try_from(mt as u8).unwrap(), mt);
        }

        let data = [
            MsgType::ExecStdout,
            MsgType::ExecStderr,
            MsgType::CopyChunk,
            MsgType::FlowCredit,
            MsgType::NetOpen,
            MsgType::NetOpenAck,
            MsgType::NetData,
            MsgType::NetClose,
            MsgType::ExecStdin,
        ];
        for mt in data {
            assert!(mt.is_data());
            assert!(!mt.is_control());
            assert_eq!(mt.port(), PORT_DATA);
            assert_eq!(MsgType::try_from(mt as u8).unwrap(), mt);
        }
    }

    #[test]
    fn all_payloads_roundtrip() {
        let ready = AgentReady {
            protocol_version: 1,
            pid: 1,
            flags: 0,
        };
        assert_eq!(AgentReady::decode(&ready.encode()).unwrap(), ready);

        let ping = Ping {
            nonce: 0xDEAD_BEEF_CAFE_BABE,
        };
        assert_eq!(Ping::decode(&ping.encode()).unwrap(), ping);

        let pong = Pong { nonce: ping.nonce };
        assert_eq!(Pong::decode(&pong.encode()).unwrap(), pong);

        let exec = ExecStart {
            timeout_ms: 30_000,
            cwd: "/workspace".to_string(),
            argv: vec!["sh".into(), "-c".into(), "echo hello".into()],
            env: vec![
                ("FOO".into(), "bar".into()),
                ("EMPTY".into(), String::new()),
            ],
            initial_data_credit: 262_144,
            tty: false,
            cols: 0,
            rows: 0,
        };
        let legacy_encoded = exec.encode().unwrap();
        assert_eq!(ExecStart::decode(&legacy_encoded).unwrap(), exec);

        let exec_pty = ExecStart {
            tty: true,
            cols: 120,
            rows: 40,
            ..exec.clone()
        };
        let pty_encoded = exec_pty.encode().unwrap();
        assert_eq!(pty_encoded.len(), legacy_encoded.len() + 5);
        assert_eq!(ExecStart::decode(&pty_encoded).unwrap(), exec_pty);

        let resize = PtyResize {
            exec_id: 42,
            cols: 132,
            rows: 50,
        };
        assert_eq!(PtyResize::decode(&resize.encode()).unwrap(), resize);

        let stdin_data = ExecStdin {
            exec_id: 42,
            data: b"ls -la\n".to_vec(),
            eof: false,
        };
        assert_eq!(
            ExecStdin::decode(&stdin_data.encode().unwrap()).unwrap(),
            stdin_data
        );

        let stdin_eof = ExecStdin {
            exec_id: 42,
            data: Vec::new(),
            eof: true,
        };
        assert_eq!(
            ExecStdin::decode(&stdin_eof.encode().unwrap()).unwrap(),
            stdin_eof
        );

        let cancel = ExecCancel {
            signal: 9,
            reason: CancelReason::TimedOut,
        };
        assert_eq!(ExecCancel::decode(&cancel.encode()).unwrap(), cancel);

        let exit = ExecExit {
            exit_code: 0,
            signal: 0,
            status: ExecExitStatus::Exited,
            duration_ms: 17,
            error_message: String::new(),
        };
        assert_eq!(ExecExit::decode(&exit.encode().unwrap()).unwrap(), exit);

        let copy_start = CopyStart {
            direction: CopyDirection::HostToGuest,
            format: CopyFormat::TarGz,
            mode: 0o644,
            total_bytes: 12_345,
            initial_credit: 131_072,
            guest_path: "/tmp/upload".to_string(),
        };
        assert_eq!(
            CopyStart::decode(&copy_start.encode().unwrap()).unwrap(),
            copy_start
        );

        let ack = CopyAck {
            initial_credit: 262_144,
            accepted_size: 4096,
            mode: 0o755,
        };
        assert_eq!(CopyAck::decode(&ack.encode()).unwrap(), ack);

        let done = CopyDone {
            bytes_transferred: 9999,
            files_transferred: 3,
        };
        assert_eq!(CopyDone::decode(&done.encode()).unwrap(), done);

        let err = ErrorPayload {
            code: ErrorCode::PathTraversal,
            message: "path escapes root".to_string(),
        };
        assert_eq!(ErrorPayload::decode(&err.encode().unwrap()).unwrap(), err);

        let credit = FlowCredit {
            credit_bytes: 65_536,
        };
        assert_eq!(FlowCredit::decode(&credit.encode()).unwrap(), credit);

        let net_open = NetOpen {
            conn_id: 7,
            dst_port: DEFAULT_PROXY_LISTEN_PORT,
            initial_credit: DEFAULT_NET_CREDIT,
        };
        assert_eq!(NetOpen::decode(&net_open.encode()).unwrap(), net_open);

        let net_ack = NetOpenAck {
            conn_id: 7,
            initial_credit: DEFAULT_NET_CREDIT,
        };
        assert_eq!(NetOpenAck::decode(&net_ack.encode()).unwrap(), net_ack);

        let net_data = NetData {
            conn_id: 7,
            credit_bytes: 65_536,
            data: b"GET http://example.com/ HTTP/1.1\r\n\r\n".to_vec(),
        };
        assert_eq!(
            NetData::decode(&net_data.encode().unwrap()).unwrap(),
            net_data
        );

        let net_data_empty = NetData {
            conn_id: 7,
            credit_bytes: 0,
            data: Vec::new(),
        };
        assert_eq!(
            NetData::decode(&net_data_empty.encode().unwrap()).unwrap(),
            net_data_empty
        );

        for reason in [
            NetCloseReason::Normal,
            NetCloseReason::Reset,
            NetCloseReason::PolicyDenied,
            NetCloseReason::ConnectFailed,
            NetCloseReason::ResourceExhausted,
            NetCloseReason::EpochMismatch,
        ] {
            let net_close = NetClose {
                conn_id: 7,
                reason,
                message: "closed".to_string(),
            };
            assert_eq!(
                NetClose::decode(&net_close.encode().unwrap()).unwrap(),
                net_close
            );
        }
    }

    #[test]
    fn stream_decoder_handles_partial_and_concatenated_frames() {
        let f1 = Frame::new(MsgType::Ping, FLAG_NONE, 1, 10, Ping { nonce: 7 }.encode()).unwrap();
        let f2 = Frame::new(
            MsgType::ExecStdout,
            FLAG_EOF,
            1,
            10,
            b"hello world".to_vec(),
        )
        .unwrap();

        let mut wire = f1.encode().unwrap();
        let f1_len = wire.len();
        f2.encode_into(&mut wire).unwrap();

        for cut in 0..f1_len {
            assert_eq!(Frame::decode_stream(&wire[..cut]).unwrap(), None);
        }

        let (dec1, n1) = Frame::decode_stream(&wire).unwrap().unwrap();
        assert_eq!(dec1, f1);
        assert_eq!(n1, f1_len);

        let (dec2, n2) = Frame::decode_stream(&wire[n1..]).unwrap().unwrap();
        assert_eq!(dec2, f2);
        assert_eq!(n1 + n2, wire.len());
    }

    #[test]
    fn rejects_malformed_and_oversized_frames() {
        let mut raw = FrameHeader::new(MsgType::Ping, 0, 0, 0, 8).encode();
        raw[0] = 0x00;
        assert!(matches!(
            FrameHeader::decode(&raw),
            Err(WireError::InvalidMagic(_))
        ));

        let mut raw = FrameHeader::new(MsgType::Ping, 0, 0, 0, 8).encode();
        raw[2] = 99;
        assert_eq!(
            FrameHeader::decode(&raw),
            Err(WireError::UnsupportedVersion(99))
        );

        let mut raw = FrameHeader::new(MsgType::Ping, 0, 0, 0, 8).encode();
        raw[3] = 0xFE;
        assert_eq!(
            FrameHeader::decode(&raw),
            Err(WireError::UnknownMsgType(0xFE))
        );

        let mut raw = FrameHeader::new(MsgType::CopyChunk, 0, 0, 0, 0).encode();
        raw[24..28].copy_from_slice(&(MAX_FRAME_PAYLOAD + 1).to_le_bytes());
        assert_eq!(
            FrameHeader::decode(&raw),
            Err(WireError::PayloadTooLarge(MAX_FRAME_PAYLOAD + 1))
        );

        let big = vec![0u8; MAX_FRAME_PAYLOAD as usize + 1];
        assert_eq!(
            Frame::new(MsgType::CopyChunk, 0, 0, 0, big),
            Err(WireError::PayloadTooLarge(MAX_FRAME_PAYLOAD + 1))
        );
    }

    #[test]
    fn fuzz_malformed_payloads_never_panic() {
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        let mut next_byte = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 56) as u8
        };

        for len in 0..128 {
            let buf: Vec<u8> = (0..len).map(|_| next_byte()).collect();
            let _ = FrameHeader::decode(&buf);
            let _ = Frame::decode_stream(&buf);
            let _ = AgentReady::decode(&buf);
            let _ = Ping::decode(&buf);
            let _ = Pong::decode(&buf);
            let _ = ExecStart::decode(&buf);
            let _ = ExecCancel::decode(&buf);
            let _ = ExecExit::decode(&buf);
            let _ = CopyStart::decode(&buf);
            let _ = CopyAck::decode(&buf);
            let _ = CopyDone::decode(&buf);
            let _ = ErrorPayload::decode(&buf);
            let _ = FlowCredit::decode(&buf);
            let _ = NetOpen::decode(&buf);
            let _ = NetOpenAck::decode(&buf);
            let _ = NetData::decode(&buf);
            let _ = NetClose::decode(&buf);
            let _ = PtyResize::decode(&buf);
            let _ = ExecStdin::decode(&buf);
        }

        let oversized = NetData {
            conn_id: 1,
            credit_bytes: 0,
            data: vec![0u8; MAX_FRAME_PAYLOAD as usize],
        };
        assert!(matches!(
            oversized.encode(),
            Err(WireError::PayloadTooLarge(_))
        ));

        let mut ping_bytes = Ping { nonce: 1 }.encode();
        ping_bytes.push(0xAA);
        assert_eq!(Ping::decode(&ping_bytes), Err(WireError::TrailingBytes(1)));

        let mut bad_utf8 = Vec::new();
        bad_utf8.extend_from_slice(&(ErrorCode::Internal as u32).to_le_bytes());
        bad_utf8.extend_from_slice(&2u32.to_le_bytes());
        bad_utf8.extend_from_slice(&[0xFF, 0xFE]);
        assert_eq!(ErrorPayload::decode(&bad_utf8), Err(WireError::InvalidUtf8));

        let mut huge_len = Vec::new();
        huge_len.extend_from_slice(&0u64.to_le_bytes());
        huge_len.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert_eq!(ExecStart::decode(&huge_len), Err(WireError::UnexpectedEof));
    }

    #[test]
    fn exec_start_backward_compat_and_pty_validation() {
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&1_000u64.to_le_bytes());
        write_string(&mut legacy, "/tmp").unwrap();
        write_count(&mut legacy, 1).unwrap();
        write_string(&mut legacy, "/bin/sh").unwrap();
        write_count(&mut legacy, 0).unwrap();
        legacy.extend_from_slice(&65_536u32.to_le_bytes());

        let decoded = ExecStart::decode(&legacy).unwrap();
        assert_eq!(
            decoded,
            ExecStart {
                timeout_ms: 1_000,
                cwd: "/tmp".to_string(),
                argv: vec!["/bin/sh".to_string()],
                env: Vec::new(),
                initial_data_credit: 65_536,
                tty: false,
                cols: 0,
                rows: 0,
            }
        );
        assert_eq!(decoded.encode().unwrap(), legacy);

        let mut truncated = legacy.clone();
        truncated.extend_from_slice(&[1, 80, 0]);
        assert_eq!(ExecStart::decode(&truncated), Err(WireError::UnexpectedEof));

        let mut bad_tty = legacy.clone();
        bad_tty.extend_from_slice(&[2, 80, 0, 24, 0]);
        assert_eq!(
            ExecStart::decode(&bad_tty),
            Err(WireError::InvalidEnumValue("ExecStart.tty", 2))
        );

        let mut extra = legacy;
        extra.extend_from_slice(&[1, 80, 0, 24, 0, 0xFF]);
        assert_eq!(ExecStart::decode(&extra), Err(WireError::TrailingBytes(1)));

        let mut bad_stdin = vec![0u8; 9];
        bad_stdin[8] = 7;
        assert_eq!(
            ExecStdin::decode(&bad_stdin),
            Err(WireError::InvalidEnumValue("ExecStdin.eof", 7))
        );
        let huge_stdin = ExecStdin {
            exec_id: 1,
            data: vec![0u8; MAX_FRAME_PAYLOAD as usize],
            eof: false,
        };
        assert!(matches!(
            huge_stdin.encode(),
            Err(WireError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn prop_decode_stream_arbitrary_chunk_boundaries_exact_roundtrip() {
        const ALL_MSG_TYPES: [MsgType; 20] = [
            MsgType::AgentReady,
            MsgType::Ping,
            MsgType::Pong,
            MsgType::ExecStart,
            MsgType::ExecCancel,
            MsgType::ExecExit,
            MsgType::CopyStart,
            MsgType::CopyAck,
            MsgType::CopyDone,
            MsgType::PtyResize,
            MsgType::Error,
            MsgType::ExecStdout,
            MsgType::ExecStderr,
            MsgType::CopyChunk,
            MsgType::FlowCredit,
            MsgType::NetOpen,
            MsgType::NetOpenAck,
            MsgType::NetData,
            MsgType::NetClose,
            MsgType::ExecStdin,
        ];
        let mut seed: u64 = 0xD1B5_4A32_D192_ED03;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for _ in 0..250 {
            let frame_count = 1 + usize::try_from(next_u64() % 6).unwrap_or(0);
            let mut expected = Vec::with_capacity(frame_count);
            let mut stream_bytes = Vec::new();
            for _ in 0..frame_count {
                let msg_idx =
                    usize::try_from(next_u64() % (ALL_MSG_TYPES.len() as u64)).unwrap_or(0);
                let msg_type = ALL_MSG_TYPES[msg_idx];
                let flags = u16::try_from(next_u64() & 0x000F).unwrap_or(0);
                let epoch = next_u64();
                let req_id = next_u64();
                let payload_len = match next_u64() % 5 {
                    0 => 0,
                    1 => 1,
                    2 => 17,
                    3 => 255,
                    _ => 1024 + usize::try_from(next_u64() % 512).unwrap_or(0),
                };
                let payload: Vec<u8> = (0..payload_len)
                    .map(|_| u8::try_from(next_u64() & 0xFF).unwrap_or(0))
                    .collect();
                let frame = Frame::new(msg_type, flags, epoch, req_id, payload).unwrap();
                stream_bytes.extend_from_slice(&frame.encode().unwrap());
                expected.push(frame);
            }

            let mut acc = Vec::new();
            let mut decoded = Vec::new();
            let mut cursor = 0usize;
            while cursor < stream_bytes.len() {
                let chunk_len = 1 + usize::try_from(next_u64() % 64).unwrap_or(0);
                let end = (cursor + chunk_len).min(stream_bytes.len());
                acc.extend_from_slice(&stream_bytes[cursor..end]);
                cursor = end;
                while let Some((frame, consumed)) = Frame::decode_stream(&acc).unwrap() {
                    acc.drain(..consumed);
                    decoded.push(frame);
                }
            }
            assert!(acc.is_empty(), "stream left {} unconsumed bytes", acc.len());
            assert_eq!(decoded, expected);
        }

        for _ in 0..500 {
            let len = usize::try_from(next_u64() % 96).unwrap_or(0);
            let buf: Vec<u8> = (0..len)
                .map(|_| u8::try_from(next_u64() & 0xFF).unwrap_or(0))
                .collect();
            let _ = Frame::decode_stream(&buf);
        }
    }
}
